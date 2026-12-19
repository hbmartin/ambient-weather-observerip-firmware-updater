//! The workspace's `observerip` CLI against `observerip-sim` running the stock
//! 4.6.2 image, both as real processes talking over host UDP sockets. The
//! tests require OBSERVERIP_FIRMWARE naming the vendor image. They use the
//! CLI's fixed ports, so they take turns.
//!
//! The CLI runs only where it cannot reach a real LAN, as in the workspace's
//! own CLI tests (`tests/support/isolation.rs`):
//!
//! - Discovery goes through a forward on 127.0.0.1. On macOS the CLI runs in a
//!   sandbox that lets it send only to loopback. On Linux the test runs under
//!   `scripts/netns-run.sh`.
//! - The update test needs the simulator's LAN, 198.18.0.0/24 (RFC 2544), as
//!   host addresses: the CLI sends the Upgrade request to the module's address
//!   and gives the module its own address as the TFTP server. It runs only on
//!   Linux under `scripts/netns-run.sh`, whose namespace has 198.18.0.1 and
//!   198.18.0.100 on its loopback and lets the CLI bind UDP 69.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use observerip_sim::pcap;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Packet, UdpPacket,
};

#[path = "../../../tests/support/isolation.rs"]
mod isolation;
#[path = "support/scratch.rs"]
mod scratch;
#[path = "support/stock.rs"]
mod stock;

use scratch::ScratchDir;

const ROUTER: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const MODULE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 100);
const MODULE_MAC: &str = "00:0E:C6:00:00:01";
/// The module's MAC address, which marks its frames in a capture.
const MODULE_ETHERNET: EthernetAddress = EthernetAddress([0x00, 0x0E, 0xC6, 0x00, 0x00, 0x01]);
const DISCOVERY_PORT: u16 = 25_120;
const SEARCH_PORT: u16 = 25_122;
const REQUEST_PORT: u16 = 25_124;
const REPLY_PORT: u16 = 25_125;
const TFTP_PORT: u16 = 69;
/// The byte that identifies an ASIX request, and the identifier of the
/// image's answer to an Upgrade request.
const MESSAGE_TYPE: usize = 8;
const UPGRADE_ANSWER: u8 = 0x06;
/// The CLI's Search.
const SEARCH: &[u8] = b"ASIXXISA\0";
/// The CLI's Upgrade request for this module, 164 bytes of type 0x05 as both
/// vendor apps send, from a module with no name, with the host 192.168.0.1 and
/// the file `WH26x2_v4.6.2_0xB064B0E2.bin`.
const UPGRADE_FIXTURE: &[u8] = include_bytes!("../../../tests/fixtures/upgrade-request-4.6.2.bin");
const HOST_ADDRESS: std::ops::Range<usize> = 0x20..0x24;
const FILE_NAME: std::ops::Range<usize> = 0x24..0xA4;
/// What the simulator prints when it can no longer write the capture.
const CAPTURE_FAILED: &str = "capturing the wire stopped";
/// What the simulator prints when Ctrl-C ends its run.
const STOPPED: &str = "observerip-sim: stopped by Ctrl-C\n";
/// The console line the image prints once its services are up.
const READY: &str = "init_parameter_rf31 OK!";
/// Wall time the simulator may take to boot the image and lease its address.
const BOOT_LIMIT: Duration = Duration::from_secs(120);
/// How long, on the station's clock, the capture must cover after the image
/// comes back up.
const AFTER_REBOOT: Duration = Duration::from_secs(10);
/// Wall time the update test may take to see that much in the capture.
const AFTER_REBOOT_LIMIT: Duration = Duration::from_secs(60);

/// One test at a time: they all bind the same host ports.
fn take_turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The CLI that OBSERVERIP_CLI names, or else one built into a target
/// directory of its own, so that the nested Cargo does not wait on the lock of
/// the build running this test.
fn cli() -> &'static Path {
    static CLI: OnceLock<PathBuf> = OnceLock::new();
    CLI.get_or_init(|| {
        if let Some(path) = std::env::var_os("OBSERVERIP_CLI") {
            return PathBuf::from(path);
        }
        let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("observerip-cli");
        let profile = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        let mut build = Command::new(env!("CARGO"));
        build
            .args(["build", "--quiet", "--locked", "--bin", "observerip"])
            .args(["--package", "ambient-weather-observerip-firmware-updater"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .env("CARGO_TARGET_DIR", &target);
        if profile == "release" {
            build.arg("--release");
        }
        let status = build.status().expect("running cargo");
        assert!(status.success(), "building the CLI: {status}");
        target
            .join(profile)
            .join(format!("observerip{}", std::env::consts::EXE_SUFFIX))
    })
}

/// Verify the update mirror addresses after the launcher checks the namespace.
fn require_lan_addresses() {
    for address in [ROUTER, MODULE] {
        if let Err(error) = UdpSocket::bind((address, 0)) {
            panic!("{address} is not a host address ({error}): run under scripts/netns-run.sh");
        }
    }
}

/// A child process whose output threads collect, killed when dropped.
struct Process {
    name: &'static str,
    child: Child,
    stdout: Arc<Mutex<String>>,
    stderr: Arc<Mutex<String>>,
    readers: Vec<JoinHandle<()>>,
}

impl Process {
    fn spawn(name: &'static str, command: &mut Command) -> Self {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("starting {name}: {error}"));
        let (stdout, stdout_reader) = collect(child.stdout.take().expect("stdout"));
        let (stderr, stderr_reader) = collect(child.stderr.take().expect("stderr"));
        Self {
            name,
            child,
            stdout,
            stderr,
            readers: vec![stdout_reader, stderr_reader],
        }
    }

    fn stdout(&self) -> String {
        self.stdout
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn stderr(&self) -> String {
        self.stderr
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Waits until `done` holds for the output, failing after `limit`.
    fn wait_for(&mut self, what: &str, limit: Duration, done: impl Fn(&str, &str) -> bool) {
        let end = Instant::now() + limit;
        loop {
            if done(&self.stdout(), &self.stderr()) {
                return;
            }
            let exited = self.child.try_wait().expect("polling the child");
            assert!(
                exited.is_none() && Instant::now() < end,
                "{} gave no {what} (exit: {exited:?}) {}",
                self.name,
                self.report()
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_for_stderr(&mut self, line: &str, limit: Duration) {
        self.wait_for(&format!("{line:?}"), limit, |_, stderr| {
            stderr.contains(line)
        });
    }

    /// Waits for the process to exit, failing after `limit`, and then for its
    /// output to be read to the end.
    fn exit(&mut self, limit: Duration) -> ExitStatus {
        let end = Instant::now() + limit;
        loop {
            if let Some(status) = self.child.try_wait().expect("polling the child") {
                for reader in self.readers.drain(..) {
                    reader.join().expect("an output thread");
                }
                return status;
            }
            assert!(
                Instant::now() < end,
                "{} did not exit {}",
                self.name,
                self.report()
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn report(&self) -> String {
        format!(
            "\n--- {} stdout ---\n{}\n--- {} stderr ---\n{}",
            self.name,
            self.stdout(),
            self.name,
            self.stderr()
        )
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }
}

/// Stops the simulator as Ctrl-C does, waits for it to exit and for its output
/// to be read to the end, and checks that it ended its run cleanly and never
/// stopped capturing, so that the capture file is complete.
fn stop_with_ctrl_c(simulator: &mut Process) {
    let pid = simulator.child.id().to_string();
    let sent = Command::new("kill")
        .args(["-INT", &pid])
        .status()
        .expect("running kill");
    assert!(sent.success(), "kill -INT {pid}: {sent}");
    let status = simulator.exit(Duration::from_secs(10));
    let report = simulator.report();
    assert!(status.success(), "{status} {report}");
    let stderr = simulator.stderr();
    assert!(stderr.contains(STOPPED), "{report}");
    assert!(!stderr.contains(CAPTURE_FAILED), "{report}");
}

/// Collects `stream` on a thread, which ends when the stream closes.
fn collect(stream: impl Read + Send + 'static) -> (Arc<Mutex<String>>, JoinHandle<()>) {
    let text = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&text);
    let reader = thread::spawn(move || {
        let mut reader = BufReader::new(stream);
        let mut line = Vec::new();
        while reader
            .read_until(b'\n', &mut line)
            .is_ok_and(|read| read > 0)
        {
            sink.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push_str(&String::from_utf8_lossy(&line));
            line.clear();
        }
    });
    (text, reader)
}

/// The simulator on 198.18.0.0/24 with `forwards`, booted until the module
/// holds its lease and its services are up, capturing the wire to `capture`
/// if given.
fn simulator(firmware: &Path, forwards: &[String], capture: Option<&Path>) -> Process {
    let mut command = Command::new(env!("CARGO_BIN_EXE_observerip-sim"));
    command
        .arg("run")
        .arg(firmware)
        .args(["--lan", &format!("{ROUTER}/24")])
        .args(["--mac", &MODULE_MAC.replace(':', "-")]);
    for forward in forwards {
        command.args(["--forward-udp", forward]);
    }
    if let Some(capture) = capture {
        command.arg("--capture").arg(capture);
    }
    let mut simulator = Process::spawn("observerip-sim", &mut command);
    simulator.wait_for("lease and services", BOOT_LIMIT, |console, events| {
        console.contains(READY) && events.contains(&format!("leased {MODULE} to"))
    });
    simulator
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE; on Linux run under scripts/netns-run.sh"]
fn the_cli_discovers_the_simulated_module() {
    let _turn = take_turn();
    let launcher = isolation::Launcher::verify(isolation::Placement::SimulatorDiscovery);
    let mut discover = launcher.command(cli());
    let (firmware, _) = stock::firmware();
    let directory = ScratchDir::new("asix-cli-discover");
    let capture = directory.path().join("wire.pcap");
    // A forward for each port the image takes requests on, so that anything
    // the CLI sent to either would reach the module, and the capture.
    let forwards = [
        format!("127.0.0.1:{SEARCH_PORT}:{SEARCH_PORT}:broadcast"),
        format!("127.0.0.1:{REQUEST_PORT}:{REQUEST_PORT}"),
    ];
    let mut simulator = simulator(&firmware, &forwards, Some(&capture));

    let mut discover = Process::spawn(
        "observerip discover",
        discover.args(["discover", "--broadcast", "127.0.0.1"]),
    );
    let status = discover.exit(Duration::from_secs(30));
    assert!(status.success(), "{status} {}", discover.report());
    assert_eq!(
        discover.stdout(),
        format!("{MODULE_MAC}\t{MODULE}\t\n"),
        "the image's reply names no device {}",
        discover.report()
    );
    assert_eq!(discover.stderr(), "");

    // Once the module has answered all three Searches, the simulator stops,
    // and the test reads its whole output and the finished capture.
    let is_reply = |datagram: &Datagram| {
        datagram.from_module
            && datagram.source.port() == SEARCH_PORT
            && datagram.destination.port() == DISCOVERY_PORT
    };
    wait_for_capture(&simulator, &capture, |datagrams| {
        datagrams
            .iter()
            .filter(|datagram| is_reply(datagram))
            .count()
            >= 3
    });
    stop_with_ctrl_c(&mut simulator);

    // Each Search went to the module as a broadcast, and its broadcast reply
    // came back.
    let search = format!(
        "observerip-sim: datagram of 9 bytes from 127.0.0.1:25120 to module port {SEARCH_PORT} \
         as a broadcast\n"
    );
    let reply = format!(
        "observerip-sim: datagram of 193 bytes from module port {SEARCH_PORT} to \
         127.0.0.1:25120, which the module broadcast\n"
    );
    let stderr = simulator.stderr();
    assert!(stderr.contains(&search), "{}", simulator.report());
    assert!(stderr.contains(&reply), "{}", simulator.report());
    let relayed: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains(": datagram of") && line.contains("to module port"))
        .collect();
    assert!(
        relayed.iter().all(|line| format!("{line}\n") == search),
        "only Searches reach the module: {relayed:?}"
    );

    // On the wire: the CLI's three Searches as broadcasts, each exactly
    // `ASIXXISA\0`, and the module's three replies to its discovery port.
    let is_search =
        |datagram: &Datagram| !datagram.from_module && datagram.destination.port() == SEARCH_PORT;
    let datagrams = finished_datagrams(&capture);
    let searches: Vec<&Datagram> = datagrams.iter().filter(|d| is_search(d)).collect();
    assert_eq!(searches.len(), 3, "{searches:?}");
    for search in &searches {
        assert_eq!(search.payload, SEARCH, "{search:?}");
        assert_eq!(search.source, SocketAddrV4::new(ROUTER, DISCOVERY_PORT));
        assert_eq!(*search.destination.ip(), Ipv4Addr::BROADCAST);
    }
    let to_asix_ports: Vec<&Datagram> = datagrams
        .iter()
        .filter(|d| !d.from_module && [SEARCH_PORT, REQUEST_PORT].contains(&d.destination.port()))
        .collect();
    assert_eq!(
        to_asix_ports.len(),
        3,
        "only the Searches: {to_asix_ports:?}"
    );
    assert_eq!(datagrams.iter().filter(|d| is_reply(d)).count(), 3);
}

/// Reads the capture at `path` until `done` holds for its datagrams, failing
/// if the simulator stops capturing or after a few seconds. The simulator
/// flushes the capture after each poll, so what a test sees there has been
/// written.
fn wait_for_capture(
    simulator: &Process,
    path: &Path,
    done: impl Fn(&[Datagram]) -> bool,
) -> Vec<Datagram> {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            !simulator.stderr().contains(CAPTURE_FAILED),
            "{}",
            simulator.report()
        );
        let datagrams = captured_datagrams(path);
        if done(&datagrams) {
            return datagrams;
        }
        assert!(
            Instant::now() < end,
            "the capture never held what the test needs: {datagrams:?}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

/// A UDP datagram on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Datagram {
    at: Duration,
    /// Its frame came from the module's MAC address.
    from_module: bool,
    source: SocketAddrV4,
    destination: SocketAddrV4,
    payload: Vec<u8>,
}

/// The UDP datagrams in the capture at `path`, which the simulator may still
/// be writing: a record it has not finished is left out.
fn captured_datagrams(path: &Path) -> Vec<Datagram> {
    datagrams_in(path, false)
}

/// The UDP datagrams in the capture at `path`, which the simulator has
/// finished: a record cut short fails.
fn finished_datagrams(path: &Path) -> Vec<Datagram> {
    datagrams_in(path, true)
}

fn datagrams_in(path: &Path, finished: bool) -> Vec<Datagram> {
    let file = File::open(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let records = if finished {
        pcap::read_complete(file)
    } else {
        pcap::read(file)
    };
    records
        .unwrap_or_else(|error| panic!("the capture {}: {error}", path.display()))
        .into_iter()
        .filter_map(|(at, frame)| {
            let ethernet = EthernetFrame::new_checked(&frame[..]).ok()?;
            (ethernet.ethertype() == EthernetProtocol::Ipv4).then_some(())?;
            let ip = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
            (ip.next_header() == IpProtocol::Udp).then_some(())?;
            let udp = UdpPacket::new_checked(ip.payload()).ok()?;
            Some(Datagram {
                at,
                from_module: ethernet.src_addr() == MODULE_ETHERNET,
                source: SocketAddrV4::new(ip.src_addr(), udp.src_port()),
                destination: SocketAddrV4::new(ip.dst_addr(), udp.dst_port()),
                payload: udp.payload().to_vec(),
            })
        })
        .collect()
}

/// The Upgrade request the CLI should send for `firmware` to this module:
/// the fixture, with the host 198.18.0.1 and the firmware's file name.
fn expected_request(firmware: &Path) -> Vec<u8> {
    let mut request = UPGRADE_FIXTURE.to_vec();
    request[HOST_ADDRESS].copy_from_slice(&ROUTER.octets());
    let name = firmware
        .file_name()
        .expect("a firmware file name")
        .as_encoded_bytes();
    assert!(name.len() < FILE_NAME.len(), "{}", firmware.display());
    request[FILE_NAME].fill(0);
    request[FILE_NAME.start..FILE_NAME.start + name.len()].copy_from_slice(name);
    request
}

/// Sends Searches from a socket of the test's own until the capture holds a
/// reply to one of them `span` or more, on the station's clock, after the
/// reply to the first. Returns that last reply.
fn probe_until(simulator: &Process, capture: &Path, span: Duration) -> Datagram {
    let probe = UdpSocket::bind((ROUTER, 0)).expect("a probe socket");
    let port = probe.local_addr().expect("the probe's address").port();
    let end = Instant::now() + AFTER_REBOOT_LIMIT;
    let mut first = None;
    loop {
        assert!(
            !simulator.stderr().contains(CAPTURE_FAILED),
            "{}",
            simulator.report()
        );
        assert!(
            Instant::now() < end,
            "no reply {span:?} after the first in {AFTER_REBOOT_LIMIT:?} {}",
            simulator.report()
        );
        probe
            .send_to(SEARCH, (MODULE, SEARCH_PORT))
            .expect("sending a Search");
        thread::sleep(Duration::from_secs(1));
        let replies: Vec<Datagram> = captured_datagrams(capture)
            .into_iter()
            .filter(|datagram| {
                datagram.from_module
                    && datagram.source.port() == SEARCH_PORT
                    && datagram.destination.port() == port
            })
            .collect();
        let (Some(earliest), Some(latest)) = (replies.first(), replies.last()) else {
            continue;
        };
        let first = *first.get_or_insert(earliest.at);
        if latest.at >= first + span {
            return latest.clone();
        }
    }
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE; runs only on Linux under scripts/netns-run.sh"]
fn the_cli_trigger_reboots_the_simulated_module_without_a_read_request() {
    let _turn = take_turn();
    let launcher = isolation::Launcher::verify(isolation::Placement::SimulatorUpdate);
    require_lan_addresses();
    let (firmware, _) = stock::firmware();
    let directory = ScratchDir::new("asix-cli-update");
    let capture = directory.path().join("wire.pcap");
    let forwards = [
        format!("{MODULE}:{SEARCH_PORT}:{SEARCH_PORT}:broadcast"),
        format!("{MODULE}:{REQUEST_PORT}:{REQUEST_PORT}"),
    ];
    let mut simulator = simulator(&firmware, &forwards, Some(&capture));

    let mut update = Process::spawn(
        "observerip update",
        launcher
            .command(cli())
            .args(["update", "--host-ip", &ROUTER.to_string()])
            .args(["--mac", MODULE_MAC, "--broadcast", &MODULE.to_string()])
            .arg(&firmware),
    );
    update.wait_for_stderr(
        &format!("Waiting for the first TFTP read request on {ROUTER}:{TFTP_PORT}"),
        Duration::from_secs(30),
    );
    simulator.wait_for_stderr(
        "observerip-sim: software reboot after",
        Duration::from_secs(10),
    );
    // The built-in shim has no loader: the image comes straight back up.
    simulator.wait_for("services after the reboot", BOOT_LIMIT, |console, _| {
        console.matches(READY).count() == 2
    });
    // The capture must cover AFTER_REBOOT of the station's clock after the
    // image came back up, flushed to the file.
    let last_reply = probe_until(&simulator, &capture, AFTER_REBOOT);

    // The CLI is still waiting for a read request.
    assert!(
        update.child.try_wait().expect("polling").is_none(),
        "the CLI keeps waiting {}",
        update.report()
    );
    assert!(
        !update.stderr().contains("Received a read request"),
        "{}",
        update.report()
    );

    // The simulator stops, and the test reads the finished capture, whole
    // to its last record, which holds the probe's last reply.
    stop_with_ctrl_c(&mut simulator);
    let datagrams = finished_datagrams(&capture);
    assert!(
        datagrams.contains(&last_reply),
        "the finished capture lacks the probe's last reply {last_reply:?}"
    );

    // On the wire, the CLI's request was the fixture's, and the module
    // answered with it as type 0x06. From its boot through the reboot, the
    // probe's last reply and until the simulator stopped, it sent nothing to
    // a TFTP port.
    let to_module = SocketAddrV4::new(MODULE, REQUEST_PORT);
    let requests: Vec<&Datagram> = datagrams
        .iter()
        .filter(|datagram| !datagram.from_module && datagram.destination == to_module)
        .collect();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let request = requests[0];
    assert_eq!(request.source, SocketAddrV4::new(ROUTER, REPLY_PORT));
    let expected = expected_request(&firmware);
    assert_eq!(request.payload, expected, "the CLI's Upgrade request");
    let answers: Vec<&Datagram> = datagrams
        .iter()
        .filter(|datagram| datagram.from_module && datagram.source == to_module)
        .collect();
    assert_eq!(answers.len(), 1, "{answers:?}");
    let mut answer = expected;
    answer[MESSAGE_TYPE] = UPGRADE_ANSWER;
    assert_eq!(answers[0].destination, request.source);
    assert_eq!(answers[0].payload, answer);
    let to_tftp: Vec<&Datagram> = datagrams
        .iter()
        .filter(|datagram| datagram.from_module && datagram.destination.port() == TFTP_PORT)
        .collect();
    assert!(to_tftp.is_empty(), "{to_tftp:?}");
}
