//! The `observerip` binary against a **Loopback test peer**, over real UDP on
//! the CLI's fixed ports, checking what it prints and its exit status.
//!
//! Every test that runs the CLI runs it only where it cannot reach a real
//! network (`tests/support/isolation.rs`), even one that expects it to stop
//! at its arguments, so that a parser regression cannot send a Search:
//!
//! - On Linux it runs under `scripts/netns-run.sh`, with the CLI in a network
//!   namespace of its own behind a veth link. Elsewhere on Linux it is ignored.
//! - On macOS the CLI runs on 127.0.0.1 under `sandbox-exec` with
//!   `scripts/localhost-only.sb`.
//!
//! The tests share the fixed ports, so they take turns. Tests that serve an
//! image bind UDP 69, which needs root on macOS, and are ignored otherwise.

#[path = "support/impairment.rs"]
mod impairment;
#[path = "support/isolation.rs"]
mod isolation;
#[path = "support/strict_client.rs"]
mod strict_client;
#[path = "support/test_peer.rs"]
mod test_peer;

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use impairment::Impairment;
use strict_client::ClientTiming;
#[cfg(target_os = "linux")]
use test_peer::SearchReplies;
use test_peer::{DROP_SESSION, Module, Report, Script, Stop, TestPeer};

const TARGET_MAC: &str = "00:0E:C6:10:20:30";
const TARGET: [u8; 6] = [0x00, 0x0E, 0xC6, 0x10, 0x20, 0x30];
const OTHER_MAC: &str = "00:0E:C6:10:20:31";
const OTHER: [u8; 6] = [0x00, 0x0E, 0xC6, 0x10, 0x20, 0x31];
/// An address only printed, never sent to (RFC 5737 documentation range).
const ELSEWHERE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 77);
const IMAGE_NAME: &str = "test-image.bin";
/// Three full blocks and a short one.
const IMAGE_LEN: usize = 3 * 512 + 100;
const CLI_LIMIT: Duration = Duration::from_secs(90);
/// How long the CLI may keep running once the peer is done with it.
const CLI_GRACE: Duration = Duration::from_secs(5);
const TFTP_PORT: u16 = 69;
/// The signal [`Child::kill`] sends.
const SIGKILL: i32 = 9;
/// How the CLI's stderr ends while it waits for a read request.
const WAITING: &str = "Waiting for a new read request (Ctrl-C to stop).\n";
const GUIDANCE: &str = "Confirm the requester is the module you selected before pressing its reset button. After it restarts, run observerip discover and check the firmware version in its web interface.\n";

/// Where the peer and the CLI are, and how to start the CLI.
struct Network {
    /// The address the peer advertises for its modules and takes requests on.
    peer: Ipv4Addr,
    /// The address the peer hears Searches on.
    search_bind: Ipv4Addr,
    /// The CLI's `--host-ip`.
    host: Ipv4Addr,
    /// The CLI's `--broadcast`.
    broadcast: Ipv4Addr,
    /// The command the CLI runs under, which keeps it off real networks:
    /// `nsenter` into its namespace on Linux, `sandbox-exec` on macOS.
    wrapper: Vec<String>,
    /// On Linux, the CLI's namespace, held open: `wrapper` enters it through
    /// this handle.
    _namespace: Option<isolation::IsolatedPair>,
}

/// The isolated network for a test that runs the CLI, checked before every
/// use.
fn network() -> Network {
    if cfg!(target_os = "linux") {
        // This test's namespace and the CLI's must both be the ones
        // netns-run.sh made, whatever the variables below say.
        let pair = isolation::require_isolated_pair();
        let variable = |name: &str| {
            env::var(name).unwrap_or_else(|_| panic!("scripts/netns-run.sh sets {name}"))
        };
        let address = |name: &str| -> Ipv4Addr {
            variable(name)
                .parse()
                .unwrap_or_else(|error| panic!("{name}: {error}"))
        };
        Network {
            peer: address("OBSERVERIP_NETNS_PEER"),
            search_bind: Ipv4Addr::UNSPECIFIED,
            host: address("OBSERVERIP_NETNS_HOST_IP"),
            broadcast: address("OBSERVERIP_NETNS_BROADCAST"),
            wrapper: pair.cli_prefix(),
            _namespace: Some(pair),
        }
    } else {
        Network {
            peer: Ipv4Addr::LOCALHOST,
            search_bind: Ipv4Addr::LOCALHOST,
            host: Ipv4Addr::LOCALHOST,
            broadcast: Ipv4Addr::LOCALHOST,
            wrapper: isolation::sandbox(Path::new(env!("CARGO_MANIFEST_DIR"))),
            _namespace: None,
        }
    }
}

/// Serializes the tests that use the CLI's fixed ports. Take it before
/// starting a peer, so that the peer's sockets close before the next test's
/// turn. [`network`]'s sandbox check uses ephemeral ports and needs no turn.
fn take_turn() -> MutexGuard<'static, ()> {
    static PORTS: Mutex<()> = Mutex::new(());
    PORTS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Fails with instructions unless this process may bind UDP 69 on `host`.
/// Under `scripts/netns-run.sh` the CLI runs as root in its namespace.
fn require_tftp_port(network: &Network) {
    if cfg!(target_os = "linux") {
        return;
    }
    if let Err(error) = UdpSocket::bind((network.host, TFTP_PORT)) {
        panic!(
            "binding {}:{TFTP_PORT} failed ({error}). The update tests serve TFTP on \
             UDP 69: on Linux run them under scripts/netns-run.sh, elsewhere as root",
            network.host
        );
    }
}

fn module(mac: [u8; 6], address: Ipv4Addr, name: &'static str) -> Module {
    Module { mac, address, name }
}

/// How a CLI run ended, judged from its reaped status. A CLI still running at
/// its limit fails the test instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Termination {
    /// It exited on its own, or a signal other than the runner's ended it.
    Exited,
    /// The runner killed it, still running [`CLI_GRACE`] after the peer was
    /// done.
    StoppedAfterPeer,
}

/// How a child that [`Running::finish`] reaped had ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    /// On its own, or by a signal other than the runner's.
    Exited,
    /// By the runner's SIGKILL.
    Killed,
}

/// Runs the CLI with `args` under the network's wrapper, failing if it runs
/// past [`CLI_LIMIT`].
fn observerip(network: &Network, args: &[&str]) -> Output {
    let (output, termination) = observerip_within(network, CLI_LIMIT, args, None);
    assert_eq!(termination, Termination::Exited);
    output
}

/// Runs the CLI with `args` under the network's wrapper, failing past
/// `limit`. The CLI is killed if it is still running [`CLI_GRACE`] after
/// `peer` is done, and `peer` is told when it has exited.
fn observerip_within(
    network: &Network,
    limit: Duration,
    args: &[&str],
    peer: Option<&TestPeer>,
) -> (Output, Termination) {
    // Never run the CLI directly: only isolated.
    let Some((program, wrapper_args)) = network.wrapper.split_first() else {
        panic!("observerip {args:?}: no isolation wrapper, so the CLI could reach a real network");
    };
    let mut command = Command::new(program);
    command
        .args(wrapper_args)
        .arg(env!("CARGO_BIN_EXE_observerip"));
    run_cli(command.args(args), limit, args, peer)
}

/// Runs `command` until it exits, or until [`CLI_GRACE`] after `peer` is
/// done, and tells `peer` when it has exited. Fails if the runner had to kill
/// it at `limit`, which the CLI reaches only when the peer has hung: a CLI
/// that exited on its own by then counts as exited.
fn run_cli(
    command: &mut Command,
    limit: Duration,
    args: &[&str],
    peer: Option<&TestPeer>,
) -> (Output, Termination) {
    let mut child = Running::spawn(command);
    let deadline = Instant::now() + limit;
    let mut peer_done = None;
    let ended = loop {
        if !child.running() {
            break (child.finish().0, Termination::Exited);
        }
        let now = Instant::now();
        if peer.is_some_and(TestPeer::is_done) {
            let since = *peer_done.get_or_insert(now);
            if now > since + CLI_GRACE {
                let (output, ended) = child.finish();
                let termination = match ended {
                    Ended::Killed => Termination::StoppedAfterPeer,
                    Ended::Exited => Termination::Exited,
                };
                break (output, termination);
            }
        }
        if now > deadline {
            let (output, ended) = child.finish();
            assert_eq!(
                ended,
                Ended::Exited,
                "observerip {args:?} ran past {limit:?}: {output:?}"
            );
            break (output, Termination::Exited);
        }
        thread::sleep(Duration::from_millis(20));
    };
    if let Some(peer) = peer {
        peer.note_updater_exit();
    }
    ended
}

/// A child whose output threads read as it runs, so that a full pipe cannot
/// stall it, and which is killed and reaped if dropped still running.
struct Running {
    child: Child,
    stdout: Option<JoinHandle<Vec<u8>>>,
    stderr: Option<JoinHandle<Vec<u8>>>,
}

impl Running {
    fn spawn(command: &mut Command) -> Self {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("starting observerip");
        let stdout = read_all(child.stdout.take().expect("stdout"));
        let stderr = read_all(child.stderr.take().expect("stderr"));
        Self {
            child,
            stdout: Some(stdout),
            stderr: Some(stderr),
        }
    }

    fn running(&mut self) -> bool {
        self.child
            .try_wait()
            .expect("waiting for observerip")
            .is_none()
    }

    /// Kills the child if it is still running, reaps it, and returns its
    /// output and how it ended: [`Ended::Killed`] only if the runner's
    /// SIGKILL ended it, not when it exited between the check and the kill.
    fn finish(&mut self) -> (Output, Ended) {
        let killed = self.running();
        if killed {
            // A child that has exited but is not yet reaped takes the signal
            // without error, so any error here is the runner's own.
            self.child.kill().expect("killing observerip");
        }
        let status = self.child.wait().expect("reaping observerip");
        let ended = if killed && status.signal() == Some(SIGKILL) {
            Ended::Killed
        } else {
            Ended::Exited
        };
        let join = |reader: &mut Option<JoinHandle<Vec<u8>>>| {
            reader
                .take()
                .map(|reader| reader.join().expect("output thread"))
                .unwrap_or_default()
        };
        let output = Output {
            status,
            stdout: join(&mut self.stdout),
            stderr: join(&mut self.stderr),
        };
        (output, ended)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_all(mut stream: impl Read + Send + 'static) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stream.read_to_end(&mut bytes);
        bytes
    })
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("UTF-8 output")
}

#[track_caller]
fn assert_output(output: &Output, code: i32, stdout: &str, stderr: &str) {
    let report = format!("{output:?}");
    assert_eq!(text(&output.stdout), stdout, "{report}");
    assert_eq!(text(&output.stderr), stderr, "{report}");
    assert_eq!(output.status.code(), Some(code), "{report}");
}

/// Runs `observerip discover` against a peer with `modules`.
fn discover(network: &Network, modules: Vec<Module>) -> (Output, Report) {
    let peer = TestPeer::start(
        network.search_bind,
        network.peer,
        network.host,
        modules,
        Script::Fetch,
    )
    .expect("starting the test peer");
    let broadcast = network.broadcast.to_string();
    let output = observerip(network, &["discover", "--broadcast", &broadcast]);
    (output, peer.finish().expect("the test peer"))
}

/// What one `observerip update` run did, and what the peer saw.
struct Updated {
    output: Output,
    termination: Termination,
    report: Report,
    /// The image the CLI served.
    image: Vec<u8>,
}

/// Runs `observerip update` for [`TARGET_MAC`] against a peer with `modules`,
/// serving a generated image of [`IMAGE_LEN`] bytes.
fn update(network: &Network, modules: Vec<Module>, script: Script) -> Updated {
    update_image(network, modules, script, IMAGE_LEN)
}

/// A fresh directory for one CLI run, so that runs in other processes, which
/// the port lock does not cover, never share a file.
fn run_directory() -> PathBuf {
    static RUNS: AtomicUsize = AtomicUsize::new(0);
    let run = RUNS.fetch_add(1, Ordering::Relaxed);
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("cli-tests")
        .join(format!("{}-{run}", std::process::id()));
    match fs::remove_dir_all(&directory) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            panic!("clearing {}: {error}", directory.display())
        }
        _ => {}
    }
    fs::create_dir_all(&directory).expect("run directory");
    directory
}

/// Runs `observerip update` for [`TARGET_MAC`] against a peer with `modules`,
/// serving a generated image of `len` bytes.
fn update_image(network: &Network, modules: Vec<Module>, script: Script, len: usize) -> Updated {
    let image: Vec<u8> = (0..len).map(|index| (index % 251) as u8).collect();
    let path = run_directory().join(IMAGE_NAME);
    fs::write(&path, &image).expect("writing the image");
    // The CLI waits as long as a slow client may take, and a little more.
    let limit = match &script {
        Script::Client { limit, .. } => CLI_LIMIT.max(*limit + CLI_GRACE * 6),
        _ => CLI_LIMIT,
    };
    let peer = TestPeer::start(
        network.search_bind,
        network.peer,
        network.host,
        modules,
        script,
    )
    .expect("starting the test peer");
    let (host, broadcast) = (network.host.to_string(), network.broadcast.to_string());
    let (output, termination) = observerip_within(
        network,
        limit,
        &[
            "update",
            "--host-ip",
            &host,
            "--mac",
            TARGET_MAC,
            "--broadcast",
            &broadcast,
            path.to_str().expect("UTF-8 path"),
        ],
        Some(&peer),
    );
    Updated {
        output,
        termination,
        report: peer.finish().expect("the test peer"),
        image,
    }
}

/// The Upgrade request the CLI should send for a module named `name`.
fn upgrade_request(network: &Network, name: &str) -> Vec<u8> {
    let mut request = vec![0; 164];
    request[..9].copy_from_slice(b"ASIXXISA\x05");
    request[0x0A..0x0A + name.len()].copy_from_slice(name.as_bytes());
    request[0x1A..0x20].copy_from_slice(&TARGET);
    request[0x20..0x24].copy_from_slice(&network.host.octets());
    request[0x24..0x24 + IMAGE_NAME.len()].copy_from_slice(IMAGE_NAME.as_bytes());
    request
}

fn requesting(network: &Network) -> String {
    format!(
        "Requesting update for {TARGET_MAC} at {}. Waiting for the first TFTP read request on {}:{TFTP_PORT}. Press Ctrl-C to stop.\n",
        network.peer, network.host
    )
}

fn read_request(from: SocketAddr) -> String {
    format!("Received a read request from {from} for \"peer-request.bin\".\n")
}

fn completed(requester: SocketAddr) -> String {
    format!(
        "Transfer complete for TFTP requester {requester}. Final acknowledgment from {requester}.\n{GUIDANCE}"
    )
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "runs the CLI: on Linux run under scripts/netns-run.sh"
)]
fn prints_help_and_version_and_rejects_bad_arguments() {
    let _turn = take_turn();
    let network = network();
    let arguments_only = |args: &[&str]| observerip(&network, args);
    assert_output(
        &arguments_only(&[]),
        0,
        "Update firmware on an original Ambient Weather ObserverIP module.\n\n\
         Usage\n  \
         observerip discover [--broadcast IPV4]\n  \
         observerip update --host-ip IPV4 --mac MAC [--broadcast IPV4] FIRMWARE\n\n\
         Run observerip <command> --help for command options.\n",
        "",
    );
    assert_output(
        &arguments_only(&["--version"]),
        0,
        &format!("observerip {}\n", env!("CARGO_PKG_VERSION")),
        "",
    );
    assert_output(
        &arguments_only(&["flash"]),
        2,
        "",
        "unknown command \"flash\"\nRun observerip --help for usage.\n",
    );
    assert_output(
        &arguments_only(&["update", "--mac", TARGET_MAC, "image.bin"]),
        2,
        "",
        "update requires --host-ip IPV4\nRun observerip --help for usage.\n",
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "sends packets: on Linux run under scripts/netns-run.sh"
)]
fn discover_lists_each_module_once_in_mac_order() {
    let _turn = take_turn();
    let network = network();
    let (output, report) = discover(
        &network,
        vec![
            module(OTHER, ELSEWHERE, ""),
            module(TARGET, network.peer, "Backyard"),
        ],
    );
    assert_output(
        &output,
        0,
        &format!(
            "{TARGET_MAC}\t{}\tBackyard\n{OTHER_MAC}\t{ELSEWHERE}\t\n",
            network.peer
        ),
        "",
    );
    assert_eq!(report.searches.len(), 3, "the CLI sends three Searches");
    assert!(
        report.searches.iter().all(|from| from.port() == 25_120),
        "from its discovery port: {:?}",
        report.searches
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "sends packets: on Linux run under scripts/netns-run.sh"
)]
fn discover_says_so_when_no_module_answers() {
    let _turn = take_turn();
    let network = network();
    let (output, report) = discover(&network, Vec::new());
    assert_output(&output, 0, "No ObserverIP modules responded.\n", "");
    assert_eq!(report.searches.len(), 3);
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "sends packets: on Linux run under scripts/netns-run.sh"
)]
fn discover_shows_every_address_a_module_advertises() {
    let _turn = take_turn();
    let network = network();
    let (output, _) = discover(
        &network,
        vec![
            module(TARGET, network.peer, "Backyard"),
            module(TARGET, ELSEWHERE, "Backyard"),
        ],
    );
    assert_output(
        &output,
        0,
        &format!(
            "{TARGET_MAC}\t{}\tBackyard\talso advertised {ELSEWHERE}\n",
            network.peer
        ),
        "",
    );
}

/// The 4.6.2 image answers a Search with a limited broadcast to the
/// request's source port, which the CLI hears on its wildcard socket, as Mac
/// IP Tools does. Linux only: from the namespace the broadcast stays on the
/// veth link, and from anywhere else it would reach the LAN.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "sends packets: on Linux run under scripts/netns-run.sh"]
fn discover_hears_search_replies_broadcast_to_its_port() {
    let _turn = take_turn();
    let network = network();
    let peer = TestPeer::start_with_replies(
        network.search_bind,
        network.peer,
        network.host,
        vec![module(TARGET, network.peer, "Backyard")],
        Script::Fetch,
        SearchReplies::LimitedBroadcast {
            address: network.peer,
        },
    )
    .expect("starting the test peer");
    let broadcast = network.broadcast.to_string();
    let output = observerip(&network, &["discover", "--broadcast", &broadcast]);
    let report = peer.finish().expect("the test peer");
    assert_output(
        &output,
        0,
        &format!("{TARGET_MAC}\t{}\tBackyard\n", network.peer),
        "",
    );
    assert_eq!(report.searches.len(), 3);
    assert!(
        report.searches.iter().all(|from| from.port() == 25_120),
        "{:?}",
        report.searches
    );
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "sends packets: on Linux run under scripts/netns-run.sh"
)]
fn update_fails_when_the_module_does_not_answer() {
    let _turn = take_turn();
    let network = network();
    let Updated { output, report, .. } = update(
        &network,
        vec![module(OTHER, network.peer, "")],
        Script::Fetch,
    );
    assert_output(
        &output,
        1,
        "",
        &format!("no ObserverIP module responded for MAC {TARGET_MAC}\n"),
    );
    assert!(!report.searches.is_empty(), "the CLI searched");
    assert!(report.upgrade.is_none(), "{report:?}");
}

#[test]
#[cfg_attr(
    not(target_os = "macos"),
    ignore = "sends packets: on Linux run under scripts/netns-run.sh"
)]
fn update_refuses_an_address_two_modules_advertise() {
    let _turn = take_turn();
    let network = network();
    let Updated { output, report, .. } = update(
        &network,
        vec![
            module(TARGET, network.peer, "Backyard"),
            module(OTHER, network.peer, ""),
        ],
        Script::Fetch,
    );
    assert_output(
        &output,
        1,
        "",
        &format!(
            "MAC {TARGET_MAC} and MAC {OTHER_MAC} both advertised {}\n",
            network.peer
        ),
    );
    assert!(!report.searches.is_empty(), "the CLI searched");
    assert!(report.upgrade.is_none(), "{report:?}");
}

#[test]
#[ignore = "binds UDP 69: run as root on macOS, or on Linux under scripts/netns-run.sh"]
fn update_serves_every_byte_to_the_module_that_asks() {
    let _turn = take_turn();
    let network = network();
    require_tftp_port(&network);
    let Updated {
        output,
        report,
        image,
        ..
    } = update(
        &network,
        vec![
            module(OTHER, ELSEWHERE, ""),
            module(TARGET, network.peer, "Backyard"),
        ],
        Script::Fetch,
    );
    let (request, source) = report.upgrade.clone().expect("an Upgrade request");
    assert_eq!(request, upgrade_request(&network, "Backyard"));
    assert_eq!(source, SocketAddr::from((network.host, 25_125)));
    let [ref session] = report.attempts[..] else {
        panic!("one session: {report:?}");
    };
    let requester = session.requester;
    assert!(
        session.final_ack_sent && session.bytes == image,
        "the image arrived changed"
    );
    assert_output(
        &output,
        0,
        &completed(requester),
        &format!("{}{}", requesting(&network), read_request(requester)),
    );
}

#[test]
#[ignore = "binds UDP 69: run as root on macOS, or on Linux under scripts/netns-run.sh"]
fn update_stops_when_the_module_aborts_the_transfer() {
    let _turn = take_turn();
    let network = network();
    require_tftp_port(&network);
    let Updated { output, report, .. } = update(
        &network,
        vec![module(TARGET, network.peer, "Backyard")],
        Script::Abort {
            block: 2,
            code: 3,
            message: "Disk full",
        },
    );
    let [ref session] = report.attempts[..] else {
        panic!("one session: {report:?}");
    };
    let requester = session.requester;
    assert_eq!(session.stop, Stop::Aborted);
    assert_output(
        &output,
        1,
        "",
        &format!(
            "{}{}Received TFTP error 3 from {requester} (Disk full). The transfer stopped. Keep the module powered and run the update again.\n",
            requesting(&network),
            read_request(requester)
        ),
    );
}

#[test]
#[ignore = "binds UDP 69: run as root on macOS, or on Linux under scripts/netns-run.sh"]
fn update_drops_a_stalled_session_then_serves_a_fresh_read_request() {
    let _turn = take_turn();
    let network = network();
    require_tftp_port(&network);
    let Updated {
        output,
        report,
        image,
        ..
    } = update(
        &network,
        vec![module(TARGET, network.peer, "Backyard")],
        Script::Stall { block: 2 },
    );
    let [ref partial, ref fresh] = report.attempts[..] else {
        panic!("two sessions: {report:?}");
    };
    assert_eq!(partial.bytes[..], image[..512]);
    assert!(
        fresh.final_ack_sent && fresh.bytes == image,
        "the image arrived changed"
    );
    let (stalled, fresh) = (partial.requester, fresh.requester);
    assert_eq!(partial.stalled_copies, 5, "block 2 and four resends");
    assert_eq!(partial.error.as_deref(), Some(DROP_SESSION));
    assert_eq!(partial.stop, Stop::Dropped);
    assert_output(
        &output,
        0,
        &completed(fresh),
        &format!(
            "{}{}Dropped the TFTP session with {stalled}. No accepted acknowledgment for block 2. Keep the module powered. Waiting for a new read request (Ctrl-C to stop).\n{}",
            requesting(&network),
            read_request(stalled),
            read_request(fresh)
        ),
    );
}

/// Losses, duplicates, and delays of 2.05–2.5 s, just past the CLI's 2 s
/// resend, which reorder datagrams and cost the session timeouts.
const LATE_LINK: Impairment = Impairment {
    loss: 50,
    duplication: 100,
    delay: 100,
    shortest_delay: Duration::from_millis(2_050),
    longest_delay: Duration::from_millis(2_500),
};

/// The strict client's timing for the binary tests. Its dally covers the
/// updater's budget for the last block, five 2 s timers, plus [`LATE_LINK`]'s
/// longest delay and a margin: the client stays until the updater exits or
/// drops the session, unless both its last ACKs and the Drop session are lost.
/// Its drain covers [`LATE_LINK`]'s longest delay and a margin, so that a Drop
/// session the relay still holds when the updater exits is read.
const STRICT_TIMING: ClientTiming = ClientTiming {
    resend: Duration::from_secs(3),
    give_up: Duration::from_secs(12),
    dally: Duration::from_secs(13),
    drain: LATE_LINK
        .longest_delay
        .saturating_add(Duration::from_millis(500)),
};

/// The CLI may say "Transfer complete" only when the requester has every byte,
/// however the link loses, duplicates, delays, and reorders datagrams. The
/// requester starts a fresh session after one that does not end with the
/// CLI's exit.
#[test]
#[ignore = "binds UDP 69: run as root on macOS, or on Linux under scripts/netns-run.sh"]
fn update_reports_completion_only_after_every_byte_through_an_impaired_link() {
    let _turn = take_turn();
    let network = network();
    require_tftp_port(&network);
    let mut completions = 0;
    for seed in 1..=3 {
        let Updated {
            output,
            termination,
            report,
            image,
        } = update(
            &network,
            vec![module(TARGET, network.peer, "Backyard")],
            Script::Impaired {
                impairment: LATE_LINK,
                seed,
                timing: STRICT_TIMING,
                sessions: 3,
                lose_first_end: false,
            },
        );
        let stdout = text(&output.stdout);
        let reported = stdout.starts_with("Transfer complete");
        assert!(
            report
                .attempts
                .iter()
                .all(|a| a.relay.as_ref().is_some_and(|r| r.transfer_id_changes == 0)),
            "seed {seed}: the CLI changed its transfer ID: {report:?}"
        );
        assert!(
            report
                .attempts
                .iter()
                .any(|session| !session.bytes.is_empty()),
            "seed {seed}: the client received no DATA: {report:?}"
        );
        if !reported {
            // No session ended with the CLI's exit, and the CLI was back
            // waiting for a read request when the test stopped it.
            assert_eq!(
                termination,
                Termination::StoppedAfterPeer,
                "seed {seed}: {output:?}"
            );
            assert!(
                text(&output.stderr).ends_with(WAITING),
                "seed {seed}: {output:?}"
            );
            assert!(
                report.attempts.iter().all(|a| a.stop != Stop::Settled),
                "seed {seed}"
            );
            continue;
        }
        assert_eq!(termination, Termination::Exited, "seed {seed}");
        assert!(output.status.success(), "seed {seed}: {output:?}");
        completions += 1;
        let last = report
            .settled()
            .unwrap_or_else(|| panic!("seed {seed} did not settle: {report:?}"));
        assert!(
            last.final_ack_sent && last.bytes == image,
            "seed {seed}: completion reported for a requester without every byte: {report:?}"
        );
        assert_eq!(stdout, completed(last.requester), "seed {seed}");
    }
    assert!(completions > 0, "no run completed");
}

/// When every ACK of the last block and the Drop session ERROR are lost, the
/// client has every byte but cannot learn the outcome. It stays its whole
/// dally, then asks again; the CLI, which dropped the first session, serves
/// the second and reports completion for its requester only.
#[test]
#[ignore = "binds UDP 69: run as root on macOS, or on Linux under scripts/netns-run.sh"]
fn update_serves_a_fresh_request_after_the_last_ack_and_the_drop_are_lost() {
    let _turn = take_turn();
    let network = network();
    require_tftp_port(&network);
    let Updated {
        output,
        termination,
        report,
        image,
    } = update(
        &network,
        vec![module(TARGET, network.peer, "Backyard")],
        Script::Impaired {
            impairment: Impairment::NONE,
            seed: 0,
            timing: STRICT_TIMING,
            sessions: 2,
            lose_first_end: true,
        },
    );
    let [ref unresolved, ref fresh] = report.attempts[..] else {
        panic!("two sessions: {report:?}");
    };
    assert_eq!(unresolved.stop, Stop::Unresolved);
    assert_eq!(report.settled().unwrap().number, 2);
    assert!(
        report.attempts.iter().all(|a| a.error.is_none()),
        "the proxy lost the only ERROR"
    );
    for session in [unresolved, fresh] {
        assert!(
            session.final_ack_sent && session.bytes == image,
            "{report:?}"
        );
    }
    let relayed = unresolved.relay.as_ref().unwrap();
    assert!(relayed.final_acknowledged, "{relayed:?}");
    assert_eq!(
        relayed.lost_error.as_deref(),
        Some(DROP_SESSION),
        "the proxy lost the Drop session ERROR"
    );
    assert_eq!(termination, Termination::Exited);
    let (first, second) = (unresolved.requester, fresh.requester);
    assert_output(
        &output,
        0,
        &completed(second),
        &format!(
            "{}{}Dropped the TFTP session with {first}. No accepted acknowledgment for block 4. Keep the module powered. Waiting for a new read request (Ctrl-C to stop).\n{}",
            requesting(&network),
            read_request(first),
            read_request(second)
        ),
    );
}

/// A client that writes its file only after it acknowledged the last block,
/// as U-Boot's driver does, keeps running after the CLI exits, and its file
/// holds every byte. The client waits for the CLI's exit before it writes, so
/// the write comes after it on every run.
#[test]
#[ignore = "runs curl and binds UDP 69: run as root on macOS, or on Linux under scripts/netns-run.sh"]
fn update_waits_for_a_client_that_writes_after_its_last_ack() {
    let _turn = take_turn();
    let network = network();
    require_tftp_port(&network);
    let Updated {
        output,
        termination,
        report,
        image,
    } = update(
        &network,
        vec![module(TARGET, network.peer, "Backyard")],
        Script::Client {
            command: r#"curl --disable --noproxy '*' --silent --show-error --output part "tftp://$1:$2/peer-request.bin" && while [ ! -e "$4" ]; do sleep 0.05; done && mv part "$3""#.to_owned(),
            directory: run_directory(),
            relay: true,
            limit: Duration::from_secs(30),
        },
    );
    let external = report.external.as_ref().expect("the client ran");
    let client = &external.run;
    assert!(
        client.status.is_some_and(|status| status.success()),
        "{client:?}"
    );
    assert_eq!(client.cleanup_error, None);
    assert!(client.bytes.as_deref() == Some(&image[..]), "{client:?}");
    assert_eq!(termination, Termination::Exited);
    let test_peer::Route::Relayed { requester, .. } = &external.route else {
        panic!("expected the curl relay");
    };
    assert_eq!(text(&output.stdout), completed(*requester));
    assert!(output.status.success(), "{output:?}");
}

/// TFTP clients by name, as `sh -c` commands run in a directory of their
/// own: `$1` is the server's address, `$2` its port and `$3` the file to
/// write, a plain name in that directory; `$4` names a file that appears once
/// the CLI has exited. curl starts with `--disable`, so that no `.curlrc`
/// changes what it asks for, then `--noproxy '*'`, so that no proxy variable
/// sends it elsewhere.
const CLIENTS: &[(&str, &str)] = &[
    (
        "curl",
        r#"curl --disable --noproxy '*' --silent --show-error --output "$3" "tftp://$1:$2/peer-request.bin""#,
    ),
    (
        "curl-no-options",
        r#"curl --disable --noproxy '*' --silent --show-error --tftp-no-options --output "$3" "tftp://$1:$2/peer-request.bin""#,
    ),
    (
        "curl-blksize-1024",
        r#"curl --disable --noproxy '*' --silent --show-error --tftp-blksize 1024 --output "$3" "tftp://$1:$2/peer-request.bin""#,
    ),
    (
        "tftp-hpa",
        r#"tftp -m binary "$1" "$2" -c get peer-request.bin "$3""#,
    ),
    (
        "atftp",
        r#"atftp --get --remote-file peer-request.bin --local-file "$3" "$1" "$2""#,
    ),
    (
        "atftp-blksize-1024",
        r#"atftp --option "blksize 1024" --get --remote-file peer-request.bin --local-file "$3" "$1" "$2""#,
    ),
    (
        "atftp-tsize",
        r#"atftp --option tsize --get --remote-file peer-request.bin --local-file "$3" "$1" "$2""#,
    ),
    (
        "busybox",
        r#"busybox tftp -g -r peer-request.bin -l "$3" "$1" "$2""#,
    ),
    (
        "busybox-blksize-1024",
        r#"busybox tftp -b 1024 -g -r peer-request.bin -l "$3" "$1" "$2""#,
    ),
    // BSD tftp splits its commands at spaces, so it gets the bare name.
    (
        "bsd-tftp",
        r#"printf 'binary\nget peer-request.bin %s\nquit\n' "$3" | tftp "$1" "$2""#,
    ),
    (
        "bsd-tftp-no-options",
        r#"printf 'options off\nbinary\nget peer-request.bin %s\nquit\n' "$3" | tftp "$1" "$2""#,
    ),
    (
        "bsd-tftp-blksize-1024",
        r#"printf 'blocksize 1024\nbinary\nget peer-request.bin %s\nquit\n' "$3" | tftp "$1" "$2""#,
    ),
];

/// What a client's first read request must ask for.
enum Asks {
    /// No TFTP options at all.
    Nothing,
    /// At least these options (RFC 2347), in any order.
    AtLeast(&'static [(&'static str, Value)]),
}

/// The value an option must carry.
#[derive(Clone, Copy, Debug)]
enum Value {
    Exact(&'static str),
    /// A whole number of seconds from 1 to 255, in decimal (RFC 2349).
    Seconds,
}

impl Value {
    fn accepts(self, sent: &str) -> bool {
        match self {
            Self::Exact(value) => sent == value,
            Self::Seconds => {
                !sent.is_empty()
                    && sent.bytes().all(|byte| byte.is_ascii_digit())
                    && sent
                        .parse::<u16>()
                        .is_ok_and(|seconds| (1..=255).contains(&seconds))
            }
        }
    }
}

impl std::fmt::Display for Value {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exact(value) => formatter.write_str(value),
            Self::Seconds => formatter.write_str("1 to 255 seconds"),
        }
    }
}

impl Asks {
    /// What `options` lacks, or carries that it must not.
    fn mismatch(&self, options: &[(String, String)]) -> Option<String> {
        match self {
            Self::Nothing if options.is_empty() => None,
            Self::Nothing => Some(format!("options {options:?}, expected none")),
            Self::AtLeast(required) => {
                let missing: Vec<String> = required
                    .iter()
                    .filter(|(option, value)| {
                        !options
                            .iter()
                            .any(|(name, sent)| name == option && value.accepts(sent))
                    })
                    .map(|(option, value)| format!("{option}={value}"))
                    .collect();
                (!missing.is_empty())
                    .then(|| format!("options {options:?}, missing {}", missing.join(", ")))
            }
        }
    }
}

/// What a client's first read request must ask for, as the Ubuntu packages
/// in the `network` job send them. The requests of other clients are only
/// printed.
fn expected_options(client: &str) -> Option<Asks> {
    match client {
        "curl-no-options" | "tftp-hpa" | "atftp" => Some(Asks::Nothing),
        "curl" => Some(Asks::AtLeast(&[
            ("tsize", Value::Exact("0")),
            ("blksize", Value::Exact("512")),
            ("timeout", Value::Seconds),
        ])),
        "curl-blksize-1024" => Some(Asks::AtLeast(&[
            ("tsize", Value::Exact("0")),
            ("blksize", Value::Exact("1024")),
            ("timeout", Value::Seconds),
        ])),
        "atftp-blksize-1024" => Some(Asks::AtLeast(&[("blksize", Value::Exact("1024"))])),
        "atftp-tsize" | "busybox" => Some(Asks::AtLeast(&[("tsize", Value::Exact("0"))])),
        "busybox-blksize-1024" => Some(Asks::AtLeast(&[
            ("blksize", Value::Exact("1024")),
            ("tsize", Value::Exact("0")),
        ])),
        _ => None,
    }
}

/// The file every named client asks for.
const REQUESTED_FILE: &str = "peer-request.bin";
/// The longest read request RFC 2347 allows, options included.
const LONGEST_REQUEST: usize = 512;

/// A well-formed read request (RFC 1350) with its options (RFC 2347).
#[derive(Debug, PartialEq, Eq)]
struct ReadRequest {
    filename: String,
    mode: String,
    /// Name and value pairs, the names in lowercase: option names are
    /// case-insensitive.
    options: Vec<(String, String)>,
}

/// Reads `request` as a read request. The updater serves its image whatever
/// a request names or asks for, so a client that sends a malformed one could
/// still fetch every byte: the matrix must catch it here.
///
/// # Errors
///
/// A request that is not a read request, is longer than
/// [`LONGEST_REQUEST`], does not end with a NUL, has a field that is not
/// printable ASCII, an empty filename or mode, or an option without a name
/// or value, or that names an option twice, in any case.
fn parse_read_request(request: &[u8]) -> Result<ReadRequest, String> {
    if request.len() > LONGEST_REQUEST {
        return Err(format!(
            "{} bytes, more than {LONGEST_REQUEST}",
            request.len()
        ));
    }
    let body = request
        .strip_prefix(&[0, 1])
        .ok_or_else(|| format!("not a read request: {request:02x?}"))?;
    let body = body
        .strip_suffix(&[0])
        .ok_or_else(|| format!("no final NUL: {request:02x?}"))?;
    let fields = body
        .split(|&byte| byte == 0)
        .map(|field| {
            if field
                .iter()
                .all(|byte| byte.is_ascii() && !byte.is_ascii_control())
            {
                Ok(String::from_utf8_lossy(field).into_owned())
            } else {
                Err(format!("a field that is not printable ASCII: {field:02x?}"))
            }
        })
        .collect::<Result<Vec<String>, String>>()?;
    let [filename, mode, options @ ..] = &fields[..] else {
        return Err(format!("no filename and mode: {request:02x?}"));
    };
    if filename.is_empty() || mode.is_empty() {
        return Err(format!(
            "filename {filename:?} and mode {mode:?}: neither may be empty"
        ));
    }
    let (pairs, dangling) = options.as_chunks::<2>();
    if let [name] = dangling {
        return Err(format!("option {name:?} has no value"));
    }
    let mut parsed: Vec<(String, String)> = Vec::new();
    for [name, value] in pairs {
        if name.is_empty() || value.is_empty() {
            return Err(format!(
                "option {name:?} with value {value:?}: neither may be empty"
            ));
        }
        let name = name.to_ascii_lowercase();
        if parsed.iter().any(|(seen, _)| *seen == name) {
            return Err(format!("option {name:?} more than once"));
        }
        parsed.push((name, value.clone()));
    }
    Ok(ReadRequest {
        filename: filename.clone(),
        mode: mode.clone(),
        options: parsed,
    })
}

/// What is wrong with the read request a named client sent, if anything: it
/// must ask for [`REQUESTED_FILE`] in octet mode, the binary transfer every
/// named client is set up for.
fn request_mismatch(request: &ReadRequest) -> Option<String> {
    if request.filename != REQUESTED_FILE {
        return Some(format!(
            "asked for {:?}, not {REQUESTED_FILE:?}",
            request.filename
        ));
    }
    (!request.mode.eq_ignore_ascii_case("octet"))
        .then(|| format!("asked in mode {:?}, not octet", request.mode))
}

/// Runs each TFTP client named in `OBSERVERIP_INTEROP_CLIENTS`, or the command
/// in `OBSERVERIP_INTEROP_COMMAND`, against the CLI, for an image that ends
/// with a short block and one that ends with an empty block. The CLI must
/// never report completion to a client that did not write every byte.
///
/// A named client talks to the CLI through a recording relay, so that its
/// read request and its ACK of the last block are seen on the wire: some
/// clients exit 0 even when a transfer fails. The command, such as U-Boot in
/// QEMU, reaches the CLI's port 69 directly. Every client must exit 0 on its
/// own and write every byte, and the CLI must report completion.
#[test]
#[ignore = "runs external TFTP clients and binds UDP 69: see README"]
fn tftp_clients_fetch_every_byte() {
    let _turn = take_turn();
    let network = network();
    require_tftp_port(&network);
    let clients: Vec<(String, String)> = match env::var("OBSERVERIP_INTEROP_COMMAND") {
        Ok(command) => vec![("custom".into(), command)],
        Err(_) => env::var("OBSERVERIP_INTEROP_CLIENTS")
            .unwrap_or_else(|_| {
                panic!(
                    "set OBSERVERIP_INTEROP_CLIENTS to a comma-separated list of {:?}, or OBSERVERIP_INTEROP_COMMAND to a command",
                    CLIENTS.iter().map(|(name, _)| *name).collect::<Vec<_>>()
                )
            })
            .split(',')
            .map(|name| {
                let (_, command) = CLIENTS
                    .iter()
                    .find(|(known, _)| *known == name)
                    .unwrap_or_else(|| panic!("unknown TFTP client {name:?}"));
                (name.to_owned(), (*command).to_owned())
            })
            .collect(),
    };
    let mut table =
        String::from("client\tbytes\tclient exit\tclient wrote\tlast ACK\tCLI\toptions\n");
    let mut failures = Vec::new();
    for (name, command) in &clients {
        let custom = name == "custom";
        for len in [IMAGE_LEN, 2 * 512] {
            let Updated {
                output,
                termination,
                report,
                image,
            } = update_image(
                &network,
                vec![module(TARGET, network.peer, "Backyard")],
                Script::Client {
                    command: command.clone(),
                    directory: run_directory(),
                    relay: !custom,
                    // A command of the user's, such as U-Boot booting in QEMU, may be slow.
                    limit: Duration::from_secs(if custom { 300 } else { 30 }),
                },
                len,
            );
            let external = report.external.as_ref().expect("the client ran");
            let client = &external.run;
            let relayed = external.route.observation();
            let final_acknowledged = relayed.map(|relayed| relayed.final_acknowledged);
            let request = relayed
                .and_then(|relayed| relayed.request.as_deref())
                .map(parse_read_request)
                .transpose();
            let reported = text(&output.stdout).starts_with("Transfer complete");
            let fetched = client.bytes.as_deref() == Some(&image[..]);
            let wrote = match &client.bytes {
                None => "nothing".to_owned(),
                Some(bytes) if fetched => format!("every byte ({})", bytes.len()),
                Some(bytes) => format!("{} bytes, not the image", bytes.len()),
            };
            let cli = match (termination, output.status.code()) {
                (Termination::Exited, Some(0)) if reported => "Transfer complete".to_owned(),
                (Termination::Exited, Some(code)) => format!("exit {code}"),
                (Termination::Exited, None) => format!("{}", output.status),
                (Termination::StoppedAfterPeer, _) => {
                    "still running, stopped after the peer".to_owned()
                }
            };
            let exit = client
                .status
                .map_or("still running, stopped".to_owned(), |status| {
                    status.to_string()
                });
            let succeeded = client.status.is_some_and(|status| status.success());
            let last_ack = match final_acknowledged {
                None => "not relayed",
                Some(true) => "seen",
                Some(false) => "missing",
            };
            let asked = match &request {
                Ok(None) => "not relayed".to_owned(),
                Ok(Some(request)) if request.options.is_empty() => "none".to_owned(),
                Ok(Some(request)) => request
                    .options
                    .iter()
                    .map(|(name, value)| format!("{name}={value}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                Err(_) => "malformed".to_owned(),
            };
            writeln!(
                table,
                "{name}\t{len}\t{exit}\t{wrote}\t{last_ack}\t{cli}\t{asked}"
            )
            .unwrap();
            if !succeeded {
                failures.push(format!(
                    "{name}, {len} bytes: the client did not finish: {exit}"
                ));
            }
            if let Some(error) = &client.cleanup_error {
                failures.push(format!(
                    "{name}, {len} bytes: stopping the client failed: {error}"
                ));
            }
            if final_acknowledged == Some(false) {
                failures.push(format!(
                    "{name}, {len} bytes: the relay saw no ACK of the last block"
                ));
            }
            if relayed.is_some_and(|relayed| relayed.transfer_id_changes > 0) {
                failures.push(format!(
                    "{name}, {len} bytes: the CLI changed its transfer ID"
                ));
            }
            match &request {
                Err(error) => {
                    failures.push(format!(
                        "{name}, {len} bytes: a malformed read request: {error}"
                    ));
                }
                Ok(request) => {
                    if let Some(mismatch) = request.as_ref().and_then(request_mismatch) {
                        failures.push(format!("{name}, {len} bytes: {mismatch}"));
                    }
                    let options = request
                        .as_ref()
                        .map_or(&[][..], |request| &request.options[..]);
                    if let Some(expected) = expected_options(name)
                        && let Some(mismatch) = expected.mismatch(options)
                    {
                        failures.push(format!("{name}, {len} bytes: {mismatch}"));
                    }
                }
            }
            if reported && !fetched {
                failures.push(format!(
                    "{name}, {len} bytes: the CLI reported completion but the client wrote {wrote}"
                ));
            }
            if reported != output.status.success() {
                failures.push(format!("{name}, {len} bytes: {output:?}"));
            }
            if !fetched || !reported {
                failures.push(format!(
                    "{name}, {len} bytes: {wrote}; {cli}; client said {:?}",
                    client.output
                ));
            }
        }
    }
    println!("{table}");
    assert!(failures.is_empty(), "{table}\n{failures:#?}");
}

#[test]
fn parse_read_request_reads_pairs_in_any_order() {
    let request = parse_read_request(
        b"\0\x01peer-request.bin\0OCTET\0TIMEOUT\x006\0tsize\x000\0blksize\x00512\0",
    )
    .unwrap();
    assert_eq!(request.filename, REQUESTED_FILE);
    assert_eq!(request_mismatch(&request), None);
    assert_eq!(
        request.options,
        [
            ("timeout".to_owned(), "6".to_owned()),
            ("tsize".to_owned(), "0".to_owned()),
            ("blksize".to_owned(), "512".to_owned()),
        ]
    );
    let asks = expected_options("curl").expect("curl's options are known");
    assert_eq!(asks.mismatch(&request.options), None);
    assert_eq!(
        parse_read_request(b"\0\x01f\0octet\0").map(|request| request.options),
        Ok(Vec::new())
    );
}

/// A well-formed option the matrix does not expect is still accepted.
#[test]
fn parse_read_request_accepts_an_extra_option() {
    let request =
        parse_read_request(b"\0\x01peer-request.bin\0octet\0tsize\x000\0blksize\x00512\0timeout\x006\0windowsize\x004\0")
            .unwrap();
    let asks = expected_options("curl").expect("curl's options are known");
    assert_eq!(asks.mismatch(&request.options), None);
}

#[test]
fn parse_read_request_refuses_a_malformed_request() {
    // A request with one option, whose name is `len` bytes long.
    let with_name = |len: usize| {
        let mut request = b"\0\x01f\0octet\0".to_vec();
        request.resize(request.len() + len, b'x');
        request.extend_from_slice(b"\x001\0");
        request
    };
    let longest = with_name(499);
    assert_eq!(longest.len(), LONGEST_REQUEST);
    assert!(parse_read_request(&longest).is_ok(), "512 bytes");
    let too_long = with_name(500);
    for request in [
        &b"\0\x01f\0octet\0blksize\0"[..],
        b"\0\x01f\0octet\0blksize\x00512",
        b"\0\x01f\0octet",
        b"\0\x01f\0",
        b"\0\x02f\0octet\0",
        b"\0",
        b"\0\x01f\0\0",
        b"\0\x01\0octet\0",
        b"\0\x01f\0octet\0blksize\0\xc3\xa9\0",
        b"\0\x01f\0octet\0bl\x07ksize\x00512\0",
        b"\0\x01f\0octet\0\x00512\0",
        b"\0\x01f\0octet\0blksize\0\0",
        b"\0\x01f\0octet\0timeout\x00256\0TIMEOUT\x006\0",
        &too_long,
    ] {
        assert!(parse_read_request(request).is_err(), "{request:02x?}");
    }
}

/// A client must ask for the file it was told to fetch, in octet mode.
#[test]
fn a_named_client_must_ask_for_its_file_in_octet_mode() {
    let request = |bytes: &[u8]| parse_read_request(bytes).unwrap();
    assert!(request_mismatch(&request(b"\0\x01other.bin\0octet\0")).is_some());
    assert!(request_mismatch(&request(b"\0\x01peer-request.bin\0netascii\0")).is_some());
    for (name, command) in CLIENTS {
        assert!(command.contains(REQUESTED_FILE), "{name}");
    }
}

#[test]
fn a_timeout_must_be_1_to_255_seconds() {
    let asks = Asks::AtLeast(&[("timeout", Value::Seconds)]);
    let with = |value: &str| vec![("timeout".to_owned(), value.to_owned())];
    for good in ["1", "6", "255"] {
        assert_eq!(asks.mismatch(&with(good)), None, "{good}");
    }
    for bad in ["0", "256", "", "+5", "5s", "-1"] {
        assert!(asks.mismatch(&with(bad)).is_some(), "{bad:?}");
    }
}
