//! Boots the stock 4.6.2 image on the virtual LAN and fetches its live data page
//! and the files it loads through a forwarded port, and serves a large request
//! that does not fit before the end of the TOE's receive ring. Two watchdog
//! tests isolate the TCP segments that lead to a transmit record of length 0
//! before the rebooted image has its lease. The tests that boot the image
//! require OBSERVERIP_FIRMWARE naming the vendor image. A synthetic program
//! checks the in-process harness without it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use observerip_sim::board::{Board, Fault, Reset, SystemClock};
use observerip_sim::boot::BootRegion;
use observerip_sim::image::{ERASED, FLASH_SIZE, FirmwareImage};
use observerip_sim::machine::StepError;
use observerip_sim::net::{self, DEFAULT_LEASE, Event, VirtualLan};
use observerip_sim::periph::mac::Delivery;
use observerip_sim::periph::toe::RingEnd;
use observerip_sim::runner::Runner;
use smoltcp::wire::{
    EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Packet, TcpPacket, TcpSeqNumber,
};

#[path = "support/scratch.rs"]
mod scratch;
use scratch::ScratchDir;
#[path = "support/stock.rs"]
mod stock;
use stock::firmware;

/// Real time the boot may take: the run keeps to real time, and the image asks
/// for its lease about 6 s after reset.
const BOOT_TIMEOUT: Duration = Duration::from_secs(60);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// A MAC address whose octets differ, so that reading MACAR in the wrong
/// order would show.
const STATION: &str = "02-00-00-0a-0b-0c";

/// A request that fills 5 of the 24 pages of the image's receive ring.
const LARGE_REQUEST: usize = 1200;

/// Large requests the forwarded run serves in a row.
const LARGE_REQUESTS: usize = 10;

/// The image's Buffer Descriptor Page in xDATA, and the offsets of its receive
/// ring pointers there (datasheet Figure 103).
const BDP: usize = 0x5700;
const BDP_RSPP: usize = 0x02;
const BDP_REPP: usize = 0x04;
const BDP_RHPR: usize = 0x06;
const BDP_RTPR: usize = 0x08;

/// Files that livedata.htm loads, with where their bytes are in the firmware file.
const ASSETS: [(&str, usize, usize); 3] = [
    ("/img/1.jpg", 0x05_a000, 3_378),
    ("/axcss0.css", 0x05_ad34, 2_297),
    ("/axjs0.js", 0x05_7dc9, 7_136),
];

/// The console line the image prints once its web server is ready.
const READY: &str = "init_parameter_rf31 OK!";

/// Kills the simulator when the test ends, however it ends.
struct Simulator(Child);

impl Drop for Simulator {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Sends each line `reader` produces to the returned channel.
fn lines(reader: impl std::io::Read + Send + 'static) -> Receiver<String> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(reader).lines() {
            let Ok(line) = line else { break };
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    receiver
}

/// Waits for a line that `matches` accepts, failing with what arrived instead.
fn wait_for<T>(
    receiver: &Receiver<String>,
    deadline: Instant,
    what: &str,
    mut matches: impl FnMut(&str) -> Option<T>,
) -> T {
    let mut seen = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(remaining) {
            Ok(line) => {
                if let Some(found) = matches(&line) {
                    return found;
                }
                seen.push(line);
            }
            Err(error) => panic!("no {what} ({error}); got:\n{}", seen.join("\n")),
        }
    }
}

/// Sends a one-line HTTP/1.0 request and reads the response to the close.
fn get(address: SocketAddr, path: &str) -> std::io::Result<Vec<u8>> {
    get_padded(address, path, 0)
}

/// Sends an HTTP/1.0 request padded with a header to at least `len` bytes and
/// reads the response to the close.
fn get_padded(address: SocketAddr, path: &str, len: usize) -> std::io::Result<Vec<u8>> {
    exchange(&mut TcpStream::connect(address)?, path, len)
}

/// Sends the request [`get_padded`] sends on `stream`, and reads the response to
/// the close. The host's side of `stream` stays open.
fn exchange(stream: &mut TcpStream, path: &str, len: usize) -> std::io::Result<Vec<u8>> {
    let mut request = format!("GET {path} HTTP/1.0\r\n");
    let pad = len.saturating_sub(request.len() + "X-Pad: \r\n\r\n".len());
    if pad > 0 {
        request.push_str(&format!("X-Pad: {}\r\n", "x".repeat(pad)));
    }
    request.push_str("\r\n");
    stream.set_read_timeout(Some(RESPONSE_TIMEOUT))?;
    stream.write_all(request.as_bytes())?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    Ok(response)
}

/// Requests the Live Data page on a new connection, and sends the connection's
/// host address, by which the router knows it, and whether the page came whole.
/// False once the forwarded port refuses the connection or the test has stopped
/// receiving.
fn request_page(address: SocketAddr, served: &Sender<(SocketAddr, bool)>) -> bool {
    TcpStream::connect(address).is_ok_and(|stream| request_page_on(stream, served))
}

/// Requests the Live Data page on `stream`, and sends what [`request_page`]
/// sends. False once the test has stopped receiving.
fn request_page_on(mut stream: TcpStream, served: &Sender<(SocketAddr, bool)>) -> bool {
    let Ok(peer) = stream.local_addr() else {
        return false;
    };
    let whole =
        exchange(&mut stream, "/livedata.htm", 0).is_ok_and(|page| live_data(&page).is_ok());
    served.send((peer, whole)).is_ok()
}

/// The body of a `200 OK` response, or a description of what is wrong with it.
fn body(response: &[u8]) -> Result<&[u8], String> {
    let text = || String::from_utf8_lossy(response).into_owned();
    if !response.starts_with(b"HTTP/1.0 200 OK\r\n") {
        return Err(format!("not 200 OK: {:?}", text()));
    }
    let end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| format!("the headers never ended: {:?}", text()))?;
    Ok(&response[end + 4..])
}

/// The page, if `response` holds the whole Live Data page. The firmware ends a
/// page only by closing the connection, so a page cut short ends before `</html>`.
fn live_data(response: &[u8]) -> Result<String, String> {
    let page = String::from_utf8_lossy(body(response)?).into_owned();
    if !page.trim_end().ends_with("</html>") {
        return Err(format!("the page ended before </html>: {page:?}"));
    }
    if !page.contains("<title>LiveData</title>") || !page.contains(r#"name="CurrTime""#) {
        return Err(format!("not the Live Data page: {page:?}"));
    }
    Ok(page)
}

/// Starts the simulator on the stock image with a forwarded port, and waits for
/// the lease and the web server. Returns the forwarded address.
fn start(
    directory: &ScratchDir,
    firmware_path: &Path,
) -> (Simulator, Receiver<String>, Receiver<String>, SocketAddr) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_observerip-sim"))
        .arg("run")
        .arg(firmware_path)
        .arg("--flash-state")
        .arg(directory.path().join("module.flash"))
        .args(["--forward", "127.0.0.1:0:80", "--mac", STATION])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the simulator");
    let console = lines(child.stdout.take().expect("stdout"));
    let diagnostics = lines(child.stderr.take().expect("stderr"));
    let simulator = Simulator(child);
    let deadline = Instant::now() + BOOT_TIMEOUT;

    let address: SocketAddr = wait_for(&diagnostics, deadline, "forwarded port", |line| {
        line.strip_prefix("observerip-sim: forwarding ")?
            .strip_suffix(" to module port 80")?
            .parse()
            .ok()
    });
    let lease = format!("observerip-sim: leased 192.168.0.100 to {STATION}");
    wait_for(&diagnostics, deadline, "DHCP lease", |line| {
        (line == lease).then_some(())
    });
    wait_for(&console, deadline, "HTTP server", |line| {
        line.contains(READY).then_some(())
    });
    (simulator, console, diagnostics, address)
}

/// Fetches the Live Data page, retrying while the web server finishes starting.
fn first_page(address: SocketAddr) -> String {
    let deadline = Instant::now() + BOOT_TIMEOUT;
    loop {
        let result = get(address, "/livedata.htm");
        if let Ok(response) = &result
            && !response.is_empty()
        {
            return live_data(response).unwrap_or_else(|error| panic!("{error}"));
        }
        assert!(
            Instant::now() < deadline,
            "no response before the deadline: {result:?}"
        );
        eprintln!("retrying after {result:?}");
        thread::sleep(Duration::from_millis(500));
    }
}

#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn serves_the_live_data_page_through_a_forwarded_port() {
    let (firmware_path, image) = firmware();
    let directory = ScratchDir::new("livedata");
    let (_simulator, _console, _diagnostics, address) = start(&directory, &firmware_path);
    first_page(address);
    for (path, offset, len) in ASSETS {
        let response = get(address, path).unwrap_or_else(|error| panic!("{path}: {error}"));
        let body = body(&response).unwrap_or_else(|error| panic!("{path}: {error}"));
        assert!(
            body == &image.bytes()[offset..offset + len],
            "{path}: {} bytes differ from the image's {len}",
            body.len()
        );
    }
    for index in 0..LARGE_REQUESTS {
        let response = get_padded(address, "/livedata.htm", LARGE_REQUEST)
            .unwrap_or_else(|error| panic!("large request {index}: {error}"));
        live_data(&response).unwrap_or_else(|error| panic!("large request {index}: {error}"));
    }
}

/// The stock image on a [`Machine`] and a [`VirtualLan`] in this process, kept
/// to real time as the simulator's run keeps it.
struct Station {
    runner: Runner,
    lan: VirtualLan,
    /// The real time that matches simulated time zero.
    epoch: Instant,
    next_poll: u64,
    console: String,
    resets: Vec<Reset>,
    /// For each host connection the router accepted, how many resets the
    /// machine had applied by then.
    accepted: BTreeMap<SocketAddr, usize>,
    tcp: TcpTraffic,
    /// RTPR after the last step.
    receive_tail: u16,
    /// Skip records the TOE has written.
    skip_records: usize,
}

impl Station {
    const CLOCK: SystemClock = SystemClock::Mhz100;
    /// Clocks per millisecond of simulated time, the run's LAN poll interval.
    const POLL_CLOCKS: u64 = 100_000;
    const SLACK: Duration = Duration::from_millis(5);

    /// A station that runs `board` on a LAN that forwards no port yet.
    fn new(board: Board) -> Self {
        Self {
            runner: Runner::new(board),
            lan: VirtualLan::new(DEFAULT_LEASE),
            epoch: Instant::now(),
            next_poll: 0,
            console: String::new(),
            resets: Vec::new(),
            accepted: BTreeMap::new(),
            tcp: TcpTraffic::default(),
            receive_tail: 0,
            skip_records: 0,
        }
    }

    fn boot(image: &FirmwareImage) -> (Self, SocketAddr) {
        let mut board = Board::new(
            image.flash_contents(&BootRegion::Synthetic.bytes()),
            Self::CLOCK,
        );
        board.set_mac_address([0x02, 0x00, 0x00, 0x0a, 0x0b, 0x0c]);
        let mut station = Self::new(board);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        station.lan.forward(listener, 80).expect("forward");
        station.run_until("the web server", |station| station.console.contains(READY));
        (station, address)
    }

    fn simulated(&self) -> Duration {
        Duration::from_nanos(self.runner.cpu().clocks() * 1_000_000_000 / Self::CLOCK.hz())
    }

    /// A receive ring pointer in the image's BDP.
    fn bdp_pointer(&self, offset: usize) -> u16 {
        let xram = self.runner.board().xram();
        u16::from_be_bytes([xram[BDP + offset], xram[BDP + offset + 1]])
    }

    /// Counts the skip records among the records the TOE stored since RTPR was at
    /// `receive_tail`, following each record's next-packet pointer to RTPR.
    fn follow_receive_tail(&mut self) {
        let tail = self.bdp_pointer(BDP_RTPR);
        let (start, end) = (self.bdp_pointer(BDP_RSPP), self.bdp_pointer(BDP_REPP));
        let mut page = std::mem::replace(&mut self.receive_tail, tail);
        let ring = start..=end;
        let xram = self.runner.board().xram();
        // At most one lap, so a record left from an earlier lap cannot loop.
        for _ in ring.clone() {
            if page == tail || start >= end || !ring.contains(&page) {
                return;
            }
            let record = &xram[usize::from(page) << 8..][..4];
            let next = u16::from_be_bytes([record[0], record[1]]);
            // A skip record has no length and points at the ring's first page.
            if next == start && record[2..] == [0, 0] {
                self.skip_records += 1;
            }
            page = next;
        }
    }

    /// Moves what the image has printed into [`Self::console`].
    fn drain_console(&mut self) {
        let output = self.runner.board_mut().uart0_mut().take_output();
        self.console.push_str(&String::from_utf8_lossy(&output));
    }

    fn watchdog_reset(&mut self) {
        self.resets.push(self.runner.inject_reset(Reset::Watchdog));
        self.receive_tail = self.bdp_pointer(BDP_RTPR);
    }

    fn step(&mut self) -> Result<(), StepError> {
        let report = self.runner.step();
        self.resets.extend(report.reset);
        if let Err(error) = report.result {
            self.drain_console();
            return Err(error);
        }
        match report.reset {
            // The image sets the ring up again after a reset.
            Some(_) => self.receive_tail = self.bdp_pointer(BDP_RTPR),
            None => self.follow_receive_tail(),
        }
        let clocks = report.clocks;
        if clocks < self.next_poll {
            return Ok(());
        }
        self.next_poll = clocks + Self::POLL_CLOCKS;
        let simulated = self.simulated();
        let mut tap = Tap {
            board: self.runner.board_mut(),
            tcp: &mut self.tcp,
            resets: self.resets.len(),
            now: simulated,
        };
        self.lan.poll(simulated, &mut tap);
        for event in self.lan.take_events() {
            eprintln!("{event}");
            if let Event::Connected { peer, .. } = event {
                self.accepted.insert(peer, self.resets.len());
            }
        }
        self.drain_console();
        let elapsed = self.epoch.elapsed();
        if simulated > elapsed + Self::SLACK {
            thread::sleep(simulated - elapsed);
        } else if elapsed > simulated + Self::SLACK {
            self.epoch = Instant::now() - simulated;
        }
        Ok(())
    }

    /// What happened so far, for a failure message.
    fn report(&self) -> String {
        format!(
            "after {:?}; resets {:?}; TCP offered since the first reset:\n{}console:\n{}",
            self.simulated(),
            self.resets,
            self.tcp.since_reset(),
            self.console
        )
    }

    /// Runs until `done`, failing after [`BOOT_TIMEOUT`] of real time.
    fn run_until(&mut self, what: &str, done: impl FnMut(&Self) -> bool) {
        self.run_until_by(Instant::now() + BOOT_TIMEOUT, what, done);
    }

    /// Runs until `done`, failing at `deadline`.
    fn run_until_by(&mut self, deadline: Instant, what: &str, mut done: impl FnMut(&Self) -> bool) {
        while !done(self) {
            assert!(Instant::now() < deadline, "no {what} {}", self.report());
            if let Err(error) = self.step() {
                panic!("{error} before {what} {}", self.report());
            }
        }
    }

    /// Runs until the run stops, calling `check` after each step, and fails
    /// after [`BOOT_TIMEOUT`] of real time.
    fn run_until_fault(&mut self, mut check: impl FnMut(&Self)) -> StepError {
        let deadline = Instant::now() + BOOT_TIMEOUT;
        loop {
            assert!(
                Instant::now() < deadline,
                "no stop: update the open question in the guide {}",
                self.report()
            );
            if let Err(error) = self.step() {
                return error;
            }
            check(self);
        }
    }

    /// Fetches `path` from a client thread with a request of at least `len`
    /// bytes, running the station until the client has the whole response.
    fn fetch(
        &mut self,
        address: SocketAddr,
        path: &'static str,
        len: usize,
    ) -> Result<std::io::Result<Vec<u8>>, StepError> {
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let _ = sender.send(get_padded(address, path, len));
        });
        let deadline = Instant::now() + RESPONSE_TIMEOUT;
        loop {
            if let Ok(response) = receiver.try_recv() {
                return Ok(response);
            }
            assert!(
                Instant::now() < deadline,
                "no response for {path} {}",
                self.report()
            );
            self.step()?;
        }
    }

    /// Fetches the Live Data page, retrying while the web server finishes
    /// starting.
    fn first_page(&mut self, address: SocketAddr) {
        let deadline = Instant::now() + BOOT_TIMEOUT;
        loop {
            let result = self
                .fetch(address, "/livedata.htm", 0)
                .unwrap_or_else(|error| panic!("{error} {}", self.report()));
            if let Ok(response) = &result
                && !response.is_empty()
            {
                live_data(response).unwrap_or_else(|error| panic!("{error}"));
                return;
            }
            assert!(
                Instant::now() < deadline,
                "no response before the deadline: {result:?}"
            );
        }
    }

    /// Stores one-page frames that the image ignores until its receive ring is
    /// empty with `pages_left` pages from RTPR to the ring's end.
    fn park_receive_ring(&mut self, pages_left: u16) {
        // A broadcast frame with the IEEE 802 local experimental EtherType.
        let mut filler = vec![0xFF; 6];
        filler.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x99, 0x88, 0xB5]);
        filler.resize(60, 0);
        let deadline = Instant::now() + BOOT_TIMEOUT;
        loop {
            self.run_until_by(deadline, "empty receive ring", |station| {
                station.bdp_pointer(BDP_RTPR) == station.bdp_pointer(BDP_RHPR)
            });
            let tail = self.bdp_pointer(BDP_RTPR);
            if self.bdp_pointer(BDP_REPP) + 1 - tail == pages_left {
                return;
            }
            loop {
                match self.runner.board_mut().receive_frame(&filler) {
                    Delivery::Accepted => break,
                    Delivery::Paused => {
                        assert!(
                            Instant::now() < deadline,
                            "the MAC kept pausing the filler frame {}",
                            self.report()
                        );
                        self.step()
                            .unwrap_or_else(|error| panic!("{error} {}", self.report()));
                    }
                    Delivery::Dropped => panic!(
                        "the MAC dropped the filler frame with RTPR {tail:#06x}, RHPR {:#06x} \
                         and REPP {:#06x} {}",
                        self.bdp_pointer(BDP_RHPR),
                        self.bdp_pointer(BDP_REPP),
                        self.report()
                    ),
                }
            }
            self.run_until_by(deadline, "filler frame stored", |station| {
                station.bdp_pointer(BDP_RTPR) != tail
            });
        }
    }
}

/// One direction of a TCP connection: the router's segments to the module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct TcpFlow {
    router: SocketAddrV4,
    module: SocketAddrV4,
}

/// What identifies a TCP segment from the router: a retransmission is equal to
/// the segment it repeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpSegment {
    flow: TcpFlow,
    sequence: TcpSeqNumber,
    syn: bool,
    fin: bool,
    rst: bool,
}

impl TcpSegment {
    /// The segment `frame` carries and its payload's length, if it is an IPv4
    /// TCP frame. The length is not part of the segment: a retransmission of
    /// data may carry a different amount.
    fn from_frame(frame: &[u8]) -> Option<(Self, usize)> {
        let ethernet = EthernetFrame::new_checked(frame).ok()?;
        (ethernet.ethertype() == EthernetProtocol::Ipv4).then_some(())?;
        let ip = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
        (ip.next_header() == IpProtocol::Tcp).then_some(())?;
        let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
        let segment = Self {
            flow: TcpFlow {
                router: SocketAddrV4::new(ip.src_addr(), tcp.src_port()),
                module: SocketAddrV4::new(ip.dst_addr(), tcp.dst_port()),
            },
            sequence: tcp.seq_number(),
            syn: tcp.syn(),
            fin: tcp.fin(),
            rst: tcp.rst(),
        };
        Some((segment, tcp.payload().len()))
    }
}

/// A TCP segment the router offered the module, and what became of it.
#[derive(Debug)]
struct TcpDelivery {
    segment: TcpSegment,
    /// Payload bytes.
    len: usize,
    /// On the station's clock.
    at: Duration,
    /// How many resets the machine had applied by then.
    resets: usize,
    /// [`Delivery::Dropped`] also when the test's filter held it back.
    delivery: Delivery,
}

impl fmt::Display for TcpDelivery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let TcpSegment {
            flow,
            sequence,
            syn,
            fin,
            rst,
        } = self.segment;
        write!(
            f,
            "{:?} {} > {} seq {sequence}{}{}{}",
            self.at,
            flow.router,
            flow.module,
            if syn { " SYN" } else { "" },
            if fin { " FIN" } else { "" },
            if rst { " RST" } else { "" },
        )?;
        if self.len > 0 {
            write!(f, " len {}", self.len)?;
        }
        write!(f, ": {:?} after {} resets", self.delivery, self.resets)
    }
}

/// Which of the router's TCP segments the test lets through to the module.
#[derive(Default)]
enum TcpFilter {
    #[default]
    All,
    /// Only segments of flows not in the set: connections the module has not
    /// seen yet.
    NewConnections(BTreeSet<TcpFlow>),
    /// Every segment but the FINs of one flow.
    DropFin(TcpFlow),
    /// Only this segment and its retransmissions.
    Only(TcpSegment),
}

impl TcpFilter {
    fn allows(&self, segment: TcpSegment) -> bool {
        match self {
            Self::All => true,
            Self::NewConnections(existing) => !existing.contains(&segment.flow),
            Self::DropFin(flow) => segment.flow != *flow || !segment.fin,
            Self::Only(expected) => segment == *expected,
        }
    }
}

/// The router's TCP segments to the module, filtered and recorded.
#[derive(Default)]
struct TcpTraffic {
    filter: TcpFilter,
    deliveries: Vec<TcpDelivery>,
}

impl TcpTraffic {
    /// Every flow the router has offered a segment of.
    fn flows(&self) -> BTreeSet<TcpFlow> {
        self.deliveries
            .iter()
            .map(|item| item.segment.flow)
            .collect()
    }

    /// The segments the MAC took after the software reboot that follows a
    /// watchdog reset.
    fn accepted_after_reboot(&self) -> impl Iterator<Item = &TcpDelivery> {
        self.deliveries
            .iter()
            .filter(|item| item.resets == 2 && item.delivery == Delivery::Accepted)
    }

    /// The last 16 segments offered since the first reset, one per line.
    fn since_reset(&self) -> String {
        let since: Vec<_> = self
            .deliveries
            .iter()
            .filter(|item| item.resets > 0)
            .collect();
        listing(&since[since.len().saturating_sub(16)..])
    }
}

/// `items`, one per line.
fn listing(items: impl IntoIterator<Item = impl fmt::Display>) -> String {
    items.into_iter().map(|item| format!("{item}\n")).collect()
}

/// The module's side of the wire. The watchdog tests isolate one TCP cause at
/// a time here while letting the board handle the original Ethernet frames.
struct Tap<'a> {
    board: &'a mut Board,
    tcp: &'a mut TcpTraffic,
    resets: usize,
    now: Duration,
}

impl net::Station for Tap<'_> {
    fn take_transmitted_frames(&mut self) -> Vec<Vec<u8>> {
        self.board.take_transmitted_frames()
    }

    fn receive_frame(&mut self, frame: &[u8]) -> Delivery {
        let Some((segment, len)) = TcpSegment::from_frame(frame) else {
            return self.board.receive_frame(frame);
        };
        let delivery = if self.tcp.filter.allows(segment) {
            self.board.receive_frame(frame)
        } else {
            Delivery::Dropped
        };
        // The LAN will offer a paused frame again. Record its final disposition.
        if delivery != Delivery::Paused {
            self.tcp.deliveries.push(TcpDelivery {
                segment,
                len,
                at: self.now,
                resets: self.resets,
                delivery,
            });
        }
        delivery
    }
}

/// A step that faults between LAN polls still leaves the station what the
/// image printed since the last poll and the reset the step applied, which the
/// watchdog checks and the report read.
#[test]
fn a_fault_between_polls_keeps_the_console_and_the_reset() {
    let mut flash = vec![ERASED; FLASH_SIZE].into_boxed_slice();
    let program = [
        0x75, 0x99, b'X', // MOV SBUF0,#'X'  (mode 0: 9 bit clocks of 12 clocks)
        0x30, 0x99, 0xFD, // JNB TI0,$  (the byte is out after the first poll)
        0x75, 0x8F, 0x02, // MOV CSREPR,#0x02  (SW_RBT, applied after the next instruction)
        0x75, 0x87, 0x01, // MOV PCON,#0x01  (PMM faults; the reboot applies in this step)
    ];
    flash[..program.len()].copy_from_slice(&program);
    let mut station = Station::new(Board::new(flash, Station::CLOCK));
    let error = station.run_until_fault(|station| {
        assert!(
            station.runner.cpu().clocks() < Station::POLL_CLOCKS,
            "the program ran past the first poll interval {}",
            station.report()
        );
        // Only the faulting step's bookkeeping can record the reboot.
        assert!(
            station.resets.is_empty(),
            "the reboot came before the faulting step {}",
            station.report()
        );
    });
    assert!(
        matches!(
            error,
            StepError::Fault {
                fault: Fault::UnsupportedPowerMode { pcon: 0x01 },
                ..
            }
        ),
        "{error} {}",
        station.report()
    );
    assert_eq!(station.console, "X", "{}", station.report());
    assert_eq!(station.resets, [Reset::Reboot], "{}", station.report());
}

/// A large request that does not fit before the end of the receive ring. With
/// the default `skip`, the TOE writes a skip record and the page is served whole.
/// With `fault`, the run stops at the same request. The test places the ring
/// with frames of its own, so it does not depend on how many frames a page
/// fetch stores.
#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn a_large_request_at_the_end_of_the_receive_ring() {
    /// Pages left for the connection's first packet, its one-page SYN. The 5-page
    /// request follows it, and up to three other frames, so it does not fit.
    const PAGES_LEFT: u16 = 5;
    let (_, image) = firmware();
    let (mut station, address) = Station::boot(&image);
    station.first_page(address);

    station.park_receive_ring(PAGES_LEFT);
    let skips = station.skip_records;
    let response = station
        .fetch(address, "/livedata.htm", LARGE_REQUEST)
        .unwrap_or_else(|error| panic!("{error} {}", station.report()))
        .unwrap_or_else(|error| panic!("{error}"));
    live_data(&response).unwrap_or_else(|error| panic!("{error}"));
    // Only the request takes more than one page, so only it can need one.
    assert!(
        station.skip_records > skips,
        "no skip record {}",
        station.report()
    );

    station.park_receive_ring(PAGES_LEFT);
    station
        .runner
        .board_mut()
        .set_receive_ring_end(RingEnd::Fault);
    let error = station
        .fetch(address, "/livedata.htm", LARGE_REQUEST)
        .expect_err("the run stops at the request");
    assert!(
        error.to_string().contains("receive packet past REPP"),
        "{error} {}",
        station.report()
    );
}

/// Checks that the run stopped at the open question's transmit record of length
/// 0, one reboot after a watchdog reset, while the image waited for its lease.
fn assert_empty_transmit(station: &Station, error: &StepError) {
    let StepError::Fault {
        fault: Fault::Unmodeled { what, address },
        ..
    } = error
    else {
        panic!("{error} {}", station.report());
    };
    assert_eq!(
        *what,
        "TPBR packet record shorter than an Ethernet header",
        "{}",
        station.report()
    );
    let record = usize::try_from(*address).expect("an xDATA address");
    let xram = station.runner.board().xram();
    let length = u16::from_be_bytes([xram[record + 2], xram[record + 3]]);
    assert_eq!(length, 0, "the record's length {}", station.report());
    assert_eq!(xram[record + 4], 6, "a record for TCP {}", station.report());
    assert_eq!(
        station.resets,
        [Reset::Watchdog, Reset::Reboot],
        "{}",
        station.report()
    );
    let (_, second_boot) = station
        .console
        .rsplit_once("WH2600 Firmware-Version")
        .unwrap_or_else(|| panic!("no boot banner {}", station.report()));
    // The image ends its "DHCP request... " line with "IP: %bu.%bu.%bu.%bu" or
    // "Failed to get IP address!" once the request is over.
    let pending = second_boot
        .rsplit_once("DHCP request...")
        .is_some_and(|(_, after)| {
            !after.contains("IP: ")
                && !after.contains("Failed to get IP address!")
                && !after.contains("HTTP init ok.")
        });
    assert!(
        pending,
        "expected the stop while the rebooted image's DHCP request was pending {}",
        station.report()
    );
}

/// A watchdog reset while clients keep requesting the page leads to one software
/// reboot. The router still holds the lease, so it forwards new connections
/// while the rebooted image waits for DHCP. From the reset on, only the segments
/// of connections the image has not seen reach it, so connections from before
/// the reset cannot be what stops the run. The image answers one of the new
/// connections' SYNs with a transmit record of length 0, which the datasheet
/// leaves open, and the run stops there. If the image serves the page again
/// instead, the guide's open question has changed.
#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn a_watchdog_reset_under_load_reboots_then_stops_at_an_empty_transmit() {
    const CLIENTS: usize = 3;
    const SERVED_BEFORE_RESET: usize = 6;
    let (_, image) = firmware();
    let (mut station, address) = Station::boot(&image);

    let (served, results) = mpsc::channel();
    // Each client keeps requesting the page until the station is gone and the
    // forwarded port refuses it.
    let mut clients: Vec<_> = (0..CLIENTS)
        .map(|_| {
            let served = served.clone();
            thread::spawn(move || while request_page(address, &served) {})
        })
        .collect();
    let mut whole = 0;
    station.run_until("pages served under load", |_| {
        whole += results.try_iter().filter(|&(_, page)| page).count();
        whole >= SERVED_BEFORE_RESET
    });
    eprintln!("watchdog reset after {whole} pages");
    let before_reset = station.tcp.flows();
    station.tcp.filter = TcpFilter::NewConnections(before_reset.clone());
    station.watchdog_reset();
    station.run_until("reboot", |station| station.resets.len() == 2);
    assert_eq!(
        station.resets,
        [Reset::Watchdog, Reset::Reboot],
        "{}",
        station.report()
    );
    // Every client may still be waiting on a connection from before the reset,
    // whose segments no longer reach the image. This connection is open before
    // the run goes on, so the router accepts it at its next poll and has a
    // connection the image has not seen to forward while it waits for DHCP.
    let stream = TcpStream::connect_timeout(&address, RESPONSE_TIMEOUT)
        .unwrap_or_else(|error| panic!("{error} {}", station.report()));
    clients.push(thread::spawn(move || {
        request_page_on(stream, &served);
    }));

    // A page from a connection the router accepted after the reset came from
    // the rebooted image.
    let served_again = |accepted: &BTreeMap<SocketAddr, usize>, (peer, whole)| {
        whole && accepted.get(&peer).is_some_and(|&resets| resets > 0)
    };
    let error = station.run_until_fault(|station| {
        assert!(
            !results
                .try_iter()
                .any(|result| served_again(&station.accepted, result)),
            "the image served the page again: update the open question in the guide {}",
            station.report()
        );
    });
    assert_empty_transmit(&station, &error);
    let after_reboot: Vec<&TcpDelivery> = station.tcp.accepted_after_reboot().collect();
    assert!(
        !after_reboot.is_empty()
            && after_reboot
                .iter()
                .all(|item| item.segment.syn && !before_reset.contains(&item.segment.flow)),
        "expected only new connections' SYNs after the reboot, got:\n{}{}",
        listing(&after_reboot),
        station.report()
    );

    // A client may still hold a page the image sent before it stopped. Closing
    // the LAN ends every read, so each client reports what it got.
    let accepted = std::mem::take(&mut station.accepted);
    drop(station);
    for client in clients {
        client.join().expect("a client");
    }
    assert!(
        !results
            .try_iter()
            .any(|result| served_again(&accepted, result)),
        "the image served the page again: update the open question in the guide"
    );
}

/// A watchdog reset while the router's FIN on a page's connection awaits the
/// module's acknowledgment. The test holds the FIN back from the image before
/// the reset, then lets only that FIN's retransmissions through. The rebooted
/// image answers one before it has its lease with a transmit record of length
/// 0, as under load, though no new connection arrives.
#[test]
#[ignore = "requires OBSERVERIP_FIRMWARE"]
fn a_reboot_with_an_unacknowledged_router_fin_stops_at_an_empty_transmit() {
    let (_, image) = firmware();
    let (mut station, address) = Station::boot(&image);
    station.first_page(address);
    let earlier = station.tcp.flows();

    // A host that has the whole page but keeps its side of the connection open.
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let result = TcpStream::connect(address).and_then(|mut stream| {
            let page = exchange(&mut stream, "/livedata.htm", 0)?;
            Ok((stream, page))
        });
        let _ = sender.send(result);
    });
    let deadline = Instant::now() + RESPONSE_TIMEOUT;
    let (stream, page) = loop {
        if let Ok(result) = receiver.try_recv() {
            break result.unwrap_or_else(|error| panic!("{error} {}", station.report()));
        }
        assert!(Instant::now() < deadline, "no page {}", station.report());
        station
            .step()
            .unwrap_or_else(|error| panic!("{error} {}", station.report()));
    };
    live_data(&page).unwrap_or_else(|error| panic!("{error}"));
    let page_flows: Vec<TcpFlow> = station
        .tcp
        .flows()
        .difference(&earlier)
        .filter(|flow| flow.module.port() == 80)
        .copied()
        .collect();
    let [flow] = page_flows[..] else {
        panic!("not one new connection to port 80: {page_flows:?}");
    };

    // The host's FIN makes the router send its own, which the image never gets.
    station.tcp.filter = TcpFilter::DropFin(flow);
    stream.shutdown(Shutdown::Write).expect("the host's FIN");
    let dropped_fin = |station: &Station| {
        station.tcp.deliveries.iter().find_map(|item| {
            (item.segment.flow == flow && item.segment.fin && item.delivery == Delivery::Dropped)
                .then_some((item.segment, item.at))
        })
    };
    station.run_until("the router's FIN", |station| dropped_fin(station).is_some());
    let (fin, sent) = dropped_fin(&station).expect("the router's FIN");

    let reset = station.simulated();
    station.watchdog_reset();
    station.tcp.filter = TcpFilter::Only(fin);
    let error = station.run_until_fault(|_| {});
    assert_empty_transmit(&station, &error);
    let offered: Vec<Duration> = station
        .tcp
        .deliveries
        .iter()
        .filter(|item| item.segment == fin)
        .map(|item| item.at - sent)
        .collect();
    eprintln!(
        "the router offered its FIN at {offered:?} after the first time; the reset came \
         {:?} after it and the stop {:?} after it",
        reset - sent,
        station.simulated() - sent
    );
    let after_reboot: Vec<&TcpDelivery> = station.tcp.accepted_after_reboot().collect();
    assert!(
        !after_reboot.is_empty() && after_reboot.iter().all(|item| item.segment == fin),
        "expected only the FIN's retransmissions ({fin:?}) after the reboot, got:\n{}{}",
        listing(&after_reboot),
        station.report()
    );
    drop(stream);
}
