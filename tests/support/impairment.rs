//! An **Impairment proxy**: it relays one TFTP client's traffic to the updater
//! and back, and loses, duplicates and delays datagrams as a seeded generator
//! decides. Delayed datagrams arrive after later ones, so delays also reorder.
//!
//! The client sends its read request to [`Proxy::request`] and its replies to
//! wherever DATA came from. The updater sees one requester, [`Proxy::upstream`].
//! The generator's draws follow arrival order, so a seed picks the same
//! impairments only while datagrams arrive in the same order.
//!
//! The proxy also records what crossed it ([`Observed`]): the first read
//! request, whether the client acknowledged the short last block, and any
//! datagram from the updater that came from another port than its first
//! DATA, which the client could not see because the proxy relays them all from
//! one socket. A [`Reorder`] holds one datagram back until the next block's
//! has passed, so that it arrives out of order on every run. A proxy started
//! with [`Proxy::start_losing_end`] loses every ACK of the last block and the
//! updater's first ERROR, which it records, so that the requester cannot learn
//! how the session ended. The updater knows: it dropped the session.
//!
//! [`Proxy::finish`] relays what already reached the proxy's sockets before
//! it stops, so that a client may send its last ACK and exit at once.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// How the proxy treats each datagram. Chances are per thousand. Each copy
/// of a datagram is delayed, or not, on its own.
#[derive(Clone, Copy, Debug)]
pub struct Impairment {
    pub loss: u32,
    pub duplication: u32,
    pub delay: u32,
    pub shortest_delay: Duration,
    pub longest_delay: Duration,
}

impl Impairment {
    /// Relays every datagram as it comes.
    pub const NONE: Self = Self {
        loss: 0,
        duplication: 0,
        delay: 0,
        shortest_delay: Duration::ZERO,
        longest_delay: Duration::ZERO,
    };
}

/// One datagram the proxy holds back until the datagram after it has passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// The binary tests use none.
#[allow(dead_code)]
pub enum Reorder {
    /// The first copy of DATA `block`, until DATA `block + 1` reaches the
    /// client.
    Data(u16),
    /// The client's first ACK for `block`, until its ACK for `block + 1`
    /// reaches the updater.
    Ack(u16),
}

/// What the proxy did.
#[derive(Clone, Copy, Debug, Default)]
pub struct Tally {
    pub lost: usize,
    pub duplicated: usize,
    pub delayed: usize,
    /// Datagrams a [`Reorder`] delivered after the one that followed them.
    pub reordered: usize,
}

impl std::ops::AddAssign for Tally {
    fn add_assign(&mut self, other: Self) {
        self.lost += other.lost;
        self.duplicated += other.duplicated;
        self.delayed += other.delayed;
        self.reordered += other.reordered;
    }
}

/// What crossed the proxy.
#[derive(Debug, Default)]
pub struct Observed {
    pub tally: Tally,
    /// The client's first read request, as sent.
    pub request: Option<Vec<u8>>,
    /// DATA packets the updater sent.
    pub data: usize,
    /// The client acknowledged the first DATA shorter than 512 bytes.
    pub final_acknowledged: bool,
    /// Datagrams from the updater whose source was not that of its first
    /// DATA: a change of transfer ID.
    pub transfer_id_changes: usize,
    /// The ERROR that [`Proxy::start_losing_end`] lost, as the updater sent it.
    pub lost_error: Option<Vec<u8>>,
}

enum Shutdown {
    Finish(Instant),
    Cancel,
}

// On macOS a successful loopback send can precede delivery to the receiving
// socket. Allow a pending final ACK a bounded interval to reach the relay.
const ACK_DRAIN: Duration = Duration::from_millis(50);
// A busy socket must not keep finish() waiting forever for an idle pass.
const DRAIN_LIMIT: Duration = Duration::from_secs(1);

pub struct Proxy {
    /// Where the client sends its read request.
    pub request: SocketAddr,
    /// The requester the updater sees.
    pub upstream: SocketAddr,
    stop: mpsc::Sender<Shutdown>,
    relay: Option<JoinHandle<io::Result<Observed>>>,
}

impl Proxy {
    /// Relays between a client and the updater listening at `server`, with
    /// every socket on `address`.
    // The unit tests start every proxy with start_reordering.
    #[allow(dead_code)]
    pub fn start(
        address: Ipv4Addr,
        server: SocketAddr,
        impairment: Impairment,
        seed: u64,
    ) -> io::Result<Self> {
        Self::start_reordering(address, server, impairment, seed, None)
    }

    /// [`Proxy::start`], also holding back one datagram as `reorder` says.
    pub fn start_reordering(
        address: Ipv4Addr,
        server: SocketAddr,
        impairment: Impairment,
        seed: u64,
        reorder: Option<Reorder>,
    ) -> io::Result<Self> {
        Self::spawn(address, server, impairment, seed, reorder, false)
    }

    /// [`Proxy::start`], also losing every ACK of the last block and the
    /// updater's first ERROR.
    // The in-process tests use none.
    #[allow(dead_code)]
    pub fn start_losing_end(
        address: Ipv4Addr,
        server: SocketAddr,
        impairment: Impairment,
        seed: u64,
    ) -> io::Result<Self> {
        Self::spawn(address, server, impairment, seed, None, true)
    }

    fn spawn(
        address: Ipv4Addr,
        server: SocketAddr,
        impairment: Impairment,
        seed: u64,
        reorder: Option<Reorder>,
        lose_end: bool,
    ) -> io::Result<Self> {
        let bind = || {
            let socket = UdpSocket::bind((address, 0))?;
            socket.set_nonblocking(true)?;
            Ok::<_, io::Error>(socket)
        };
        let sockets = [bind()?, bind()?, bind()?];
        let request = sockets[REQUEST].local_addr()?;
        let upstream = sockets[UPSTREAM].local_addr()?;
        let (stop, shutdown) = mpsc::channel();
        let relay = Relay::new(sockets, server, impairment, seed, reorder, lose_end);
        Ok(Self {
            request,
            upstream,
            stop,
            relay: Some(thread::spawn(move || relay.run(shutdown))),
        })
    }

    /// Drains queued traffic and allows an in-flight final ACK up to
    /// [`ACK_DRAIN`] to arrive, then stops, discards
    /// the datagrams it still holds back, and returns what it saw and did.
    /// Returns [`io::ErrorKind::TimedOut`] if traffic keeps the relay busy
    /// for [`DRAIN_LIMIT`], since its observations may then be incomplete.
    pub fn finish(mut self) -> io::Result<Observed> {
        let _ = self.stop.send(Shutdown::Finish(Instant::now()));
        self.relay
            .take()
            .expect("running")
            .join()
            .expect("relay thread")
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.stop.send(Shutdown::Cancel);
        if let Some(relay) = self.relay.take() {
            let _ = relay.join();
        }
    }
}

/// The client sends read requests here.
const REQUEST: usize = 0;
/// The client receives DATA from, and replies to, this socket.
const TRANSFER: usize = 1;
/// The updater sees this socket as the requester.
const UPSTREAM: usize = 2;

/// One copy of a datagram, held until `at`.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct Held {
    at: Instant,
    sequence: u64,
    via: usize,
    to: SocketAddr,
    bytes: Vec<u8>,
}

struct Relay {
    sockets: [UdpSocket; 3],
    server: SocketAddr,
    impairment: Impairment,
    generator: Generator,
    queue: BinaryHeap<Reverse<Held>>,
    sequence: u64,
    reorder: Option<Reorder>,
    /// The datagram a [`Reorder`] holds back: its socket, destination and bytes.
    held_back: Option<(usize, SocketAddr, Vec<u8>)>,
    /// Lose every ACK of the last block and the updater's first ERROR.
    lose_end: bool,
    /// The updater's first ERROR has been lost.
    error_lost: bool,
    /// The updater's transfer ID: the source of its first DATA.
    server_transfer: Option<SocketAddr>,
    /// The block number of the first short DATA.
    final_block: Option<[u8; 2]>,
    observed: Observed,
}

impl Relay {
    fn new(
        sockets: [UdpSocket; 3],
        server: SocketAddr,
        impairment: Impairment,
        seed: u64,
        reorder: Option<Reorder>,
        lose_end: bool,
    ) -> Self {
        Self {
            sockets,
            server,
            impairment,
            generator: Generator(seed),
            queue: BinaryHeap::new(),
            sequence: 0,
            reorder,
            held_back: None,
            lose_end,
            error_lost: false,
            server_transfer: None,
            final_block: None,
            observed: Observed::default(),
        }
    }

    fn run(mut self, stop: mpsc::Receiver<Shutdown>) -> io::Result<Observed> {
        let mut finishing = None;
        let mut client = None;
        let mut server_transfer = None;
        let mut buffer = [0; 1500];
        loop {
            // Read before the sockets, so that a pass after the stop that
            // finds them all empty has relayed everything sent before it.
            if finishing.is_none() {
                match stop.try_recv() {
                    Ok(Shutdown::Finish(start)) => finishing = Some(start),
                    Ok(Shutdown::Cancel) | Err(mpsc::TryRecvError::Disconnected) => {
                        return Ok(self.observed);
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                }
            }
            let mut idle = true;
            for socket in [REQUEST, TRANSFER, UPSTREAM] {
                let (len, from) = match self.sockets[socket].recv_from(&mut buffer) {
                    Ok(received) => received,
                    Err(error) if quiet(&error) => continue,
                    Err(error) => return Err(error),
                };
                idle = false;
                let bytes = buffer[..len].to_vec();
                match socket {
                    REQUEST => {
                        client = Some(from);
                        if self.observed.request.is_none() && bytes.starts_with(&[0, 1]) {
                            self.observed.request = Some(bytes.clone());
                        }
                        self.hold(UPSTREAM, self.server, bytes);
                    }
                    TRANSFER => {
                        client = Some(from);
                        if let ([0, 4, high, low, ..], Some(last)) = (&bytes[..], self.final_block)
                            && [*high, *low] == last
                        {
                            self.observed.final_acknowledged = true;
                            if self.lose_end {
                                self.observed.tally.lost += 1;
                                continue;
                            }
                        }
                        if let Some(to) = server_transfer {
                            self.hold(UPSTREAM, to, bytes);
                        }
                    }
                    _ => {
                        server_transfer = Some(from);
                        self.note_from_server(from, &bytes);
                        if self.lose_end && !self.error_lost && bytes.starts_with(&[0, 5]) {
                            self.error_lost = true;
                            self.observed.tally.lost += 1;
                            self.observed.lost_error = Some(bytes);
                            continue;
                        }
                        if let Some(to) = client {
                            self.hold(TRANSFER, to, bytes);
                        }
                    }
                }
            }
            let now = Instant::now();
            while self
                .queue
                .peek()
                .is_some_and(|Reverse(held)| held.at <= now)
            {
                let Reverse(held) = self.queue.pop().expect("peeked");
                self.send(held.via, held.to, &held.bytes);
            }
            if let Some(start) = finishing {
                let elapsed = start.elapsed();
                let pending_ack = self.final_block.is_some() && !self.observed.final_acknowledged;
                if idle && (!pending_ack || elapsed >= ACK_DRAIN) {
                    return Ok(self.observed);
                }
                if elapsed >= DRAIN_LIMIT {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "relay still busy at shutdown, observations incomplete",
                    ));
                }
            }
            if idle {
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// Notes the transfer ID and the last block from a datagram the updater sent.
    fn note_from_server(&mut self, from: SocketAddr, bytes: &[u8]) {
        if let Some(id) = self.server_transfer {
            if id != from {
                self.observed.transfer_id_changes += 1;
            }
        } else if bytes.starts_with(&[0, 3]) {
            self.server_transfer = Some(from);
        }
        if let [0, 3, high, low, payload @ ..] = bytes {
            self.observed.data += 1;
            if payload.len() < 512 && self.final_block.is_none() {
                self.final_block = Some([*high, *low]);
            }
        }
    }

    /// Sends a datagram, unless a [`Reorder`] holds it back, and after the
    /// datagram that follows a held one, sends the held one too.
    fn send(&mut self, via: usize, to: SocketAddr, bytes: &[u8]) {
        let block = match bytes {
            [0, opcode @ (3 | 4), high, low, ..] => {
                Some((*opcode, u16::from_be_bytes([*high, *low])))
            }
            _ => None,
        };
        let (opcode, held) = match self.reorder {
            Some(Reorder::Data(held)) => (3, held),
            Some(Reorder::Ack(held)) => (4, held),
            None => (0, 0),
        };
        if block == Some((opcode, held)) {
            // The first copy only: the resends that follow pass.
            self.reorder = None;
            self.held_back = Some((via, to, bytes.to_vec()));
            return;
        }
        // A lost send is one more impairment, not a failure of the proxy.
        let _ = self.sockets[via].send_to(bytes, to);
        if let Some((held_opcode, held_block)) =
            self.held_back
                .as_ref()
                .and_then(|(_, _, held)| match held[..] {
                    [0, opcode, high, low, ..] => Some((opcode, u16::from_be_bytes([high, low]))),
                    _ => None,
                })
            && block == Some((held_opcode, held_block.wrapping_add(1)))
        {
            let (via, to, held) = self.held_back.take().expect("held");
            let _ = self.sockets[via].send_to(&held, to);
            self.observed.tally.reordered += 1;
        }
    }

    fn hold(&mut self, via: usize, to: SocketAddr, bytes: Vec<u8>) {
        let impairment = self.impairment;
        if self.generator.chance(impairment.loss) {
            self.observed.tally.lost += 1;
            return;
        }
        let copies = if self.generator.chance(impairment.duplication) {
            self.observed.tally.duplicated += 1;
            2
        } else {
            1
        };
        for _ in 0..copies {
            let delay = if self.generator.chance(impairment.delay) {
                self.observed.tally.delayed += 1;
                self.generator
                    .between(impairment.shortest_delay, impairment.longest_delay)
            } else {
                Duration::ZERO
            };
            self.sequence += 1;
            self.queue.push(Reverse(Held {
                at: Instant::now() + delay,
                sequence: self.sequence,
                via,
                to,
                bytes: bytes.clone(),
            }));
        }
    }
}

fn quiet(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
    )
}

/// SplitMix64.
struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn chance(&mut self, per_thousand: u32) -> bool {
        self.next() % 1000 < u64::from(per_thousand)
    }

    fn between(&mut self, shortest: Duration, longest: Duration) -> Duration {
        let span = u64::try_from((longest - shortest).as_micros()).unwrap_or(u64::MAX);
        shortest + Duration::from_micros(self.next() % (span + 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn socket() -> UdpSocket {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
    }

    fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut buffer = [0; 1500];
        let (len, from) = socket.recv_from(&mut buffer).unwrap();
        (buffer[..len].to_vec(), from)
    }

    #[test]
    fn a_busy_pass_at_the_drain_limit_reports_incomplete_observations() {
        let sockets = [socket(), socket(), socket()];
        let server = socket();
        // Queue one datagram before the pass. A quiet pass would hide the
        // bug, and a live flood would depend on the scheduler.
        server
            .send_to(b"busy", sockets[REQUEST].local_addr().unwrap())
            .unwrap();
        sockets[REQUEST].peek_from(&mut [0; 4]).unwrap();
        for socket in &sockets {
            socket.set_nonblocking(true).unwrap();
        }
        let relay = Relay::new(
            sockets,
            server.local_addr().unwrap(),
            Impairment::NONE,
            0,
            None,
            false,
        );
        let (stop, shutdown) = mpsc::channel();
        stop.send(Shutdown::Finish(Instant::now() - DRAIN_LIMIT))
            .unwrap();
        assert_eq!(
            relay.run(shutdown).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    /// A client that sends its last ACK and exits at once: finishing the
    /// proxy right after the send still delivers the ACK, on every run.
    #[test]
    fn finishing_relays_an_ack_sent_just_before() {
        for _ in 0..20 {
            let (listener, transfer, client) = (socket(), socket(), socket());
            let proxy = Proxy::start(
                Ipv4Addr::LOCALHOST,
                listener.local_addr().unwrap(),
                Impairment::NONE,
                0,
            )
            .unwrap();
            client.send_to(b"\0\x01f\0octet\0", proxy.request).unwrap();
            let (_, requester) = receive(&listener);
            transfer.send_to(b"\0\x03\0\x01last", requester).unwrap();
            let (data, relay) = receive(&client);
            assert_eq!(data, b"\0\x03\0\x01last");
            client.send_to(b"\0\x04\0\x01", relay).unwrap();
            let observed = proxy.finish().unwrap();
            assert!(observed.final_acknowledged);
            assert_eq!(receive(&transfer), (b"\0\x04\0\x01".to_vec(), requester));
        }
    }

    #[test]
    fn finishing_without_a_final_ack_keeps_the_negative_observation() {
        let (listener, transfer, client) = (socket(), socket(), socket());
        let proxy = Proxy::start(
            Ipv4Addr::LOCALHOST,
            listener.local_addr().unwrap(),
            Impairment::NONE,
            0,
        )
        .unwrap();
        client.send_to(b"\0\x01f\0octet\0", proxy.request).unwrap();
        let (_, requester) = receive(&listener);
        transfer.send_to(b"\0\x03\0\x01last", requester).unwrap();
        let _ = receive(&client);
        let start = Instant::now();
        let observed = proxy.finish().unwrap();
        assert!(!observed.final_acknowledged);
        assert!(start.elapsed() >= ACK_DRAIN);
    }

    /// The last block's ACKs and the first ERROR are lost; a later ERROR
    /// passes.
    #[test]
    fn losing_the_end_loses_the_last_acks_and_the_first_error() {
        let (listener, transfer, client) = (socket(), socket(), socket());
        let proxy = Proxy::start_losing_end(
            Ipv4Addr::LOCALHOST,
            listener.local_addr().unwrap(),
            Impairment::NONE,
            0,
        )
        .unwrap();
        client.send_to(b"\0\x01f\0octet\0", proxy.request).unwrap();
        let (_, requester) = receive(&listener);
        transfer.send_to(b"\0\x03\0\x01last", requester).unwrap();
        let (_, relay) = receive(&client);
        for _ in 0..2 {
            client.send_to(b"\0\x04\0\x01", relay).unwrap();
        }
        transfer.send_to(b"\0\x05\0\0first", requester).unwrap();
        transfer.send_to(b"\0\x05\0\0second", requester).unwrap();
        assert_eq!(receive(&client).0, b"\0\x05\0\0second");
        let observed = proxy.finish().unwrap();
        assert!(observed.final_acknowledged);
        assert_eq!(observed.tally.lost, 3);
        assert_eq!(
            observed.lost_error.as_deref(),
            Some(&b"\0\x05\0\0first"[..])
        );
        transfer
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buffer = [0; 16];
        assert!(transfer.recv_from(&mut buffer).is_err(), "an ACK passed");
    }
}
