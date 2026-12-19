use std::cmp::Ordering;
use std::fmt;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{self, AtomicBool};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use crate::firmware::FirmwareImage;

pub(crate) const LISTEN_PORT: u16 = 69;
const BLOCK_SIZE: usize = 512;
const HEADER_LEN: usize = 4;
/// Both vendor apps use 1500 bytes for the initial request. The Mac uses 516 in transfer.
const PACKET_BUFFER_LEN: usize = 1500;
/// Datagrams received but not yet handled. This bounds memory only: a full inbox makes a
/// reader wait while the kernel keeps queuing, and nothing is discarded.
const INBOX_CAPACITY: usize = 64;
/// How often a reader waiting for a datagram checks whether serving has ended.
const READER_WAKE_INTERVAL: Duration = Duration::from_millis(50);

const RRQ: [u8; 2] = [0, 1];
const DATA: [u8; 2] = [0, 3];

/// The 16 bytes IP Tools.exe sends when it abandons a **Read session** (`0x140007940`):
/// ERROR code 0 and `Drop session`, without a trailing NUL.
const DROP_SESSION: &[u8] = b"\0\x05\0\0Drop session";

// Reserve a block number for a short terminal packet, including a zero-length one.
pub(crate) const MAX_IMAGE_LEN: usize = u16::MAX as usize * BLOCK_SIZE - 1;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Timing {
    /// Bound on each wait for a read request. `None` waits until the user stops the CLI.
    pub(crate) request_timeout: Option<Duration>,
    /// Wait for an ACK before resending the current block.
    pub(crate) retransmit_interval: Duration,
    /// Unacknowledged intervals one **Read session** may accumulate before it is dropped.
    pub(crate) timeouts_per_session: u32,
}

impl Timing {
    /// IP Tools.exe timing. Neither vendor app stops waiting for a read request. Windows
    /// arms a 2 s timer for each DATA packet (`0x140007619`), resends on expiry, and drops
    /// the session on the fifth (`0x140009f20`). Its counter resets only when a read
    /// request starts a session (`0x140007498`).
    pub(crate) const STANDARD: Self = Self {
        request_timeout: None,
        retransmit_interval: Duration::from_secs(2),
        timeouts_per_session: 5,
    };
}

/// A milestone worth reporting while the image is served.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Event {
    /// A read request started a **Read session**.
    ReadRequest { from: SocketAddr, filename: String },
    /// The session was dropped while `block` was unacknowledged. Serving continues.
    SessionDropped {
        peer: SocketAddr,
        block: u16,
        send_error: Option<String>,
    },
}

/// The endpoints observed when the final DATA block was acknowledged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TransferCompletion {
    pub(crate) requester: SocketAddr,
    pub(crate) acknowledged_by: SocketAddr,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum SessionEnd {
    Completed {
        acknowledged_by: SocketAddr,
    },
    Dropped {
        block: u16,
        send_error: Option<String>,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Reply {
    Acknowledged,
    LaterBlock,
    PeerError { code: u16, message: String },
}

/// The socket a datagram arrived on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Port {
    /// UDP port 69, where read requests arrive.
    Listener,
    /// The OS-assigned port that sends DATA.
    Transfer,
}

impl fmt::Display for Port {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Listener => "TFTP listener",
            Self::Transfer => "TFTP transfer socket",
        })
    }
}

#[derive(Debug)]
pub(crate) struct Datagram {
    pub(crate) port: Port,
    pub(crate) bytes: Vec<u8>,
    pub(crate) from: SocketAddr,
}

/// Datagrams from both sockets, in the order the readers added them. Within one socket that
/// is the order of receipt. Across the two it is approximate: a reader can receive a datagram
/// before the other reader does and still add it after.
struct Inbox(Receiver<io::Result<Datagram>>);

impl Inbox {
    /// Wait for the next datagram until `deadline`, or without limit when it is `None`.
    ///
    /// At or after the deadline this still returns datagrams already in the inbox, and
    /// returns `None` once it finds the inbox empty. A datagram still in a socket's receive
    /// queue, or received but not yet added by its reader, can reach the inbox just after.
    /// IP Tools.exe handles pending socket notifications before its timer message runs.
    fn next(&self, deadline: Option<Instant>) -> io::Result<Option<Datagram>> {
        let received = match deadline {
            None => self.0.recv().map_err(|_| TryRecvError::Disconnected),
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match self.0.recv_timeout(remaining) {
                    Ok(datagram) => Ok(datagram),
                    Err(RecvTimeoutError::Timeout) => self.0.try_recv(),
                    Err(RecvTimeoutError::Disconnected) => Err(TryRecvError::Disconnected),
                }
            }
        };
        match received {
            Ok(datagram) => datagram.map(Some),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => {
                Err(io::Error::other("the TFTP socket readers stopped"))
            }
        }
    }
}

/// Tell the readers to stop when serving ends, including when it ends with an error.
struct StopReaders<'a>(&'a AtomicBool);

impl Drop for StopReaders<'_> {
    fn drop(&mut self) {
        self.0.store(true, atomic::Ordering::Relaxed);
    }
}

/// Serve `firmware` until one **Read session** reaches **Transfer completion**.
///
/// Like both vendor apps, this accepts a read request from any address and serves the
/// loaded image whatever filename, mode, and options it names. Like IP Tools.exe, it
/// ignores read requests during a session, drops a session that stalls, and then waits
/// for a new read request. A **Peer abort** ends serving with an error.
///
/// Both sockets are read the whole time. As in the Mac app, each socket has its own reader
/// thread (`0x100003d0b`, `0x1000040af`). As in IP Tools.exe, which receives one datagram per
/// socket notification (`0x1400095b0`, `0x140008320`), datagrams are handled one at a time in
/// the order the readers add them to the inbox, which is only approximate across the two
/// sockets. Neither app drains, caps, or times its receive queues, so this does not either.
/// Both sockets are left blocking, with a short read timeout.
pub(crate) fn serve(
    listener: &UdpSocket,
    transfer: &UdpSocket,
    firmware: &FirmwareImage,
    timing: Timing,
    on_event: &mut impl FnMut(Event),
) -> io::Result<TransferCompletion> {
    let sockets = [(listener, Port::Listener), (transfer, Port::Transfer)];
    for (socket, port) in sockets {
        socket
            .set_nonblocking(false)
            .and_then(|()| socket.set_read_timeout(Some(READER_WAKE_INTERVAL)))
            .map_err(|error| {
                io::Error::new(error.kind(), format!("configuring the {port} ({error})"))
            })?;
    }
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        let (sender, receiver) = mpsc::sync_channel(INBOX_CAPACITY);
        let inbox = Inbox(receiver);
        // Dropped before `inbox`: readers are told to stop, then a reader waiting to send is
        // released when the inbox closes.
        let _stop_readers = StopReaders(&stop);
        for (socket, port) in sockets {
            let (sender, stop) = (sender.clone(), &stop);
            scope.spawn(move || read_into(|buffer| socket.recv_from(buffer), port, &sender, stop));
        }
        drop(sender);
        serve_inbox(&inbox, transfer, firmware, timing, on_event)
    })
}

/// Forward every datagram `receive` returns from the `port` socket until `stop` is set or the
/// inbox is gone.
///
/// The reader retries after a timeout, interruption, reset, or refusal. Any other receive
/// error is forwarded, naming the socket, and ends this reader.
fn read_into(
    mut receive: impl FnMut(&mut [u8]) -> io::Result<(usize, SocketAddr)>,
    port: Port,
    inbox: &SyncSender<io::Result<Datagram>>,
    stop: &AtomicBool,
) {
    let mut buffer = [0; PACKET_BUFFER_LEN];
    while !stop.load(atomic::Ordering::Relaxed) {
        match receive(&mut buffer) {
            Ok((size, from)) => {
                let datagram = Datagram {
                    port,
                    bytes: buffer[..size].to_vec(),
                    from,
                };
                if inbox.send(Ok(datagram)).is_err() {
                    break;
                }
            }
            // A timeout only wakes the reader to check `stop`. A reset or refusal left by an
            // earlier send does not stop serving either. Both vendor apps keep reading after
            // a failed receive (Mac `0x100003e66`, `0x10000418c`; Windows transfer socket
            // `0x1400083a7`).
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionRefused
                ) => {}
            Err(error) => {
                let _ = inbox.send(Err(receive_error(port, error)));
                break;
            }
        }
    }
}

fn receive_error(port: Port, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("receiving on the {port} ({error})"))
}

fn serve_inbox(
    inbox: &Inbox,
    transfer: &UdpSocket,
    firmware: &FirmwareImage,
    timing: Timing,
    on_event: &mut impl FnMut(Event),
) -> io::Result<TransferCompletion> {
    run_service(
        &mut UdpSession { inbox, transfer },
        firmware,
        timing,
        on_event,
    )
}

/// Listen and serve successive read sessions on one clock and transfer port.
pub(crate) fn run_service(
    session: &mut impl SessionIo,
    firmware: &FirmwareImage,
    timing: Timing,
    on_event: &mut impl FnMut(Event),
) -> io::Result<TransferCompletion> {
    loop {
        let (peer, filename) = wait_for_read_request(session, timing.request_timeout)?;
        on_event(Event::ReadRequest {
            from: peer,
            filename,
        });
        match run_session(session, peer, firmware, timing)? {
            SessionEnd::Completed { acknowledged_by } => {
                return Ok(TransferCompletion {
                    requester: peer,
                    acknowledged_by,
                });
            }
            SessionEnd::Dropped { block, send_error } => {
                on_event(Event::SessionDropped {
                    peer,
                    block,
                    send_error,
                });
            }
        }
    }
}

/// Wait for a read request on port 69 and discard every other datagram.
///
/// IP Tools.exe reads its transfer socket while idle and ignores replies there, but a read
/// request there starts a session (`0x140008320`). This follows the Mac instead, which acts
/// only on ACKs at its transfer port (`0x1000040af`), and ignores that read request.
fn wait_for_read_request(
    session: &mut impl SessionIo,
    request_timeout: Option<Duration>,
) -> io::Result<(SocketAddr, String)> {
    let deadline = request_timeout.map(|timeout| session.now() + timeout);
    loop {
        let datagram = session.receive_until(deadline)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for a TFTP read request",
            )
        })?;
        if datagram.port == Port::Listener
            && let Some(filename) = read_request_filename(&datagram.bytes)
        {
            return Ok((datagram.from, filename));
        }
    }
}

/// Return the requested filename if `packet` is a read request.
///
/// Neither vendor app checks the source address, mode, options, or terminators of a read
/// request (Mac `0x100003d0b`, Windows `0x140007280`). The filename is for diagnostics:
/// the Mac serves the selected image whatever name the request gives.
pub(crate) fn read_request_filename(packet: &[u8]) -> Option<String> {
    let request = packet.strip_prefix(&RRQ)?;
    let name = request.split(|&byte| byte == 0).next().unwrap_or_default();
    Some(String::from_utf8_lossy(name).into_owned())
}

/// Listening and active transfers share a clock and an ordered input stream.
/// An unlimited wait has no deadline. Only a timeout returns an empty result.
/// A receive failure is always an error.
pub(crate) trait SessionIo {
    fn now(&self) -> Instant;
    fn send_to(&mut self, packet: &[u8], peer: SocketAddr) -> io::Result<()>;
    fn receive_until(&mut self, deadline: Option<Instant>) -> io::Result<Option<Datagram>>;
}

struct UdpSession<'a> {
    inbox: &'a Inbox,
    transfer: &'a UdpSocket,
}

impl SessionIo for UdpSession<'_> {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn send_to(&mut self, packet: &[u8], peer: SocketAddr) -> io::Result<()> {
        self.transfer.send_to(packet, peer).map(|_| ())
    }

    fn receive_until(&mut self, deadline: Option<Instant>) -> io::Result<Option<Datagram>> {
        self.inbox.next(deadline)
    }
}

/// Send `firmware` to `peer` until its final block is acknowledged or the session drops.
///
/// Replies count from either socket: IP Tools.exe handles an ACK or ERROR on port 69 like
/// one on its transfer socket (`0x140007280`). Read requests from either socket are ignored.
pub(crate) fn run_session(
    session: &mut impl SessionIo,
    peer: SocketAddr,
    firmware: &FirmwareImage,
    timing: Timing,
) -> io::Result<SessionEnd> {
    let mut data = [0; HEADER_LEN + BLOCK_SIZE];
    data[..2].copy_from_slice(&DATA);
    let mut timeouts = 0;
    let payloads = firmware.bytes().chunks(BLOCK_SIZE).chain([&[][..]]);
    for (block, payload) in (1..=u16::MAX).zip(payloads) {
        data[2..HEADER_LEN].copy_from_slice(&block.to_be_bytes());
        data[HEADER_LEN..HEADER_LEN + payload.len()].copy_from_slice(payload);
        let packet = &data[..HEADER_LEN + payload.len()];
        let mut send_error = None;
        let acknowledged_by = 'await_ack: loop {
            send_data(session, peer, packet, &mut send_error);
            let deadline = session.now() + timing.retransmit_interval;
            let mut resent_early = false;
            // At the deadline, datagrams already in the inbox are handled before a timeout counts.
            // As with Windows timer messages, a steady stream of them can delay the timeout.
            while let Some(Datagram { bytes, from, .. }) = session.receive_until(Some(deadline))? {
                match read_reply(&bytes, from, peer, block) {
                    Some(Reply::Acknowledged) => break 'await_ack from,
                    Some(Reply::LaterBlock) if !resent_early && session.now() < deadline => {
                        // A later ACK can prompt a resend without extending the deadline.
                        send_data(session, peer, packet, &mut send_error);
                        resent_early = true;
                    }
                    Some(Reply::PeerError { code, message }) => {
                        return Err(peer_abort(from, code, &message));
                    }
                    _ => {}
                }
            }
            timeouts += 1;
            if timeouts >= timing.timeouts_per_session {
                // Both vendor apps ignore send failures.
                let _ = session.send_to(DROP_SESSION, peer);
                return Ok(SessionEnd::Dropped { block, send_error });
            }
        };
        if payload.len() < BLOCK_SIZE {
            return Ok(SessionEnd::Completed { acknowledged_by });
        }
    }
    Err(io::Error::other("firmware exceeds the TFTP block count"))
}

fn send_data(
    session: &mut impl SessionIo,
    peer: SocketAddr,
    packet: &[u8],
    send_error: &mut Option<String>,
) {
    if let Err(error) = session.send_to(packet, peer) {
        *send_error = Some(error.to_string());
    }
}

/// Classify a reply to DATA `block`.
///
/// Accept replies from the requester IP, including when the reply port changes.
/// DATA still goes to the original requester endpoint, as in IP Tools.exe.
pub(crate) fn read_reply(
    packet: &[u8],
    from: SocketAddr,
    requester: SocketAddr,
    block: u16,
) -> Option<Reply> {
    if from.ip() != requester.ip() {
        return None;
    }
    match packet {
        [0, 4, high, low, ..] => {
            let acknowledged = u16::from_be_bytes([*high, *low]);
            match acknowledged.cmp(&block) {
                Ordering::Equal => Some(Reply::Acknowledged),
                Ordering::Greater => Some(Reply::LaterBlock),
                Ordering::Less => None,
            }
        }
        [0, 5, code_high, code_low, message @ ..] => {
            let message = message.split(|&byte| byte == 0).next().unwrap_or_default();
            Some(Reply::PeerError {
                code: u16::from_be_bytes([*code_high, *code_low]),
                message: String::from_utf8_lossy(message).into_owned(),
            })
        }
        _ => None,
    }
}

/// Describe a **Peer abort**. After a peer ERROR, IP Tools.exe stops its timer and closes
/// the image but leaves the session active, so it serves no further request (`0x1400073a9`,
/// `0x140008452`). The CLI stops instead of waiting for requests it would never serve.
fn peer_abort(from: SocketAddr, code: u16, message: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        format!(
            "Received TFTP error {code} from {from} ({}). The transfer stopped. Keep the module powered and run the update again.",
            message.escape_debug()
        ),
    )
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn loopback_socket() -> UdpSocket {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
    }

    fn assert_silent(socket: &UdpSocket) {
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let error = socket
            .recv_from(&mut [0; PACKET_BUFFER_LEN])
            .expect_err("the server must not send another packet");
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{error}"
        );
    }

    fn receive(socket: &UdpSocket) -> Vec<u8> {
        let mut packet = [0; PACKET_BUFFER_LEN];
        let (len, _) = socket.recv_from(&mut packet).unwrap();
        packet[..len].to_vec()
    }

    fn datagram(port: Port, bytes: &[u8], from: SocketAddr) -> Datagram {
        Datagram {
            port,
            bytes: bytes.to_vec(),
            from,
        }
    }

    /// An inbox holding `datagrams`. Keep the sender so an empty inbox waits instead of failing.
    fn scripted_inbox(
        datagrams: impl IntoIterator<Item = Datagram>,
    ) -> (Inbox, mpsc::Sender<io::Result<Datagram>>) {
        let (sender, receiver) = mpsc::channel();
        for datagram in datagrams {
            sender.send(Ok(datagram)).unwrap();
        }
        (Inbox(receiver), sender)
    }

    fn one_block_image() -> FirmwareImage {
        FirmwareImage::new("test.bin".into(), vec![42]).unwrap()
    }

    fn serve_one_block(
        inbox: &Inbox,
        transfer: &UdpSocket,
        peer: SocketAddr,
        timing: Timing,
    ) -> io::Result<SessionEnd> {
        run_session(
            &mut UdpSession { inbox, transfer },
            peer,
            &one_block_image(),
            timing,
        )
    }

    const ONE_BLOCK_DATA: &[u8] = b"\0\x03\0\x01\x2a";
    const READ_REQUEST: &[u8] = b"\0\x01boot.bin\0octet\0";
    const ACK_1: &[u8] = b"\0\x04\0\x01";

    /// Fail a session at its first timeout, after handling what is already queued.
    const FIRST_TIMEOUT_DROPS: Timing = Timing {
        request_timeout: None,
        retransmit_interval: Duration::ZERO,
        timeouts_per_session: 1,
    };

    /// [`FIRST_TIMEOUT_DROPS`], and stop serving once no read request is queued.
    const ONE_PASS: Timing = Timing {
        request_timeout: Some(Duration::ZERO),
        ..FIRST_TIMEOUT_DROPS
    };

    #[test]
    fn accepts_read_requests_regardless_of_filename_mode_or_options() {
        for (packet, filename) in [
            (&b"\0\x01boot.bin\0octet\0"[..], "boot.bin"),
            (b"\0\x01boot.bin\0binary\0", "boot.bin"),
            (b"\0\x01boot.bin\0netascii\0", "boot.bin"),
            (b"\0\x01boot.bin\0OcTeT\0blksize\x001024\0", "boot.bin"),
            (b"\0\x01boot.bin\0octet\0\0\0\0\0", "boot.bin"),
            (b"\0\x01boot.bin", "boot.bin"),
            (b"\0\x01\0octet\0", ""),
            (b"\0\x01", ""),
        ] {
            assert_eq!(
                read_request_filename(packet).as_deref(),
                Some(filename),
                "packet {packet:?}"
            );
        }
    }

    #[test]
    fn ignores_packets_without_the_read_request_opcode() {
        for packet in [
            &b"\0\x02image.bin\0octet\0"[..],
            b"\0\x03\0\x01data",
            b"\0\x04\0\x01",
            b"\0\x05\0\0Drop session",
            b"\x01\x01image.bin\0octet\0",
            b"\0",
            b"",
        ] {
            assert_eq!(read_request_filename(packet), None, "packet {packet:?}");
        }
    }

    #[test]
    fn replies_must_come_from_the_requester_ip() {
        let requester = SocketAddr::from(([192, 0, 2, 20], 3000));
        let other_port = SocketAddr::from(([192, 0, 2, 20], 4000));
        let other_ip = SocketAddr::from(([192, 0, 2, 21], 3000));

        for (packet, reply) in [
            (&b"\0\x04\0\x01"[..], Reply::Acknowledged),
            (&b"\0\x04\0\x02"[..], Reply::LaterBlock),
            (
                &b"\0\x05\0\x02Access violation\0"[..],
                Reply::PeerError {
                    code: 2,
                    message: "Access violation".into(),
                },
            ),
        ] {
            assert_eq!(read_reply(packet, other_ip, requester, 1), None);
            assert_eq!(read_reply(packet, other_port, requester, 1), Some(reply));
        }
    }

    #[test]
    fn waiting_discards_everything_but_a_read_request_on_port_69() {
        let requester = SocketAddr::from(([192, 0, 2, 20], 3000));
        let (inbox, _sender) = scripted_inbox([
            // A stale ACK from a dropped session must not count in the next one.
            datagram(Port::Transfer, b"\0\x04\0\x01", requester),
            datagram(Port::Transfer, DROP_SESSION, requester),
            datagram(
                Port::Transfer,
                b"\0\x01transfer-port.bin\0octet\0",
                requester,
            ),
            datagram(Port::Listener, b"\0\x04\0\x01", requester),
            datagram(Port::Listener, b"\0\x01boot.bin\0octet\0", requester),
        ]);

        let transfer = loopback_socket();
        let mut session = UdpSession {
            inbox: &inbox,
            transfer: &transfer,
        };
        assert_eq!(
            wait_for_read_request(&mut session, Some(Duration::ZERO)).unwrap(),
            (requester, "boot.bin".into())
        );
        assert!(inbox.next(Some(Instant::now())).unwrap().is_none());
        let error = wait_for_read_request(&mut session, Some(Duration::ZERO)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn an_ack_on_port_69_completes_a_block() {
        let (transfer, client) = (loopback_socket(), loopback_socket());
        let peer = client.local_addr().unwrap();
        let (inbox, _sender) = scripted_inbox([
            datagram(Port::Listener, b"\0\x01again.bin\0octet\0", peer),
            datagram(Port::Listener, b"\0\x04\0\x01", peer),
        ]);

        let end = serve_one_block(&inbox, &transfer, peer, Timing::STANDARD).unwrap();
        assert!(
            matches!(end, SessionEnd::Completed { acknowledged_by } if acknowledged_by == peer)
        );
        let mut packet = [0; PACKET_BUFFER_LEN];
        let (len, from) = client.recv_from(&mut packet).unwrap();
        assert_eq!(
            (&packet[..len], from),
            (ONE_BLOCK_DATA, transfer.local_addr().unwrap())
        );
        assert_silent(&client);
    }

    #[test]
    fn replies_from_another_ip_are_ignored_on_both_ports() {
        let (transfer, client) = (loopback_socket(), loopback_socket());
        let peer = client.local_addr().unwrap();
        let other_ip = SocketAddr::from(([192, 0, 2, 21], peer.port()));
        let (inbox, _sender) = scripted_inbox([
            datagram(Port::Listener, b"\0\x04\0\x01", other_ip),
            datagram(Port::Transfer, b"\0\x04\0\x01", other_ip),
            datagram(Port::Listener, b"\0\x05\0\x02gone\0", other_ip),
        ]);

        let end = serve_one_block(&inbox, &transfer, peer, FIRST_TIMEOUT_DROPS).unwrap();
        assert!(matches!(
            end,
            SessionEnd::Dropped {
                block: 1,
                send_error: None
            }
        ));
    }

    #[test]
    fn a_reply_that_arrived_by_the_deadline_counts_before_the_timeout() {
        let (transfer, client) = (loopback_socket(), loopback_socket());
        let peer = client.local_addr().unwrap();
        let (inbox, _sender) = scripted_inbox([datagram(Port::Transfer, b"\0\x04\0\x01", peer)]);

        let end = serve_one_block(&inbox, &transfer, peer, FIRST_TIMEOUT_DROPS).unwrap();
        assert!(matches!(end, SessionEnd::Completed { .. }));
        assert_eq!(receive(&client), ONE_BLOCK_DATA, "DATA 1 is sent once");
        assert_silent(&client);
    }

    #[test]
    fn a_later_ack_at_the_deadline_does_not_resend() {
        let (transfer, client) = (loopback_socket(), loopback_socket());
        let peer = client.local_addr().unwrap();
        let (inbox, _sender) = scripted_inbox([datagram(Port::Transfer, b"\0\x04\0\x02", peer)]);

        let end = serve_one_block(&inbox, &transfer, peer, FIRST_TIMEOUT_DROPS).unwrap();
        assert!(matches!(
            end,
            SessionEnd::Dropped {
                block: 1,
                send_error: None
            }
        ));
        assert_eq!(receive(&client), ONE_BLOCK_DATA);
        assert_eq!(
            receive(&client),
            DROP_SESSION,
            "no resend after the deadline"
        );
        assert_silent(&client);
    }

    #[test]
    fn a_stale_ack_between_sessions_leaves_block_1_unacknowledged() {
        let (transfer, client) = (loopback_socket(), loopback_socket());
        let peer = client.local_addr().unwrap();
        let (inbox, sender) = scripted_inbox([datagram(Port::Listener, READ_REQUEST, peer)]);
        let mut events = Vec::new();

        let error = serve_inbox(
            &inbox,
            &transfer,
            &one_block_image(),
            ONE_PASS,
            &mut |event| {
                if matches!(event, Event::SessionDropped { .. }) && events.len() == 1 {
                    // The dropped session's peer acknowledges late, then asks again.
                    for (port, bytes) in [(Port::Transfer, ACK_1), (Port::Listener, READ_REQUEST)] {
                        sender.send(Ok(datagram(port, bytes, peer))).unwrap();
                    }
                }
                events.push(event);
            },
        )
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let read_request = Event::ReadRequest {
            from: peer,
            filename: "boot.bin".into(),
        };
        let dropped = Event::SessionDropped {
            peer,
            block: 1,
            send_error: None,
        };
        assert_eq!(
            events,
            [read_request.clone(), dropped.clone(), read_request, dropped]
        );
        for expected in [ONE_BLOCK_DATA, DROP_SESSION, ONE_BLOCK_DATA, DROP_SESSION] {
            assert_eq!(receive(&client), expected);
        }
        assert_silent(&client);
    }

    #[test]
    fn a_read_request_during_a_session_does_not_start_one_after_the_drop() {
        let (transfer, client, other) = (loopback_socket(), loopback_socket(), loopback_socket());
        let peer = client.local_addr().unwrap();
        let (inbox, _sender) = scripted_inbox([
            datagram(Port::Listener, READ_REQUEST, peer),
            // Queued before the session drops, so the session reads and ignores it.
            datagram(Port::Listener, READ_REQUEST, other.local_addr().unwrap()),
        ]);
        let mut events = Vec::new();

        let error = serve_inbox(
            &inbox,
            &transfer,
            &one_block_image(),
            ONE_PASS,
            &mut |event| {
                events.push(event);
            },
        )
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            events,
            [
                Event::ReadRequest {
                    from: peer,
                    filename: "boot.bin".into(),
                },
                Event::SessionDropped {
                    peer,
                    block: 1,
                    send_error: None,
                },
            ]
        );
        assert_silent(&other);
    }

    #[test]
    fn many_replies_queued_before_a_read_request_pass_through_the_bounded_inbox() {
        let (transfer, client) = (loopback_socket(), loopback_socket());
        let peer = client.local_addr().unwrap();
        let stale_source = SocketAddr::new(peer.ip(), peer.port().wrapping_add(1));
        let (sender, receiver) = mpsc::sync_channel(INBOX_CAPACITY);
        let timing = Timing {
            request_timeout: Some(Duration::from_secs(3)),
            ..Timing::STANDARD
        };

        let completion = thread::scope(|scope| {
            scope.spawn(move || {
                // More than the 256 queued datagrams that once stopped the update. A full
                // inbox makes this feeder wait, as it would a socket reader.
                let stale = std::iter::repeat_n((Port::Transfer, stale_source), 5 * INBOX_CAPACITY);
                let fresh = [(Port::Listener, peer), (Port::Transfer, peer)];
                for (port, from) in stale.chain(fresh) {
                    let bytes = if port == Port::Listener {
                        READ_REQUEST
                    } else {
                        ACK_1
                    };
                    if sender.send(Ok(datagram(port, bytes, from))).is_err() {
                        return;
                    }
                }
            });
            serve_inbox(
                &Inbox(receiver),
                &transfer,
                &one_block_image(),
                timing,
                &mut |_| {},
            )
            .unwrap()
        });
        assert_eq!(
            completion,
            TransferCompletion {
                requester: peer,
                acknowledged_by: peer,
            }
        );
    }

    #[test]
    fn a_peer_error_on_either_port_stops_serving() {
        for port in [Port::Listener, Port::Transfer] {
            let (transfer, client) = (loopback_socket(), loopback_socket());
            let peer = client.local_addr().unwrap();
            let (inbox, _sender) =
                scripted_inbox([datagram(port, b"\0\x05\0\x02\x1b[2Jgone\0", peer)]);

            let Err(error) = serve_one_block(&inbox, &transfer, peer, Timing::STANDARD) else {
                panic!("a peer error on the {port} must end serving");
            };
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            let message = error.to_string();
            assert!(
                message.contains(&format!("TFTP error 2 from {peer} (\\u{{1b}}[2Jgone)")),
                "{message}"
            );
        }
    }

    #[test]
    fn a_local_send_failure_is_reported_when_the_session_drops() {
        let transfer = loopback_socket();
        // An IPv4 socket cannot send to the IPv6 loopback address.
        let peer: SocketAddr = "[::1]:4000".parse().unwrap();
        let (inbox, _sender) = scripted_inbox([]);
        let end = serve_one_block(&inbox, &transfer, peer, FIRST_TIMEOUT_DROPS).unwrap();
        assert!(matches!(
            end,
            SessionEnd::Dropped { block: 1, send_error: Some(error) } if !error.is_empty()
        ));
    }

    #[test]
    fn a_reader_retries_transient_receive_errors_and_stops_at_any_other() {
        let peer: SocketAddr = (Ipv4Addr::LOCALHOST, 4000).into();
        for (port, name) in [
            (Port::Listener, "TFTP listener"),
            (Port::Transfer, "TFTP transfer socket"),
        ] {
            let mut script = [
                Err(io::ErrorKind::WouldBlock),
                Err(io::ErrorKind::TimedOut),
                Err(io::ErrorKind::Interrupted),
                Err(io::ErrorKind::ConnectionReset),
                Err(io::ErrorKind::ConnectionRefused),
                Ok(ACK_1),
                Err(io::ErrorKind::BrokenPipe),
            ]
            .into_iter();
            // Room for every step, so a wrongly forwarded error fails the test instead of
            // blocking the reader.
            let (sender, receiver) = mpsc::sync_channel(script.len());
            read_into(
                |buffer: &mut [u8]| match script.next() {
                    Some(Ok(bytes)) => {
                        buffer[..bytes.len()].copy_from_slice(bytes);
                        Ok((bytes.len(), peer))
                    }
                    Some(Err(kind)) => Err(io::Error::new(kind, "scripted")),
                    None => panic!("the {name} reader kept receiving after a fatal error"),
                },
                port,
                &sender,
                &AtomicBool::new(false),
            );
            drop(sender);
            assert_eq!(script.len(), 0, "the {name} reader stopped early");

            let inbox = Inbox(receiver);
            let forwarded = inbox.next(None).unwrap().unwrap();
            assert_eq!(forwarded.port, port);
            assert_eq!(forwarded.bytes, ACK_1);
            assert_eq!(forwarded.from, peer);
            let error = inbox.next(None).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(
                error.to_string(),
                format!("receiving on the {name} (scripted)")
            );
            for deadline in [None, Some(Instant::now())] {
                let error = inbox.next(deadline).unwrap_err();
                assert!(error.to_string().contains("readers stopped"), "{error}");
            }
        }
    }
}
