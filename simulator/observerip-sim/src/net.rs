//! The virtual LAN that connects a simulated module to programs on the host.
//!
//! The LAN is a two-port switch. One port is the module's Ethernet MAC. On the
//! other is the virtual router, built from smoltcp, which answers ARP and ping,
//! leases the module an address over DHCP ([`dhcp`]), and relays port forwards:
//! TCP and UDP ports on the host to ports on the module. The router has no
//! uplink: frames for other addresses go nowhere, so the firmware's uploads and
//! DNS lookups never leave the host.

pub mod dhcp;
mod udp;

pub use udp::UdpDestination;

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::io::{self, Read as _, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::ops::RangeInclusive;
use std::time::Duration;

use socket2::SockRef;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration as NetDuration, Instant};
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr};

use crate::board::Board;
use crate::pcap;
use crate::periph::mac::{Delivery, MAX_FRAME, MIN_FRAME};
use dhcp::{DhcpServer, Lease, LeaseChange};
use udp::UdpRelay;

/// The router's hardware address: locally administered, so it cannot clash with
/// a vendor-assigned one.
pub const ROUTER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];

/// The address plan the LAN uses unless told otherwise. The router is the 4.6.2
/// image's default gateway.
pub const DEFAULT_LEASE: Lease = Lease {
    address: Ipv4Addr::new(192, 168, 0, 100),
    subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
    router: Ipv4Addr::new(192, 168, 0, 1),
    seconds: 24 * 60 * 60,
};

/// The bytes each forwarded connection buffers in each direction.
const SOCKET_BUFFER: usize = 16 * 1024;
/// Ports the router connects from, and sends UDP from when a host program's own
/// port is taken.
const LOCAL_PORTS: RangeInclusive<u16> = 49_152..=65_535;
/// Connections each forwarded port accepts per poll, so that a busy listener
/// still leaves the poll time for the connections already open.
const ACCEPT_BUDGET: usize = 8;
/// The router's TCP timeout for a forwarded connection, on the station's
/// clock. smoltcp aborts the connection once the module has sent nothing for
/// this long, counted from the module's last segment or, if later, from when
/// the router started connecting or queued data with none queued before. An
/// idle connection with nothing queued times out too. The count never starts
/// before the router connects, so a connection reset after less than this was
/// not timed out. The router reports that abort with the same [`Event::Reset`]
/// reason as a reset the module sends. Whether the module sent a reset only
/// the wire shows.
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
/// The router's delayed-acknowledgment timer for data the module sends on a
/// forwarded connection, unless [`VirtualLan::set_router_ack_delay`] changes
/// it: smoltcp's own default. In-order data that arrives while nothing is
/// waiting to be acknowledged starts the timer, however much there is, and the
/// router acknowledges when the timer runs out. It acknowledges sooner if it
/// sends data or a window update of its own, if more in-order data arrives
/// while the timer runs and the unacknowledged data then exceeds the module's
/// maximum segment size (from the module's SYN), or if a segment arrives out of
/// order or fills a gap. An acknowledgment covers all the contiguous data the
/// router has by then.
pub const DEFAULT_ROUTER_ACK_DELAY: Duration = Duration::from_millis(10);
/// The longest delayed-acknowledgment timer the router takes, `u32::MAX`
/// milliseconds (about 49.7 days). smoltcp converts the timer to microseconds
/// and adds it to its clock without checking for overflow.
pub const MAX_ROUTER_ACK_DELAY: Duration = Duration::from_millis(u32::MAX as u64);
/// How long a closed router socket may wait to send its reset before the router
/// frees it anyway. smoltcp sends the reset only once it knows the module's
/// hardware address, which it forgets 60 s after the module last sent it a
/// packet. A host that connects while the module is not answering, hung or
/// rebooting, leaves a socket whose reset may never go out. The 4.6.2 image
/// answers ARP in about 2 ms while it runs. After a reboot it doesn't answer
/// until it has its new lease, and by then it has forgotten the connection.
const RESET_GRACE: Duration = Duration::from_secs(1);
/// Seed for the router's TCP initial sequence numbers.
const RANDOM_SEED: u64 = 0x4F42_5345_5256_4552;
/// Frames the wire holds for a station that has paused it. Past this the
/// router's sockets keep what they have to send, so a UDP forward drops
/// datagrams once its router port's queue fills. A frame the router makes in
/// passing, such as an ARP or DHCP reply, is lost instead, as on a congested
/// link.
const WIRE_FRAMES: usize = 64;

/// The side of the LAN where the simulated module is.
pub trait Station {
    /// Removes and returns the frames the station sent since the last call.
    fn take_transmitted_frames(&mut self) -> Vec<Vec<u8>>;
    /// Offers the station a frame.
    fn receive_frame(&mut self, frame: &[u8]) -> Delivery;
}

impl Station for Board {
    fn take_transmitted_frames(&mut self) -> Vec<Vec<u8>> {
        Board::take_transmitted_frames(self)
    }

    fn receive_frame(&mut self, frame: &[u8]) -> Delivery {
        Board::receive_frame(self, frame)
    }
}

/// Something that happened on the LAN worth telling the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The module took the lease.
    Leased {
        /// The module's hardware address.
        client: [u8; 6],
        /// The leased address.
        address: Ipv4Addr,
    },
    /// The module released or declined the lease.
    LeaseEnded {
        /// The module's hardware address.
        client: [u8; 6],
    },
    /// The module's lease ran out without a renewal.
    LeaseExpired {
        /// The module's hardware address.
        client: [u8; 6],
    },
    /// A host program connected to a forwarded port.
    Connected {
        /// The host program's address.
        peer: SocketAddr,
        /// The module port it was forwarded to.
        port: u16,
    },
    /// Both sides finished sending. The router shut down the write half of its
    /// stream to the host, so the host reads EOF, and queued the host's FIN
    /// toward the module. The host's last bytes and FIN may still be queued or
    /// awaiting acknowledgment. A later router timeout can attempt a TCP reset
    /// without another event.
    Closed {
        /// The host program's address.
        peer: SocketAddr,
        /// On the station's clock, from when the router accepted the host's
        /// connection until both sides had finished sending.
        lasted: Duration,
    },
    /// A forwarded connection ended abnormally. The router attempts a TCP
    /// reset on the other connection.
    Reset {
        /// The host program's address.
        peer: SocketAddr,
        /// On the station's clock, from when the router accepted the host's
        /// connection until it ended.
        lasted: Duration,
        /// Which side ended it. A reset from the module and the router's
        /// [`CONNECTION_TIMEOUT`] give the same reason.
        reason: &'static str,
    },
    /// A host program's connection could not be forwarded.
    Refused {
        /// The host program's address.
        peer: SocketAddr,
        /// Why.
        reason: &'static str,
    },
    /// Accepting connections on a forwarded port failed.
    AcceptFailed {
        /// The forwarded host address.
        address: SocketAddr,
        /// The operating system's error.
        error: String,
    },
    /// A host program's datagram went to the module.
    DatagramToModule {
        /// The host program's address.
        peer: SocketAddr,
        /// The module port it went to.
        port: u16,
        /// Payload bytes.
        len: usize,
        /// It went to the limited broadcast address rather than the module's.
        broadcast: bool,
    },
    /// A module datagram to a host program's router port went to the program.
    DatagramToHost {
        /// The module port it came from.
        port: u16,
        /// The host program's address.
        peer: SocketAddr,
        /// Payload bytes.
        len: usize,
        /// The module sent it to a broadcast address, not the router's.
        broadcast: bool,
    },
    /// A host program's datagram could not be forwarded.
    DatagramDropped {
        /// The host program's address.
        peer: SocketAddr,
        /// Why.
        reason: &'static str,
    },
    /// Receiving or sending on a host UDP address failed.
    /// Writing the capture failed, so the LAN stopped capturing.
    CaptureFailed {
        /// The error from writing.
        error: String,
    },
    UdpFailed {
        /// The host address.
        address: SocketAddr,
        /// The operating system's error.
        error: String,
    },
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Leased { client, address } => {
                write!(f, "leased {address} to {}", EthernetAddress(*client))
            }
            Self::LeaseEnded { client } => {
                write!(f, "{} gave up its lease", EthernetAddress(*client))
            }
            Self::LeaseExpired { client } => {
                write!(f, "the lease of {} expired", EthernetAddress(*client))
            }
            Self::Connected { peer, port } => {
                write!(f, "connection from {peer} to module port {port}")
            }
            Self::Closed { peer, lasted } => write!(
                f,
                "connection from {peer} closed after {} ms of simulated time",
                lasted.as_millis()
            ),
            Self::Reset {
                peer,
                lasted,
                reason,
            } => write!(
                f,
                "connection from {peer} reset after {} ms of simulated time: {reason}",
                lasted.as_millis()
            ),
            Self::Refused { peer, reason } => {
                write!(f, "refused connection from {peer}: {reason}")
            }
            Self::AcceptFailed { address, error } => {
                write!(f, "accepting on {address}: {error}")
            }
            Self::DatagramToModule {
                peer,
                port,
                len,
                broadcast,
            } => {
                write!(
                    f,
                    "datagram of {len} bytes from {peer} to module port {port}"
                )?;
                if *broadcast {
                    f.write_str(" as a broadcast")?;
                }
                Ok(())
            }
            Self::DatagramToHost {
                port,
                peer,
                len,
                broadcast,
            } => {
                write!(
                    f,
                    "datagram of {len} bytes from module port {port} to {peer}"
                )?;
                if *broadcast {
                    f.write_str(", which the module broadcast")?;
                }
                Ok(())
            }
            Self::DatagramDropped { peer, reason } => {
                write!(f, "dropped a datagram from {peer}: {reason}")
            }
            Self::UdpFailed { address, error } => write!(f, "UDP on {address}: {error}"),
            Self::CaptureFailed { error } => write!(f, "capturing the wire stopped: {error}"),
        }
    }
}

/// The LAN's wire, as the router's smoltcp device sees it.
#[derive(Debug, Default)]
struct Wire {
    /// Frames from the station, for the router.
    inbound: VecDeque<Vec<u8>>,
    /// Frames for the station.
    outbound: VecDeque<Vec<u8>>,
}

struct RxToken(Vec<u8>);

impl phy::RxToken for RxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct TxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        // Only an answer made while receiving gets here with the wire full.
        if self.0.len() < WIRE_FRAMES {
            self.0.push_back(frame);
        }
        result
    }
}

impl phy::Device for Wire {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _: Instant) -> Option<(RxToken, TxToken<'_>)> {
        let frame = self.inbound.pop_front()?;
        Some((RxToken(frame), TxToken(&mut self.outbound)))
    }

    fn transmit(&mut self, _: Instant) -> Option<TxToken<'_>> {
        (self.outbound.len() < WIRE_FRAMES).then_some(TxToken(&mut self.outbound))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ethernet;
        capabilities.max_transmission_unit = MAX_FRAME;
        capabilities
    }
}

/// A host port forwarded to a module port.
struct Forward {
    listener: TcpListener,
    address: SocketAddr,
    module_port: u16,
}

/// A host program's connection, relayed through a router socket. Each
/// direction closes on its own: a side that finished sending can still receive.
struct Connection {
    peer: SocketAddr,
    /// The host side, until the connection ends.
    stream: Option<TcpStream>,
    /// Make writes return WouldBlock independently of the host's TCP buffers.
    #[cfg(test)]
    block_host_writes: bool,
    socket: SocketHandle,
    /// Bytes from the host that the router socket has not taken yet.
    upstream: Vec<u8>,
    /// Bytes from the module that the host has not taken yet. The relay takes
    /// about [`SOCKET_BUFFER`] bytes and leaves the rest in the router socket,
    /// whose closing window holds the module back. In TIME-WAIT it takes
    /// everything: smoltcp discards a socket's unread bytes when TIME-WAIT ends,
    /// however long the host takes to read. In TIME-WAIT smoltcp takes no more
    /// bytes. Before then, even after the module's FIN, it still takes bytes
    /// inside its window.
    downstream: Vec<u8>,
    /// The host stopped sending.
    host_finished: bool,
    /// The router queued the host's FIN toward the module.
    module_told: bool,
    /// The module stopped sending: its FIN arrived.
    module_finished: bool,
    /// The router shut down the write half of its stream to the host after the
    /// module's FIN.
    host_told: bool,
    /// The module ever accepted the connection.
    established: bool,
    /// When the router opened it, on the station's clock.
    opened: Duration,
    /// When the router first found its socket closed with the host stream let
    /// go, on the station's clock.
    closed_at: Option<Duration>,
}

/// How a relayed connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    /// Both sides finished sending.
    Closed,
    /// The module never accepted it.
    Refused,
    /// One side failed or reset it.
    Reset(&'static str),
}

/// A router acknowledgment delay longer than [`MAX_ROUTER_ACK_DELAY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterAckDelayTooLong(pub Duration);

impl fmt::Display for RouterAckDelayTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a router acknowledgment delay of {:?} is longer than the longest, {} ms",
            self.0,
            MAX_ROUTER_ACK_DELAY.as_millis()
        )
    }
}

impl std::error::Error for RouterAckDelayTooLong {}

/// The virtual LAN: the router, its DHCP server and the forwarded ports.
pub struct VirtualLan {
    dhcp: DhcpServer,
    wire: Wire,
    interface: Interface,
    sockets: SocketSet<'static>,
    forwards: Vec<Forward>,
    connections: Vec<Connection>,
    udp: UdpRelay,
    local_ports: RangeInclusive<u16>,
    next_port: u16,
    events: Vec<Event>,
    /// The station's clock at the last poll.
    now: Duration,
    /// Where every frame on the wire goes, both ways.
    capture: Option<pcap::Writer<Box<dyn Write + Send>>>,
    /// The acknowledgment delay of forwarded connections opened from now on.
    router_ack_delay: Option<Duration>,
}

impl fmt::Debug for VirtualLan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtualLan")
            .field("dhcp", &self.dhcp)
            .field("forwards", &self.forwards.len())
            .field("connections", &self.connections.len())
            .field("udp_forwards", &self.udp.forwards())
            .field("capturing", &self.capture.is_some())
            .field("router_ack_delay", &self.router_ack_delay)
            .finish_non_exhaustive()
    }
}

impl VirtualLan {
    /// A LAN whose router has address `lease.router` and leases `lease`.
    ///
    /// # Panics
    ///
    /// Panics if `lease.subnet_mask` is not a contiguous mask.
    #[must_use]
    pub fn new(lease: Lease) -> Self {
        let mask = u32::from(lease.subnet_mask);
        let prefix = u8::try_from(mask.leading_ones()).expect("at most 32");
        assert_eq!(
            mask.checked_shl(u32::from(prefix)).unwrap_or(0),
            0,
            "{} is not a subnet mask",
            lease.subnet_mask
        );
        let mut wire = Wire::default();
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(ROUTER_MAC)));
        config.random_seed = RANDOM_SEED;
        let mut interface = Interface::new(config, &mut wire, Instant::ZERO);
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::Ipv4(lease.router), prefix))
                .expect("room for one address");
        });
        Self {
            dhcp: DhcpServer::new(lease, ROUTER_MAC),
            wire,
            interface,
            sockets: SocketSet::new(Vec::new()),
            forwards: Vec::new(),
            connections: Vec::new(),
            udp: UdpRelay::new(lease.router),
            local_ports: LOCAL_PORTS,
            next_port: *LOCAL_PORTS.start(),
            events: Vec::new(),
            now: Duration::ZERO,
            capture: None,
            router_ack_delay: Some(DEFAULT_ROUTER_ACK_DELAY),
        }
    }

    /// Sets the router's delayed-acknowledgment timer for data the module sends
    /// on forwarded TCP connections, for connections opened from now on (see
    /// [`DEFAULT_ROUTER_ACK_DELAY`], the default). `None` turns the timer off:
    /// the router then acknowledges in-order data whenever it next handles the
    /// wire, once for all the contiguous data that arrived since it last did. It
    /// still acknowledges an out-of-order or gap-filling segment as it arrives.
    ///
    /// # Errors
    ///
    /// A delay longer than [`MAX_ROUTER_ACK_DELAY`], which leaves the setting
    /// as it was.
    pub fn set_router_ack_delay(
        &mut self,
        delay: Option<Duration>,
    ) -> Result<(), RouterAckDelayTooLong> {
        if let Some(delay) = delay.filter(|&delay| delay > MAX_ROUTER_ACK_DELAY) {
            return Err(RouterAckDelayTooLong(delay));
        }
        self.router_ack_delay = delay;
        Ok(())
    }

    /// Forwards connections that `listener` accepts to `module_port` on the
    /// module's leased address.
    ///
    /// # Errors
    ///
    /// Returns the error from making the listener non-blocking.
    pub fn forward(&mut self, listener: TcpListener, module_port: u16) -> io::Result<()> {
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        self.forwards.push(Forward {
            listener,
            address,
            module_port,
        });
        Ok(())
    }

    /// Relays datagrams that arrive at `socket` to `module_port` on the
    /// virtual LAN, at the module's leased address or as a broadcast. The
    /// module's datagrams back to the sender's router port return to the
    /// sender, from `socket` when they come from `module_port`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] when `socket` is bound to a
    /// wildcard address or `module_port` is 0. Otherwise returns the error from
    /// making the socket non-blocking or, for a broadcast forward, from
    /// allowing broadcasts.
    pub fn forward_udp(
        &mut self,
        socket: UdpSocket,
        module_port: u16,
        destination: UdpDestination,
    ) -> io::Result<()> {
        self.udp.forward(socket, module_port, destination)
    }

    /// Writes every frame on the wire from now on to `out` as a pcap file,
    /// timed by the station's clock: the station's frames as the router takes
    /// them, and the router's as the station takes them. A write that fails
    /// stops the capture with [`Event::CaptureFailed`]. The file header is
    /// flushed before this returns, so a file that cannot take it fails here,
    /// not on the first poll, which a run may never reach. A capture already
    /// running ends first.
    ///
    /// # Errors
    ///
    /// Returns the error from writing or flushing the file header. The LAN
    /// then captures nothing, not even to an earlier capture's file.
    pub fn capture(&mut self, out: Box<dyn Write + Send>) -> io::Result<()> {
        self.capture = None;
        let mut capture = pcap::Writer::new(out)?;
        capture.flush()?;
        self.capture = Some(capture);
        Ok(())
    }

    /// Writes `frame` to the capture, if there is one.
    fn record(&mut self, frame: &[u8]) {
        let Some(capture) = &mut self.capture else {
            return;
        };
        if let Err(error) = capture.write(self.now, frame) {
            self.capture = None;
            self.events.push(Event::CaptureFailed {
                error: error.to_string(),
            });
        }
    }

    /// The address the module holds a lease on, if any.
    #[must_use]
    pub fn leased_address(&self) -> Option<Ipv4Addr> {
        self.dhcp.bound_address()
    }

    /// Removes and returns what happened since the last call.
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// Moves frames between `station` and the router, and bytes between the
    /// router and the host programs, at time `now` on the station's clock.
    pub fn poll(&mut self, now: Duration, station: &mut impl Station) {
        self.now = now;
        let micros = i64::try_from(now.as_micros()).unwrap_or(i64::MAX);
        let timestamp = Instant::from_micros(micros);
        // A lease that ran out by now is free for the requests below.
        let mut changes: Vec<LeaseChange> = self.dhcp.expire(now).into_iter().collect();
        for frame in station.take_transmitted_frames() {
            self.record(&frame);
            let Some(handled) = self.dhcp.handle(&frame, now) else {
                self.wire.inbound.push_back(frame);
                continue;
            };
            if let Some(reply) = handled.reply
                && self.wire.outbound.len() < WIRE_FRAMES
            {
                self.wire.outbound.push_back(reply);
            }
            changes.extend(handled.change);
        }
        self.events
            .extend(changes.into_iter().map(|change| match change {
                LeaseChange::Bound { client, address } => Event::Leased { client, address },
                LeaseChange::Ended { client } => Event::LeaseEnded { client },
                LeaseChange::Expired { client } => Event::LeaseExpired { client },
            }));
        self.accept();
        self.udp.relay_from_host(
            &mut self.sockets,
            self.dhcp.bound_address(),
            now,
            &mut self.events,
        );
        self.relay();
        self.interface
            .poll(timestamp, &mut self.wire, &mut self.sockets);
        // Send what the relay queued and what the router's ingress let in.
        self.relay();
        self.interface
            .poll(timestamp, &mut self.wire, &mut self.sockets);
        self.udp
            .relay_to_host(&mut self.sockets, now, &mut self.events);
        // A queued ARP reply can let a pending reset go out on its final poll.
        self.reap_closed_sockets();
        self.deliver(station);
        // So that a reader sees each poll's frames while the run goes on.
        if let Some(capture) = &mut self.capture
            && let Err(error) = capture.flush()
        {
            self.capture = None;
            self.events.push(Event::CaptureFailed {
                error: error.to_string(),
            });
        }
    }

    /// Offers queued frames to `station` until it pauses the wire.
    fn deliver(&mut self, station: &mut impl Station) {
        while let Some(frame) = self.wire.outbound.front_mut() {
            if frame.len() < MIN_FRAME {
                frame.resize(MIN_FRAME, 0);
            }
            if station.receive_frame(frame) == Delivery::Paused {
                break;
            }
            if let Some(frame) = self.wire.outbound.pop_front() {
                self.record(&frame);
            }
        }
    }

    /// Accepts new host connections on the forwarded ports, up to
    /// [`ACCEPT_BUDGET`] per port.
    fn accept(&mut self) {
        for index in 0..self.forwards.len() {
            for _ in 0..ACCEPT_BUDGET {
                let forward = &self.forwards[index];
                let module_port = forward.module_port;
                match forward.listener.accept() {
                    Ok((stream, peer)) => self.open(stream, peer, module_port),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => {
                        self.events.push(Event::AcceptFailed {
                            address: forward.address,
                            error: error.to_string(),
                        });
                        break;
                    }
                }
            }
        }
    }

    /// Starts relaying a host connection to `module_port`.
    fn open(&mut self, stream: TcpStream, peer: SocketAddr, module_port: u16) {
        let refuse = |reason| Event::Refused { peer, reason };
        let Some(address) = self.dhcp.bound_address() else {
            self.events.push(refuse("the module has no address yet"));
            return;
        };
        if stream.set_nonblocking(true).is_err() {
            self.events
                .push(refuse("the host connection cannot be made non-blocking"));
            return;
        }
        let Some(local_port) = self.local_port() else {
            self.events
                .push(refuse("the router has no free local port"));
            return;
        };
        let _ = stream.set_nodelay(true);
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; SOCKET_BUFFER]),
            tcp::SocketBuffer::new(vec![0; SOCKET_BUFFER]),
        );
        socket.set_timeout(Some(NetDuration::from(CONNECTION_TIMEOUT)));
        socket.set_ack_delay(self.router_ack_delay.map(NetDuration::from));
        let remote = (IpAddress::Ipv4(address), module_port);
        if socket
            .connect(self.interface.context(), remote, local_port)
            .is_err()
        {
            self.events
                .push(refuse("the router cannot open a connection"));
            return;
        }
        let socket = self.sockets.add(socket);
        self.connections.push(Connection {
            peer,
            stream: Some(stream),
            #[cfg(test)]
            block_host_writes: false,
            socket,
            upstream: Vec::new(),
            downstream: Vec::new(),
            host_finished: false,
            module_told: false,
            module_finished: false,
            host_told: false,
            established: false,
            opened: self.now,
            closed_at: None,
        });
        self.events.push(Event::Connected {
            peer,
            port: module_port,
        });
    }

    /// The next local port that no router socket holds, if there is one.
    fn local_port(&mut self) -> Option<u16> {
        let in_use: BTreeSet<u16> = self
            .connections
            .iter()
            .filter_map(|connection| {
                let socket = self.sockets.get::<tcp::Socket>(connection.socket);
                socket.local_endpoint().map(|endpoint| endpoint.port)
            })
            .collect();
        let (first, last) = (*self.local_ports.start(), *self.local_ports.end());
        for _ in self.local_ports.clone() {
            let port = self.next_port.clamp(first, last);
            self.next_port = if port == last { first } else { port + 1 };
            if !in_use.contains(&port) {
                return Some(port);
            }
        }
        None
    }

    /// Moves bytes between each host connection and its router socket and
    /// reports connections that ended.
    fn relay(&mut self) {
        for connection in &mut self.connections {
            let socket = self.sockets.get_mut::<tcp::Socket>(connection.socket);
            if let Some(ending) = connection.relay(socket) {
                let (peer, lasted) = (connection.peer, self.now.saturating_sub(connection.opened));
                self.events.push(match ending {
                    Ending::Closed => Event::Closed { peer, lasted },
                    Ending::Refused => Event::Refused {
                        peer,
                        reason: "the module did not accept the connection",
                    },
                    Ending::Reset(reason) => Event::Reset {
                        peer,
                        lasted,
                        reason,
                    },
                });
            }
        }
    }

    /// Reclaims sockets that smoltcp has finished with, or whose pending TCP
    /// reset still could not go out after [`RESET_GRACE`].
    fn reap_closed_sockets(&mut self) {
        let mut index = 0;
        while index < self.connections.len() {
            let connection = &mut self.connections[index];
            let socket = self.sockets.get::<tcp::Socket>(connection.socket);
            let closed = connection.stream.is_none() && socket.state() == tcp::State::Closed;
            let retired = closed && {
                let closed_at = *connection.closed_at.get_or_insert(self.now);
                socket.remote_endpoint().is_none()
                    || self.now.saturating_sub(closed_at) >= RESET_GRACE
            };
            if retired {
                let connection = self.connections.swap_remove(index);
                self.sockets.remove(connection.socket);
            } else {
                index += 1;
            }
        }
    }
}

impl Connection {
    /// Relays what each side has for the other. Returns how the connection
    /// ended, once, when the host stream is let go.
    fn relay(&mut self, socket: &mut tcp::Socket<'_>) -> Option<Ending> {
        let state = socket.state();
        if state == tcp::State::Established {
            self.established = true;
        }
        if matches!(
            state,
            tcp::State::CloseWait
                | tcp::State::LastAck
                | tcp::State::Closing
                | tcp::State::TimeWait
        ) {
            self.module_finished = true;
        }
        self.stream.as_ref()?;
        if let Err(ending) = self.move_bytes(socket) {
            self.end(socket, ending);
            return Some(ending);
        }
        if socket.state() == tcp::State::Closed && !(self.module_told && self.module_finished) {
            // The module reset the connection, or it timed out: unlike a FIN,
            // this must not look like the end of a close-delimited response.
            let ending = if self.established {
                Ending::Reset("the module reset it or stopped answering")
            } else {
                Ending::Refused
            };
            self.end(socket, ending);
            return Some(ending);
        }
        if self.host_finished && self.module_told && self.host_told {
            self.end(socket, Ending::Closed);
            return Some(Ending::Closed);
        }
        None
    }

    /// Moves bytes both ways and passes each side's FIN on once the bytes before
    /// it have been delivered. Returns an ending if the host stream failed.
    fn move_bytes(&mut self, socket: &mut tcp::Socket<'_>) -> Result<(), Ending> {
        const HOST_FAILED: Ending = Ending::Reset("the host connection failed");
        let stream = self.stream.as_mut().expect("the host stream is open");
        while !self.host_finished && self.upstream.len() < SOCKET_BUFFER {
            let mut chunk = [0; 4096];
            match stream.read(&mut chunk) {
                Ok(0) => self.host_finished = true,
                Ok(read) => self.upstream.extend_from_slice(&chunk[..read]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(HOST_FAILED),
            }
        }
        if !self.upstream.is_empty()
            && socket.can_send()
            && let Ok(sent) = socket.send_slice(&self.upstream)
        {
            self.upstream.drain(..sent);
        }
        // A FIN before the handshake completes would cancel the connection.
        if self.host_finished && self.upstream.is_empty() && !self.module_told && socket.may_send()
        {
            socket.close();
            self.module_told = true;
        }
        // In TIME-WAIT the socket takes no more bytes, so nothing needs holding
        // back, and bytes left in it would not outlast TIME-WAIT.
        let time_wait = socket.state() == tcp::State::TimeWait;
        while socket.can_recv() && (time_wait || self.downstream.len() < SOCKET_BUFFER) {
            let mut chunk = [0; 4096];
            match socket.recv_slice(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(received) => self.downstream.extend_from_slice(&chunk[..received]),
            }
        }
        let mut write_to_host = |bytes: &[u8]| {
            #[cfg(test)]
            if self.block_host_writes {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            stream.write(bytes)
        };
        while !self.downstream.is_empty() {
            match write_to_host(&self.downstream) {
                Ok(0) => break,
                Ok(written) => {
                    self.downstream.drain(..written);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(HOST_FAILED),
            }
        }
        if self.module_finished
            && !self.host_told
            && self.downstream.is_empty()
            && !socket.can_recv()
        {
            // Keep the read half: the host may still be sending.
            stream.shutdown(Shutdown::Write).map_err(|_| HOST_FAILED)?;
            self.host_told = true;
        }
        Ok(())
    }

    /// Lets the host stream go. On an abnormal close, it attempts a TCP reset
    /// on the connection that was still open.
    fn end(&mut self, socket: &mut tcp::Socket<'_>, ending: Ending) {
        let Some(stream) = self.stream.take() else {
            return;
        };
        self.upstream.clear();
        self.downstream.clear();
        if ending == Ending::Closed {
            return;
        }
        // smoltcp can send the reset during interface polling before reclamation.
        socket.abort();
        // Closing with a zero linger time resets the host's connection.
        let _ = SockRef::from(&stream).set_linger(Some(Duration::ZERO));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::socket::{dhcpv4, udp};
    use smoltcp::wire::{
        ArpOperation, ArpPacket, ArpRepr, DhcpMessageType, EthernetFrame, EthernetProtocol,
        EthernetRepr, IpEndpoint, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl,
        TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket,
    };
    use socket2::{Domain, Socket, Type};

    const MODULE_MAC: [u8; 6] = [0; 6];
    const REQUEST: &[u8] = b"GET /livedata.htm HTTP/1.0\r\n\r\n";
    const RESPONSE: &[u8] = b"HTTP/1.0 200 OK\r\n\r\n<title>LiveData</title>";
    const GREETING: &[u8] = b"220 ready\r\n";
    /// The stand-in's UDP ports. It addresses its answers as the 4.6.2 image
    /// does: from [`ANNOUNCE_PORT`] with a broadcast to the sender's port, and
    /// from [`ECHO_PORT`] to the sender. What it sends is its own: it echoes
    /// each datagram, where the image answers with its own replies (an Upgrade
    /// request comes back as type `0x06`). A datagram to [`ECHO_PORT`] that
    /// starts with [`FROM_OTHER`] is answered from its other port instead,
    /// [`OTHER_PORT`] unless the test picks one. No measured exchange with the
    /// image was answered from another port.
    const ANNOUNCE_PORT: u16 = 25_122;
    const ECHO_PORT: u16 = 25_124;
    const OTHER_PORT: u16 = 40_001;
    const FROM_OTHER: &[u8] = b"other";

    /// What the stand-in module's server on port 80 does.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Behavior {
        /// Answers one request with [`RESPONSE`] and closes, as the firmware does.
        Answer,
        /// Sends [`GREETING`] and closes its side as soon as it accepts, then
        /// keeps receiving.
        Greet,
        /// Answers the start of [`RESPONSE`], then resets the connection.
        Reset,
        /// Receives and never answers.
        Silent,
        /// Answers one request with this many bytes of [`bulk_byte`] and closes.
        Bulk(usize),
    }

    /// Byte `index` of a [`Behavior::Bulk`] answer.
    fn bulk_byte(index: usize) -> u8 {
        u8::try_from(index % 251).expect("below 251")
    }

    /// A stand-in module: a smoltcp stack with a DHCP client and a server on
    /// port 80.
    struct Module {
        wire: Wire,
        interface: Interface,
        sockets: SocketSet<'static>,
        dhcp: SocketHandle,
        http: SocketHandle,
        behavior: Behavior,
        /// The server sent what it sends.
        answered: bool,
        /// What the server received.
        received: Vec<u8>,
        /// Bytes of a [`Behavior::Bulk`] answer queued so far.
        sent: usize,
        paused: bool,
        /// Every frame the router delivered.
        heard: Vec<Vec<u8>>,
        /// UDP sockets on [`ANNOUNCE_PORT`], [`ECHO_PORT`] and `other_port`.
        udp: [SocketHandle; 3],
        /// The port it answers [`FROM_OTHER`] datagrams from.
        other_port: u16,
        /// Each datagram the UDP sockets received: the port, the sender and
        /// the bytes.
        datagrams: Vec<(u16, IpEndpoint, Vec<u8>)>,
    }

    impl Module {
        fn new(behavior: Behavior) -> Self {
            Self::with_other_port(behavior, OTHER_PORT)
        }

        /// A stand-in that answers [`FROM_OTHER`] datagrams from `other_port`,
        /// which must not be one of the ports it answers on by itself.
        fn with_other_port(behavior: Behavior, other_port: u16) -> Self {
            assert!(
                ![ANNOUNCE_PORT, ECHO_PORT].contains(&other_port),
                "the stand-in already answers on {other_port}"
            );
            let mut wire = Wire::default();
            let config = Config::new(HardwareAddress::Ethernet(EthernetAddress(MODULE_MAC)));
            let interface = Interface::new(config, &mut wire, Instant::ZERO);
            let mut sockets = SocketSet::new(Vec::new());
            let dhcp = sockets.add(dhcpv4::Socket::new());
            let mut http = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; 4096]),
                tcp::SocketBuffer::new(vec![0; 4096]),
            );
            http.listen(80).expect("listen");
            let http = sockets.add(http);
            let udp = [ANNOUNCE_PORT, ECHO_PORT, other_port].map(|port| {
                let buffer =
                    || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; 4096]);
                let mut socket = udp::Socket::new(buffer(), buffer());
                socket.bind(port).expect("bind");
                sockets.add(socket)
            });
            Self {
                wire,
                interface,
                sockets,
                dhcp,
                http,
                behavior,
                answered: false,
                received: Vec::new(),
                sent: 0,
                paused: false,
                heard: Vec::new(),
                udp,
                other_port,
                datagrams: Vec::new(),
            }
        }

        /// Answers what the UDP sockets received.
        fn answer_datagrams(&mut self) {
            let [announce, echo, other] = self.udp;
            for (handle, port) in [
                (announce, ANNOUNCE_PORT),
                (echo, ECHO_PORT),
                (other, self.other_port),
            ] {
                while let Ok((data, meta)) = self.sockets.get_mut::<udp::Socket>(handle).recv() {
                    let (data, sender) = (data.to_vec(), meta.endpoint);
                    self.datagrams.push((port, sender, data.clone()));
                    let (from, to) = match port {
                        ANNOUNCE_PORT => (
                            announce,
                            IpEndpoint::new(IpAddress::Ipv4(Ipv4Addr::BROADCAST), sender.port),
                        ),
                        ECHO_PORT if data.starts_with(FROM_OTHER) => (other, sender),
                        ECHO_PORT => (echo, sender),
                        _ => continue,
                    };
                    self.sockets
                        .get_mut::<udp::Socket>(from)
                        .send_slice(&data, to)
                        .expect("send");
                }
            }
        }

        fn http_state(&self) -> tcp::State {
            self.sockets.get::<tcp::Socket>(self.http).state()
        }

        fn poll(&mut self, now: Duration) {
            let timestamp = Instant::from_micros(i64::try_from(now.as_micros()).expect("short"));
            self.interface
                .poll(timestamp, &mut self.wire, &mut self.sockets);
            let event = self.sockets.get_mut::<dhcpv4::Socket>(self.dhcp).poll();
            if let Some(dhcpv4::Event::Configured(config)) = event {
                self.interface.update_ip_addrs(|addresses| {
                    addresses.clear();
                    addresses.push(IpCidr::Ipv4(config.address)).expect("room");
                });
            }
            self.answer_datagrams();
            let http = self.sockets.get_mut::<tcp::Socket>(self.http);
            let mut received = Vec::new();
            while http.can_recv() {
                http.recv(|data| {
                    received.extend_from_slice(data);
                    (data.len(), ())
                })
                .expect("recv");
            }
            self.received.extend_from_slice(&received);
            match self.behavior {
                Behavior::Answer if !self.answered && !received.is_empty() => {
                    http.send_slice(RESPONSE).expect("send");
                    http.close();
                    self.answered = true;
                }
                Behavior::Greet if !self.answered && http.state() == tcp::State::Established => {
                    http.send_slice(GREETING).expect("send");
                    http.close();
                    self.answered = true;
                }
                Behavior::Reset if !self.answered && !received.is_empty() => {
                    http.send_slice(&RESPONSE[..10]).expect("send");
                    self.answered = true;
                }
                // Once the router has acknowledged the start of the answer.
                Behavior::Reset if self.answered && http.send_queue() == 0 && http.is_open() => {
                    http.abort();
                }
                Behavior::Bulk(len) if !self.answered && !self.received.is_empty() => {
                    let sent = &mut self.sent;
                    if http.can_send() {
                        http.send(|buffer| {
                            let count = buffer.len().min(len - *sent);
                            for (offset, byte) in buffer[..count].iter_mut().enumerate() {
                                *byte = bulk_byte(*sent + offset);
                            }
                            *sent += count;
                            (count, ())
                        })
                        .expect("send");
                    }
                    if *sent == len {
                        http.close();
                        self.answered = true;
                    }
                }
                _ => {}
            }
            self.interface
                .poll(timestamp, &mut self.wire, &mut self.sockets);
        }
    }

    impl Station for Module {
        fn take_transmitted_frames(&mut self) -> Vec<Vec<u8>> {
            self.wire.outbound.drain(..).collect()
        }

        fn receive_frame(&mut self, frame: &[u8]) -> Delivery {
            if self.paused {
                return Delivery::Paused;
            }
            self.heard.push(frame.to_vec());
            self.wire.inbound.push_back(frame.to_vec());
            Delivery::Accepted
        }
    }

    /// A LAN, its forwarded port 80, a stand-in module and the station's clock.
    struct Setup {
        lan: VirtualLan,
        module: Module,
        clock: Duration,
        address: SocketAddr,
    }

    impl Setup {
        fn new(behavior: Behavior) -> Self {
            Self::with_module(Module::new(behavior))
        }

        /// A setup with `module` as its stand-in.
        fn with_module(module: Module) -> Self {
            let mut lan = VirtualLan::new(DEFAULT_LEASE);
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let address = listener.local_addr().expect("address");
            lan.forward(listener, 80).expect("forward");
            Self {
                lan,
                module,
                clock: Duration::ZERO,
                address,
            }
        }

        /// A setup whose module already holds its lease.
        fn leased(behavior: Behavior) -> Self {
            Self::leased_with(Module::new(behavior))
        }

        /// A setup whose stand-in, `module`, already holds its lease.
        fn leased_with(module: Module) -> Self {
            let mut setup = Self::with_module(module);
            assert!(setup.run(20_000, |lan, _| lan.leased_address().is_some()));
            setup.lan.take_events();
            setup
        }

        /// Runs the LAN and module for up to `limit` milliseconds of station
        /// time, until `done` holds.
        fn run(
            &mut self,
            limit: u64,
            mut done: impl FnMut(&mut VirtualLan, &Module) -> bool,
        ) -> bool {
            for _ in 0..limit {
                self.clock += Duration::from_millis(1);
                self.module.poll(self.clock);
                self.lan.poll(self.clock, &mut self.module);
                if done(&mut self.lan, &self.module) {
                    return true;
                }
                std::thread::sleep(Duration::from_micros(100));
            }
            false
        }

        /// Runs the LAN and module through `by` of station time in 100 ms steps,
        /// without waiting in real time.
        fn advance(&mut self, by: Duration) {
            let end = self.clock + by;
            while self.clock < end {
                self.clock += Duration::from_millis(100);
                self.module.poll(self.clock);
                self.lan.poll(self.clock, &mut self.module);
            }
        }

        /// The state of the router socket of the first connection.
        fn router_state(&self) -> tcp::State {
            let socket = self.lan.connections[0].socket;
            self.lan.sockets.get::<tcp::Socket>(socket).state()
        }

        /// Reads `client` until the end of the stream or an error, running the
        /// LAN meanwhile. Returns the bytes and how the stream ended.
        fn read_to_end(&mut self, client: &mut TcpStream) -> (Vec<u8>, io::Result<()>) {
            client.set_nonblocking(true).expect("non-blocking");
            let mut response = Vec::new();
            let mut ended = None;
            let finished = self.run(20_000, |_, _| {
                let mut chunk = [0; 1024];
                match client.read(&mut chunk) {
                    Ok(0) => ended = Some(Ok(())),
                    Ok(read) => response.extend_from_slice(&chunk[..read]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => ended = Some(Err(error)),
                }
                ended.is_some()
            });
            assert!(finished, "the stream ends; got {response:?}");
            (response, ended.expect("ended"))
        }
    }

    #[test]
    fn a_dhcp_client_gets_the_lease_and_serves_a_forwarded_port() {
        let mut setup = Setup::new(Behavior::Answer);

        // The module is not polled yet, so it has not asked for a lease.
        let early = TcpStream::connect(setup.address).expect("connect");
        let refused = (0..1_000).any(|_| {
            setup.lan.poll(setup.clock, &mut setup.module);
            std::thread::sleep(Duration::from_millis(1));
            setup
                .lan
                .events
                .iter()
                .any(|event| matches!(event, Event::Refused { .. }))
        });
        assert!(refused, "{:?}", setup.lan.events);
        let mut rest = Vec::new();
        let _ = (&early).read_to_end(&mut rest);
        assert!(rest.is_empty(), "no address yet: the host sees a close");

        assert!(setup.run(20_000, |lan, _| lan.leased_address().is_some()));
        assert!(setup.lan.take_events().contains(&Event::Leased {
            client: MODULE_MAC,
            address: DEFAULT_LEASE.address
        }));

        let mut client = TcpStream::connect(setup.address).expect("connect");
        client.write_all(REQUEST).expect("request");
        let (response, ended) = setup.read_to_end(&mut client);
        ended.expect("the module closes the connection");
        assert_eq!(response, RESPONSE);
        drop(client);
        assert!(setup.run(15_000, |lan, _| lan.connections.is_empty()));
        let events = setup.lan.take_events();
        assert!(matches!(events[0], Event::Connected { port: 80, .. }));
        assert!(
            matches!(events.last(), Some(Event::Closed { lasted, .. }) if !lasted.is_zero()),
            "{events:?}"
        );
    }

    #[test]
    fn a_host_that_stops_sending_before_the_handshake_still_gets_its_answer() {
        let mut setup = Setup::leased(Behavior::Answer);
        let mut client = TcpStream::connect(setup.address).expect("connect");
        client.write_all(REQUEST).expect("request");
        client.shutdown(Shutdown::Write).expect("half-close");
        let (response, ended) = setup.read_to_end(&mut client);
        ended.expect("a clean end");
        assert_eq!(response, RESPONSE);
        assert_eq!(setup.module.received, REQUEST);
        assert!(setup.run(15_000, |lan, _| lan.connections.is_empty()));
        assert!(matches!(
            setup.lan.take_events().last(),
            Some(Event::Closed { .. })
        ));
    }

    /// How long smoltcp 0.14 keeps a socket in TIME-WAIT before it discards the
    /// socket's state, unread bytes included.
    const TIME_WAIT: Duration = Duration::from_secs(10);

    #[test]
    fn bytes_sent_before_the_module_fin_outlast_time_wait() {
        const LEN: usize = 256 * 1024;
        let mut setup = Setup::leased(Behavior::Bulk(LEN));
        // Small kernel buffers, so that the router's own buffers fill up.
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None).expect("socket");
        socket.set_recv_buffer_size(4096).expect("receive buffer");
        socket.connect(&setup.address.into()).expect("connect");
        let mut client = TcpStream::from(socket);
        assert!(setup.run(1_000, |lan, _| !lan.connections.is_empty()));
        let stream = setup.lan.connections[0].stream.as_ref().expect("open");
        SockRef::from(stream)
            .set_send_buffer_size(4096)
            .expect("send buffer");
        client.write_all(REQUEST).expect("request");
        // The router sends the first FIN, so its socket is the one in TIME-WAIT.
        client.shutdown(Shutdown::Write).expect("half-close");
        client.set_nonblocking(true).expect("non-blocking");

        // Read more slowly than the module sends, until its FIN arrives.
        let mut response = Vec::new();
        let in_time_wait = setup.run(20_000, |lan, _| {
            let socket = lan.connections[0].socket;
            if lan.sockets.get::<tcp::Socket>(socket).state() == tcp::State::TimeWait {
                return true;
            }
            let mut chunk = [0; 1024];
            match client.read(&mut chunk) {
                Ok(0) => panic!("the stream ended after {} bytes", response.len()),
                Ok(read) => response.extend_from_slice(&chunk[..read]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("{error}"),
            }
            false
        });
        assert!(in_time_wait, "the module finished after {}", response.len());
        // In TIME-WAIT the relay takes everything the socket holds.
        setup.lan.poll(setup.clock, &mut setup.module);
        assert_eq!(setup.router_state(), tcp::State::TimeWait);
        let connection = &setup.lan.connections[0];
        let unread = setup
            .lan
            .sockets
            .get::<tcp::Socket>(connection.socket)
            .recv_queue();
        assert_eq!(unread, 0, "bytes left in the router socket");
        let held = connection.downstream.len();
        // More than the relay takes while the module is still sending, which is
        // under SOCKET_BUFFER plus one 4 KiB read.
        assert!(
            held >= SOCKET_BUFFER + 4096,
            "the router holds only {held} bytes for the host"
        );

        // The host reads nothing until TIME-WAIT is over.
        setup.advance(TIME_WAIT + Duration::from_secs(1));
        assert_eq!(setup.router_state(), tcp::State::Closed, "expired");
        let connection = &setup.lan.connections[0];
        assert!(connection.stream.is_some() && !connection.downstream.is_empty());

        let (rest, ended) = setup.read_to_end(&mut client);
        ended.expect("a clean end");
        response.extend_from_slice(&rest);
        assert_eq!(response.len(), LEN, "every byte before the module's FIN");
        let wrong = response
            .iter()
            .enumerate()
            .position(|(index, &byte)| byte != bulk_byte(index));
        assert_eq!(wrong, None, "the bytes arrive in order");
        assert!(setup.run(1_000, |lan, _| lan.connections.is_empty()));
        assert!(matches!(
            setup.lan.take_events().last(),
            Some(Event::Closed { .. })
        ));
    }

    /// A TCP segment from the module's port 80 to the router's `router_port`.
    fn module_segment(
        router_port: u16,
        control: TcpControl,
        seq_number: TcpSeqNumber,
        ack_number: TcpSeqNumber,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp = TcpRepr {
            src_port: 80,
            dst_port: router_port,
            control,
            seq_number,
            ack_number: Some(ack_number),
            window_len: 4096,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload,
        };
        let ip = Ipv4Repr {
            src_addr: DEFAULT_LEASE.address,
            dst_addr: DEFAULT_LEASE.router,
            next_header: IpProtocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let ethernet = EthernetRepr {
            src_addr: EthernetAddress(MODULE_MAC),
            dst_addr: EthernetAddress(ROUTER_MAC),
            ethertype: EthernetProtocol::Ipv4,
        };
        let checksums = ChecksumCapabilities::default();
        let mut frame = vec![0; ethernet.buffer_len() + ip.buffer_len() + tcp.buffer_len()];
        let mut ethernet_frame = EthernetFrame::new_unchecked(&mut frame[..]);
        ethernet.emit(&mut ethernet_frame);
        let mut ip_packet = Ipv4Packet::new_unchecked(ethernet_frame.payload_mut());
        ip.emit(&mut ip_packet, &checksums);
        tcp.emit(
            &mut TcpPacket::new_unchecked(ip_packet.payload_mut()),
            &IpAddress::Ipv4(ip.src_addr),
            &IpAddress::Ipv4(ip.dst_addr),
            &checksums,
        );
        frame
    }

    /// The last TCP segment among `frames`: its source port, the sequence number
    /// that follows it, and its acknowledgment number.
    fn last_segment(frames: &[Vec<u8>]) -> Option<(u16, TcpSeqNumber, TcpSeqNumber)> {
        frames.iter().rev().find_map(|frame| {
            let tcp = tcp_segment(frame)?;
            let length = tcp.payload().len() + usize::from(tcp.syn()) + usize::from(tcp.fin());
            Some((tcp.src_port(), tcp.seq_number() + length, tcp.ack_number()))
        })
    }

    fn tcp_segment(frame: &[u8]) -> Option<TcpPacket<&[u8]>> {
        let ethernet = EthernetFrame::new_checked(frame).ok()?;
        (ethernet.ethertype() == EthernetProtocol::Ipv4).then_some(())?;
        let ip = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
        (ip.next_header() == IpProtocol::Tcp).then_some(())?;
        TcpPacket::new_checked(ip.payload()).ok()
    }

    /// Whether the router's socket of the first connection is established and
    /// the module acknowledged everything it was sent.
    fn all_acknowledged(lan: &VirtualLan) -> bool {
        lan.connections.first().is_some_and(|connection| {
            let socket = lan.sockets.get::<tcp::Socket>(connection.socket);
            socket.state() == tcp::State::Established && socket.send_queue() == 0
        })
    }

    /// The acknowledgment delay of the router socket of a connection opened
    /// after `set`, and of the same socket after `then` is set.
    fn router_ack_delays(
        set: Option<Option<Duration>>,
        then: Option<Duration>,
    ) -> (Option<NetDuration>, Option<NetDuration>) {
        let mut setup = Setup::leased(Behavior::Silent);
        if let Some(delay) = set {
            setup
                .lan
                .set_router_ack_delay(delay)
                .expect("a valid delay");
        }
        let _client = TcpStream::connect(setup.address).expect("connect");
        assert!(setup.run(5_000, |lan, _| !lan.connections.is_empty()));
        let socket = setup.lan.connections[0].socket;
        let opened = setup.lan.sockets.get::<tcp::Socket>(socket).ack_delay();
        setup.lan.set_router_ack_delay(then).expect("a valid delay");
        let later = setup.lan.sockets.get::<tcp::Socket>(socket).ack_delay();
        (opened, later)
    }

    #[test]
    fn the_router_ack_delay_applies_to_connections_opened_after_it_is_set() {
        let fresh = tcp::Socket::new(
            tcp::SocketBuffer::new(Vec::new()),
            tcp::SocketBuffer::new(Vec::new()),
        );
        let default = Some(NetDuration::from(DEFAULT_ROUTER_ACK_DELAY));
        assert_eq!(fresh.ack_delay(), default, "smoltcp's own default");

        let (opened, later) = router_ack_delays(None, None);
        assert_eq!(opened, default);
        assert_eq!(later, default, "an open connection keeps its delay");
        assert_eq!(router_ack_delays(Some(None), None).0, None);
        let forty = Duration::from_millis(40);
        assert_eq!(
            router_ack_delays(Some(Some(forty)), None),
            (
                Some(NetDuration::from(forty)),
                Some(NetDuration::from(forty))
            )
        );
    }

    #[test]
    fn the_router_takes_ack_delays_up_to_the_longest() {
        let mut lan = VirtualLan::new(DEFAULT_LEASE);
        lan.set_router_ack_delay(Some(MAX_ROUTER_ACK_DELAY))
            .expect("the longest");
        let longer = MAX_ROUTER_ACK_DELAY + Duration::from_millis(1);
        assert_eq!(
            lan.set_router_ack_delay(Some(longer)),
            Err(RouterAckDelayTooLong(longer))
        );
        assert_eq!(
            lan.router_ack_delay,
            Some(MAX_ROUTER_ACK_DELAY),
            "unchanged"
        );
        assert!(lan.set_router_ack_delay(Some(Duration::MAX)).is_err());
    }

    #[test]
    fn a_connection_with_the_longest_ack_delay_relays_the_answer() {
        let mut setup = Setup::leased(Behavior::Answer);
        setup
            .lan
            .set_router_ack_delay(Some(MAX_ROUTER_ACK_DELAY))
            .expect("the longest");
        let mut client = TcpStream::connect(setup.address).expect("connect");
        client.write_all(REQUEST).expect("request");
        let (response, ended) = setup.read_to_end(&mut client);
        ended.expect("a clean end");
        assert_eq!(response, RESPONSE);
        let socket = setup.lan.connections[0].socket;
        assert_eq!(
            setup.lan.sockets.get::<tcp::Socket>(socket).ack_delay(),
            Some(NetDuration::from(MAX_ROUTER_ACK_DELAY))
        );
    }

    /// The test speaking for the module, which it sends no further frames to:
    /// the router's frames go to a script, and the stand-in is not polled again.
    struct Takeover {
        wire: Script,
        router_port: u16,
        /// The next sequence number from the router, which the module acknowledges.
        router_next: TcpSeqNumber,
        /// The next sequence number from the module, as the router acknowledged it.
        module_next: TcpSeqNumber,
    }

    impl Takeover {
        fn new(setup: &mut Setup) -> Self {
            let (router_port, router_next, module_next) =
                last_segment(&setup.module.heard).expect("a segment from the router");
            // The router acknowledges each segment at once, so the test knows
            // which of its bytes it took.
            let socket = setup.lan.connections[0].socket;
            setup
                .lan
                .sockets
                .get_mut::<tcp::Socket>(socket)
                .set_ack_delay(None);
            Self {
                wire: Script::default(),
                router_port,
                router_next,
                module_next,
            }
        }

        /// Sends one segment at the module's next sequence number, then runs the
        /// LAN for 1 ms.
        fn send(&mut self, setup: &mut Setup, control: TcpControl, payload: &[u8]) {
            let segment = module_segment(
                self.router_port,
                control,
                self.module_next,
                self.router_next,
                payload,
            );
            setup.lan.wire.inbound.push_back(segment);
            self.wait(setup, Duration::from_millis(1));
        }

        /// Runs the LAN for `by` of station time and notes what the router
        /// acknowledged.
        fn wait(&mut self, setup: &mut Setup, by: Duration) {
            self.wire.wait(setup, by);
            if let Some((_, router_next, module_next)) = last_segment(&self.wire.heard) {
                (self.router_next, self.module_next) = (router_next, module_next);
            }
            self.wire.heard.clear();
        }
    }

    #[test]
    fn host_writes_resuming_after_fin_drain_both_queues_before_eof() {
        const LEN: usize = SOCKET_BUFFER + 4096;
        let mut setup = Setup::leased(Behavior::Bulk(LEN));
        let mut client = TcpStream::connect(setup.address).expect("connect");
        assert!(setup.run(1_000, |lan, _| !lan.connections.is_empty()));
        setup.lan.connections[0].block_host_writes = true;
        client.write_all(REQUEST).expect("request");
        assert!(setup.run(5_000, |lan, _| lan.connections[0].module_finished));

        let connection = &setup.lan.connections[0];
        let socket = setup.lan.sockets.get::<tcp::Socket>(connection.socket);
        assert_eq!(socket.state(), tcp::State::CloseWait);
        assert!(!connection.host_told);
        assert!(connection.downstream.len() >= SOCKET_BUFFER);
        assert!(socket.can_recv());
        assert_eq!(connection.downstream.len() + socket.recv_queue(), LEN);

        setup.lan.connections[0].block_host_writes = false;
        let (response, ended) = setup.read_to_end(&mut client);
        ended.expect("a clean end");
        assert_eq!(response.len(), LEN, "every byte before EOF");
        for (index, byte) in response.into_iter().enumerate() {
            assert_eq!(byte, bulk_byte(index), "byte {index}");
        }
    }

    #[test]
    fn bytes_the_module_sends_after_its_fin_are_still_held_back() {
        let mut setup = Setup::leased(Behavior::Silent);
        let mut client = TcpStream::connect(setup.address).expect("connect");
        client.write_all(REQUEST).expect("request");
        assert!(setup.run(5_000, |lan, _| all_acknowledged(lan)));
        let mut module = Takeover::new(&mut setup);
        let chunk = [0x5A; 1024];
        // A full TCP send buffer can become writable again even without a
        // client read. Keep writes blocked across the FIN and later segments.
        setup.lan.connections[0].block_host_writes = true;
        for _ in 0..SOCKET_BUFFER / chunk.len() {
            module.send(&mut setup, TcpControl::None, &chunk);
        }
        assert_eq!(setup.lan.connections[0].downstream.len(), SOCKET_BUFFER);
        module.send(&mut setup, TcpControl::Fin, &[]);
        assert_eq!(setup.router_state(), tcp::State::CloseWait);
        assert!(!setup.lan.connections[0].host_told);
        let socket = setup.lan.connections[0].socket;
        let queued_at_fin = setup.lan.sockets.get::<tcp::Socket>(socket).recv_queue();

        // A module that keeps sending after its FIN.
        for _ in 0..128 {
            module.send(&mut setup, TcpControl::None, &chunk);
        }
        assert_eq!(setup.router_state(), tcp::State::CloseWait);
        assert!(!setup.lan.connections[0].host_told);
        assert_eq!(setup.lan.connections[0].downstream.len(), SOCKET_BUFFER);
        assert!(
            setup.lan.sockets.get::<tcp::Socket>(socket).recv_queue() > queued_at_fin,
            "the router socket held back bytes it received after the FIN"
        );
    }

    #[test]
    fn a_socket_whose_reset_cannot_go_out_is_freed_after_a_grace_period() {
        let mut setup = Setup::leased(Behavior::Answer);
        // The module stops answering, ARP included, so the router never learns
        // its hardware address and cannot send it a reset.
        let mut silent = Script::default();
        let _client = TcpStream::connect(setup.address).expect("connect");
        wait_for_pending_reset(&mut setup, &mut silent);

        silent.wait(&mut setup, RESET_GRACE - Duration::from_millis(200));
        assert_eq!(setup.lan.connections.len(), 1, "kept for the grace period");
        silent.wait(&mut setup, Duration::from_millis(300));
        assert!(setup.lan.connections.is_empty(), "freed after it");
        assert_eq!(setup.lan.sockets.iter().count(), 0);
    }

    #[test]
    fn an_arp_reply_on_the_expiration_poll_lets_the_reset_go_out() {
        let mut setup = Setup::leased(Behavior::Answer);
        let mut station = Script::default();
        let _client = TcpStream::connect(setup.address).expect("connect");
        wait_for_pending_reset(&mut setup, &mut station);
        let connection = &setup.lan.connections[0];
        let expires = connection.closed_at.expect("waiting for a reset") + RESET_GRACE;
        let socket = setup.lan.sockets.get::<tcp::Socket>(connection.socket);
        let port = socket.local_endpoint().expect("router endpoint").port;

        let ethernet = EthernetRepr {
            src_addr: EthernetAddress(MODULE_MAC),
            dst_addr: EthernetAddress(ROUTER_MAC),
            ethertype: EthernetProtocol::Arp,
        };
        let arp = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            source_hardware_addr: EthernetAddress(MODULE_MAC),
            source_protocol_addr: DEFAULT_LEASE.address,
            target_hardware_addr: EthernetAddress(ROUTER_MAC),
            target_protocol_addr: DEFAULT_LEASE.router,
        };
        let mut frame = vec![0; ethernet.buffer_len() + arp.buffer_len()];
        let mut ethernet_frame = EthernetFrame::new_unchecked(&mut frame);
        ethernet.emit(&mut ethernet_frame);
        arp.emit(&mut ArpPacket::new_unchecked(ethernet_frame.payload_mut()));
        station.heard.clear();
        station.outgoing.push(frame);
        setup.lan.poll(expires, &mut station);

        assert!(station.heard.iter().any(|frame| {
            tcp_segment(frame).is_some_and(|tcp| tcp.src_port() == port && tcp.rst())
        }));
        assert!(setup.lan.connections.is_empty());
        assert_eq!(setup.lan.sockets.iter().count(), 0);
    }

    fn wait_for_pending_reset(setup: &mut Setup, silent: &mut Script) {
        let mut events = Vec::new();
        let gave_up = (0..400).any(|_| {
            silent.wait(setup, Duration::from_millis(100));
            events.extend(setup.lan.take_events());
            events
                .iter()
                .any(|event| matches!(event, Event::Refused { .. }))
        });
        assert!(gave_up, "{events:?}");
        let socket = setup
            .lan
            .sockets
            .get::<tcp::Socket>(setup.lan.connections[0].socket);
        assert!(
            socket.state() == tcp::State::Closed && socket.remote_endpoint().is_some(),
            "the router is still waiting to send its reset"
        );
    }

    /// A station that sends the frames it is given and keeps what it hears.
    #[derive(Debug, Default)]
    struct Script {
        outgoing: Vec<Vec<u8>>,
        heard: Vec<Vec<u8>>,
    }

    impl Script {
        /// Runs `setup`'s LAN, with this script as its station, through `by` of
        /// station time in steps of at most 100 ms.
        fn wait(&mut self, setup: &mut Setup, by: Duration) {
            let end = setup.clock + by;
            while setup.clock < end {
                setup.clock = end.min(setup.clock + Duration::from_millis(100));
                setup.lan.poll(setup.clock, self);
            }
        }
    }

    impl Station for Script {
        fn take_transmitted_frames(&mut self) -> Vec<Vec<u8>> {
            std::mem::take(&mut self.outgoing)
        }

        fn receive_frame(&mut self, frame: &[u8]) -> Delivery {
            self.heard.push(frame.to_vec());
            Delivery::Accepted
        }
    }

    #[test]
    fn a_lease_that_runs_out_is_free_for_a_request_at_that_moment() {
        let request = |client| {
            dhcp::tests::client_frame(
                EthernetAddress(client),
                DhcpMessageType::Request,
                Some(DEFAULT_LEASE.address),
                Some(DEFAULT_LEASE.router),
            )
        };
        let (first, second) = ([2, 0, 0, 0, 0, 0x0A], [2, 0, 0, 0, 0, 0x0B]);
        let address = DEFAULT_LEASE.address;
        let mut lan = VirtualLan::new(DEFAULT_LEASE);
        let taken = Duration::from_secs(1);
        let mut station = Script {
            outgoing: vec![request(first)],
            ..Script::default()
        };
        lan.poll(taken, &mut station);
        assert_eq!(
            lan.take_events(),
            [Event::Leased {
                client: first,
                address
            }]
        );

        let expiry = taken + Duration::from_secs(u64::from(DEFAULT_LEASE.seconds));
        station.outgoing.push(request(second));
        lan.poll(expiry, &mut station);
        assert_eq!(
            lan.take_events(),
            [
                Event::LeaseExpired { client: first },
                Event::Leased {
                    client: second,
                    address
                },
            ]
        );
    }

    #[test]
    fn a_module_that_stops_sending_first_still_hears_the_host() {
        let mut setup = Setup::leased(Behavior::Greet);
        let mut client = TcpStream::connect(setup.address).expect("connect");
        let (greeting, ended) = setup.read_to_end(&mut client);
        ended.expect("the module's half-close");
        assert_eq!(greeting, GREETING);
        client.write_all(b"after the greeting").expect("write");
        client.shutdown(Shutdown::Write).expect("half-close");
        assert!(setup.run(5_000, |lan, _| lan.connections.is_empty()));
        assert_eq!(setup.module.received, b"after the greeting");
        assert!(matches!(
            setup.lan.take_events().last(),
            Some(Event::Closed { .. })
        ));
    }

    #[test]
    fn a_module_reset_reaches_the_host_as_a_reset() {
        let mut setup = Setup::leased(Behavior::Reset);
        let mut client = TcpStream::connect(setup.address).expect("connect");
        client.write_all(REQUEST).expect("request");
        let (response, ended) = setup.read_to_end(&mut client);
        assert!(RESPONSE.starts_with(&response), "{response:?}");
        assert_eq!(
            ended.map_err(|error| error.kind()),
            Err(io::ErrorKind::ConnectionReset),
            "not a clean end of a close-delimited response"
        );
        assert!(setup.run(1_000, |lan, _| lan.connections.is_empty()));
        assert!(setup.lan.take_events().iter().any(|event| matches!(
            event,
            Event::Reset { reason, .. } if reason.contains("module")
        )));
    }

    #[test]
    fn a_failed_host_connection_resets_the_module() {
        let mut setup = Setup::leased(Behavior::Silent);
        let mut client = TcpStream::connect(setup.address).expect("connect");
        client.write_all(REQUEST).expect("request");
        assert!(setup.run(5_000, |_, module| module.received == REQUEST));
        SockRef::from(&client)
            .set_linger(Some(Duration::ZERO))
            .expect("linger");
        drop(client);
        assert!(
            setup.run(1_000, |_, module| module.http_state() == tcp::State::Closed),
            "the module's connection was reset, not left open"
        );
        assert!(setup.run(1_000, |lan, _| lan.connections.is_empty()));
        assert!(setup.lan.take_events().iter().any(|event| matches!(
            event,
            Event::Reset { reason, .. } if reason.contains("host")
        )));
    }

    #[test]
    fn running_out_of_local_ports_refuses_without_stalling() {
        let mut setup = Setup::leased(Behavior::Silent);
        setup.lan.local_ports = 50_000..=50_000;
        let _first = TcpStream::connect(setup.address).expect("connect");
        assert!(setup.run(1_000, |_, module| module.http_state()
            == tcp::State::Established));
        let _second = TcpStream::connect(setup.address).expect("connect");
        assert!(
            setup.run(1_000, |lan, _| lan.events.iter().any(|event| matches!(
                event,
                Event::Refused { reason, .. } if reason.contains("local port")
            )))
        );
        assert_eq!(setup.lan.connections.len(), 1);
    }

    #[test]
    fn each_poll_accepts_a_bounded_number_of_connections() {
        let mut setup = Setup::new(Behavior::Answer);
        let clients: Vec<TcpStream> = (0..ACCEPT_BUDGET + 2)
            .map(|_| TcpStream::connect(setup.address).expect("connect"))
            .collect();
        // Without a lease, every accepted connection is refused at once.
        let refused = |lan: &mut VirtualLan| {
            lan.take_events()
                .iter()
                .filter(|event| matches!(event, Event::Refused { .. }))
                .count()
        };
        setup.lan.poll(setup.clock, &mut setup.module);
        assert_eq!(refused(&mut setup.lan), ACCEPT_BUDGET);
        let mut rest = 0;
        for _ in 0..100 {
            setup.lan.poll(setup.clock, &mut setup.module);
            rest += refused(&mut setup.lan);
            if rest == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(rest, 2);
        drop(clients);
    }

    /// A host socket on the loopback address and a UDP forward to `module_port`.
    fn udp_forward(
        setup: &mut Setup,
        module_port: u16,
        destination: UdpDestination,
    ) -> (UdpSocket, SocketAddr) {
        let forward = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let address = forward.local_addr().expect("address");
        setup
            .lan
            .forward_udp(forward, module_port, destination)
            .expect("forward");
        let client = UdpSocket::bind("127.0.0.1:0").expect("bind");
        client.set_nonblocking(true).expect("non-blocking");
        (client, address)
    }

    /// Runs the LAN until `client` receives a datagram, and returns it with its
    /// sender.
    fn receive_datagram(setup: &mut Setup, client: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut received = None;
        assert!(
            setup.run(5_000, |_, _| {
                let mut buffer = [0; 2048];
                if let Ok((len, from)) = client.recv_from(&mut buffer) {
                    received = Some((buffer[..len].to_vec(), from));
                }
                received.is_some()
            }),
            "no datagram reached the host"
        );
        received.expect("received")
    }

    /// The destination of the last UDP frame the module heard.
    fn last_udp_destination(module: &Module) -> (EthernetAddress, Ipv4Address, u16) {
        module
            .heard
            .iter()
            .rev()
            .find_map(|frame| {
                let ethernet = EthernetFrame::new_checked(&frame[..]).ok()?;
                let ip = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
                (ip.next_header() == IpProtocol::Udp).then_some(())?;
                let udp = UdpPacket::new_checked(ip.payload()).ok()?;
                Some((ethernet.dst_addr(), ip.dst_addr(), udp.dst_port()))
            })
            .expect("a UDP frame")
    }

    #[test]
    fn a_udp_forward_carries_a_datagram_to_the_module_and_its_answer_back() {
        let mut setup = Setup::leased(Behavior::Silent);
        let (client, forward) = udp_forward(&mut setup, ECHO_PORT, UdpDestination::Module);
        client.send_to(b"hello", forward).expect("send");

        assert_eq!(
            receive_datagram(&mut setup, &client),
            (b"hello".to_vec(), forward),
            "the answer comes from the forward for the module's port"
        );
        let client_port = client.local_addr().expect("address").port();
        let (port, sender, data) = &setup.module.datagrams[0];
        assert_eq!((*port, &data[..]), (ECHO_PORT, &b"hello"[..]));
        assert_eq!(
            *sender,
            IpEndpoint::new(IpAddress::Ipv4(DEFAULT_LEASE.router), client_port),
            "the router sends from the host program's own port"
        );
        let destination = last_udp_destination(&setup.module);
        assert_eq!(
            destination,
            (
                EthernetAddress(MODULE_MAC),
                DEFAULT_LEASE.address,
                ECHO_PORT
            )
        );
        let peer = client.local_addr().expect("address");
        let events = setup.lan.take_events();
        assert!(events.contains(&Event::DatagramToModule {
            peer,
            port: ECHO_PORT,
            len: 5,
            broadcast: false,
        }));
        assert!(events.contains(&Event::DatagramToHost {
            port: ECHO_PORT,
            peer,
            len: 5,
            broadcast: false,
        }));
    }

    #[test]
    fn an_answer_leaves_from_the_forward_the_program_sent_to() {
        let mut setup = Setup::leased(Behavior::Silent);
        let (_, first) = udp_forward(&mut setup, ECHO_PORT, UdpDestination::Module);
        let (client, second) = udp_forward(&mut setup, ECHO_PORT, UdpDestination::Module);
        // A connected socket hears only the address it is connected to.
        client.connect(second).expect("connect");
        client.send(b"second").expect("send");
        let mut answer = None;
        assert!(
            setup.run(5_000, |_, _| {
                let mut buffer = [0; 64];
                if let Ok(len) = client.recv(&mut buffer) {
                    answer = Some(buffer[..len].to_vec());
                }
                answer.is_some()
            }),
            "no answer from {second}; the first forward is {first}"
        );
        assert_eq!(answer.as_deref(), Some(&b"second"[..]));
    }

    /// A writer whose bytes a test can read while the LAN holds it.
    #[derive(Clone, Default)]
    struct Shared(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A file that takes every write but cannot flush, as one past its size
    /// limit does once a buffer in front of it writes through.
    #[derive(Clone, Default)]
    struct Unflushable(Shared);

    impl Write for Unflushable {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("the file is full"))
        }
    }

    /// A file that takes no write at all.
    struct Unwritable;

    impl Write for Unwritable {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("the file cannot be written"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The UDP source and destination ports and payload of an Ethernet frame.
    fn udp_of(frame: &[u8]) -> Option<(u16, u16, Vec<u8>)> {
        let ethernet = EthernetFrame::new_checked(frame).ok()?;
        let ip = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
        (ip.next_header() == IpProtocol::Udp).then_some(())?;
        let udp = UdpPacket::new_checked(ip.payload()).ok()?;
        Some((udp.src_port(), udp.dst_port(), udp.payload().to_vec()))
    }

    #[test]
    fn a_capture_holds_the_frames_both_ways_with_the_station_clock() {
        let mut setup = Setup::leased(Behavior::Silent);
        let capture = Shared::default();
        setup
            .lan
            .capture(Box::new(capture.clone()))
            .expect("capture");
        let started = setup.clock;
        let (client, forward) = udp_forward(&mut setup, ECHO_PORT, UdpDestination::Module);
        client.send_to(b"hello", forward).expect("send");
        receive_datagram(&mut setup, &client);
        let ended = setup.clock;

        let bytes = capture.0.lock().expect("lock").clone();
        let records = crate::pcap::read(&bytes[..]).expect("a capture");
        let client_port = client.local_addr().expect("address").port();
        let request = records
            .iter()
            .position(|(_, frame)| {
                udp_of(frame) == Some((client_port, ECHO_PORT, b"hello".to_vec()))
            })
            .expect("the request to the module");
        let answer = records
            .iter()
            .position(|(_, frame)| {
                udp_of(frame) == Some((ECHO_PORT, client_port, b"hello".to_vec()))
            })
            .expect("the module's answer");
        assert!(request < answer);
        assert!(
            records.iter().all(|(at, _)| (started..=ended).contains(at)),
            "{started:?}..={ended:?}"
        );
    }

    /// A capture whose header cannot be flushed is refused at once, and the
    /// LAN captures nothing afterwards, so it reports no failure later.
    #[test]
    fn a_capture_whose_header_cannot_be_flushed_is_refused() {
        let mut setup = Setup::leased(Behavior::Silent);
        let out = Unflushable::default();
        let error = setup
            .lan
            .capture(Box::new(out.clone()))
            .expect_err("the header cannot be flushed");
        assert_eq!(error.to_string(), "the file is full");
        let header = out.0.0.lock().expect("lock").len();
        assert_eq!(header, 24, "only the header was written");

        let (client, forward) = udp_forward(&mut setup, ECHO_PORT, UdpDestination::Module);
        client.send_to(b"hello", forward).expect("send");
        receive_datagram(&mut setup, &client);
        assert_eq!(out.0.0.lock().expect("lock").len(), header);
        let events = setup.lan.take_events();
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::CaptureFailed { .. })),
            "{events:?}"
        );
    }

    /// A capture that replaces a running one ends it first, so that a
    /// replacement whose header cannot be written, or flushed, leaves the LAN
    /// capturing nothing, not even to the earlier file.
    #[test]
    fn a_refused_replacement_ends_the_running_capture() {
        let replacements: [(Box<dyn Write + Send>, &str); 2] = [
            (Box::new(Unwritable), "the file cannot be written"),
            (Box::new(Unflushable::default()), "the file is full"),
        ];
        for (replacement, failure) in replacements {
            let mut setup = Setup::leased(Behavior::Silent);
            let running = Shared::default();
            setup
                .lan
                .capture(Box::new(running.clone()))
                .expect("capture");
            let error = setup
                .lan
                .capture(replacement)
                .expect_err("the replacement's header cannot be stored");
            assert_eq!(error.to_string(), failure);

            let (client, forward) = udp_forward(&mut setup, ECHO_PORT, UdpDestination::Module);
            client.send_to(b"hello", forward).expect("send");
            receive_datagram(&mut setup, &client);
            let kept = running.0.lock().expect("lock").len();
            assert_eq!(kept, 24, "{failure}: only the first capture's header");
            let events = setup.lan.take_events();
            assert!(
                !events
                    .iter()
                    .any(|event| matches!(event, Event::CaptureFailed { .. })),
                "{failure}: {events:?}"
            );
        }
    }

    #[test]
    fn a_broadcast_forward_reaches_the_module_and_its_broadcast_answer_comes_back() {
        let mut setup = Setup::leased(Behavior::Silent);
        let (client, forward) = udp_forward(&mut setup, ANNOUNCE_PORT, UdpDestination::Broadcast);
        client.send_to(b"search", forward).expect("send");

        assert_eq!(
            receive_datagram(&mut setup, &client),
            (b"search".to_vec(), forward)
        );
        assert_eq!(
            last_udp_destination(&setup.module),
            (
                EthernetAddress::BROADCAST,
                Ipv4Address::BROADCAST,
                ANNOUNCE_PORT
            )
        );
        let events = setup.lan.take_events();
        assert!(events.iter().any(|event| matches!(
            event,
            Event::DatagramToModule {
                broadcast: true,
                ..
            }
        )));
        assert!(
            events.iter().any(|event| matches!(
                event,
                Event::DatagramToHost {
                    port: ANNOUNCE_PORT,
                    broadcast: true,
                    ..
                }
            )),
            "{events:?}"
        );
    }

    /// The router port from which `data` reached the module's `port`.
    fn router_port(module: &Module, port: u16, data: &[u8]) -> Option<u16> {
        module
            .datagrams
            .iter()
            .find(|(to, _, sent)| *to == port && sent == data)
            .map(|(_, sender, _)| sender.port)
    }

    /// Runs the LAN until `data` reaches the module's `port`, and returns the
    /// router port it came from.
    fn run_until_heard(setup: &mut Setup, port: u16, data: &[u8]) -> u16 {
        assert!(
            setup.run(5_000, |_, module| router_port(module, port, data).is_some()),
            "{:?} never reached port {port}",
            String::from_utf8_lossy(data)
        );
        router_port(&setup.module, port, data).expect("heard")
    }

    #[test]
    fn an_answer_from_a_port_without_a_forward_comes_from_a_socket_the_host_can_answer() {
        let mut setup = Setup::leased(Behavior::Silent);
        let (client, forward) = udp_forward(&mut setup, ECHO_PORT, UdpDestination::Module);
        client.send_to(b"other port", forward).expect("send");
        let (data, from) = receive_datagram(&mut setup, &client);
        assert_eq!(data, b"other port");
        assert_ne!(
            from, forward,
            "a separate socket for module port {OTHER_PORT}"
        );
        assert_eq!(from.ip(), forward.ip());
        let router = router_port(&setup.module, ECHO_PORT, b"other port").expect("heard");

        client.send_to(b"answer", from).expect("send");
        assert_eq!(
            run_until_heard(&mut setup, OTHER_PORT, b"answer"),
            router,
            "the reply leaves the router from the same port"
        );
    }

    /// The module answers a datagram to forward A from the module port of
    /// forward B. The answer leaves from a socket the relay opened, not from
    /// B, so that a reply through it keeps A's router port and the program's
    /// datagrams to B keep a router port of their own, whether it sent to B
    /// first or only afterwards.
    #[test]
    fn a_forward_for_the_answering_port_keeps_its_own_router_port() {
        for b_first in [false, true] {
            let mut setup = Setup::leased(Behavior::Silent);
            let (client, a) = udp_forward(&mut setup, ECHO_PORT, UdpDestination::Module);
            let (_, b) = udp_forward(&mut setup, OTHER_PORT, UdpDestination::Module);
            let to_b = |setup: &mut Setup, data: &[u8]| {
                client.send_to(data, b).expect("send");
                run_until_heard(setup, OTHER_PORT, data)
            };
            let b_router = b_first.then(|| to_b(&mut setup, b"to B, first"));

            client.send_to(b"other, by A", a).expect("send");
            let (_, from) = receive_datagram(&mut setup, &client);
            assert_ne!(from, b, "B first: {b_first}: not forward B");
            assert_eq!(from.ip(), b.ip());
            let a_router = router_port(&setup.module, ECHO_PORT, b"other, by A").expect("heard");
            client.send_to(b"reply", from).expect("send");
            assert_eq!(
                run_until_heard(&mut setup, OTHER_PORT, b"reply"),
                a_router,
                "B first: {b_first}: the reply keeps A's router port"
            );

            let b_again = to_b(&mut setup, b"to B");
            assert_ne!(b_again, a_router, "B first: {b_first}: B's own router port");
            if let Some(b_router) = b_router {
                assert_eq!(b_again, b_router, "B keeps its router port");
            }
        }
    }

    /// Forward B is on the host port that is also its module port, P, as the
    /// asix_cli tests' forwards are. The module answers a datagram to forward
    /// A from P. B holds host port P, so the relay opens its socket for P on
    /// another host port. A reply through it keeps A's router port, and the
    /// program's datagrams to B keep a router port of their own. P is not a
    /// port the stand-in answers on by itself, so only that socket can carry
    /// the answer.
    #[test]
    fn an_answer_leaves_from_another_host_port_when_a_forward_holds_the_module_port() {
        // The sockets passed over stay bound until B has its port, so that the
        // kernel cannot hand one of their ports back.
        let mut passed_over = Vec::new();
        let b_socket = loop {
            let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
            let port = socket.local_addr().expect("address").port();
            if [ANNOUNCE_PORT, ECHO_PORT].contains(&port) {
                passed_over.push(socket);
            } else {
                break socket;
            }
        };
        drop(passed_over);
        let b = b_socket.local_addr().expect("address");
        let port = b.port();
        let mut setup = Setup::leased_with(Module::with_other_port(Behavior::Silent, port));
        let (client, a) = udp_forward(&mut setup, ECHO_PORT, UdpDestination::Module);
        setup
            .lan
            .forward_udp(b_socket, port, UdpDestination::Module)
            .expect("forward");

        client.send_to(b"other, by A", a).expect("send");
        let (data, from) = receive_datagram(&mut setup, &client);
        assert_eq!(data, b"other, by A");
        assert_ne!(from, a, "the answer leaves from a socket of its own");
        assert_eq!(from.ip(), b.ip());
        assert_ne!(from.port(), port, "B holds host port {port}");
        let events = setup.lan.take_events();
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::UdpFailed { .. })),
            "{events:?}"
        );
        let a_router = router_port(&setup.module, ECHO_PORT, b"other, by A").expect("heard");
        client.send_to(b"reply", from).expect("send");
        assert_eq!(
            run_until_heard(&mut setup, port, b"reply"),
            a_router,
            "the reply keeps A's router port"
        );

        client.send_to(b"to B", b).expect("send");
        assert_ne!(
            run_until_heard(&mut setup, port, b"to B"),
            a_router,
            "B's own router port"
        );
    }

    #[test]
    fn two_exchanges_of_one_program_answered_from_one_port_keep_their_router_ports() {
        let mut setup = Setup::leased(Behavior::Silent);
        let (client, first) = udp_forward(&mut setup, ECHO_PORT, UdpDestination::Module);
        let (_, second) = udp_forward(&mut setup, ECHO_PORT, UdpDestination::Module);
        client.send_to(b"other 1", first).expect("send");
        client.send_to(b"other 2", second).expect("send");
        let mut answered = std::collections::BTreeMap::new();
        for _ in 0..2 {
            let (data, from) = receive_datagram(&mut setup, &client);
            answered.insert(data, from);
        }
        let (one, two) = (
            answered[&b"other 1".to_vec()],
            answered[&b"other 2".to_vec()],
        );
        assert_ne!(one, two, "each exchange gets a socket of its own");
        let routers = [b"other 1", b"other 2"]
            .map(|data| router_port(&setup.module, ECHO_PORT, data).expect("heard"));
        assert_ne!(routers[0], routers[1]);

        client.send_to(b"reply 1", one).expect("send");
        client.send_to(b"reply 2", two).expect("send");
        assert_eq!(
            run_until_heard(&mut setup, OTHER_PORT, b"reply 1"),
            routers[0]
        );
        assert_eq!(
            run_until_heard(&mut setup, OTHER_PORT, b"reply 2"),
            routers[1]
        );
    }

    #[test]
    fn a_datagram_before_the_lease_or_too_long_for_a_frame_is_dropped() {
        let mut setup = Setup::new(Behavior::Silent);
        // A paused station sends nothing, so it can't take its lease before the
        // relay reads the datagram.
        setup.module.paused = true;
        let (client, forward) = udp_forward(&mut setup, ECHO_PORT, UdpDestination::Module);
        let peer = client.local_addr().expect("address");
        client.send_to(b"early", forward).expect("send");
        let dropped = |lan: &mut VirtualLan, why: &str| {
            lan.take_events().iter().any(|event| {
                matches!(event, Event::DatagramDropped { reason, peer: from }
                    if reason.contains(why) && *from == peer)
            })
        };
        assert!(setup.run(1_000, |lan, _| dropped(lan, "no address")));

        setup.module.paused = false;
        assert!(setup.run(20_000, |lan, _| lan.leased_address().is_some()));
        client
            .send_to(&[0; MAX_FRAME - 14 - 20 - 8 + 1], forward)
            .expect("send");
        assert!(setup.run(1_000, |lan, _| dropped(lan, "one Ethernet frame")));
        assert!(setup.module.datagrams.is_empty());
    }

    /// The UDP frames to `port` among `frames`.
    fn udp_frames_to(frames: &[Vec<u8>], port: u16) -> usize {
        frames
            .iter()
            .filter(|frame| {
                EthernetFrame::new_checked(&frame[..])
                    .ok()
                    .and_then(|ethernet| {
                        let ip = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
                        (ip.next_header() == IpProtocol::Udp).then_some(())?;
                        Some(UdpPacket::new_checked(ip.payload()).ok()?.dst_port())
                    })
                    == Some(port)
            })
            .count()
    }

    #[test]
    fn a_paused_station_holds_the_wire_to_its_limit_and_a_forward_then_drops() {
        let mut setup = Setup::leased(Behavior::Silent);
        // One round trip first, so the router knows the module's MAC address.
        let (client, echo) = udp_forward(&mut setup, ECHO_PORT, UdpDestination::Module);
        client.send_to(b"hello", echo).expect("send");
        receive_datagram(&mut setup, &client);
        let (client, forward) = udp_forward(&mut setup, OTHER_PORT, UdpDestination::Module);
        setup.lan.take_events();
        let heard = setup.module.heard.len();

        setup.module.paused = true;
        // Batches small enough that the host's own socket buffer drops none.
        // Each datagram is either accepted toward the module or dropped with
        // an event.
        let is_accepted = |event: &Event| matches!(event, Event::DatagramToModule { .. });
        let is_dropped = |event: &Event| {
            matches!(event, Event::DatagramDropped { reason, .. }
                if reason.contains("queue toward the module is full"))
        };
        let mut events = Vec::new();
        let mut sent = 0;
        for batch in 0..5_u8 {
            for index in 0..32_u8 {
                client.send_to(&[batch, index], forward).expect("send");
                sent += 1;
            }
            assert!(
                setup.run(1_000, |lan, _| {
                    events.extend(lan.take_events());
                    events
                        .iter()
                        .filter(|event| is_accepted(event) || is_dropped(event))
                        .count()
                        == sent
                }),
                "{events:?}"
            );
        }
        assert_eq!(setup.lan.wire.outbound.len(), WIRE_FRAMES);
        let accepted = events.iter().filter(|event| is_accepted(event)).count();
        assert!(events.iter().any(is_dropped), "{events:?}");

        // Once the station takes frames again, every datagram the forward
        // accepted reaches it.
        setup.module.paused = false;
        assert!(setup.run(5_000, |_, module| {
            udp_frames_to(&module.heard[heard..], OTHER_PORT) == accepted
        }));
        assert!(setup.lan.wire.outbound.is_empty());
    }

    #[test]
    fn a_paused_station_keeps_its_frames_queued() {
        let mut lan = VirtualLan::new(DEFAULT_LEASE);
        let mut module = Module::new(Behavior::Answer);
        module.paused = true;
        lan.wire.outbound.push_back(vec![0xFF; 20]);
        lan.poll(Duration::ZERO, &mut module);
        assert_eq!(lan.wire.outbound.len(), 1);
        module.paused = false;
        lan.poll(Duration::ZERO, &mut module);
        assert!(lan.wire.outbound.is_empty());
        assert_eq!(module.wire.inbound.pop_front().map(|f| f.len()), Some(60));
    }
}
