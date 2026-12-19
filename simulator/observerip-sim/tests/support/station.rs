//! The stock image on a [`Runner`] and a [`VirtualLan`] in this process, for
//! tests that put frames on the module's wire themselves and read what the
//! module sends. Unlike a `--forward` run it does not keep to real time: no
//! host program waits on it.

#![allow(
    dead_code,
    reason = "each integration test binary uses a different subset"
)]

#[path = "tcp.rs"]
pub mod tcp;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use observerip_sim::board::{Board, Reset, SystemClock};
use observerip_sim::boot::BootRegion;
use observerip_sim::image::FirmwareImage;
use observerip_sim::net::{self, DEFAULT_LEASE, Event, ROUTER_MAC, VirtualLan};
use observerip_sim::periph::mac::Delivery;
use observerip_sim::runner::Runner;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, IpAddress, IpProtocol,
    Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr,
};

/// The console line the image prints once its services are up.
pub const READY: &str = "init_parameter_rf31 OK!";

/// A vendor-style address (ASIX's `00-0E-C6` prefix) for the module.
pub const MODULE_MAC: [u8; 6] = [0x00, 0x0E, 0xC6, 0x00, 0x00, 0x01];

/// A frame on the module's wire, and when, on the station's clock.
#[derive(Debug, Clone)]
pub struct Sent {
    pub at: Duration,
    /// Reset count at the instant of observation.
    pub boot: usize,
    /// Index across both logs, including frames sharing the same poll time.
    pub order: usize,
    pub frame: Vec<u8>,
}

/// A frame offered to the module's MAC, when, on the station's clock, and what
/// the MAC did with it. A frame the MAC paused is offered, and recorded, again.
#[derive(Debug, Clone)]
pub struct Received {
    pub at: Duration,
    /// Reset count at the instant of observation.
    pub boot: usize,
    /// Index across both logs, including frames sharing the same poll time.
    pub order: usize,
    pub frame: Vec<u8>,
    pub delivery: Delivery,
}

/// A UDP datagram in an Ethernet frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub ethernet_destination: EthernetAddress,
    pub source: SocketAddrV4,
    pub destination: SocketAddrV4,
    pub payload: Vec<u8>,
}

impl Datagram {
    /// The UDP datagram `frame` carries, if it is an untagged IPv4 UDP frame.
    pub fn parse(frame: &[u8]) -> Option<Self> {
        let ethernet = EthernetFrame::new_checked(frame).ok()?;
        (ethernet.ethertype() == EthernetProtocol::Ipv4).then_some(())?;
        let ip = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
        (ip.next_header() == IpProtocol::Udp).then_some(())?;
        let udp = UdpPacket::new_checked(ip.payload()).ok()?;
        Some(Self {
            ethernet_destination: ethernet.dst_addr(),
            source: SocketAddrV4::new(ip.src_addr(), udp.src_port()),
            destination: SocketAddrV4::new(ip.dst_addr(), udp.dst_port()),
            payload: udp.payload().to_vec(),
        })
    }

    /// An Ethernet frame from the router carrying `payload`, padded to the
    /// minimum frame length.
    pub fn frame(
        ethernet_destination: EthernetAddress,
        source: SocketAddrV4,
        destination: SocketAddrV4,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp = UdpRepr {
            src_port: source.port(),
            dst_port: destination.port(),
        };
        let ip = Ipv4Repr {
            src_addr: *source.ip(),
            dst_addr: *destination.ip(),
            next_header: IpProtocol::Udp,
            payload_len: udp.header_len() + payload.len(),
            hop_limit: 64,
        };
        let ethernet = EthernetRepr {
            src_addr: EthernetAddress(ROUTER_MAC),
            dst_addr: ethernet_destination,
            ethertype: EthernetProtocol::Ipv4,
        };
        let checksums = ChecksumCapabilities::default();
        let len = ethernet.buffer_len() + ip.buffer_len() + udp.header_len() + payload.len();
        let mut buffer = vec![0; len.max(60)];
        let mut frame = EthernetFrame::new_unchecked(&mut buffer[..]);
        ethernet.emit(&mut frame);
        let mut packet = Ipv4Packet::new_unchecked(frame.payload_mut());
        ip.emit(&mut packet, &checksums);
        udp.emit(
            &mut UdpPacket::new_unchecked(packet.payload_mut()),
            &IpAddress::Ipv4(*source.ip()),
            &IpAddress::Ipv4(*destination.ip()),
            payload.len(),
            |buffer| buffer.copy_from_slice(payload),
            &checksums,
        );
        buffer
    }
}

/// Which way a frame crosses the module's wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From the module to the router.
    FromModule,
    /// From the router to the module.
    ToModule,
}

/// Decides, for a frame on the wire and the station's clock, whether the frame
/// goes on: `false` loses it.
pub type WireFilter = Box<dyn FnMut(Direction, &[u8], Duration) -> bool>;

/// The module's side of the wire, recording what crosses it either way.
struct Tap<'a> {
    board: &'a mut Board,
    boot: usize,
    sent: &'a mut Vec<Sent>,
    received: &'a mut Vec<Received>,
    filter: &'a mut Option<WireFilter>,
    now: Duration,
}

impl Tap<'_> {
    fn passes(&mut self, direction: Direction, frame: &[u8]) -> bool {
        let now = self.now;
        self.filter
            .as_mut()
            .is_none_or(|filter| filter(direction, frame, now))
    }
}

impl net::Station for Tap<'_> {
    fn take_transmitted_frames(&mut self) -> Vec<Vec<u8>> {
        let frames = self.board.take_transmitted_frames();
        let now = self.now;
        let first = self.sent.len() + self.received.len();
        self.sent
            .extend(frames.iter().enumerate().map(|(index, frame)| Sent {
                boot: self.boot,
                order: first + index,
                at: now,
                frame: frame.clone(),
            }));
        frames
            .into_iter()
            .filter(|frame| self.passes(Direction::FromModule, frame))
            .collect()
    }

    fn receive_frame(&mut self, frame: &[u8]) -> Delivery {
        if !self.passes(Direction::ToModule, frame) {
            // Lost on the wire: the router's side has handed it over.
            return Delivery::Accepted;
        }
        let delivery = self.board.receive_frame(frame);
        self.received.push(Received {
            boot: self.boot,
            order: self.sent.len() + self.received.len(),
            at: self.now,
            frame: frame.to_vec(),
            delivery,
        });
        delivery
    }
}

pub struct Station {
    pub runner: Runner,
    pub lan: VirtualLan,
    pub console: String,
    pub resets: Vec<(Duration, Reset)>,
    /// The frames the module sent, those the wire filter lost included.
    pub sent: Vec<Sent>,
    /// The frames offered to the module's MAC, the router's and injected ones,
    /// and what it did with each.
    pub received: Vec<Received>,
    /// What the LAN reported, in order.
    pub events: Vec<Event>,
    filter: Option<WireFilter>,
}

impl Station {
    pub const CLOCK: SystemClock = SystemClock::Mhz100;
    /// Simulated time the image may take to boot and lease its address.
    pub const BOOT_LIMIT: Duration = Duration::from_secs(30);

    /// Boots `image` with the built-in shim and `mac` in MACAR on a LAN with
    /// the default lease, until its services are up and it holds the lease.
    pub fn boot(image: &FirmwareImage, mac: [u8; 6]) -> Self {
        let mut board = Board::new(
            image.flash_contents(&BootRegion::Synthetic.bytes()),
            Self::CLOCK,
        );
        board.set_mac_address(mac);
        let mut station = Self::new(board);
        station.run_until("services and lease", Self::BOOT_LIMIT, |station| {
            station.console.contains(READY) && station.lan.leased_address().is_some()
        });
        station
    }

    fn new(board: Board) -> Self {
        Self {
            runner: Runner::new(board).with_lan(),
            lan: VirtualLan::new(DEFAULT_LEASE),
            console: String::new(),
            resets: Vec::new(),
            sent: Vec::new(),
            received: Vec::new(),
            events: Vec::new(),
            filter: None,
        }
    }

    /// The module's leased address.
    pub fn address(&self) -> Ipv4Addr {
        self.lan
            .leased_address()
            .expect("the module holds its lease")
    }

    /// Simulated time since power-on.
    pub fn now(&self) -> Duration {
        self.runner.now()
    }

    /// Passes every frame on the wire through `filter` from now on, which loses
    /// those it returns `false` for. Frames the module sends are recorded in
    /// [`Station::sent`] either way, and frames to the module only if they
    /// pass.
    pub fn set_wire_filter(
        &mut self,
        filter: impl FnMut(Direction, &[u8], Duration) -> bool + 'static,
    ) {
        self.filter = Some(Box::new(filter));
    }

    /// Runs one step, polling the LAN once per millisecond of simulated time.
    pub fn step(&mut self) {
        let report = self.runner.step();
        if let Some(reset) = report.reset {
            self.resets.push((self.now(), reset));
        }
        if let Err(error) = report.result {
            self.drain_console();
            panic!("{error} {}", self.report());
        }
        let Some(poll) = report.poll else {
            return;
        };
        let now = poll.at;
        let mut tap = Tap {
            boot: poll.resets,
            board: self.runner.board_mut(),
            sent: &mut self.sent,
            received: &mut self.received,
            filter: &mut self.filter,
            now,
        };
        self.lan.poll(now, &mut tap);
        self.events.extend(self.lan.take_events());
        self.drain_console();
    }

    fn drain_console(&mut self) {
        let output = self.runner.board_mut().uart0_mut().take_output();
        self.console.push_str(&String::from_utf8_lossy(&output));
    }

    /// Runs for `duration` of simulated time.
    pub fn run_for(&mut self, duration: Duration) {
        let end = self.now() + duration;
        while self.now() < end {
            self.step();
        }
    }

    /// Runs until `done`, failing after `limit` of simulated time.
    pub fn run_until(&mut self, what: &str, limit: Duration, mut done: impl FnMut(&Self) -> bool) {
        let end = self.now() + limit;
        while !done(self) {
            assert!(self.now() < end, "no {what} {}", self.report());
            self.step();
        }
    }

    /// Offers `frame` to the module's MAC.
    pub fn inject(&mut self, frame: &[u8]) -> Delivery {
        let delivery = self.runner.board_mut().receive_frame(frame);
        self.received.push(Received {
            boot: self.runner.reset_count(),
            order: self.sent.len() + self.received.len(),
            at: self.now(),
            frame: frame.to_vec(),
            delivery,
        });
        delivery
    }

    /// The UDP datagrams the module sent since `since`.
    pub fn datagrams_since(&self, since: Duration) -> Vec<Datagram> {
        self.sent
            .iter()
            .filter(|sent| sent.at >= since)
            .filter_map(|sent| Datagram::parse(&sent.frame))
            .collect()
    }

    /// What happened so far, for a failure message.
    pub fn report(&self) -> String {
        format!(
            "after {:?}; resets {:?}; console:\n{}",
            self.now(),
            self.resets,
            self.console
        )
    }
}
