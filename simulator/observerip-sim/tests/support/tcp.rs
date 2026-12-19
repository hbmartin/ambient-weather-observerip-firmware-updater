//! TCP evidence on the station's wire, restricted to one boot.

use observerip_sim::periph::mac::Delivery;
use smoltcp::wire::{EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Packet, TcpPacket};
use std::net::SocketAddrV4;

use super::{Received, Station};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flow {
    pub module: SocketAddrV4,
    pub router: SocketAddrV4,
}

impl Flow {
    pub fn incoming(self, s: &Segment) -> bool {
        s.source == self.router && s.destination == self.module
    }

    pub fn outgoing(self, s: &Segment) -> bool {
        s.source == self.module && s.destination == self.router
    }
}

/// A pair of cursors into the two wire logs and the corresponding LAN events.
#[derive(Clone, Copy)]
pub struct Window {
    sent: usize,
    received: usize,
    boot: usize,
    pub events: usize,
}

impl Window {
    pub fn start(station: &Station) -> Self {
        Self {
            sent: station.sent.len(),
            received: station.received.len(),
            events: station.events.len(),
            boot: station.runner.reset_count(),
        }
    }

    pub fn sent(self, station: &Station) -> impl Iterator<Item = Segment<'_>> {
        station.sent[self.sent..]
            .iter()
            .filter(move |frame| frame.boot == self.boot)
            .filter_map(|frame| Segment::parse(&frame.frame, frame.order))
    }

    fn incoming(self, log: &[Received]) -> impl Iterator<Item = (&Received, Segment<'_>)> {
        log[self.received..]
            .iter()
            .filter(move |frame| frame.boot == self.boot)
            .filter_map(|frame| Some((frame, Segment::parse(&frame.frame, frame.order)?)))
    }

    /// Includes paused and dropped offers. A retransmission is a new offer.
    pub fn offered(self, log: &[Received]) -> impl Iterator<Item = Segment<'_>> {
        self.incoming(log).map(|(_, s)| s)
    }

    pub fn accepted(self, log: &[Received]) -> impl Iterator<Item = Segment<'_>> {
        self.incoming(log)
            .filter(|(frame, _)| frame.delivery == Delivery::Accepted)
            .map(|(_, s)| s)
    }
}

/// A segment borrows its payload directly from the station's log.
#[derive(Debug, Clone, Copy)]
pub struct Segment<'a> {
    pub order: usize,
    pub source: SocketAddrV4,
    pub destination: SocketAddrV4,
    pub seq: u32,
    pub acknowledgment: u32,
    pub syn: bool,
    pub ack: bool,
    pub fin: bool,
    pub rst: bool,
    pub psh: bool,
    pub payload: &'a [u8],
}

impl<'a> Segment<'a> {
    pub fn parse(frame: &'a [u8], order: usize) -> Option<Self> {
        let ethernet = EthernetFrame::new_checked(frame).ok()?;
        (ethernet.ethertype() == EthernetProtocol::Ipv4).then_some(())?;
        let ip = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
        (ip.next_header() == IpProtocol::Tcp).then_some(())?;
        let header = ip.payload();
        let tcp = TcpPacket::new_checked(header).ok()?;
        let word = |i: usize| u32::from_be_bytes(header[i..i + 4].try_into().expect("TCP header"));
        Some(Self {
            order,
            source: SocketAddrV4::new(ip.src_addr(), tcp.src_port()),
            destination: SocketAddrV4::new(ip.dst_addr(), tcp.dst_port()),
            seq: word(4),
            acknowledgment: word(8),
            syn: tcp.syn(),
            ack: tcp.ack(),
            fin: tcp.fin(),
            rst: tcp.rst(),
            psh: tcp.psh(),
            payload: &header[header.len() - tcp.payload().len()..],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use observerip_sim::board::{Board, Reset};
    use observerip_sim::image::FLASH_SIZE;
    use std::time::Duration;

    fn fin_frame(host: u8) -> Vec<u8> {
        let mut frame = vec![0u8; 54];
        frame[12..14].copy_from_slice(&[8, 0]);
        frame[14] = 0x45;
        frame[17] = 40;
        frame[23] = 6;
        frame[26..30].copy_from_slice(&[192, 168, 0, host]);
        frame[30..34].copy_from_slice(&[192, 168, 0, 100]);
        frame[34..38].copy_from_slice(&[0x0f, 0xa0, 0, 80]);
        frame[46] = 0x50;
        frame[47] = 0x11;
        frame
    }

    #[test]
    fn an_injected_reset_starts_a_new_window_for_both_frame_sources() {
        let flash = vec![0; FLASH_SIZE].into_boxed_slice();
        let mut station = Station::new(Board::new(flash, Station::CLOCK));
        let before = Window::start(&station);
        let _ = station.runner.inject_reset(Reset::Watchdog);
        let after = Window::start(&station);

        // An injected reset is already consumed when the first poll runs.
        let poll = station.runner.step().poll.unwrap();
        let frame = fin_frame(1);
        station.received.push(Received {
            at: poll.at,
            boot: poll.resets,
            order: 0,
            delivery: Delivery::Accepted,
            frame: frame.clone(),
        });
        let _ = station.inject(&frame);
        let fins = |window: Window| {
            window
                .offered(&station.received)
                .filter(|s| s.fin)
                .map(|s| s.order)
                .collect::<Vec<_>>()
        };
        assert_eq!(fins(after), [0, 1]);
        assert!(fins(before).is_empty());
    }

    #[test]
    fn a_fin_must_reach_the_right_endpoint_in_the_current_boot() {
        let flow = Flow {
            router: "192.168.0.1:4000".parse().unwrap(),
            module: "192.168.0.100:80".parse().unwrap(),
        };
        let received = |boot, order, delivery, host| Received {
            at: Duration::ZERO,
            boot,
            order,
            delivery,
            frame: fin_frame(host),
        };
        let log = [
            received(0, 0, Delivery::Accepted, 1),
            received(1, 1, Delivery::Accepted, 2),
            received(1, 2, Delivery::Dropped, 1),
            received(1, 3, Delivery::Paused, 1),
            received(1, 4, Delivery::Accepted, 1),
        ];
        let window = Window {
            sent: 0,
            received: 0,
            events: 0,
            boot: 1,
        };
        let fin = |s: &Segment| flow.incoming(s) && s.fin;
        assert_eq!(window.offered(&log).filter(fin).count(), 3);
        assert!(!window.accepted(&log[..4]).any(|s| fin(&s)));
        let accepted = window.accepted(&log).find(fin).unwrap();
        assert_eq!(accepted.order, 4);
        assert!(!flow.outgoing(&accepted));
        let later = Window {
            received: log.len(),
            ..window
        };
        assert_eq!(later.accepted(&log).count(), 0);
    }
}
