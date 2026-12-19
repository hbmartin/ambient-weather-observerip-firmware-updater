//! Run the updater's read session against timed replies, without sockets or sleeps.

use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use ephyra::gens;

use super::{DROP_SESSION, HOST, READ_REQUEST, data_packet, image};
use crate::firmware::FirmwareImage;
use crate::tftp::{
    Datagram, Event, Port, SessionEnd, SessionIo, Timing, TransferCompletion, run_service,
    run_session,
};

const REQUESTER: SocketAddr = SocketAddr::V4(SocketAddrV4::new(HOST, 3000));
const INTERVAL: Duration = Duration::from_secs(2);
const TICK: Duration = Duration::from_nanos(1);

struct Script {
    start: Instant,
    elapsed: Duration,
    replies: VecDeque<(Duration, io::Result<Datagram>)>,
    expected: VecDeque<(Duration, SocketAddr, Vec<u8>)>,
}

impl Script {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            elapsed: Duration::ZERO,
            replies: VecDeque::new(),
            expected: VecDeque::new(),
        }
    }

    fn ack(&mut self, at: Duration, from: SocketAddr, block: u16) {
        let [high, low] = block.to_be_bytes();
        self.queue(at, Port::Transfer, from, &[0, 4, high, low]);
    }

    fn queue(&mut self, at: Duration, port: Port, from: SocketAddr, bytes: &[u8]) {
        self.replies.push_back((
            at,
            Ok(Datagram {
                port,
                from,
                bytes: bytes.to_vec(),
            }),
        ));
    }

    fn check(mut self, firmware: &FirmwareImage, expected_end: SessionEnd) {
        let actual = run_session(&mut self, REQUESTER, firmware, Timing::STANDARD).unwrap();
        assert_eq!(actual, expected_end);
        assert!(
            self.expected.is_empty(),
            "missing {} packets",
            self.expected.len()
        );
        assert!(
            self.replies.is_empty(),
            "session ended before processing all replies"
        );
    }
}

impl SessionIo for Script {
    fn now(&self) -> Instant {
        self.start + self.elapsed
    }

    fn send_to(&mut self, packet: &[u8], peer: SocketAddr) -> io::Result<()> {
        let (at, target, expected) = self.expected.pop_front().expect("unexpected extra packet");
        assert_eq!(peer, target);
        assert_eq!(self.elapsed, at, "send time for {:?}", &expected[..4]);
        assert_eq!(packet, expected, "packet sent at {at:?}");
        Ok(())
    }

    fn receive_until(&mut self, deadline: Option<Instant>) -> io::Result<Option<Datagram>> {
        let until = deadline.map(|time| time.duration_since(self.start));
        // All replies queued at the deadline precede the timeout.
        if self
            .replies
            .front()
            .is_some_and(|(at, ..)| until.is_none_or(|end| *at <= end))
        {
            let (at, item) = self.replies.pop_front().expect("queued reply");
            assert!(at >= self.elapsed, "replies must be in time order");
            self.elapsed = at;
            return item.map(Some);
        }
        self.elapsed = until.expect("unlimited listener exhausted the script");
        Ok(None)
    }
}

#[test]
fn a_later_ack_can_resend_only_strictly_before_the_deadline() {
    let firmware = image(1);
    let before = INTERVAL - TICK;
    let after = INTERVAL + TICK;
    for (at, expected_times) in [
        (before, vec![Duration::ZERO, before]),
        (INTERVAL, vec![Duration::ZERO]),
        // A timeout starts a new interval with its own early resend.
        (after, vec![Duration::ZERO, INTERVAL, after]),
    ] {
        let mut script = Script::new();
        script.ack(at, REQUESTER, 2);
        script.ack(at, REQUESTER, 1);
        for time in expected_times {
            script
                .expected
                .push_back((time, REQUESTER, data_packet(1, firmware.bytes())));
        }
        script.check(
            &firmware,
            SessionEnd::Completed {
                acknowledged_by: REQUESTER,
            },
        );
    }
}

#[derive(Clone, Debug, ephyra::Arbitrary)]
enum Packet {
    StaleAck,
    LaterAck,
    AckFromOtherIp,
    ReadRequest,
}

#[derive(Clone, Debug, Default, ephyra::Arbitrary)]
struct Interval {
    #[ephyra(gen = gens::vec(ephyra::any::<Packet>()).len(0..=4))]
    before_deadline: Vec<Packet>,
    later_ack_at_deadline: bool,
    current_ack_at_deadline: bool,
}

#[ephyra::test(tests = 512, seed = 69)]
fn read_session_follows_the_ack_and_timeout_schedule(
    #[ephyra(gen = gens::pick_from(vec![1usize, 511, 512, 513, 1023, 1024, 1025]))]
    image_len: usize,
    #[ephyra(gen = gens::vec(ephyra::any::<Interval>()).len(1..=7))] intervals: Vec<Interval>,
) {
    let firmware = image(image_len);
    let mut script = Script::new();
    let ack_sender = SocketAddr::from((HOST, 4000));
    let other = SocketAddr::from(([192, 0, 2, 21], 3000));
    let mut block = 1u16;
    let mut timeouts = 0;
    let mut start = Duration::ZERO;
    let mut intervals = intervals.into_iter();

    // Each interval either advances one block or spends one of the five timeouts.
    // Once the script ends the requester stays silent.
    let expected_end = loop {
        let offset = usize::from(block - 1) * 512;
        let end = (offset + 512).min(image_len);
        let data = data_packet(block, &firmware.bytes()[offset..end]);
        script.expected.push_back((start, REQUESTER, data.clone()));
        let deadline = start + INTERVAL;
        let interval = intervals.next().unwrap_or_default();
        let first_later_ack = interval
            .before_deadline
            .iter()
            .position(|packet| matches!(packet, Packet::LaterAck));
        for (index, packet) in interval.before_deadline.iter().enumerate() {
            let at = start + Duration::from_millis(100 * (index as u64 + 1));
            match packet {
                Packet::StaleAck => script.ack(at, REQUESTER, block - 1),
                Packet::LaterAck => script.ack(at, REQUESTER, block + 1),
                Packet::AckFromOtherIp => script.ack(at, other, block),
                Packet::ReadRequest => script.queue(at, Port::Listener, REQUESTER, READ_REQUEST),
            }
            if first_later_ack == Some(index) {
                script.expected.push_back((at, REQUESTER, data.clone()));
            }
        }
        if interval.later_ack_at_deadline {
            script.ack(deadline, REQUESTER, block + 1);
        }
        if interval.current_ack_at_deadline {
            script.ack(deadline, ack_sender, block);
            if end - offset < 512 {
                break SessionEnd::Completed {
                    acknowledged_by: ack_sender,
                };
            }
            block += 1;
        } else {
            timeouts += 1;
        }
        if timeouts == 5 {
            script
                .expected
                .push_back((deadline, REQUESTER, DROP_SESSION.to_vec()));
            break SessionEnd::Dropped {
                block,
                send_error: None,
            };
        }
        start = deadline;
    };

    script.check(&firmware, expected_end);
}

#[test]
fn the_fifth_timeout_drops_the_session_and_listening_starts_a_fresh_budget() {
    let s = Duration::from_secs;
    let fresh = SocketAddr::from((HOST, 4000));
    let firmware = image(513);
    let first = data_packet(1, &firmware.bytes()[..512]);
    let last = data_packet(2, &firmware.bytes()[512..]);
    for stale_first in [true, false] {
        let mut script = Script::new();
        // An idle RRQ on the transfer socket and an active RRQ on the listener
        // cannot become the next session.
        script.queue(s(0), Port::Transfer, fresh, READ_REQUEST);
        script.queue(s(0), Port::Listener, REQUESTER, READ_REQUEST);
        script.queue(s(1), Port::Listener, fresh, READ_REQUEST);
        script.ack(s(5), REQUESTER, 1);
        for at in [0, 2, 4] {
            script.expected.push_back((s(at), REQUESTER, first.clone()));
        }
        for at in [5, 7, 9] {
            script.expected.push_back((s(at), REQUESTER, last.clone()));
        }
        script
            .expected
            .push_back((s(11), REQUESTER, DROP_SESSION.to_vec()));

        // Once the second RRQ is accepted, an old same-IP ACK cannot be
        // distinguished from a new one. Before the RRQ it is discarded.
        if stale_first {
            script.ack(s(12), REQUESTER, 1);
        }
        script.queue(s(12), Port::Listener, fresh, READ_REQUEST);
        script.expected.push_back((s(12), fresh, first.clone()));
        let second = if stale_first {
            script.expected.push_back((s(14), fresh, first.clone()));
            script.ack(s(15), fresh, 1);
            s(15)
        } else {
            script.ack(s(12), REQUESTER, 1);
            s(12)
        };
        script.expected.push_back((second, fresh, last.clone()));
        script
            .expected
            .push_back((second + INTERVAL, fresh, last.clone()));
        script.queue(second + s(3), Port::Listener, REQUESTER, b"\0\x04\0\x02");
        let mut events = Vec::new();
        let result = run_service(&mut script, &firmware, Timing::STANDARD, &mut |e| {
            events.push(e)
        })
        .unwrap();
        assert_eq!(
            result,
            TransferCompletion {
                requester: fresh,
                acknowledged_by: REQUESTER
            }
        );
        assert_eq!(
            events,
            [
                Event::ReadRequest {
                    from: REQUESTER,
                    filename: "device-request.bin".into()
                },
                Event::SessionDropped {
                    peer: REQUESTER,
                    block: 2,
                    send_error: None
                },
                Event::ReadRequest {
                    from: fresh,
                    filename: "device-request.bin".into()
                },
            ]
        );
        assert!(script.expected.is_empty() && script.replies.is_empty());
    }
}

#[test]
fn listener_timeout_peer_abort_and_receive_failure_are_distinct() {
    let firmware = image(1);
    let mut script = Script::new();
    let timing = Timing {
        request_timeout: Some(INTERVAL),
        ..Timing::STANDARD
    };
    script.ack(TICK, REQUESTER, 1);
    let err = run_service(&mut script, &firmware, timing, &mut |_| {
        panic!("unexpected read")
    })
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(script.elapsed, INTERVAL);
    for active in [false, true] {
        let mut script = Script::new();
        if active {
            script.queue(Duration::ZERO, Port::Listener, REQUESTER, READ_REQUEST);
            script.expected.push_back((
                Duration::ZERO,
                REQUESTER,
                data_packet(1, firmware.bytes()),
            ));
        }
        script
            .replies
            .push_back((TICK, Err(io::Error::other("reader failed"))));
        let err = run_service(&mut script, &firmware, Timing::STANDARD, &mut |_| {}).unwrap_err();
        assert_eq!(err.to_string(), "reader failed");
    }
    let mut script = Script::new();
    script.queue(Duration::ZERO, Port::Listener, REQUESTER, READ_REQUEST);
    script
        .expected
        .push_back((Duration::ZERO, REQUESTER, data_packet(1, firmware.bytes())));
    script.queue(TICK, Port::Listener, REQUESTER, b"\0\x05\0\x03Disk full\0");
    let err = run_service(&mut script, &firmware, Timing::STANDARD, &mut |_| {}).unwrap_err();
    assert!(err.to_string().contains("Disk full"));
}
