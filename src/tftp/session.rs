//! Read-session policy. The adapter supplies observations and performs each
//! requested send. No socket, inbox, clock read or sleep belongs here.

use super::{
    BLOCK_SIZE, Datagram, FirmwareImage, Port, Reply, SessionEnd, Timing, read_reply,
    read_request_filename,
};
use std::net::SocketAddr;
use std::time::Instant;

/// Only a read on the listener starts an idle session.
pub(super) fn request(datagram: Datagram) -> Option<(SocketAddr, String)> {
    if datagram.port != Port::Listener {
        return None;
    }
    read_request_filename(&datagram.bytes).map(|name| (datagram.from, name))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Transmission {
    /// Arm an interval after the send attempt, even if the send fails.
    Ordinary,
    /// Keep the original deadline and consume this interval's early resend.
    Early(Instant),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Wait {
    pub deadline: Instant,
    resent_early: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Action {
    Send(Transmission),
    Wait(Wait),
    Finish(SessionEnd),
    Abort {
        from: SocketAddr,
        code: u16,
        message: String,
    },
}

pub(super) struct Session<'a> {
    requester: SocketAddr,
    image: &'a [u8],
    timing: Timing,
    block: u16,
    timeouts: u32,
    send_error: Option<String>,
}

impl<'a> Session<'a> {
    pub fn new(requester: SocketAddr, image: &'a FirmwareImage, timing: Timing) -> Self {
        Self {
            requester,
            image: image.bytes(),
            timing,
            block: 1,
            timeouts: 0,
            send_error: None,
        }
    }

    /// Empty at the end of an exact multiple. That block also needs an ACK.
    pub fn data(&self) -> (u16, &[u8]) {
        let offset = usize::from(self.block - 1) * BLOCK_SIZE;
        (
            self.block,
            &self.image[offset..self.image.len().min(offset + BLOCK_SIZE)],
        )
    }

    pub fn sent(&mut self, send: Transmission, error: Option<String>, now: Instant) -> Action {
        if error.is_some() {
            self.send_error = error;
        }
        let wait = match send {
            Transmission::Ordinary => Wait {
                deadline: now + self.timing.retransmit_interval,
                resent_early: false,
            },
            Transmission::Early(deadline) => Wait {
                deadline,
                resent_early: true,
            },
        };
        Action::Wait(wait)
    }

    pub fn classify(&self, packet: &Datagram) -> Option<Reply> {
        read_reply(&packet.bytes, packet.from, self.requester, self.block)
    }

    /// Both ports carry replies while active. A queued expected ACK wins
    /// even if the clock now reads at or past the deadline.
    pub fn received(
        &mut self,
        wait: Wait,
        from: SocketAddr,
        reply: Option<Reply>,
        now: Instant,
    ) -> Action {
        match reply {
            Some(Reply::Acknowledged) if self.data().1.len() < BLOCK_SIZE => {
                Action::Finish(SessionEnd::Completed {
                    acknowledged_by: from,
                })
            }
            Some(Reply::Acknowledged) => {
                // FirmwareImage reserves room for the terminal block.
                self.block += 1;
                self.send_error = None;
                Action::Send(Transmission::Ordinary)
            }
            Some(Reply::LaterBlock) if !wait.resent_early && now < wait.deadline => {
                Action::Send(Transmission::Early(wait.deadline))
            }
            Some(Reply::PeerError { code, message }) => Action::Abort {
                from,
                code,
                message,
            },
            _ => Action::Wait(wait),
        }
    }

    pub fn timeout(&mut self) -> Action {
        self.timeouts += 1;
        if self.timeouts >= self.timing.timeouts_per_session {
            Action::Finish(SessionEnd::Dropped {
                block: self.block,
                send_error: self.send_error.take(),
            })
        } else {
            Action::Send(Transmission::Ordinary)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn an_empty_terminal_block_needs_its_own_ack_and_send_diagnostic() {
        let peer = SocketAddr::from(([127, 0, 0, 1], 1234));
        let image = FirmwareImage::new("exact.bin".into(), vec![42; 512]).unwrap();
        let timing = Timing {
            timeouts_per_session: 1,
            ..Timing::STANDARD
        };
        let mut session = Session::new(peer, &image, timing);
        let sent = Instant::now();
        let Action::Wait(wait) =
            session.sent(Transmission::Ordinary, Some("block one".into()), sent)
        else {
            panic!()
        };
        assert_eq!(wait.deadline, sent + Duration::from_secs(2));
        assert_eq!(
            session.received(wait, peer, Some(Reply::Acknowledged), wait.deadline),
            Action::Send(Transmission::Ordinary)
        );
        assert_eq!(session.data(), (2, &[][..]));
        let Action::Wait(wait) = session.sent(Transmission::Ordinary, None, wait.deadline) else {
            panic!()
        };
        assert_eq!(
            session.received(wait, peer, Some(Reply::LaterBlock), wait.deadline),
            Action::Wait(wait)
        );
        assert_eq!(
            session.timeout(),
            Action::Finish(SessionEnd::Dropped {
                block: 2,
                send_error: None
            })
        );
    }

    #[test]
    fn a_later_ack_retries_once_and_keeps_the_last_send_failure() {
        let peer = SocketAddr::from(([127, 0, 0, 1], 1234));
        let image = FirmwareImage::new("short.bin".into(), vec![42]).unwrap();
        let mut session = Session::new(
            peer,
            &image,
            Timing {
                timeouts_per_session: 1,
                ..Timing::STANDARD
            },
        );
        let now = Instant::now();
        let Action::Wait(wait) = session.sent(Transmission::Ordinary, None, now) else {
            panic!()
        };
        let Action::Send(send) = session.received(wait, peer, Some(Reply::LaterBlock), now) else {
            panic!()
        };
        let Action::Wait(again) = session.sent(
            send,
            Some("resend failed".into()),
            now + Duration::from_secs(1),
        ) else {
            panic!()
        };
        assert_eq!(again.deadline, wait.deadline);
        assert_eq!(
            session.received(again, peer, Some(Reply::LaterBlock), now),
            Action::Wait(again)
        );
        assert_eq!(
            session.timeout(),
            Action::Finish(SessionEnd::Dropped {
                block: 1,
                send_error: Some("resend failed".into())
            })
        );
    }
}
