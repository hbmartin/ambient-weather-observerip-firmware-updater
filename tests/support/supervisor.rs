//! Lifecycle decisions for a CLI run and its workers.

use crate::strict_client::ServerState;
use crate::test_peer::{Script, TestPeer};
use observerip_test_support::process::{Ended, Process};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub const CLI_LIMIT: Duration = Duration::from_secs(90);
/// How long the CLI may keep running once the peer is done with it.
const CLI_GRACE: Duration = Duration::from_secs(5);
/// How long a relay stays after its client exits, for the updater to take the
/// client's last ACK and exit: the updater's budget for the last block, five
/// 2 s timers, and a margin.
pub const SETTLE_LIMIT: Duration = Duration::from_secs(12);

/// How a CLI run ended, judged from its reaped status. A CLI still running at
/// its limit fails the test instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Termination {
    /// It exited on its own, or a signal other than the runner's ended it.
    Exited,
    /// The runner killed it, still running [`CLI_GRACE`] after the peer was
    /// done.
    StoppedAfterPeer,
}

/// What the test tells the peer's threads.
#[derive(Debug, Default)]
pub struct Signals {
    /// The CLI has exited: nothing more will come from it.
    updater_exited: AtomicBool,
    /// Stop at once, killing a client the peer runs.
    cancel: AtomicBool,
}

impl Signals {
    pub fn note_exit(&self) {
        self.updater_exited.store(true, Ordering::Relaxed);
    }
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn updater_exited(&self) -> bool {
        self.updater_exited.load(Ordering::Relaxed)
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// The updater as a strict client sees it.
    pub fn server_state(&self) -> ServerState {
        if self.cancelled() {
            ServerState::Cancelled
        } else if self.updater_exited() {
            ServerState::Exited
        } else {
            ServerState::Running
        }
    }

    /// The CLI has exited or the peer was cancelled: waiting for the CLI is
    /// over.
    pub fn over(&self) -> bool {
        self.updater_exited() || self.cancelled()
    }

    /// Waits until the CLI has exited, the peer was cancelled, or `limit`
    /// passes.
    fn wait_for_updater(&self, limit: Duration) {
        let deadline = Instant::now() + limit;
        while !self.over() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
    }
}

pub fn run_limit(script: &Script) -> Duration {
    match script {
        Script::Client { limit, .. } => CLI_LIMIT.max(*limit + CLI_GRACE * 6),
        _ => CLI_LIMIT,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Wait,
    Exited,
    GraceExpired,
    Deadline,
}

struct Run {
    deadline: Instant,
    peer_done: Option<Instant>,
}

impl Run {
    fn observe(&mut self, now: Instant, running: bool, done: bool) -> Action {
        if !running {
            return Action::Exited;
        }
        if done && now > *self.peer_done.get_or_insert(now) + CLI_GRACE {
            return Action::GraceExpired;
        }
        if now > self.deadline {
            return Action::Deadline;
        }
        Action::Wait
    }
}

pub fn run_cli(
    command: &mut Command,
    limit: Duration,
    args: &[&str],
    peer: Option<&TestPeer>,
) -> (Output, Termination) {
    let mut child = Process::spawn("observerip", command);
    let mut run = Run {
        deadline: Instant::now() + limit,
        peer_done: None,
    };
    let action = loop {
        let running = child.running();
        let action = run.observe(Instant::now(), running, peer.is_some_and(TestPeer::is_done));
        if action != Action::Wait {
            break action;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let (output, ended) = child.finish().expect("reaping observerip");
    if let Some(peer) = peer {
        peer.note_updater_exit();
    }
    let termination = match (action, ended) {
        (_, Ended::Exited) => Termination::Exited,
        (Action::GraceExpired, Ended::Killed) => Termination::StoppedAfterPeer,
        _ => panic!("observerip {args:?} ran past {limit:?} with {output:?}"),
    };
    (output, termination)
}

/// The peer has its own drain budget starting when finish is requested.
/// Return whether the supervisor had to cancel it.
pub fn finish_peer(peer: &TestPeer, limit: Duration) -> bool {
    peer.note_updater_exit();
    let deadline = Instant::now() + limit;
    while !peer.is_done() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let timed_out = !peer.is_done();
    if timed_out {
        peer.cancel();
    }
    timed_out
}

/// Client stop reasons remain distinct even when both require group cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientStop {
    Cancelled,
    TimedOut,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClientAction {
    MarkExit,
    Poll,
    Stop(ClientStop),
}

/// Observe the marker only once and let the client finish writing after it.
pub struct Client {
    deadline: Instant,
    marked: bool,
}

impl Client {
    pub fn start(now: Instant, limit: Duration) -> Self {
        Self {
            deadline: now + limit,
            marked: false,
        }
    }

    pub fn observe(&mut self, now: Instant, server: ServerState) -> ClientAction {
        if matches!(server, ServerState::Cancelled) {
            ClientAction::Stop(ClientStop::Cancelled)
        } else if now >= self.deadline {
            ClientAction::Stop(ClientStop::TimedOut)
        } else if !self.marked && matches!(server, ServerState::Exited) {
            self.marked = true;
            ClientAction::MarkExit
        } else {
            ClientAction::Poll
        }
    }
}

/// A client may exit while its last ACK is still in flight. Keep its relay
/// running until the server exits, cancellation, or the settlement deadline.
pub fn settle(
    signals: &Signals,
    proxy: crate::impairment::Proxy,
) -> std::io::Result<crate::impairment::Observed> {
    signals.wait_for_updater(SETTLE_LIMIT);
    proxy.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grace_begins_at_first_observation_and_exit_wins_at_shutdown() {
        let start = Instant::now();
        let mut run = Run {
            deadline: start + CLI_LIMIT,
            peer_done: None,
        };
        assert_eq!(run.observe(start, true, false), Action::Wait);
        let done = start + Duration::from_secs(1);
        assert_eq!(run.observe(done, true, true), Action::Wait);
        assert_eq!(run.observe(done + CLI_GRACE, true, true), Action::Wait);
        let later = done + CLI_GRACE + Duration::from_nanos(1);
        assert_eq!(run.observe(later, true, true), Action::GraceExpired);
        assert_eq!(run.observe(later, false, true), Action::Exited);
        assert_eq!(
            run.observe(start + CLI_LIMIT + CLI_GRACE, true, false),
            Action::Deadline
        );
    }

    #[test]
    fn client_observes_the_exit_once_and_still_has_its_own_budget() {
        let now = Instant::now();
        let mut client = Client::start(now, CLI_GRACE);
        assert_eq!(
            client.observe(now, ServerState::Running),
            ClientAction::Poll
        );
        assert_eq!(
            client.observe(now, ServerState::Exited),
            ClientAction::MarkExit
        );
        assert_eq!(client.observe(now, ServerState::Exited), ClientAction::Poll);
        assert_eq!(
            client.observe(now + CLI_GRACE, ServerState::Exited),
            ClientAction::Stop(ClientStop::TimedOut)
        );
        let mut cancelled = Client::start(now, CLI_GRACE);
        assert_eq!(
            cancelled.observe(now, ServerState::Cancelled),
            ClientAction::Stop(ClientStop::Cancelled)
        );
    }
}
