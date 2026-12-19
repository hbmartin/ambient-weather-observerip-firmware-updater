//! A **Loopback test peer** that the real `observerip` binary talks to over UDP:
//! it answers Searches for scripted modules, takes the Upgrade request, then
//! fetches the image over TFTP the way the script says.
//!
//! The test tells the peer when the CLI has exited, which ends what only the
//! CLI could answer: Searches, the wait for the Upgrade request, and a
//! session's wait for its outcome. The peer still takes what already reached
//! its sockets, so that a test sees an Upgrade request sent just before the
//! CLI exited. A TFTP client the peer runs is not stopped by the CLI's exit:
//! it may still have its file to write. Only a cancel stops it early, when the
//! peer is dropped or does not finish within its script's limit. Dropping the
//! peer cancels it and waits for its threads, which closes its sockets.

use std::fs::{self, File};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::impairment::{Impairment, Observed, Proxy};
use crate::strict_client::{self, ClientTiming, ServerState};

/// The 4.6.2 image's Search reply, which the peer fills in for each module.
const SEARCH_REPLY: &[u8] = include_bytes!("../fixtures/search-reply-4.6.2.bin");
const SEARCH_REQUEST: &[u8] = b"ASIXXISA\0";
const SEARCH_PORT: u16 = 25_122;
const UPGRADE_PORT: u16 = 25_124;
const TFTP_PORT: u16 = 69;
const BLOCK_SIZE: usize = 512;
/// The ERROR the updater sends when it drops a session: code 0 and
/// `Drop session`, without a trailing NUL.
pub const DROP_SESSION: &[u8] = b"\0\x05\0\0Drop session";
/// How often the peer's threads look up from a socket to see if they should stop.
const POLL: Duration = Duration::from_millis(50);
/// How long the peer waits for the CLI at each step.
const STEP_LIMIT: Duration = Duration::from_secs(30);
/// How long a relay stays after its client exits, for the updater to take the
/// client's last ACK and exit: the updater's budget for the last block, five
/// 2 s timers, and a margin.
const SETTLE_LIMIT: Duration = Duration::from_secs(12);

/// A module the peer answers Searches for.
#[derive(Clone, Copy, Debug)]
pub struct Module {
    pub mac: [u8; 6],
    pub address: Ipv4Addr,
    pub name: &'static str,
}

impl Module {
    fn search_reply(&self) -> Vec<u8> {
        let mut reply = SEARCH_REPLY.to_vec();
        reply[0x0A..0x1A].fill(0);
        reply[0x0A..0x0A + self.name.len()].copy_from_slice(self.name.as_bytes());
        reply[0x1A..0x20].copy_from_slice(&self.mac);
        reply[0x22..0x26].copy_from_slice(&self.address.octets());
        reply
    }
}

/// Where the peer sends its Search replies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SearchReplies {
    /// To the Search's source.
    Unicast,
    /// To 255.255.255.255 at the Search's source port, as the 4.6.2 image
    /// does, from `address`:0 (the peer's address on the veth link). Only for
    /// an isolated network namespace: elsewhere it would reach the LAN.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    LimitedBroadcast { address: Ipv4Addr },
}

/// What the peer does with the image once it has the Upgrade request.
#[derive(Clone, Debug)]
pub enum Script {
    /// Fetch the whole image, acknowledging each block once.
    Fetch,
    /// Answer DATA `block` with a TFTP ERROR.
    Abort {
        block: u16,
        code: u16,
        message: &'static str,
    },
    /// Stop acknowledging at DATA `block`. Once the updater drops the session,
    /// fetch the whole image with a fresh read request from another port.
    Stall { block: u16 },
    /// Fetch with a strict client through an **Impairment proxy**, starting a
    /// fresh session through a fresh proxy after each one that does not end
    /// with the updater's exit, up to `sessions` in all. The client stays
    /// after the last block until the updater exits, drops the session, or
    /// its dally runs out. With `lose_first_end`, the first session's proxy
    /// also loses every ACK of the last block and the first ERROR.
    Impaired {
        impairment: Impairment,
        seed: u64,
        timing: ClientTiming,
        sessions: usize,
        lose_first_end: bool,
    },
    /// Run a TFTP client: `sh -c COMMAND sh HOST PORT OUTPUT MARKER` in
    /// `directory`, where OUTPUT is a file name in it and MARKER a file in it
    /// that appears once the updater has exited. With `relay`, the client talks to a
    /// recording relay in front of the updater; otherwise to the updater's
    /// port 69. The whole process group is killed after `limit`. A relay
    /// stays after the client exits, until the updater exits too or
    /// [`SETTLE_LIMIT`] passes.
    Client {
        command: String,
        directory: PathBuf,
        relay: bool,
        limit: Duration,
    },
}

/// How the scripted client ended its read attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The direct client sent its final acknowledgment.
    FinalAck,
    /// The direct client sent an ERROR.
    Aborted,
    /// The client finished receiving and observed the updater exit.
    Settled,
    /// The strict client heard nothing for its give-up time.
    GaveUp,
    /// The updater sent its Drop session ERROR.
    Dropped,
    /// The client had every byte, but in its whole dally the updater neither
    /// exited nor dropped the session: the last ACK may never have arrived.
    Unresolved,
    /// The updater exited before the client had every byte.
    UpdaterExited,
}

/// One scripted read attempt. Only the CLI can say whether it accepted an ACK.
#[derive(Debug)]
pub struct Attempt {
    pub number: usize,
    pub requester: SocketAddr,
    pub bytes: Vec<u8>,
    pub final_ack_sent: bool,
    pub stop: Stop,
    pub relay: Option<Observed>,
    pub stalled_copies: usize,
    pub error: Option<Vec<u8>>,
}

/// A client command may fail before sending anything. Do not manufacture a
/// requester for a direct command, or a read for an empty relay trace.
#[derive(Debug)]
pub struct External {
    pub run: ClientRun,
    pub route: Route,
}

#[derive(Debug)]
pub enum Route {
    Direct,
    Relayed {
        requester: SocketAddr,
        observed: Observed,
    },
}

impl Route {
    pub fn observation(&self) -> Option<&Observed> {
        match self {
            Self::Direct => None,
            Self::Relayed { observed, .. } => Some(observed),
        }
    }
}

/// What a [`Script::Client`] command did.
#[derive(Debug)]
pub struct ClientRun {
    /// `None` if the command was killed: it ran past its limit, or the peer
    /// was cancelled.
    pub status: Option<ExitStatus>,
    /// What it wrote to stdout and stderr.
    pub output: String,
    /// The file it wrote, if any.
    pub bytes: Option<Vec<u8>>,
    /// Why killing the command's process group failed, if it did. Only the
    /// shell was killed then.
    pub cleanup_error: Option<String>,
}

/// What the peer saw.
#[derive(Debug, Default)]
pub struct Report {
    /// Where each Search came from.
    pub searches: Vec<SocketAddr>,
    /// The Upgrade request and its source.
    pub upgrade: Option<(Vec<u8>, SocketAddr)>,
    pub attempts: Vec<Attempt>,
    pub external: Option<External>,
}

impl Report {
    /// A settled read can support a CLI completion claim only for this
    /// requester and only if all previous attempts ended without settling.
    pub fn settled(&self) -> Option<&Attempt> {
        let (last, earlier) = self.attempts.split_last()?;
        (last.stop == Stop::Settled
            && last.final_ack_sent
            && last.error.is_none()
            && last.relay.as_ref()?.lost_error.is_none()
            && last.relay.as_ref()?.final_acknowledged
            && self
                .attempts
                .iter()
                .enumerate()
                .all(|(i, a)| a.number == i + 1)
            && earlier.iter().all(|a| a.stop != Stop::Settled))
        .then_some(last)
    }
}

/// What the test tells the peer's threads.
#[derive(Debug, Default)]
struct Signals {
    /// The CLI has exited: nothing more will come from it.
    updater_exited: AtomicBool,
    /// Stop at once, killing a client the peer runs.
    cancel: AtomicBool,
}

impl Signals {
    fn updater_exited(&self) -> bool {
        self.updater_exited.load(Ordering::Relaxed)
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// The updater as a strict client sees it.
    fn server_state(&self) -> ServerState {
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
    fn over(&self) -> bool {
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

pub struct TestPeer {
    signals: Arc<Signals>,
    /// How long [`TestPeer::finish`] waits for the script before cancelling.
    limit: Duration,
    search: Option<JoinHandle<io::Result<Vec<SocketAddr>>>>,
    upgrade: Option<JoinHandle<io::Result<Report>>>,
}

impl TestPeer {
    /// Answers Searches that reach `search_bind`:25122 for `modules`, and takes
    /// one Upgrade request on `address`:25124, from which it fetches the image
    /// from `host`:69 as `script` says.
    pub fn start(
        search_bind: Ipv4Addr,
        address: Ipv4Addr,
        host: Ipv4Addr,
        modules: Vec<Module>,
        script: Script,
    ) -> io::Result<Self> {
        Self::start_with_replies(
            search_bind,
            address,
            host,
            modules,
            script,
            SearchReplies::Unicast,
        )
    }

    /// [`TestPeer::start`], sending Search replies as `replies` says.
    pub fn start_with_replies(
        search_bind: Ipv4Addr,
        address: Ipv4Addr,
        host: Ipv4Addr,
        modules: Vec<Module>,
        script: Script,
        replies: SearchReplies,
    ) -> io::Result<Self> {
        let signals = Arc::new(Signals::default());
        // Each step of a script ends on its own within this, once the CLI
        // has exited.
        let limit = match &script {
            Script::Client { limit, .. } => *limit + SETTLE_LIMIT,
            Script::Impaired { timing, .. } => {
                timing.give_up.max(timing.dally) + timing.drain + POLL * 10
            }
            Script::Fetch | Script::Abort { .. } | Script::Stall { .. } => STEP_LIMIT,
        };
        let search_socket = bind(search_bind, SEARCH_PORT)?;
        let reply_socket = match replies {
            SearchReplies::Unicast => None,
            SearchReplies::LimitedBroadcast { address } => {
                let socket = bind(address, 0)?;
                socket.set_broadcast(true)?;
                Some(socket)
            }
        };
        let upgrade_socket = bind(address, UPGRADE_PORT)?;
        let search = {
            let signals = Arc::clone(&signals);
            thread::spawn(move || {
                answer_searches(&search_socket, reply_socket.as_ref(), &modules, &signals)
            })
        };
        let upgrade = {
            let signals = Arc::clone(&signals);
            thread::spawn(move || take_upgrade(&upgrade_socket, address, host, script, &signals))
        };
        Ok(Self {
            signals,
            limit,
            search: Some(search),
            upgrade: Some(upgrade),
        })
    }

    /// The peer has run its script, or stopped waiting for the Upgrade request.
    pub fn is_done(&self) -> bool {
        self.upgrade.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Tells the peer that the CLI has exited.
    pub fn note_updater_exit(&self) {
        self.signals.updater_exited.store(true, Ordering::Relaxed);
    }

    /// Notes that the CLI has exited, lets the script end on its own, and
    /// returns what the peer saw. A script that has not ended within its limit
    /// is cancelled, and that is an [`io::ErrorKind::TimedOut`] error whatever
    /// the threads then return. An error from the upgrade thread means the CLI
    /// did not do what the script expected.
    pub fn finish(mut self) -> io::Result<Report> {
        self.note_updater_exit();
        let deadline = Instant::now() + self.limit;
        while !self.is_done() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        let timed_out = !self.is_done();
        if timed_out {
            self.signals.cancel.store(true, Ordering::Relaxed);
        }
        let searches = self
            .search
            .take()
            .expect("running")
            .join()
            .expect("search thread");
        let report = self
            .upgrade
            .take()
            .expect("running")
            .join()
            .expect("upgrade thread");
        if timed_out {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "the peer's script did not end within {:?} and was cancelled: {report:?}",
                    self.limit
                ),
            ));
        }
        let mut report = report?;
        report.searches = searches?;
        Ok(report)
    }
}

impl Drop for TestPeer {
    /// Cancels the threads and waits for them, so that the fixed ports are
    /// free for the next test.
    fn drop(&mut self) {
        self.signals.cancel.store(true, Ordering::Relaxed);
        if let Some(search) = self.search.take() {
            let _ = search.join();
        }
        if let Some(upgrade) = self.upgrade.take() {
            let _ = upgrade.join();
        }
    }
}

fn bind(address: Ipv4Addr, port: u16) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind((address, port))
        .map_err(|error| io::Error::new(error.kind(), format!("{address}:{port}: {error}")))?;
    socket.set_read_timeout(Some(POLL))?;
    Ok(socket)
}

/// The next datagram, or `None` once waiting for the CLI is over and nothing
/// is left in the socket. That is read before each wait, so a datagram that
/// arrived before the CLI exited is still returned.
fn receive(socket: &UdpSocket, signals: &Signals) -> io::Result<Option<(Vec<u8>, SocketAddr)>> {
    loop {
        let stopping = signals.over();
        if let Some(datagram) = receive_once(socket)? {
            return Ok(Some(datagram));
        }
        if stopping {
            return Ok(None);
        }
    }
}

/// An error that ends a step because the test cancelled the peer.
fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "the test cancelled the peer")
}

/// An error that ends a step because the CLI exited while the peer waited
/// for it.
fn updater_gone() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "the CLI exited while the peer waited for it",
    )
}

fn answer_searches(
    socket: &UdpSocket,
    broadcast_from: Option<&UdpSocket>,
    modules: &[Module],
    signals: &Signals,
) -> io::Result<Vec<SocketAddr>> {
    let mut searches = Vec::new();
    while let Some((request, from)) = receive(socket, signals)? {
        if request != SEARCH_REQUEST {
            continue;
        }
        searches.push(from);
        for module in modules {
            // A reply the CLI has stopped listening for is not an error here.
            let _ = match broadcast_from {
                None => socket.send_to(&module.search_reply(), from),
                Some(sender) => {
                    sender.send_to(&module.search_reply(), (Ipv4Addr::BROADCAST, from.port()))
                }
            };
        }
    }
    Ok(searches)
}

fn take_upgrade(
    socket: &UdpSocket,
    address: Ipv4Addr,
    host: Ipv4Addr,
    script: Script,
    signals: &Signals,
) -> io::Result<Report> {
    let mut report = Report::default();
    let Some((request, from)) = receive(socket, signals)? else {
        return Ok(report);
    };
    report.upgrade = Some((request, from));
    if signals.over() {
        // It arrived as the CLI exited: nobody is left to serve the image.
        return Ok(report);
    }
    let server = SocketAddr::from((host, TFTP_PORT));
    match script {
        Script::Fetch => fetch_once(address, server, None, None, signals, &mut report)?,
        Script::Abort {
            block,
            code,
            message,
        } => fetch_once(
            address,
            server,
            None,
            Some((block, code, message)),
            signals,
            &mut report,
        )?,
        Script::Stall { block } => {
            fetch_once(address, server, Some(block), None, signals, &mut report)?;
            fetch_once(address, server, None, None, signals, &mut report)?;
        }
        Script::Impaired {
            impairment,
            seed,
            timing,
            sessions,
            lose_first_end,
        } => {
            for session in 0..sessions {
                if signals.over() {
                    break;
                }
                let seed = seed + session as u64;
                let proxy = if lose_first_end && session == 0 {
                    Proxy::start_losing_end(address, server, impairment, seed)?
                } else {
                    Proxy::start(address, server, impairment, seed)?
                };
                let client = bind(address, 0)?;
                let fetched = strict_client::fetch(
                    &client,
                    proxy.request,
                    "peer-request.bin",
                    timing,
                    &|| signals.server_state(),
                )?;
                let requester = proxy.upstream;
                let relay = proxy.finish()?;
                let stop = match fetched.error.as_deref() {
                    Some(DROP_SESSION) => Stop::Dropped,
                    Some(error) => {
                        return Err(io::Error::other(format!(
                            "the updater sent {error:02x?}, not its Drop session ERROR"
                        )));
                    }
                    None if fetched.server_exited => Stop::UpdaterExited,
                    None if !fetched.complete => Stop::GaveUp,
                    None if fetched.settled => Stop::Settled,
                    None => Stop::Unresolved,
                };
                report.attempts.push(Attempt {
                    number: session + 1,
                    requester,
                    bytes: fetched.bytes,
                    final_ack_sent: fetched.complete,
                    stop,
                    relay: Some(relay),
                    stalled_copies: 0,
                    error: fetched.error,
                });
                if matches!(stop, Stop::Settled | Stop::UpdaterExited) {
                    break;
                }
            }
            if signals.cancelled() {
                return Err(cancelled());
            }
        }
        Script::Client {
            command,
            directory,
            relay,
            limit,
        } => {
            let proxy = if relay {
                Some(Proxy::start(address, server, Impairment::NONE, 0)?)
            } else {
                None
            };
            let target = proxy.as_ref().map_or(server, |proxy| proxy.request);
            let run = run_client(&command, target, &directory, limit, signals)?;
            let route = if let Some(proxy) = proxy {
                // The client may have sent its last ACK just before it
                // exited: relay until the updater has taken it and exited.
                signals.wait_for_updater(SETTLE_LIMIT);
                Route::Relayed {
                    requester: proxy.upstream,
                    observed: proxy.finish()?,
                }
            } else {
                Route::Direct
            };
            report.external = Some(External { run, route });
        }
    }
    Ok(report)
}

fn fetch_once(
    address: Ipv4Addr,
    server: SocketAddr,
    stall: Option<u16>,
    abort: Option<(u16, u16, &str)>,
    signals: &Signals,
    report: &mut Report,
) -> io::Result<()> {
    let client = bind(address, 0)?;
    let attempt = fetch(
        &client,
        server,
        stall,
        abort,
        signals,
        report.attempts.len() + 1,
    )?;
    report.attempts.push(attempt);
    Ok(())
}

/// The file a [`Script::Client`] command writes, in its directory.
pub const CLIENT_OUTPUT: &str = "fetched.bin";
/// The file that appears in a [`Script::Client`] command's directory once the
/// updater has exited.
pub const UPDATER_EXITED: &str = "updater-exited";
/// Where a [`Script::Client`] command's stdout and stderr go.
const CLIENT_LOG: &str = "client.log";

/// Runs `command` until it exits, the peer is cancelled, or `limit` passes.
/// The CLI's exit does not stop it: a client may write its file after it
/// acknowledges the last block. Once the CLI has exited, [`UPDATER_EXITED`]
/// appears in `directory`, for a command that waits for it. A command that
/// exits on its own is only reaped: what it started and left running is not
/// stopped. A command still running when the wait ends, also on an error, is
/// stopped with its process group, or alone if the group cannot be, and
/// reaped before this returns.
///
/// # Errors
///
/// An error that ended the wait, together with any error from stopping or
/// reaping the command. A group that could not be stopped when nothing else
/// failed is in [`ClientRun::cleanup_error`].
fn run_client(
    command: &str,
    server: SocketAddr,
    directory: &Path,
    limit: Duration,
    signals: &Signals,
) -> io::Result<ClientRun> {
    run_client_with(command, server, directory, limit, signals, kill_group)
}

/// [`run_client`] with `kill` in place of [`kill_group`], so that a test can
/// make stopping the group fail.
fn run_client_with(
    command: &str,
    server: SocketAddr,
    directory: &Path,
    limit: Duration,
    signals: &Signals,
    kill: impl Fn(u32) -> Result<(), String>,
) -> io::Result<ClientRun> {
    let output = directory.join(CLIENT_OUTPUT);
    let marker = directory.join(UPDATER_EXITED);
    for stale in [&output, &marker] {
        match fs::remove_file(stale) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    let log = File::create(directory.join(CLIENT_LOG))?;
    let mut child = Command::new("sh")
        .args(["-c", command, "sh"])
        .arg(server.ip().to_string())
        .arg(server.port().to_string())
        .arg(CLIENT_OUTPUT)
        .arg(UPDATER_EXITED)
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        // Its own process group, so that a timeout stops every process it
        // started, such as QEMU under a driver script.
        .process_group(0)
        .spawn()?;
    let deadline = Instant::now() + limit;
    let mut status = None;
    let mut marked = false;
    // An error here must not leave the command running: it ends the wait,
    // and is returned once the command is stopped and reaped.
    let mut failed = None;
    while Instant::now() < deadline && !signals.cancelled() {
        if !marked && signals.updater_exited() {
            if let Err(error) = File::create(&marker) {
                failed = Some(io::Error::new(
                    error.kind(),
                    format!("creating {}: {error}", marker.display()),
                ));
                break;
            }
            marked = true;
        }
        match child.try_wait() {
            Ok(None) => {}
            Ok(exited) => {
                status = exited;
                break;
            }
            Err(error) => {
                failed = Some(error);
                break;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    let mut cleanup_error = None;
    let mut shell_error = None;
    if status.is_none() {
        // The child is not reaped yet, so its group ID is still its own:
        // stop the shell and everything it started. Failing that, stop the
        // shell, so that the wait below cannot block.
        if let Err(error) = kill(child.id()) {
            cleanup_error = Some(error);
            if let Err(error) = child.kill() {
                shell_error = Some(io::Error::new(
                    error.kind(),
                    format!("killing the shell: {error}"),
                ));
            }
        }
    }
    // A shell that could not be killed may still run: waiting could block.
    if shell_error.is_none()
        && let Err(error) = child.wait()
    {
        shell_error = Some(io::Error::new(
            error.kind(),
            format!("reaping the shell: {error}"),
        ));
    }
    let Some(kind) = failed
        .as_ref()
        .or(shell_error.as_ref())
        .map(io::Error::kind)
    else {
        return Ok(ClientRun {
            status,
            output: fs::read_to_string(directory.join(CLIENT_LOG)).unwrap_or_default(),
            bytes: fs::read(&output).ok(),
            cleanup_error,
        });
    };
    let errors: Vec<String> = failed
        .iter()
        .map(ToString::to_string)
        .chain(
            cleanup_error
                .iter()
                .map(|error| format!("stopping the command's process group: {error}")),
        )
        .chain(shell_error.iter().map(ToString::to_string))
        .collect();
    Err(io::Error::new(kind, errors.join("; ")))
}

/// Sends SIGKILL to process group `group`, describing any failure.
fn kill_group(group: u32) -> Result<(), String> {
    kill_group_with("kill", group)
}

/// [`kill_group`] with `program` in place of `kill`, so that a test can make
/// it fail without signalling anything.
fn kill_group_with(program: &str, group: u32) -> Result<(), String> {
    let target = format!("-{group}");
    match Command::new(program)
        .args(["-KILL", "--", &target])
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => Err(format!(
            "{program} -KILL -- {target}: {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(error) => Err(format!("{program} -KILL -- {target}: {error}")),
    }
}

/// Runs one read session from `client`, returning the bytes it delivered and
/// whether the last block arrived.
fn fetch(
    client: &UdpSocket,
    server: SocketAddr,
    stall: Option<u16>,
    abort: Option<(u16, u16, &str)>,
    signals: &Signals,
    number: usize,
) -> io::Result<Attempt> {
    client.send_to(b"\0\x01peer-request.bin\0octet\0", server)?;
    let mut received = Vec::new();
    let mut stalled_copies = 0;
    let requester = client.local_addr()?;
    let finish = |bytes, stop, stalled_copies, error| Attempt {
        number,
        requester,
        bytes,
        final_ack_sent: stop == Stop::FinalAck,
        stop,
        relay: None,
        stalled_copies,
        error,
    };
    let mut next = 1_u16;
    let deadline = Instant::now() + STEP_LIMIT;
    loop {
        if signals.cancelled() {
            return Err(cancelled());
        }
        if signals.updater_exited() {
            return Err(updater_gone());
        }
        if Instant::now() > deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the session stopped",
            ));
        }
        let Some((packet, from)) = receive_once(client)? else {
            continue;
        };
        match packet.get(..2) {
            Some([0, 3]) if packet.len() >= 4 => {}
            Some([0, 5]) => {
                return Ok(finish(
                    received,
                    Stop::Dropped,
                    stalled_copies,
                    Some(packet),
                ));
            }
            _ => return Err(io::Error::other(format!("not DATA: {packet:02x?}"))),
        }
        let block = u16::from_be_bytes([packet[2], packet[3]]);
        if stall == Some(block) {
            stalled_copies += 1;
            continue;
        }
        if let Some((at, code, message)) = abort
            && at == block
        {
            let mut error = vec![0, 5];
            error.extend_from_slice(&code.to_be_bytes());
            error.extend_from_slice(message.as_bytes());
            error.push(0);
            client.send_to(&error, from)?;
            return Ok(finish(received, Stop::Aborted, stalled_copies, Some(error)));
        }
        if block == next {
            received.extend_from_slice(&packet[4..]);
            next = next.wrapping_add(1);
        }
        client.send_to(&[0, 4, packet[2], packet[3]], from)?;
        if block == next.wrapping_sub(1) && packet.len() < 4 + BLOCK_SIZE {
            return Ok(finish(received, Stop::FinalAck, stalled_copies, None));
        }
    }
}

/// One datagram, or `None` if none arrives within [`POLL`].
fn receive_once(socket: &UdpSocket) -> io::Result<Option<(Vec<u8>, SocketAddr)>> {
    let mut buffer = [0; 1500];
    match socket.recv_from(&mut buffer) {
        Ok((len, from)) => Ok(Some((buffer[..len].to_vec(), from))),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn losing_the_final_ack_leaves_only_the_fresh_attempt_settled() {
        let attempt = |number: usize, stop| Attempt {
            number,
            requester: SocketAddr::from((Ipv4Addr::LOCALHOST, 9000 + number as u16)),
            bytes: vec![42],
            final_ack_sent: true,
            stop,
            relay: Some(Observed {
                final_acknowledged: true,
                lost_error: (number == 1).then(|| DROP_SESSION.to_vec()),
                ..Observed::default()
            }),
            stalled_copies: 0,
            error: None,
        };
        let mut report = Report {
            attempts: vec![attempt(1, Stop::Unresolved), attempt(2, Stop::Settled)],
            ..Report::default()
        };
        assert_eq!(report.settled().unwrap().requester.port(), 9002);
        report.attempts.swap(0, 1);
        assert!(report.settled().is_none());
        report.attempts.swap(0, 1);
        let [first, second] = &mut report.attempts[..] else {
            unreachable!()
        };
        std::mem::swap(&mut first.relay, &mut second.relay);
        assert!(report.settled().is_none());
        report.attempts[1].relay.as_mut().unwrap().lost_error = None;
        report.attempts[1]
            .relay
            .as_mut()
            .unwrap()
            .final_acknowledged = false;
        assert!(report.settled().is_none());
        assert!(Route::Direct.observation().is_none());
        assert!(Report::default().settled().is_none());
    }

    fn scratch(name: &str) -> PathBuf {
        let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("test-peer")
            .join(format!("{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        directory
    }

    const NOWHERE: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9));

    /// A client that writes its file after the CLI has exited, as U-Boot's
    /// driver does after its last ACK, finishes and keeps its file.
    #[test]
    fn a_client_finishes_after_the_updater_exits() {
        let signals = Signals::default();
        signals.updater_exited.store(true, Ordering::Relaxed);
        let run = run_client(
            r#"sleep 0.3; printf x > "$3""#,
            NOWHERE,
            &scratch("after-exit"),
            Duration::from_secs(10),
            &signals,
        )
        .unwrap();
        assert!(run.status.is_some_and(|status| status.success()), "{run:?}");
        assert_eq!(run.bytes.as_deref(), Some(&b"x"[..]));
        assert_eq!(run.cleanup_error, None);
    }

    /// How long the tests give `run_client` to act on a signal: several of
    /// its polls.
    const SEVERAL_POLLS: Duration = Duration::from_millis(200);

    /// Waits until `path` exists, failing after 5 s.
    fn wait_for(path: &Path) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !path.exists() {
            assert!(Instant::now() < deadline, "no {}", path.display());
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// The marker appears once the updater exits, not before, and a client
    /// that waits for it writes its file only after that. The client is
    /// known to be running, and `run_client` polling, before the updater
    /// exits, so a marker made too early would be seen.
    #[test]
    fn a_client_can_wait_for_the_updater_to_exit() {
        let signals = Signals::default();
        let directory = scratch("marker");
        let run = thread::scope(|scope| {
            let client = scope.spawn(|| {
                run_client(
                    r#"printf r > ready; while [ ! -e "$4" ]; do sleep 0.02; done; printf x > "$3""#,
                    NOWHERE,
                    &directory,
                    Duration::from_secs(10),
                    &signals,
                )
            });
            wait_for(&directory.join("ready"));
            thread::sleep(SEVERAL_POLLS);
            assert!(!directory.join(UPDATER_EXITED).exists(), "an early marker");
            assert!(!directory.join(CLIENT_OUTPUT).exists(), "it did not wait");
            signals.updater_exited.store(true, Ordering::Relaxed);
            client.join().expect("the client thread")
        })
        .unwrap();
        assert!(run.status.is_some_and(|status| status.success()), "{run:?}");
        assert_eq!(run.bytes.as_deref(), Some(&b"x"[..]));
        assert!(directory.join(UPDATER_EXITED).exists());
    }

    /// A cancel kills the client's whole process group, not only its shell.
    /// The cancel comes only once the process the shell started is running,
    /// so a shell killed before it started one proves nothing, and that
    /// process writes only once the test releases it, after `run_client`
    /// has returned: it can write only if it outlived the kill.
    #[test]
    fn a_cancel_kills_the_client_and_what_it_started() {
        let signals = Signals::default();
        let directory = scratch("cancel");
        let started = Instant::now();
        let run = thread::scope(|scope| {
            let client = scope.spawn(|| {
                run_client(
                    r#"(printf r > ready; while [ ! -e release ]; do sleep 0.02; done; printf late > "$3") & sleep 10"#,
                    NOWHERE,
                    &directory,
                    Duration::from_secs(10),
                    &signals,
                )
            });
            wait_for(&directory.join("ready"));
            signals.cancel.store(true, Ordering::Relaxed);
            client.join().expect("the client thread")
        })
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(5), "{run:?}");
        assert_eq!(run.status, None);
        assert_eq!(run.cleanup_error, None);
        assert_released_writes_nothing(&directory);
    }

    /// Releases the process a test's client left waiting for `release`, and
    /// checks that it writes nothing: it was stopped with its group.
    fn assert_released_writes_nothing(directory: &Path) {
        File::create(directory.join("release")).unwrap();
        thread::sleep(SEVERAL_POLLS * 5);
        assert!(
            !directory.join(CLIENT_OUTPUT).exists(),
            "a process the client started outlived it"
        );
    }

    /// An error while the client runs, here from making the marker, stops
    /// the client's whole group and reaps it before it is returned.
    #[test]
    fn an_error_while_the_client_runs_still_stops_it() {
        let signals = Signals::default();
        let directory = scratch("marker-error");
        let started = Instant::now();
        let result = thread::scope(|scope| {
            let client = scope.spawn(|| {
                run_client(
                    r#"mkdir "$4"; (printf r > ready; while [ ! -e release ]; do sleep 0.02; done; printf late > "$3") & sleep 10"#,
                    NOWHERE,
                    &directory,
                    Duration::from_secs(10),
                    &signals,
                )
            });
            wait_for(&directory.join("ready"));
            signals.updater_exited.store(true, Ordering::Relaxed);
            client.join().expect("the client thread")
        });
        let error = result.unwrap_err();
        assert!(
            error.to_string().starts_with(&format!(
                "creating {}: ",
                directory.join(UPDATER_EXITED).display()
            )),
            "{error}"
        );
        assert!(started.elapsed() < Duration::from_secs(5), "{error}");
        assert_released_writes_nothing(&directory);
    }

    /// When an error ends the wait and the group cannot be stopped either,
    /// the error says both, and the shell is still stopped and reaped. What
    /// the shell started may run on, so the one here stops by itself.
    #[test]
    fn an_error_and_a_failed_group_kill_are_reported_together() {
        let signals = Signals::default();
        let directory = scratch("marker-and-kill-error");
        let started = Instant::now();
        let result = thread::scope(|scope| {
            let client = scope.spawn(|| {
                run_client_with(
                    r#"mkdir "$4"; (printf r > ready; sleep 1) & exec sleep 3"#,
                    NOWHERE,
                    &directory,
                    Duration::from_secs(10),
                    &signals,
                    |group| kill_group_with("false", group),
                )
            });
            wait_for(&directory.join("ready"));
            signals.updater_exited.store(true, Ordering::Relaxed);
            client.join().expect("the client thread")
        });
        let error = result.unwrap_err().to_string();
        let marker = directory.join(UPDATER_EXITED);
        assert!(
            error.starts_with(&format!("creating {}: ", marker.display())),
            "{error}"
        );
        assert!(
            error.contains("; stopping the command's process group: false -KILL -- -"),
            "{error}"
        );
        assert!(started.elapsed() < Duration::from_secs(2), "{error}");
    }

    /// A failed group kill says what failed, for the test to report. The
    /// stand-ins for `kill` signal nothing, so no process is at risk.
    #[test]
    fn a_failed_group_kill_is_described() {
        let error = kill_group_with("false", 4_000_000).unwrap_err();
        assert!(error.starts_with("false -KILL -- -4000000: "), "{error}");
        let missing = "/nonexistent/observerip-test/kill";
        let error = kill_group_with(missing, 4_000_000).unwrap_err();
        assert!(
            error.starts_with(&format!("{missing} -KILL -- -4000000: ")),
            "{error}"
        );
    }

    /// A script that runs past its limit is a timeout, even when its thread
    /// ends cleanly once cancelled.
    #[test]
    fn a_script_past_its_limit_is_a_timeout() {
        let signals = Arc::new(Signals::default());
        let worker = Arc::clone(&signals);
        let peer = TestPeer {
            signals,
            limit: Duration::from_millis(100),
            search: Some(thread::spawn(|| Ok(Vec::new()))),
            upgrade: Some(thread::spawn(move || {
                while !worker.cancelled() {
                    thread::sleep(Duration::from_millis(5));
                }
                Ok(Report::default())
            })),
        };
        let error = peer.finish().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    }
}
