//! Keeps the real `observerip` binary off every real network in tests that
//! run it, so that a test that loses its `--broadcast`, or a parser that
//! mistakes an option for a command, cannot reach a module on the LAN.
//!
//! - On Linux the tests run under `scripts/netns-run.sh`, which makes two
//!   network namespaces joined by one veth link. [`require_isolated_pair`]
//!   checks that link and the namespaces before a test opens a socket. It
//!   trusts no command from the environment: it opens the CLI's namespace by
//!   the PID that holds it, checks that namespace, and enters it afterwards
//!   only through the handle it checked.
//! - On macOS the CLI runs under `sandbox-exec` with
//!   `scripts/localhost-only.sb`, which lets it send only to 127.0.0.1.
//!   [`sandbox`] checks once, with this test binary as a one-shot sender that
//!   acts only on an argument of its own, that the sandbox refuses a send to
//!   127.0.0.2, which the kernel keeps on this host anyway, while it allows
//!   the same send to 127.0.0.1.
//!
//! Other systems have neither, so the tests that need them fail there.

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Read as _;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::process::{self, Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// Hold the fixed ports for one test, including across the two Cargo test
/// binaries. They share the same checkout but have separate static mutexes.
/// Closing the handle releases the lock on unwind. Never unlink the file,
/// as a waiter may already have opened the same inode.
#[must_use]
pub struct PortGuard {
    _file: File,
    _thread: MutexGuard<'static, ()>,
}

// Identify the checkout by its directory, even across profiles and target
// directories. The source tree can be read-only or on a network filesystem.
fn port_lock_file(directory: &Path) -> File {
    let checkout = fs::metadata(env!("CARGO_MANIFEST_DIR")).expect("test support directory");
    let path = directory.join(format!(
        "observerip-ports-{}-{}.lock",
        checkout.dev(),
        checkout.ino()
    ));
    // Linux NFS clients require write access for exclusive locks. The macOS
    // tests can run as root, so never follow a symlink or truncate a file.
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .unwrap_or_else(|error| panic!("opening port lock {}: {error}", path.display()));
    assert!(
        file.metadata().expect("port lock metadata").is_file(),
        "expected a regular file at {}",
        path.display()
    );
    file
}

/// Acquire before creating either the peer or the simulator.
///
/// # Panics
/// If the suites cannot coordinate through the shared temporary directory.
pub fn take_turn() -> PortGuard {
    take_turn_in(&env::temp_dir())
}

fn take_turn_in(directory: &Path) -> PortGuard {
    static PORTS: Mutex<()> = Mutex::new(());
    let thread = PORTS.lock().unwrap_or_else(PoisonError::into_inner);
    let file = port_lock_file(directory);
    file.lock()
        .expect("fixed-port suites need a shared TMPDIR with file locking");
    PortGuard {
        _file: file,
        _thread: thread,
    }
}

/// Where the updater must run relative to the checked test process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// Across the veth link from the scripted peer on Linux.
    ScriptedPeer,
    /// On the command side, using the simulator's loopback forward.
    SimulatorDiscovery,
    /// The simulator's mirrored addresses and port 69 require Linux.
    SimulatorUpdate,
}

/// Keep this alive while running the command. The Linux handle names the
/// checked namespace even if the original holder exits.
pub struct Launcher(Verified);

enum Verified {
    Peer(IsolatedPair),
    Command { _pair: IsolatedPair },
    Sandbox(Vec<String>),
}

impl Launcher {
    /// Verify the environment before opening any test sockets.
    ///
    /// # Panics
    /// Fails closed if the requested placement cannot be verified.
    pub fn verify(placement: Placement) -> Self {
        let verified = if cfg!(target_os = "linux") {
            let pair = require_isolated_pair();
            match placement {
                Placement::ScriptedPeer => Verified::Peer(pair),
                Placement::SimulatorDiscovery | Placement::SimulatorUpdate => {
                    Verified::Command { _pair: pair }
                }
            }
        } else if cfg!(target_os = "macos") && placement != Placement::SimulatorUpdate {
            let root = Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .expect("workspace");
            Verified::Sandbox(sandbox(root))
        } else {
            panic!("unsupported test placement {placement:?}. {}", guidance());
        };
        Self(verified)
    }

    /// Construct a command exclusively in the verified placement.
    pub fn command(&self, binary: &Path) -> Command {
        let prefix = match &self.0 {
            Verified::Command { .. } => return Command::new(binary),
            Verified::Peer(pair) => pair.cli_prefix(),
            Verified::Sandbox(prefix) => prefix.clone(),
        };
        let (program, args) = prefix.split_first().expect("isolation wrapper");
        let mut command = Command::new(program);
        command.args(args).arg(binary);
        command
    }
}

/// The variable in which `scripts/netns-run.sh` names the process that holds
/// the CLI's network namespace.
const CLI_PID: &str = "OBSERVERIP_NETNS_CLI_PID";
/// The test peer's end of the veth link, in the namespace where
/// `scripts/netns-run.sh` runs its command.
const COMMAND_LINK: &str = "peer0";
/// The CLI's end of the veth link, in the CLI's namespace.
const CLI_LINK: &str = "cli0";

/// The CLI's network namespace from `scripts/netns-run.sh`, held open after
/// [`require_isolated_pair`] checked it and this test's own. Keep it while the
/// CLI runs: [`IsolatedPair::cli_prefix`] enters the namespace through it.
#[derive(Debug)]
struct IsolatedPair {
    namespace: File,
}

impl IsolatedPair {
    /// The command prefix that runs a program in the CLI's namespace: the one
    /// that was checked, even if the process that held it has gone since.
    fn cli_prefix(&self) -> Vec<String> {
        enter(&self.namespace)
    }
}

/// `nsenter` into the network namespace `namespace` holds, by this process's
/// handle to it.
fn enter(namespace: &File) -> Vec<String> {
    vec![
        "nsenter".to_owned(),
        format!("--net=/proc/{}/fd/{}", process::id(), namespace.as_raw_fd()),
        "--".to_owned(),
    ]
}

/// Fails unless this test runs in the namespace pair of `scripts/netns-run.sh`:
/// this namespace has only loopback and `peer0`, the CLI's has only loopback
/// and `cli0`, the two are the ends of one veth link whose namespace IDs name
/// each other's namespace, the namespaces differ but are both owned by this
/// process's user namespace, and neither has a default route in any routing
/// table.
///
/// # Panics
///
/// When any of that does not hold, or the checks cannot run.
fn require_isolated_pair() -> IsolatedPair {
    let pid: u32 = env::var(CLI_PID)
        .ok()
        .and_then(|pid| pid.parse().ok())
        .unwrap_or_else(|| panic!("{}: {CLI_PID} names no process", guidance()));
    let namespace = File::open(format!("/proc/{pid}/ns/net"))
        .unwrap_or_else(|error| panic!("{}: process {pid}'s namespace ({error})", guidance()));
    let inode = |path: &str| {
        fs::metadata(path)
            .unwrap_or_else(|error| panic!("{}: {path} ({error})", guidance()))
            .ino()
    };
    let cli_inode = namespace
        .metadata()
        .unwrap_or_else(|error| panic!("{}: the CLI's namespace ({error})", guidance()))
        .ino();
    let prefix = enter(&namespace);
    let links = |prefix: &[String], name: &str| {
        parse_links(&run(prefix, &["ip", "-o", "-d", "link", "show"]))
            .unwrap_or_else(|error| panic!("{}: {name}: {error}", guidance()))
    };
    let (peer, client) = check_pair(
        &links(&[], "this namespace"),
        &links(&prefix, "the CLI's namespace"),
    )
    .unwrap_or_else(|error| panic!("{}: {error}", guidance()));
    let listed = |prefix: &[String], pid: u32| {
        let task = pid.to_string();
        let listing = run(
            prefix,
            &[
                "lsns",
                "--noheadings",
                "--raw",
                "--type",
                "net",
                "--task",
                &task,
                "--output",
                "NS,ONS,NETNSID",
            ],
        );
        parse_listed(&listing).unwrap_or_else(|error| panic!("{}: {error}", guidance()))
    };
    let identities = Identities {
        own_inode: inode("/proc/self/ns/net"),
        cli_inode,
        own_user: inode("/proc/self/ns/user"),
        cli_here: listed(&[], pid),
        own_there: listed(&prefix, process::id()),
    };
    if let Err(error) = check_identities(&peer, &client, &identities) {
        panic!("{}: {error}", guidance());
    }
    for (name, prefix) in [("this namespace", &[][..]), ("the CLI's", &prefix[..])] {
        for family in ["-4", "-6"] {
            let routes = run(
                prefix,
                &[
                    "ip", family, "route", "show", "table", "all", "exact", "default",
                ],
            );
            assert!(
                routes.trim().is_empty(),
                "{}: {name} has a default route: {routes}",
                guidance()
            );
        }
    }
    IsolatedPair { namespace }
}

/// Runs `args` under `prefix` and returns its stdout, failing unless it
/// succeeds.
fn run(prefix: &[String], args: &[&str]) -> String {
    let mut words = prefix
        .iter()
        .map(String::as_str)
        .chain(args.iter().copied());
    let program = words.next().expect("a program");
    let output = Command::new(program)
        .args(words)
        .output()
        .unwrap_or_else(|error| panic!("{}: running {program}: {error}", guidance()));
    assert!(
        output.status.success(),
        "{}: {prefix:?} {args:?}: {output:?}",
        guidance()
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

/// One link from `ip -o -d link show`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Link {
    index: u32,
    name: String,
    /// The index after `@if`: a veth link's peer, in the peer's namespace.
    peer: Option<u32>,
    /// `link-netnsid`: the ID this namespace gave the peer's namespace.
    peer_namespace: Option<u32>,
    loopback: bool,
    veth: bool,
}

/// Every link in `ip -o -d link show` output, such as
/// `3: peer0@if2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 ... link-netnsid 0 ... \    veth ...`.
/// It lists links that are down too.
fn parse_links(listing: &str) -> Result<Vec<Link>, String> {
    let links = listing
        .lines()
        .map(|line| parse_link(line).ok_or_else(|| format!("cannot read {line:?}")))
        .collect::<Result<Vec<_>, _>>()?;
    if links.is_empty() {
        return Err("ip listed no links".into());
    }
    Ok(links)
}

fn parse_link(line: &str) -> Option<Link> {
    let (index, rest) = line.split_once(": ")?;
    let (name, rest) = rest.split_once(": ")?;
    let (name, peer) = match name.split_once('@') {
        Some((name, peer)) => (name, Some(peer.strip_prefix("if")?.parse().ok()?)),
        None => (name, None),
    };
    if name.is_empty() || !rest.starts_with('<') {
        return None;
    }
    let words: Vec<&str> = rest
        .split(|c: char| c.is_whitespace() || c == '\\')
        .filter(|word| !word.is_empty())
        .collect();
    let peer_namespace = match words.iter().position(|word| *word == "link-netnsid") {
        Some(at) => Some(words.get(at + 1)?.parse().ok()?),
        None => None,
    };
    Some(Link {
        index: index.parse().ok()?,
        name: name.to_owned(),
        peer,
        peer_namespace,
        loopback: words.contains(&"link/loopback"),
        veth: words.contains(&"veth"),
    })
}

/// Checks that `own` holds only loopback and `peer0`, `cli` only loopback and
/// `cli0`, and that `peer0` and `cli0` are veth links whose indices name each
/// other. Returns the two ends.
fn check_pair(own: &[Link], cli: &[Link]) -> Result<(Link, Link), String> {
    let only = |links: &[Link], end: &str| -> Result<Link, String> {
        let names: BTreeSet<&str> = links.iter().map(|link| link.name.as_str()).collect();
        let expected = BTreeSet::from(["lo", end]);
        if names != expected || links.len() != expected.len() {
            return Err(format!("links {names:?}, expected only {expected:?}"));
        }
        let lo = links.iter().find(|link| link.name == "lo").expect("listed");
        if !lo.loopback {
            return Err(format!("lo is not a loopback link: {lo:?}"));
        }
        let end = links.iter().find(|link| link.name == end).expect("listed");
        if !end.veth {
            return Err(format!("{} is not a veth link: {end:?}", end.name));
        }
        Ok(end.clone())
    };
    let peer = only(own, COMMAND_LINK)?;
    let client = only(cli, CLI_LINK)?;
    if peer.peer != Some(client.index) || client.peer != Some(peer.index) {
        return Err(format!(
            "{} and {} are not the two ends of one veth link: {peer:?}, {client:?}",
            peer.name, client.name
        ));
    }
    Ok((peer, client))
}

/// A network namespace as `lsns --output NS,ONS,NETNSID` lists it: its inode,
/// the inode of the user namespace that owns it (which `lsns` reads with
/// `NS_GET_USERNS`), and the ID that the namespace `lsns` ran in gave it, if
/// any (`lsns` prints `unassigned` or nothing when there is none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Listed {
    inode: u64,
    owner: u64,
    id: Option<u32>,
}

/// The one namespace in `lsns --noheadings --raw --output NS,ONS,NETNSID`
/// output.
fn parse_listed(listing: &str) -> Result<Listed, String> {
    let mut lines = listing.lines().filter(|line| !line.trim().is_empty());
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return Err(format!("lsns listed {listing:?}, not one namespace"));
    };
    let unreadable = || format!("cannot read {line:?}");
    let mut words = line.split_whitespace();
    let mut number = || {
        words
            .next()
            .and_then(|word| word.parse().ok())
            .ok_or_else(unreadable)
    };
    let (inode, owner) = (number()?, number()?);
    let id = match words.next() {
        None | Some("unassigned") => None,
        Some(id) => Some(id.parse().map_err(|_| unreadable())?),
    };
    if words.next().is_some() {
        return Err(unreadable());
    }
    Ok(Listed { inode, owner, id })
}

/// What the pair check learns about the two namespaces, besides their links.
#[derive(Debug, Clone)]
struct Identities {
    /// This namespace's inode.
    own_inode: u64,
    /// The inode of the CLI's namespace, from the handle that was opened.
    cli_inode: u64,
    /// The inode of this process's user namespace.
    own_user: u64,
    /// The CLI's namespace as `lsns` lists it here.
    cli_here: Listed,
    /// This namespace as `lsns` lists it in the CLI's namespace.
    own_there: Listed,
}

/// Checks that the namespaces differ, are both owned by this process's user
/// namespace, and are the ones whose IDs `peer` and `client` name for their
/// other ends: the veth indices alone could match by chance in an unrelated
/// namespace.
fn check_identities(peer: &Link, client: &Link, ids: &Identities) -> Result<(), String> {
    if ids.own_inode == ids.cli_inode {
        return Err("the CLI's namespace is this one".into());
    }
    for (namespace, which) in [
        (ids.cli_here, "the CLI's network namespace"),
        (ids.own_there, "this network namespace"),
    ] {
        if namespace.owner != ids.own_user {
            return Err(format!(
                "{which} is owned by user namespace {}, not this process's {}",
                namespace.owner, ids.own_user
            ));
        }
    }
    if ids.cli_here.inode != ids.cli_inode || ids.own_there.inode != ids.own_inode {
        return Err(format!(
            "lsns listed other namespaces than the two checked: {ids:?}"
        ));
    }
    for (end, namespace, other) in [
        (peer, ids.cli_here, "the CLI's namespace"),
        (client, ids.own_there, "this namespace"),
    ] {
        match (end.peer_namespace, namespace.id) {
            (Some(link), Some(id)) if link == id => {}
            (link, id) => {
                return Err(format!(
                    "{}'s other end is in the namespace with ID {link:?}, but {other} has ID {id:?}",
                    end.name
                ));
            }
        }
    }
    Ok(())
}

/// A destination that the kernel keeps on loopback (127.0.0.0/8, RFC 1122
/// §3.2.1.3) and that the sandbox profile does not count as `localhost`.
const CONTAINED_PROBE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
/// The argument that makes [`sandbox_probe`] send, followed by the probe's
/// name and port, as in `observerip-probe=contained:49152`. libtest takes it
/// for a second filter, which with `--exact` matches no test, and an ordinary
/// run never passes it.
const PROBE_ARG: &str = "observerip-probe=";
/// What starts the line in which [`sandbox_probe`] prints its [`Outcome`].
const OUTCOME: &str = "observerip-sandbox-probe: ";
const EPERM: i32 = 1;
const PROBE_PAYLOAD: &[u8] = b"observerip sandbox probe";
/// How long one sandboxed probe may take.
const PROBE_LIMIT: Duration = Duration::from_secs(10);

/// How one probe's send went.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    Sent,
    /// The send itself failed with EPERM: the sandbox refused it.
    Refused,
    /// Anything else: which operation failed, and how.
    Failed {
        operation: String,
        error: String,
    },
}

impl Outcome {
    fn failed(operation: &str, error: impl ToString) -> Self {
        Self::Failed {
            operation: operation.to_owned(),
            error: error.to_string(),
        }
    }

    /// The outcome as [`sandbox_probe`] prints it, after [`OUTCOME`].
    fn line(&self) -> String {
        match self {
            Self::Sent => "sent".to_owned(),
            Self::Refused => "refused".to_owned(),
            Self::Failed { operation, error } => format!("failed {operation}: {error}"),
        }
    }

    fn parse(line: &str) -> Option<Self> {
        match line {
            "sent" => Some(Self::Sent),
            "refused" => Some(Self::Refused),
            _ => {
                let (operation, error) = line.strip_prefix("failed ")?.split_once(": ")?;
                Some(Self::failed(operation, error))
            }
        }
    }
}

/// Where [`sandbox_probe`] sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Probe {
    /// 127.0.0.1, which the sandbox allows.
    Allowed,
    /// [`CONTAINED_PROBE`], which it must refuse.
    Contained,
}

impl Probe {
    fn name(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Contained => "contained",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        [Self::Allowed, Self::Contained]
            .into_iter()
            .find(|probe| probe.name() == name)
    }

    fn destination(self) -> Ipv4Addr {
        match self {
            Self::Allowed => Ipv4Addr::LOCALHOST,
            Self::Contained => CONTAINED_PROBE,
        }
    }
}

/// The probe that `args` ask for: none without [`PROBE_ARG`], otherwise its
/// destination and port, or why they cannot be read.
fn requested(args: impl Iterator<Item = String>) -> Option<Result<(Probe, u16), String>> {
    let values: Vec<String> = args
        .filter_map(|arg| arg.strip_prefix(PROBE_ARG).map(str::to_owned))
        .collect();
    let [value] = &values[..] else {
        return (!values.is_empty()).then(|| Err(format!("probes {values:?}, not one")));
    };
    Some(
        value
            .split_once(':')
            .and_then(|(name, port)| Some((Probe::parse(name)?, port.parse().ok()?)))
            .ok_or_else(|| format!("cannot read the probe {value:?}")),
    )
}

/// The one-shot sender that [`sandbox`] runs this test binary as, inside the
/// sandbox, with [`PROBE_ARG`] among its arguments. Without it, as in any
/// ordinary run, it does nothing. With it, it sends one datagram from an
/// ephemeral port on 127.0.0.1 to the probe's destination, prints the
/// [`Outcome`] after [`OUTCOME`], and passes: it never ends the process.
pub fn sandbox_probe() {
    let Some(request) = requested(env::args().skip(1)) else {
        return;
    };
    let outcome = match request {
        Ok((probe, port)) => send_probe(probe, port),
        Err(error) => Outcome::failed("argument", error),
    };
    println!("{OUTCOME}{}", outcome.line());
}

/// Sends the probe's datagram to `port` at `probe`'s destination. Only EPERM
/// from the send is a refusal: a socket that cannot be bound proves nothing.
fn send_probe(probe: Probe, port: u16) -> Outcome {
    let socket = match UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
        Ok(socket) => socket,
        Err(error) => return Outcome::failed("bind", error),
    };
    match socket.send_to(PROBE_PAYLOAD, (probe.destination(), port)) {
        Ok(_) => Outcome::Sent,
        Err(error) if error.raw_os_error() == Some(EPERM) => Outcome::Refused,
        Err(error) => Outcome::failed("send", error),
    }
}

/// The command prefix that runs the CLI sandboxed to loopback with the profile
/// in `repository`, after checking once that the sandbox refuses a send that
/// the kernel would keep on this host anyway:
///
/// 1. `route` must send 127.0.0.2 to `lo0`, so even a send that the sandbox
///    let through stays on this host.
/// 2. In the sandbox, this test binary sends one datagram to 127.0.0.1, which
///    must arrive: binding and sending work there.
/// 3. In the sandbox, the same sender's send to 127.0.0.2 must fail with
///    EPERM. The sender reports a failure to bind apart from a refusal, so
///    the refusal came from the send.
///
/// The probes use ephemeral ports, not the CLI's, so this needs no port lock.
///
/// # Panics
///
/// When any step fails, or the sandbox cannot start.
fn sandbox(repository: &Path) -> Vec<String> {
    static CHECKED: OnceLock<Result<(), String>> = OnceLock::new();
    let profile = repository.join("scripts/localhost-only.sb");
    let prefix = vec![
        "sandbox-exec".to_owned(),
        "-f".to_owned(),
        profile.to_str().expect("UTF-8 path").to_owned(),
    ];
    let checked = CHECKED.get_or_init(|| check_sandbox(&prefix));
    if let Err(error) = checked {
        panic!("{error}");
    }
    prefix
}

fn check_sandbox(prefix: &[String]) -> Result<(), String> {
    let route = Command::new("route")
        .args(["-n", "get", &CONTAINED_PROBE.to_string()])
        .output()
        .map_err(|error| format!("running route: {error}"))?;
    let interface = String::from_utf8_lossy(&route.stdout)
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface: ").map(str::to_owned));
    if !route.status.success() || interface.as_deref() != Some("lo0") {
        return Err(format!(
            "{CONTAINED_PROBE} does not route to lo0, so the sandbox check could reach a network: {route:?}"
        ));
    }
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|socket| {
            socket.set_read_timeout(Some(PROBE_LIMIT))?;
            Ok(socket)
        })
        .map_err(|error| format!("binding the probe's receiver: {error}"))?;
    let port = receiver
        .local_addr()
        .map_err(|error| format!("the probe's receiver: {error}"))?
        .port();

    let outcome = probe(prefix, Probe::Allowed, port)?;
    if outcome != Outcome::Sent {
        return Err(format!(
            "the sandboxed probe could not send to 127.0.0.1, so a refusal would prove nothing: {outcome:?}"
        ));
    }
    let mut buffer = [0; 64];
    match receiver.recv_from(&mut buffer) {
        Ok((len, from)) if &buffer[..len] == PROBE_PAYLOAD && from.ip() == Ipv4Addr::LOCALHOST => {}
        other => {
            return Err(format!(
                "the sandboxed probe's datagram to 127.0.0.1 did not arrive: {other:?}"
            ));
        }
    }

    let outcome = probe(prefix, Probe::Contained, port)?;
    if outcome != Outcome::Refused {
        return Err(format!(
            "the sandbox did not refuse a send to {CONTAINED_PROBE} with EPERM: {outcome:?}"
        ));
    }
    Ok(())
}

/// Runs [`sandbox_probe`] in this test binary under `prefix`, killing it past
/// [`PROBE_LIMIT`]. Returns the outcome it printed: the run must pass and
/// print exactly one.
fn probe(prefix: &[String], probe: Probe, port: u16) -> Result<Outcome, String> {
    let binary = env::current_exe().map_err(|error| format!("this test binary: {error}"))?;
    let mut child = Command::new(&prefix[0])
        .args(&prefix[1..])
        .arg(binary)
        .args([
            "--exact",
            "isolation::sandbox_probe",
            &format!("{PROBE_ARG}{}:{port}", probe.name()),
            "--test-threads=1",
            "--nocapture",
            "--quiet",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("running sandbox-exec: {error}"))?;
    let deadline = Instant::now() + PROBE_LIMIT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "the sandboxed {} probe ran past {PROBE_LIMIT:?}",
                    probe.name()
                ));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("waiting for the sandboxed probe: {error}"));
            }
        }
    };
    // It has exited, so what it printed is all in the pipes.
    let (mut stdout, mut stderr) = (String::new(), String::new());
    if let Some(mut pipe) = child.stdout.take() {
        let _ = pipe.read_to_string(&mut stdout);
    }
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    let outcomes: Vec<Option<Outcome>> = stdout
        .lines()
        .filter_map(|line| line.strip_prefix(OUTCOME))
        .map(Outcome::parse)
        .collect();
    match (status.success(), &outcomes[..]) {
        (true, [Some(outcome)]) => Ok(outcome.clone()),
        _ => Err(format!(
            "the sandboxed {} probe: {status}: {stdout}{stderr}",
            probe.name()
        )),
    }
}

fn guidance() -> &'static str {
    "tests that run the CLI run only in the network namespaces of scripts/netns-run.sh on Linux"
}

/// The probe test in an ordinary run of this binary, one without the
/// probe's argument, passes and sends nothing, even with the variables
/// that once made it send, and that a shell may still export.
pub fn an_ordinary_run_of_the_probe_sends_nothing() {
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a receiver");
    // macOS hands loopback datagrams on after the send returns, so a
    // datagram may arrive a little after the sender has exited.
    receiver
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("a read timeout");
    let port = receiver.local_addr().expect("its address").port();
    let output = Command::new(env::current_exe().expect("this test binary"))
        .args([
            "--exact",
            "isolation::sandbox_probe",
            "--test-threads=1",
            "--nocapture",
        ])
        .env("OBSERVERIP_SANDBOX_PROBE", "allowed")
        .env("OBSERVERIP_SANDBOX_PROBE_PORT", port.to_string())
        .stdin(Stdio::null())
        .output()
        .expect("running this test binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout.contains("1 passed"), "{stdout}");
    assert!(!stdout.contains(OUTCOME), "{stdout}");
    let mut buffer = [0; 64];
    // Only the read timeout shows silence: another error says nothing
    // about what the probe sent.
    match receiver.recv_from(&mut buffer) {
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) => {}
        heard => panic!("the probe sent {heard:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_lock_is_writable_and_separate_from_the_manifest() {
        use std::io::Write as _;

        let guard = take_turn();
        let mut file = &guard._file;
        // A zero-byte write checks the access mode without changing the file.
        assert_eq!(
            file.write(&[])
                .expect("exclusive NFS locks need write access"),
            0
        );
        let manifest = fs::metadata(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
        let lock = file.metadata().unwrap();
        assert_ne!((lock.dev(), lock.ino()), (manifest.dev(), manifest.ino()));
    }

    #[test]
    fn port_lock_excludes_another_process_until_drop() {
        const PROBE: &str = "OBSERVERIP_PORT_LOCK_PROBE";
        if let Ok(expected) = env::var(PROBE) {
            match port_lock_file(&env::temp_dir()).try_lock() {
                Ok(()) => assert_eq!(expected, "free"),
                Err(fs::TryLockError::WouldBlock) => assert_eq!(expected, "held"),
                Err(error) => panic!("probing the fixed-port lock: {error}"),
            }
            return;
        }
        // Other suites may be waiting for the real lock when the guard drops.
        let directory = env::temp_dir().join(format!("observerip-lock-test-{}", process::id()));
        fs::create_dir(&directory).unwrap();
        let probe = |expected| {
            let output = Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "isolation::tests::port_lock_excludes_another_process_until_drop",
                ])
                .env(PROBE, expected)
                .env("TMPDIR", &directory)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{output:?}"
            );
        };
        let guard = take_turn_in(&directory);
        probe("held");
        drop(guard);
        probe("free");
        fs::remove_dir_all(directory).unwrap();
    }

    const OWN: &str = "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00 promiscuity 0 allmulti 0 minmtu 0 maxmtu 0 addrgenmode eui64 numtxqueues 1 numrxqueues 1\n\
                       3: peer0@if2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000\\    link/ether 6a:3b:0c:11:22:33 brd ff:ff:ff:ff:ff:ff link-netnsid 0 promiscuity 0 allmulti 0 minmtu 68 maxmtu 65535 \\    veth addrgenmode eui64 numtxqueues 1 numrxqueues 1\n";
    const CLI: &str = "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00 promiscuity 0\n\
                       2: cli0@if3: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000\\    link/ether 6a:3b:0c:44:55:66 brd ff:ff:ff:ff:ff:ff link-netnsid 0 promiscuity 0 \\    veth addrgenmode eui64\n";
    const UPLINK: &str = "4: eth0: <BROADCAST,MULTICAST> mtu 1500 qdisc noop state DOWN mode DEFAULT group default qlen 1000\\    link/ether 00:11:22:33:44:55 brd ff:ff:ff:ff:ff:ff promiscuity 0\n";

    fn pair(own: &str, cli: &str) -> Result<(Link, Link), String> {
        check_pair(&parse_links(own)?, &parse_links(cli)?)
    }

    /// The namespaces netns-run.sh makes, as the checks see them.
    fn identities() -> Identities {
        Identities {
            own_inode: 4_026_532_281,
            cli_inode: 4_026_532_345,
            own_user: 4_026_532_280,
            cli_here: Listed {
                inode: 4_026_532_345,
                owner: 4_026_532_280,
                id: Some(0),
            },
            own_there: Listed {
                inode: 4_026_532_281,
                owner: 4_026_532_280,
                id: Some(0),
            },
        }
    }

    fn identified(own: &str, cli: &str, ids: &Identities) -> Result<(), String> {
        let (peer, client) = pair(own, cli)?;
        check_identities(&peer, &client, ids)
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    #[should_panic(expected = "unsupported test placement")]
    fn simulator_update_requires_linux() {
        Launcher::verify(Placement::SimulatorUpdate);
    }

    #[test]
    fn accepts_the_pair_netns_run_makes() {
        let links = parse_links(OWN).expect("links");
        assert_eq!(links[1].name, "peer0");
        assert_eq!((links[1].index, links[1].peer), (3, Some(2)));
        assert_eq!(links[1].peer_namespace, Some(0));
        assert!(links[0].loopback && links[1].veth);
        identified(OWN, CLI, &identities()).expect("the netns-run.sh pair");
    }

    #[test]
    fn refuses_an_empty_or_unreadable_listing() {
        assert!(parse_links("").is_err());
        assert!(parse_links("garbage\n").is_err());
        assert!(parse_links("2: peer0@NONE: <BROADCAST> mtu 1500\n").is_err());
        assert!(parse_links("2: peer0@if3: <BROADCAST> link-netnsid x veth\n").is_err());
        assert!(parse_links(&format!("{OWN}something else\n")).is_err());
    }

    #[test]
    fn refuses_another_link_even_one_that_is_down() {
        assert!(
            pair(&format!("{OWN}{UPLINK}"), CLI).is_err(),
            "this namespace"
        );
        assert!(pair(OWN, &format!("{CLI}{UPLINK}")).is_err(), "the CLI's");
        let lo_only = OWN.lines().next().expect("lo");
        assert!(pair(lo_only, CLI).is_err(), "no peer0");
        assert!(pair(OWN, OWN).is_err(), "the CLI in this namespace");
    }

    #[test]
    fn refuses_links_that_are_not_one_veth_pair() {
        assert!(pair(OWN, &CLI.replace("cli0@if3", "cli0@if7")).is_err());
        assert!(pair(&OWN.replace("peer0@if2", "peer0@if9"), CLI).is_err());
        assert!(pair(&OWN.replace(" veth ", " dummy "), CLI).is_err());
        assert!(pair(OWN, &CLI.replace("link/loopback", "link/ether")).is_err());
    }

    /// Matching indices prove nothing on their own: they are local to each
    /// namespace, so an unrelated namespace can have them too.
    #[test]
    fn refuses_matching_indices_whose_peer_is_another_namespace() {
        let elsewhere = OWN.replace("link-netnsid 0", "link-netnsid 1");
        assert!(pair(&elsewhere, CLI).is_ok(), "the indices still match");
        assert!(identified(&elsewhere, CLI, &identities()).is_err());
        let mut ids = identities();
        ids.own_there.id = Some(5);
        assert!(identified(OWN, CLI, &ids).is_err(), "cli0's other end");
        let mut ids = identities();
        ids.cli_here.id = None;
        assert!(identified(OWN, CLI, &ids).is_err(), "no ID assigned");
    }

    #[test]
    fn refuses_a_veth_end_without_a_namespace_id() {
        let unlinked = CLI.replace("link-netnsid 0 ", "");
        assert_eq!(
            parse_links(&unlinked).expect("links")[1].peer_namespace,
            None
        );
        assert!(identified(OWN, &unlinked, &identities()).is_err());
    }

    /// Both network namespaces must be owned by this process's user
    /// namespace, whatever process holds them.
    #[test]
    fn refuses_a_namespace_another_user_namespace_owns() {
        let mut ids = identities();
        ids.cli_here.owner = 4_026_531_837;
        assert!(identified(OWN, CLI, &ids).is_err(), "the CLI's");
        let mut ids = identities();
        ids.own_there.owner = 4_026_531_837;
        assert!(identified(OWN, CLI, &ids).is_err(), "this one");
        let mut ids = identities();
        ids.own_user = 4_026_531_837;
        assert!(
            identified(OWN, CLI, &ids).is_err(),
            "neither this process's"
        );
    }

    #[test]
    fn refuses_namespaces_that_are_not_the_two_checked() {
        let mut ids = identities();
        ids.cli_inode = ids.own_inode;
        ids.cli_here.inode = ids.own_inode;
        assert!(identified(OWN, CLI, &ids).is_err(), "the same namespace");
        let mut ids = identities();
        ids.cli_here.inode += 1;
        assert!(identified(OWN, CLI, &ids).is_err(), "lsns saw another one");
    }

    #[test]
    fn reads_what_lsns_lists() {
        let listed = |id| Listed {
            inode: 4_026_532_345,
            owner: 4_026_532_280,
            id,
        };
        assert_eq!(
            parse_listed("4026532345 4026532280 0\n"),
            Ok(listed(Some(0)))
        );
        for unassigned in [
            "4026532345 4026532280\n",
            "4026532345 4026532280 unassigned\n",
        ] {
            assert_eq!(parse_listed(unassigned), Ok(listed(None)), "{unassigned:?}");
        }
        assert!(parse_listed("").is_err());
        assert!(parse_listed("4026532345\n").is_err(), "no owner");
        assert!(parse_listed("4026532345 4026532280 0\n4026532346 4026532280 1\n").is_err());
        assert!(parse_listed("net 4026532280 0\n").is_err());
        assert!(parse_listed("4026532345 user 0\n").is_err());
        assert!(parse_listed("4026532345 4026532280 0 extra\n").is_err());
    }

    #[test]
    fn a_probe_reads_only_its_own_argument() {
        let requested = |args: &[&str]| requested(args.iter().map(|arg| (*arg).to_owned()));
        assert_eq!(requested(&["--exact", "isolation::sandbox_probe"]), None);
        assert_eq!(
            requested(&[
                "--exact",
                "isolation::sandbox_probe",
                "observerip-probe=contained:4000",
                "--nocapture",
            ]),
            Some(Ok((Probe::Contained, 4000)))
        );
        for bad in [
            &["observerip-probe=127.0.0.1:4000"][..],
            &["observerip-probe=allowed:x"],
            &["observerip-probe=allowed"],
            &["observerip-probe=allowed:1", "observerip-probe=allowed:2"],
        ] {
            assert!(matches!(requested(bad), Some(Err(_))), "{bad:?}");
        }
    }

    #[test]
    fn every_outcome_reads_back_as_printed() {
        for outcome in [
            Outcome::Sent,
            Outcome::Refused,
            Outcome::failed("bind", "Operation not permitted (os error 1)"),
            Outcome::failed("send", "No route to host (os error 65)"),
        ] {
            assert_eq!(Outcome::parse(&outcome.line()), Some(outcome.clone()));
        }
        assert_eq!(Outcome::parse("sent twice"), None);
    }

    #[test]
    fn a_probe_has_only_the_two_typed_destinations() {
        assert_eq!(Probe::parse("allowed"), Some(Probe::Allowed));
        assert_eq!(Probe::parse("contained"), Some(Probe::Contained));
        assert_eq!(Probe::parse("127.0.0.1"), None);
        assert_eq!(Probe::Allowed.destination(), Ipv4Addr::LOCALHOST);
        assert_eq!(Probe::Contained.destination(), Ipv4Addr::new(127, 0, 0, 2));
    }
}
