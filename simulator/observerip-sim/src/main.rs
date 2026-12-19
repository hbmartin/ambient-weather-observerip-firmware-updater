//! Command-line entry point for the ObserverIP simulator.

use std::collections::VecDeque;
use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{self, ExitCode};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use observerip_sim::board::{Board, PROGRAM_SRAM_SIZE, SystemClock};
use observerip_sim::boot::BootRegion;
use observerip_sim::cpu::{AddressMode, Interrupt, Registers, Step};
use observerip_sim::disasm;
use observerip_sim::image::{ENTRY_ADDRESS, ERASED, FLASH_SIZE, FirmwareImage};
use observerip_sim::net::dhcp::Lease;
use observerip_sim::net::{DEFAULT_LEASE, MAX_ROUTER_ACK_DELAY, UdpDestination, VirtualLan};
use observerip_sim::periph::toe::RingEnd;
use observerip_sim::runner::{Pace, Runner, pace};

const USAGE: &str = "\
Usage:
  observerip-sim info <firmware.bin>
  observerip-sim dis <firmware.bin> <address> [count]
  observerip-sim upgrade-shim <source.flash> <destination.flash>
  observerip-sim run [<firmware.bin>] [--flash-state PATH] [--boot-image PATH]
                     [--max-instructions N] [--clock-mhz 25|50|100]
                     [--break ADDR]... [--trace N]
                     [--forward [HOST:]PORT:MODULE_PORT]...
                     [--forward-udp [HOST:]PORT:MODULE_PORT[:broadcast]]...
                     [--lan ROUTER/PREFIX] [--capture PATH]
                     [--mac XX-XX-XX-XX-XX-XX]
                     [--receive-ring-end fault|skip|drop|halt]
                     [--router-ack-delay MS]

`run` prints the firmware's UART0 console on stdout and diagnostics on stderr.
Flash starts as the boot region (the built-in shim, or --boot-image) followed
by the firmware image. --flash-state keeps flash in PATH across runs: when PATH
exists the run boots from it instead, and the firmware image is left out.
--max-instructions limits retired instructions. --break stops before ADDR.
--trace prints the last N instructions or interrupt entries with registers.
--forward attaches the module to a virtual LAN, whose router leases it
192.168.0.100 (or host 100 of --lan) over DHCP, and forwards TCP connections
to HOST:PORT (HOST defaults to 127.0.0.1) to MODULE_PORT on the module.
Forwarding needs the module to take that lease: a flash state set to a static
IP address gets no forwarded connections. With --forward the run keeps to real
time and has no instruction limit unless --max-instructions sets one.
--forward-udp relays datagrams sent to HOST:PORT to MODULE_PORT on the module,
at its leased address or, with :broadcast, at 255.255.255.255. HOST must be a
specific address, not a wildcard such as 0.0.0.0. Each host program's
datagrams to each forward leave the router from a port of their own, and what
the module sends back to that port, unicast or broadcast, returns to the
program from the forward it sent to, or, when the module answers from another
port, from a socket the run opens on HOST, never from another forward. What
the program sends to that socket
leaves the router from the same port. It also attaches the virtual LAN and
keeps the run to real time.
--lan sets the router's address and prefix (default 192.168.0.1/24). The
module's lease is the address 100 in that network, which must lie inside
10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 198.18.0.0/15.
--capture writes every frame on the virtual LAN's wire, both ways, to PATH as
a pcap file, timed by the simulated clock from 0. PATH must not exist yet, and
cannot be the --flash-state file. It is created once the flash is loaded and
every forward is bound, and removed again if the run cannot start.
--lan and --capture need --forward or --forward-udp, which attach the LAN.
Ctrl-C ends a run the way its limit does: it saves the flash state and prints
the trace and summary. A second Ctrl-C quits at once.
--mac sets the MAC address the module finds in MACAR (default all zero).
--receive-ring-end chooses what the TOE does with a received packet that does
not fit before the end of its ring while TL4CR.ERCB is clear, which the
datasheet leaves open: write a skip record and wrap (skip, the default, which
matches a real module), stop the run (fault), drop the packet (drop), or stop
receiving (halt).
--router-ack-delay sets the router's delayed-acknowledgment timer for data the
module sends on forwarded TCP connections, in milliseconds of simulated time
(default 10, smoltcp's own; at most 4294967295). In-order data that arrives
while nothing is waiting to be acknowledged starts the timer, however much
there is. The router acknowledges sooner with data or a window update of its
own, at once when more in-order data arrives while the timer runs and the
unacknowledged data then exceeds the module's maximum segment size (from its
SYN), and at once for a segment that arrives out of order or fills a gap. 0
turns the timer off, so the router acknowledges in-order data
whenever it next handles the wire, once for all the contiguous data that
arrived since it last did. It needs --forward.

`upgrade-shim` writes a new flash state with the current built-in shim, for a state
saved with an earlier one (before the FARM reset fix or the watchdog reset handling).";

const DEFAULT_MAX_INSTRUCTIONS: u64 = 100_000_000;

/// The SYSCK_SEL setting `docs/DEVICE.md` reports for the ObserverIP's SoC.
const DEFAULT_CLOCK: SystemClock = SystemClock::Mhz100;

/// Instructions between console flushes.
const FLUSH_INTERVAL: u64 = 100_000;

type CliResult = Result<(), Box<dyn Error>>;

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("observerip-sim: {error}");
            let mut source = error.source();
            while let Some(cause) = source {
                eprintln!("  caused by: {cause}");
                source = cause.source();
            }
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[OsString]) -> CliResult {
    let command = args.first().and_then(|a| a.to_str());
    let rest = args.get(1..).unwrap_or_default();
    match command {
        Some("info") => info(rest),
        Some("dis") => dis(rest),
        Some("upgrade-shim") => upgrade_shim(rest),
        Some("run") => simulate(rest),
        _ => Err(USAGE.into()),
    }
}

fn load(arg: Option<&OsString>) -> Result<FirmwareImage, Box<dyn Error>> {
    let path = PathBuf::from(arg.ok_or(USAGE)?);
    FirmwareImage::load(&path).map_err(|error| format!("{}: {error}", path.display()).into())
}

fn parse_number(text: &OsString) -> Result<u64, Box<dyn Error>> {
    let text = text
        .to_str()
        .ok_or("numbers must be ASCII")?
        .replace('_', "");
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse(),
    };
    parsed.map_err(|error| format!("{text}: {error}").into())
}

fn info(args: &[OsString]) -> CliResult {
    let image = load(args.first())?;
    println!("length:      {} bytes", image.bytes().len());
    println!("CRC-32:      {:08X}", image.crc32());
    let validity = if image.checksum_is_valid() {
        "valid"
    } else {
        "does not match"
    };
    println!("checksum:    {:#06x} ({validity})", image.checksum());
    println!("entry:       {ENTRY_ADDRESS:#08x}");
    Ok(())
}

fn dis(args: &[OsString]) -> CliResult {
    let image = load(args.first())?;
    let start = parse_number(args.get(1).ok_or(USAGE)?)?;
    let count = args.get(2).map(parse_number).transpose()?.unwrap_or(32);
    let flash = image.flash_contents(&BootRegion::Synthetic.bytes());
    let board = Board::new(flash, DEFAULT_CLOCK);
    let mut pc = u32::try_from(start)
        .ok()
        .filter(|&address| board.peek_code(address).is_some())
        .ok_or_else(|| unmapped_code(start))?;
    for _ in 0..count {
        let instruction = decode_mapped(&board, AddressMode::Flat, pc)?;
        println!("{instruction}");
        pc += u32::try_from(instruction.bytes.len())?;
    }
    Ok(())
}

fn unmapped_code(address: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("unmapped program address {address:#08x}"),
    )
}

fn decode_mapped(board: &Board, mode: AddressMode, pc: u32) -> io::Result<disasm::Instruction> {
    disasm::try_decode(mode, pc, |address| {
        board
            .peek_code(address)
            .ok_or_else(|| unmapped_code(u64::from(address)))
    })
}

/// Options of the `run` command.
struct RunOptions {
    firmware: Option<PathBuf>,
    boot_image: Option<PathBuf>,
    flash_state: Option<PathBuf>,
    max_instructions: Option<u64>,
    clock: SystemClock,
    breakpoints: Vec<u32>,
    trace_len: usize,
    forwards: Vec<PortForward>,
    udp_forwards: Vec<UdpForward>,
    lease: Lease,
    /// Whether `--lan` set the lease.
    lan_given: bool,
    capture: Option<PathBuf>,
    mac_address: [u8; 6],
    ring_end: RingEnd,
    /// The router's acknowledgment delay, if `--router-ack-delay` set it:
    /// `None` inside for at once.
    router_ack_delay: Option<Option<Duration>>,
}

/// A `--forward` option: a host address and the module port it leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PortForward {
    host: SocketAddr,
    module_port: u16,
}

impl PortForward {
    /// Parses `[HOST:]PORT:MODULE_PORT`, where HOST is an IP address, in
    /// brackets for IPv6.
    fn parse(text: &OsString) -> Result<Self, Box<dyn Error>> {
        let text = text.to_str().ok_or("--forward takes ASCII")?;
        let invalid = || format!("--forward {text}: expected [HOST:]PORT:MODULE_PORT");
        let (rest, module_port) = text.rsplit_once(':').ok_or_else(invalid)?;
        let (host, port) = match rest.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => (host, port),
            _ => ("", rest),
        };
        let ip = if host.is_empty() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            host.strip_prefix('[')
                .and_then(|inner| inner.strip_suffix(']'))
                .unwrap_or(host)
                .parse()
                .map_err(|error| format!("--forward {text}: {error}"))?
        };
        let port: u16 = port.parse().map_err(|_| invalid())?;
        let module_port: u16 = module_port.parse().map_err(|_| invalid())?;
        if module_port == 0 {
            return Err(format!("--forward {text}: the module port cannot be 0").into());
        }
        Ok(Self {
            host: SocketAddr::new(ip, port),
            module_port,
        })
    }
}

/// A `--forward-udp` option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UdpForward {
    forward: PortForward,
    destination: UdpDestination,
}

impl UdpForward {
    /// Parses `[HOST:]PORT:MODULE_PORT[:broadcast]`.
    fn parse(text: &OsString) -> Result<Self, Box<dyn Error>> {
        let ascii = text.to_str().ok_or("--forward-udp takes ASCII")?;
        let (rest, destination) = match ascii.strip_suffix(":broadcast") {
            Some(rest) => (rest, UdpDestination::Broadcast),
            None => (ascii, UdpDestination::Module),
        };
        let forward = PortForward::parse(&OsString::from(rest))
            .map_err(|error| error.to_string().replace("--forward ", "--forward-udp "))?;
        if forward.host.ip().is_unspecified() {
            return Err(format!(
                "--forward-udp {ascii}: use a specific host address, not a wildcard: \
                 the module's answers leave from the address a program reached"
            )
            .into());
        }
        Ok(Self {
            forward,
            destination,
        })
    }
}

/// The networks `--lan` may use, with the prefix of each: the private ranges
/// of RFC 1918 and the benchmarking range of RFC 2544.
const LAN_RANGES: [(Ipv4Addr, u32); 4] = [
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
];

/// Parses `--lan ROUTER/PREFIX` into the lease of address 100 in that network.
fn parse_lan(text: &OsString) -> Result<Lease, Box<dyn Error>> {
    let text = text.to_str().ok_or("--lan takes ASCII")?;
    let invalid = |why: &str| format!("--lan {text}: {why}");
    let (router, prefix) = text
        .split_once('/')
        .ok_or_else(|| invalid("expected ROUTER/PREFIX such as 198.18.0.1/24"))?;
    let router: Ipv4Addr = router
        .parse()
        .map_err(|error| invalid(&format!("{error}")))?;
    let prefix: u32 = prefix
        .parse()
        .ok()
        .filter(|prefix| (1..=30).contains(prefix))
        .ok_or_else(|| invalid("the prefix must be 1 to 30"))?;
    let mask = u32::MAX << (32 - prefix);
    let network = u32::from(router) & mask;
    let broadcast = network | !mask;
    let module = network | 100;
    if module & mask != network || module == broadcast {
        return Err(invalid("the network has no host 100 for the module").into());
    }
    let router_bits = u32::from(router);
    if router_bits == network || router_bits == broadcast || router_bits == module {
        return Err(invalid("the router needs a host address other than 100").into());
    }
    let inside = |&(range, range_prefix): &(Ipv4Addr, u32)| {
        prefix >= range_prefix && network & (u32::MAX << (32 - range_prefix)) == u32::from(range)
    };
    if !LAN_RANGES.iter().any(inside) {
        return Err(invalid(
            "the network must lie inside a private (RFC 1918) range, 10.0.0.0/8, \
             172.16.0.0/12 or 192.168.0.0/16, or the benchmarking range 198.18.0.0/15",
        )
        .into());
    }
    Ok(Lease {
        address: Ipv4Addr::from(module),
        subnet_mask: Ipv4Addr::from(mask),
        router,
        ..DEFAULT_LEASE
    })
}

impl RunOptions {
    fn parse(args: &[OsString]) -> Result<Self, Box<dyn Error>> {
        let mut options = Self {
            firmware: None,
            boot_image: None,
            flash_state: None,
            max_instructions: None,
            clock: DEFAULT_CLOCK,
            breakpoints: Vec::new(),
            trace_len: 0,
            forwards: Vec::new(),
            udp_forwards: Vec::new(),
            lease: DEFAULT_LEASE,
            lan_given: false,
            capture: None,
            mac_address: [0; 6],
            ring_end: RingEnd::default(),
            router_ack_delay: None,
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or(USAGE);
            match arg.to_str() {
                Some("--max-instructions") => {
                    options.max_instructions = Some(parse_number(value()?)?);
                }
                Some("--forward") => options.forwards.push(PortForward::parse(value()?)?),
                Some("--forward-udp") => options.udp_forwards.push(UdpForward::parse(value()?)?),
                Some("--lan") => {
                    options.lease = parse_lan(value()?)?;
                    options.lan_given = true;
                }
                Some("--capture") => options.capture = Some(PathBuf::from(value()?)),
                Some("--mac") => options.mac_address = parse_mac_address(value()?)?,
                Some("--receive-ring-end") => options.ring_end = parse_ring_end(value()?)?,
                Some("--router-ack-delay") => {
                    let delay = Duration::from_millis(parse_number(value()?)?);
                    if delay > MAX_ROUTER_ACK_DELAY {
                        return Err(format!(
                            "--router-ack-delay is at most {} ms",
                            MAX_ROUTER_ACK_DELAY.as_millis()
                        )
                        .into());
                    }
                    options.router_ack_delay = Some((!delay.is_zero()).then_some(delay));
                }
                Some("--break") => options
                    .breakpoints
                    .push(u32::try_from(parse_number(value()?)?)?),
                Some("--trace") => options.trace_len = usize::try_from(parse_number(value()?)?)?,
                Some("--boot-image") => options.boot_image = Some(PathBuf::from(value()?)),
                Some("--flash-state") => options.flash_state = Some(PathBuf::from(value()?)),
                Some("--clock-mhz") => {
                    options.clock = match parse_number(value()?)? {
                        25 => SystemClock::Mhz25,
                        50 => SystemClock::Mhz50,
                        100 => SystemClock::Mhz100,
                        other => {
                            return Err(format!("no SYSCK_SEL setting gives {other} MHz").into());
                        }
                    };
                }
                Some(option) if option.starts_with("--") => {
                    return Err(format!("unknown option {option}\n{USAGE}").into());
                }
                _ if options.firmware.is_none() => options.firmware = Some(PathBuf::from(arg)),
                _ => return Err(format!("unexpected argument {}\n{USAGE}", arg.display()).into()),
            }
        }
        if options.router_ack_delay.is_some() && options.forwards.is_empty() {
            return Err(
                "--router-ack-delay needs --forward, whose TCP connections it delays".into(),
            );
        }
        if !options.networked() {
            for (given, option) in [
                (options.lan_given, "--lan"),
                (options.capture.is_some(), "--capture"),
            ] {
                if given {
                    return Err(format!(
                        "{option} needs --forward or --forward-udp, which attach the virtual LAN"
                    )
                    .into());
                }
            }
        }
        Ok(options)
    }

    /// Whether the run attaches the module to the virtual LAN.
    fn networked(&self) -> bool {
        !self.forwards.is_empty() || !self.udp_forwards.is_empty()
    }

    /// The retired-instruction limit: none when forwarding ports, so the module
    /// keeps serving, unless one was given.
    fn instruction_limit(&self) -> u64 {
        self.max_instructions.unwrap_or(if self.networked() {
            u64::MAX
        } else {
            DEFAULT_MAX_INSTRUCTIONS
        })
    }

    /// The flash contents to boot: the saved flash state if it exists, else the
    /// boot region followed by the firmware image.
    fn initial_flash(&self) -> Result<Box<[u8]>, Box<dyn Error>> {
        let saved = match &self.flash_state {
            Some(path) => path
                .try_exists()
                .map_err(|error| format!("--flash-state {}: {error}", path.display()))?,
            None => false,
        };
        if let Some(state) = self.flash_state.as_ref().filter(|_| saved) {
            if self.firmware.is_some() || self.boot_image.is_some() {
                return Err(format!(
                    "{} already holds the whole flash; leave out the firmware image and \
                     --boot-image, or delete the state file to start from them",
                    state.display()
                )
                .into());
            }
            return load_flash_state(state);
        }
        let firmware = self.firmware.as_ref().ok_or(USAGE)?;
        let image = FirmwareImage::load(firmware)
            .map_err(|error| format!("{}: {error}", firmware.display()))?;
        let boot = match &self.boot_image {
            Some(path) => BootRegion::load(path)?,
            None => BootRegion::Synthetic,
        };
        Ok(image.flash_contents(&boot.bytes()))
    }
}

/// Parses six hexadecimal octets separated by `-` or `:`.
fn parse_mac_address(text: &OsString) -> Result<[u8; 6], Box<dyn Error>> {
    let text = text.to_str().ok_or("--mac takes ASCII")?;
    let invalid = || format!("--mac {text}: expected six octets such as 00-0E-C6-00-00-01");
    let mut address = [0; 6];
    let mut octets = text.split(['-', ':']);
    for byte in &mut address {
        let octet = octets.next().ok_or_else(invalid)?;
        // from_str_radix also takes a sign, as in "+1".
        if octet.len() != 2 || !octet.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid().into());
        }
        *byte = u8::from_str_radix(octet, 16).map_err(|_| invalid())?;
    }
    if octets.next().is_some() {
        return Err(invalid().into());
    }
    if address[0] & 1 != 0 {
        return Err(format!("--mac {text}: a MAC address cannot be multicast").into());
    }
    Ok(address)
}

fn parse_ring_end(text: &OsString) -> Result<RingEnd, Box<dyn Error>> {
    match text.to_str() {
        Some("fault") => Ok(RingEnd::Fault),
        Some("skip") => Ok(RingEnd::Skip),
        Some("drop") => Ok(RingEnd::Drop),
        Some("halt") => Ok(RingEnd::Halt),
        _ => Err(format!(
            "--receive-ring-end {}: expected fault, skip, drop or halt",
            text.display()
        )
        .into()),
    }
}

fn load_flash_state(path: &Path) -> Result<Box<[u8]>, Box<dyn Error>> {
    let flash = fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if flash.len() != FLASH_SIZE {
        return Err(format!(
            "{} holds {} bytes, not the {FLASH_SIZE} of a flash state",
            path.display(),
            flash.len()
        )
        .into());
    }
    Ok(flash.into_boxed_slice())
}

fn upgrade_shim(args: &[OsString]) -> CliResult {
    // SA0 from a flash state created by the simulator at cd4c71a, including erased bytes.
    const LEGACY_SHIM: &[u8; PROGRAM_SRAM_SIZE] = include_bytes!("boot/pre-farm-shim.rom");
    // The reset slot of the FARM fix (0c3dc78), entering the image directly. Earlier
    // shims stay fixed here, whatever the current shim's layout becomes.
    const RESET_START: usize = 0x70;
    const FARM_RESET_CODE: [u8; 16] = [
        0x53, 0x8F, 0xFB, // ANL CSREPR,#~FARM
        0x75, 0xEB, 0xAA, // MOV TA,#0xAA
        0x75, 0xEB, 0x55, // MOV TA,#0x55
        0x75, 0x9D, 0x02, // MOV ACON,#0x02 (FLAT mode)
        0x02, 0x00, 0x60, 0x1F, // LJMP 0x00601F
    ];
    let [source, destination] = args else {
        return Err(USAGE.into());
    };
    let source = Path::new(source);
    let destination = Path::new(destination);
    let mut flash = load_flash_state(source)?;
    let mut farm_fixed = *LEGACY_SHIM;
    farm_fixed[RESET_START..RESET_START + FARM_RESET_CODE.len()].copy_from_slice(&FARM_RESET_CODE);
    // The boot sector of a flash state created now: the shim, then erased bytes.
    let shim = BootRegion::Synthetic.bytes();
    assert!(
        shim.len() <= PROGRAM_SRAM_SIZE,
        "the boot shim ({} bytes) fits the boot sector",
        shim.len()
    );
    let mut current = [ERASED; PROGRAM_SRAM_SIZE];
    current[..shim.len()].copy_from_slice(&shim);
    let boot_sector = &mut flash[..PROGRAM_SRAM_SIZE];
    if *boot_sector == current {
        return Err(format!("{} already has the current boot shim", source.display()).into());
    }
    if *boot_sector != *LEGACY_SHIM && *boot_sector != farm_fixed {
        return Err(format!(
            "{} does not contain a recognized earlier boot shim",
            source.display()
        )
        .into());
    }

    boot_sector.copy_from_slice(&current);
    save_flash(destination, &flash, FlashPublish::CreateNew)
        .map_err(|error| format!("creating {}: {error}", destination.display()))?;
    println!("Created upgraded flash state at {}", destination.display());
    Ok(())
}

enum FlashPublish {
    Replace,
    CreateNew,
}

/// Creates the capture file at `path`. It must be a new file, so that a
/// capture never replaces another, such as the firmware image or a flash
/// state, and it must not be `flash_state`, which the run saves when it ends,
/// even when neither existed before. A capture it refuses is removed.
fn create_capture(path: &Path, flash_state: Option<&Path>) -> Result<File, Box<dyn Error>> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| {
            format!(
                "creating {}: {error}; --capture needs a new file",
                path.display()
            )
        })?;
    let refused = match flash_state.map(|state| (state, same_file(&file, path, state))) {
        None | Some((_, Ok(false))) => return Ok(file),
        Some((_, Ok(true))) => format!(
            "--capture {} is the --flash-state file, which the run saves when it ends",
            path.display()
        ),
        Some((state, Err(error))) => format!(
            "comparing --capture {} with --flash-state {}: {error}",
            path.display(),
            state.display()
        ),
    };
    drop(file);
    Err(refuse_capture(path, refused))
}

/// `error`, which stops the run, after removing the capture at `path`, which
/// the run created but cannot use.
fn refuse_capture(path: &Path, error: String) -> Box<dyn Error> {
    with_removal(error, path, fs::remove_file(path)).into()
}

/// `error`, followed by how removing the capture at `path` failed, if it did:
/// the file is still there, and a run with the same `--capture` will refuse
/// it. A file already gone counts as removed.
fn with_removal(error: String, path: &Path, removal: io::Result<()>) -> String {
    match removal {
        Err(removal) if removal.kind() != io::ErrorKind::NotFound => format!(
            "{error}; {} is left behind: removing it failed: {removal}",
            path.display()
        ),
        _ => error,
    }
}

/// Whether `other` names `file`, which was opened at `path`.
fn same_file(file: &File, path: &Path, other: &Path) -> io::Result<bool> {
    let other_metadata = match fs::metadata(other) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let _ = path;
        let metadata = file.metadata()?;
        Ok(metadata.dev() == other_metadata.dev() && metadata.ino() == other_metadata.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = (file, other_metadata);
        Ok(fs::canonicalize(path)? == fs::canonicalize(other)?)
    }
}

/// Publishes a complete flash state using a private, exclusively created sibling.
fn save_flash(path: &Path, flash: &[u8], publish: FlashPublish) -> io::Result<()> {
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);

    let (temporary, mut file) = loop {
        let serial = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let candidate =
            path.with_file_name(format!(".observerip-sim-{}-{serial}.tmp", process::id()));
        if candidate == path {
            continue;
        }
        match options.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    let written = file.write_all(flash).and_then(|()| file.sync_all());
    drop(file);
    let saved = written.and_then(|()| match publish {
        FlashPublish::Replace => fs::rename(&temporary, path),
        FlashPublish::CreateNew => fs::hard_link(&temporary, path),
    });
    if saved.is_err() || matches!(publish, FlashPublish::CreateNew) {
        let _ = fs::remove_file(&temporary);
    }
    saved
}

enum TraceEvent {
    Instruction(disasm::Instruction),
    UndecodedInstruction { pc: u32, error: io::Error },
    Interrupt { pc: u32, source: Interrupt },
}

impl TraceEvent {
    fn print(&self, registers: &Registers) {
        match self {
            Self::Instruction(instruction) => eprintln!("{instruction:<44} {registers}"),
            Self::UndecodedInstruction { pc, error } => {
                eprintln!("{pc:06X}  <{error}>  {registers}");
            }
            Self::Interrupt { pc, source } => {
                let vector = source.vector();
                eprintln!("{pc:06X}  interrupt {source:?} -> {vector:#08x}  {registers}");
            }
        }
    }
}

/// The virtual LAN of a run with `--forward`, and the real time it keeps to.
struct Network {
    lan: VirtualLan,
    started: Instant,
}

impl Network {
    fn open(options: &RunOptions) -> Result<Option<Self>, Box<dyn Error>> {
        if !options.networked() {
            return Ok(None);
        }
        let mut lan = VirtualLan::new(options.lease);
        if let Some(delay) = options.router_ack_delay {
            lan.set_router_ack_delay(delay)?;
        }
        // Every forward is bound before the capture is created, so that a run
        // that cannot start leaves no capture behind.
        for forward in &options.forwards {
            let listener = TcpListener::bind(forward.host)
                .map_err(|error| format!("listening on {}: {error}", forward.host))?;
            let address = listener.local_addr()?;
            lan.forward(listener, forward.module_port)?;
            eprintln!(
                "observerip-sim: forwarding {address} to module port {}",
                forward.module_port
            );
        }
        for UdpForward {
            forward,
            destination,
        } in &options.udp_forwards
        {
            let socket = UdpSocket::bind(forward.host)
                .map_err(|error| format!("binding UDP {}: {error}", forward.host))?;
            let address = socket.local_addr()?;
            lan.forward_udp(socket, forward.module_port, *destination)?;
            let broadcast = match destination {
                UdpDestination::Broadcast => " as a broadcast",
                UdpDestination::Module => "",
            };
            eprintln!(
                "observerip-sim: forwarding UDP {address} to module port {}{broadcast}",
                forward.module_port
            );
        }
        if let Some(path) = &options.capture {
            let file = create_capture(path, options.flash_state.as_deref())?;
            if let Err(error) = lan.capture(Box::new(BufWriter::new(file))) {
                return Err(refuse_capture(
                    path,
                    format!("capturing the wire to {}: {error}", path.display()),
                ));
            }
            eprintln!("observerip-sim: capturing the wire to {}", path.display());
        }
        Ok(Some(Self {
            lan,
            started: Instant::now(),
        }))
    }

    /// Service a due poll, then keep host-visible delays at least as long as
    /// the firmware's simulated delays.
    fn service(&mut self, board: &mut Board, simulated: Duration) {
        self.lan.poll(simulated, board);
        for event in self.lan.take_events() {
            eprintln!("observerip-sim: {event}");
        }
        let now = Instant::now();
        match pace(now.duration_since(self.started), simulated) {
            Pace::Wait(ahead) => thread::sleep(ahead),
            Pace::GiveUp(behind) => self.started += behind,
            Pace::Continue => {}
        }
    }
}

/// Set by the first Ctrl-C, which ends the run at the next step.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

fn simulate(args: &[OsString]) -> CliResult {
    let options = RunOptions::parse(args)?;
    // Everything that can refuse the run comes before the capture is created.
    let mut trace = VecDeque::new();
    trace.try_reserve(options.trace_len)?;
    ctrlc::set_handler(|| {
        if INTERRUPTED.swap(true, Ordering::Relaxed) {
            // The second Ctrl-C: quit without the final save.
            process::exit(130);
        }
    })?;
    let max_instructions = options.instruction_limit();
    let mut board = Board::new(options.initial_flash()?, options.clock);
    board.set_mac_address(options.mac_address);
    board.set_receive_ring_end(options.ring_end);
    let mut network = Network::open(&options)?;
    let mut runner = Runner::new(board);
    if network.is_some() {
        runner = runner.with_lan();
    }
    let mut stdout = io::stdout().lock();
    let mut next_flush = 1;
    let outcome = loop {
        if runner.cpu().instructions() >= max_instructions {
            break Ok(());
        }
        if INTERRUPTED.load(Ordering::Relaxed) {
            eprintln!("observerip-sim: stopped by Ctrl-C");
            break Ok(());
        }
        let pc = runner.cpu().pc();
        if options.breakpoints.contains(&pc) {
            eprintln!("breakpoint at {pc:#08x}");
            break Ok(());
        }
        let decoded =
            (options.trace_len > 0).then(|| decode_mapped(runner.board(), runner.cpu().mode(), pc));

        let report = runner.step();
        if let (Some(decoded), Some(step)) = (decoded, report.executed()) {
            let event = match step {
                Step::Instruction { pc, .. } => match decoded {
                    Ok(instruction) => TraceEvent::Instruction(instruction),
                    // A faulting instruction retired even if some bytes were unmapped.
                    Err(error) if report.result.is_err() => {
                        TraceEvent::UndecodedInstruction { pc, error }
                    }
                    Err(error) => return Err(error.into()),
                },
                Step::Interrupt(source) => TraceEvent::Interrupt { pc, source },
            };
            if trace.len() == options.trace_len {
                trace.pop_front();
            }
            trace.push_back((event, runner.cpu().registers()));
        }
        // The CLI has always stopped before printing a coincident reboot.
        if let Err(error) = report.result {
            break Err(error);
        }
        if let (Some(network), Some(poll)) = (&mut network, report.poll) {
            network.service(runner.board_mut(), poll.at);
        }

        let retired = report.instructions;
        if let Some(reset) = report.reset {
            stdout.write_all(&runner.board_mut().uart0_mut().take_output())?;
            stdout.flush()?;
            eprintln!("observerip-sim: {reset} after {retired} instructions");
        }
        if retired >= next_flush {
            next_flush = retired.saturating_add(FLUSH_INTERVAL);
            stdout.write_all(&runner.board_mut().uart0_mut().take_output())?;
            stdout.flush()?;
            if let Some(path) = &options.flash_state
                && runner.board_mut().take_flash_modified()
            {
                save_flash(path, runner.board().flash(), FlashPublish::Replace)
                    .map_err(|error| format!("saving {}: {error}", path.display()))?;
            }
        }
    };
    stdout.write_all(&runner.board_mut().uart0_mut().take_output())?;
    stdout.flush()?;
    if let Some(path) = &options.flash_state {
        save_flash(path, runner.board().flash(), FlashPublish::Replace)
            .map_err(|error| format!("saving {}: {error}", path.display()))?;
    }
    for (event, registers) in &trace {
        event.print(registers);
    }
    let cpu = runner.cpu();
    eprintln!(
        "{} instructions, {} clocks",
        cpu.instructions(),
        cpu.clocks()
    );
    eprintln!("{}", cpu.registers());
    outcome.map_err(Into::into)
}

#[cfg(test)]
#[path = "../tests/support/scratch.rs"]
mod scratch;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn forward_options_name_a_host_address_and_a_module_port() {
        let parse = |text: &str| PortForward::parse(&OsString::from(text));
        let forward = |host: &str, module_port| PortForward {
            host: host.parse().expect("address"),
            module_port,
        };
        assert_eq!(parse("8080:80").ok(), Some(forward("127.0.0.1:8080", 80)));
        assert_eq!(
            parse("0.0.0.0:8080:80").ok(),
            Some(forward("0.0.0.0:8080", 80))
        );
        assert_eq!(parse("[::1]:0:80").ok(), Some(forward("[::1]:0", 80)));
        for invalid in [
            "80",
            "8080:",
            "8080:0",
            "host:8080:80",
            "8080:80:80:80",
            ":80",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn udp_forward_options_may_name_a_broadcast() {
        let parse = |text: &str| UdpForward::parse(&OsString::from(text));
        let forward = |host: &str, module_port, destination| UdpForward {
            forward: PortForward {
                host: host.parse().expect("address"),
                module_port,
            },
            destination,
        };
        assert_eq!(
            parse("198.18.0.100:25122:25122:broadcast").ok(),
            Some(forward(
                "198.18.0.100:25122",
                25122,
                UdpDestination::Broadcast
            ))
        );
        assert_eq!(
            parse("0:25124").ok(),
            Some(forward("127.0.0.1:0", 25124, UdpDestination::Module))
        );
        for invalid in [
            "25122",
            "25122:0",
            "25122:25122:multicast",
            ":broadcast",
            "0.0.0.0:25122:25122",
            "[::]:25122:25122:broadcast",
        ] {
            let error = parse(invalid).expect_err(invalid).to_string();
            assert!(error.starts_with("--forward-udp "), "{invalid}: {error}");
        }
    }

    #[test]
    fn a_lan_option_leases_host_100_of_the_routers_network() {
        let lan = |text: &str| parse_lan(&OsString::from(text));
        let lease = lan("198.18.0.1/24").expect("benchmarking network");
        assert_eq!(lease.router, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(lease.address, Ipv4Addr::new(198, 18, 0, 100));
        assert_eq!(lease.subnet_mask, Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(lease.seconds, DEFAULT_LEASE.seconds);
        assert_eq!(
            lan("10.1.2.3/16").expect("private network").address,
            Ipv4Addr::new(10, 1, 0, 100)
        );
        for invalid in [
            "198.18.0.1",
            "198.18.0.1/0",
            "198.18.0.1/31",
            "198.18.0.1/26",
            "198.18.0.100/24",
            "198.18.0.0/24",
            "198.18.0.255/24",
            "8.8.8.1/24",
            "198.18.0.1/x",
        ] {
            assert!(lan(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn a_lan_must_lie_inside_its_range() {
        let lan = |text: &str| parse_lan(&OsString::from(text));
        for (widest, wider) in [
            ("10.0.0.1/8", "10.0.0.1/7"),
            ("172.16.0.1/12", "172.16.0.1/11"),
            ("192.168.0.1/16", "192.168.0.1/15"),
            ("198.18.0.1/15", "198.18.0.1/14"),
        ] {
            assert!(lan(widest).is_ok(), "{widest}");
            let error = lan(wider).expect_err(wider).to_string();
            assert!(error.contains("must lie inside"), "{wider}: {error}");
        }
        // The router's address alone is private, but the network is not.
        assert!(lan("192.168.0.1/1").is_err());
        assert!(lan("172.31.255.1/24").is_ok());
        assert!(lan("172.32.0.1/24").is_err());
        assert!(lan("198.19.255.1/24").is_ok());
        assert!(lan("198.20.0.1/24").is_err());
    }

    #[test]
    fn lan_and_capture_need_a_forward() {
        let parse = |args: &[&str]| {
            let args: Vec<OsString> = args.iter().map(OsString::from).collect();
            RunOptions::parse(&args)
                .map(|_| ())
                .map_err(|error| error.to_string())
        };
        let error = parse(&["--lan", "198.18.0.1/24"]).expect_err("no forward");
        assert!(error.starts_with("--lan needs --forward"), "{error}");
        let error = parse(&["--capture", "wire.pcap"]).expect_err("no forward");
        assert!(error.starts_with("--capture needs --forward"), "{error}");
        let udp = ["--forward-udp", "198.18.0.100:25122:25122"];
        assert_eq!(
            parse(&[&["--lan", "198.18.0.1/24"][..], &udp].concat()),
            Ok(())
        );
        assert_eq!(
            parse(&["--capture", "wire.pcap", "--forward", "8080:80"]),
            Ok(())
        );
    }

    #[test]
    fn the_router_ack_delay_takes_milliseconds_and_needs_a_tcp_forward() {
        let parse = |args: &[&str]| {
            let args: Vec<OsString> = args.iter().map(OsString::from).collect();
            RunOptions::parse(&args)
                .map(|options| options.router_ack_delay)
                .map_err(|error| error.to_string())
        };
        let forward = ["--forward", "8080:80"];
        assert_eq!(parse(&forward), Ok(None));
        assert_eq!(
            parse(&[&["--router-ack-delay", "0"][..], &forward].concat()),
            Ok(Some(None))
        );
        assert_eq!(
            parse(&[&["--router-ack-delay", "40"][..], &forward].concat()),
            Ok(Some(Some(Duration::from_millis(40))))
        );
        assert_eq!(
            parse(&[&["--router-ack-delay", "4294967295"][..], &forward].concat()),
            Ok(Some(Some(MAX_ROUTER_ACK_DELAY)))
        );
        for longer in ["4294967296", "18446744073709551615"] {
            let error =
                parse(&[&["--router-ack-delay", longer][..], &forward].concat()).expect_err(longer);
            assert_eq!(error, "--router-ack-delay is at most 4294967295 ms");
        }
        for args in [
            &["--router-ack-delay", "0"][..],
            &[
                "--router-ack-delay",
                "0",
                "--forward-udp",
                "198.18.0.100:25122:25122",
            ],
        ] {
            let error = parse(args).expect_err("no TCP forward");
            assert!(
                error.starts_with("--router-ack-delay needs --forward"),
                "{error}"
            );
        }
    }

    /// What `Network::open` says for `args`, or `None` if it opened.
    fn network_error(args: &[&std::ffi::OsStr]) -> Option<String> {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let options = RunOptions::parse(&args).expect("valid options");
        Network::open(&options).err().map(|error| error.to_string())
    }

    #[test]
    fn a_capture_never_replaces_a_file() {
        let directory = scratch::ScratchDir::new("capture-exists");
        let firmware = directory.path().join("firmware.bin");
        fs::write(&firmware, b"firmware").unwrap();
        let error = network_error(&[
            "--forward-udp".as_ref(),
            "127.0.0.1:0:25122".as_ref(),
            "--capture".as_ref(),
            firmware.as_os_str(),
        ])
        .expect("refused");
        assert!(error.ends_with("--capture needs a new file"), "{error}");
        assert_eq!(fs::read(&firmware).unwrap(), b"firmware");
    }

    #[test]
    fn a_capture_cannot_be_the_flash_state_even_when_both_are_new() {
        let directory = scratch::ScratchDir::new("capture-state");
        let state = directory.path().join("module.flash");
        let error = network_error(&[
            "--forward-udp".as_ref(),
            "127.0.0.1:0:25122".as_ref(),
            "--capture".as_ref(),
            state.as_os_str(),
            "--flash-state".as_ref(),
            directory.path().join(".").join("module.flash").as_os_str(),
        ])
        .expect("refused");
        assert!(error.contains("is the --flash-state file"), "{error}");
        assert!(!state.exists(), "the refused capture was left behind");
    }

    /// A --flash-state path that cannot be compared with the capture refuses
    /// the capture and removes it, so that a corrected run can create it.
    #[test]
    fn a_capture_refused_for_an_unreadable_flash_state_is_removed() {
        let directory = scratch::ScratchDir::new("capture-state-error");
        let file = directory.path().join("file");
        fs::write(&file, b"").unwrap();
        let capture = directory.path().join("wire.pcap");
        let open = |state: &Path| {
            network_error(&[
                "--forward-udp".as_ref(),
                "127.0.0.1:0:25122".as_ref(),
                "--capture".as_ref(),
                capture.as_os_str(),
                "--flash-state".as_ref(),
                state.as_os_str(),
            ])
        };
        let error = open(&file.join("state")).expect("refused");
        assert!(error.starts_with("comparing --capture"), "{error}");
        assert!(!capture.exists(), "the refused capture was left behind");
        assert_eq!(open(&directory.path().join("module.flash")), None);
        assert!(capture.exists());
    }

    /// A capture that cannot be removed is named in the error, after the
    /// error that stopped the run.
    #[test]
    fn a_capture_left_behind_is_reported() {
        let path = Path::new("wire.pcap");
        let stopped = || "stopped".to_owned();
        assert_eq!(with_removal(stopped(), path, Ok(())), "stopped");
        let gone = io::Error::from(io::ErrorKind::NotFound);
        assert_eq!(with_removal(stopped(), path, Err(gone)), "stopped");
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(
            with_removal(stopped(), path, Err(denied)),
            "stopped; wire.pcap is left behind: removing it failed: permission denied"
        );
    }

    #[test]
    fn a_failed_forward_leaves_no_capture() {
        let taken = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let forward = format!("{}:25122", taken.local_addr().unwrap());
        let directory = scratch::ScratchDir::new("capture-bind");
        let capture = directory.path().join("wire.pcap");
        let error = network_error(&[
            "--forward-udp".as_ref(),
            forward.as_ref(),
            "--capture".as_ref(),
            capture.as_os_str(),
        ])
        .expect("refused");
        assert!(error.starts_with("binding UDP"), "{error}");
        assert!(!capture.exists());
    }

    #[test]
    fn network_hardware_options_parse() {
        let mac = |text: &str| parse_mac_address(&OsString::from(text)).ok();
        let expected = [0x00, 0x0E, 0xC6, 0x00, 0x00, 0x01];
        assert_eq!(mac("00-0E-C6-00-00-01"), Some(expected));
        assert_eq!(mac("00:0e:c6:00:00:01"), Some(expected));
        for invalid in [
            "00-0E-C6-00-00",
            "00-0E-C6-00-00-01-02",
            "0-0E-C6-00-00-01",
            "+1-0E-C6-00-00-01",
            "00-0E-C6-00-00-+1",
            "01-00-5E-00-00-01",
        ] {
            assert_eq!(mac(invalid), None, "{invalid}");
        }
        let ring_end = |text: &str| parse_ring_end(&OsString::from(text)).ok();
        assert_eq!(ring_end("fault"), Some(RingEnd::Fault));
        assert_eq!(ring_end("skip"), Some(RingEnd::Skip));
        assert_eq!(ring_end("drop"), Some(RingEnd::Drop));
        assert_eq!(ring_end("halt"), Some(RingEnd::Halt));
        assert_eq!(ring_end("wrap"), None);
    }

    #[test]
    fn unsuccessful_publish_cleans_only_its_staging_file() {
        let directory = scratch::ScratchDir::new("failed-save");
        let destination = directory.path().join("state");
        fs::create_dir(&destination)
            .expect("create a destination that cannot be replaced by a file");
        let neighbor = destination.join("keep");
        fs::write(&neighbor, b"keep").expect("write a neighboring file");
        assert!(save_flash(&destination, &[0xFF; 16], FlashPublish::Replace).is_err());
        assert_eq!(fs::read(&neighbor).expect("neighbor remains"), b"keep");
        assert_eq!(
            fs::read_dir(directory.path())
                .expect("list scratch")
                .count(),
            1
        );
    }

    #[test]
    fn concurrent_saves_publish_only_complete_images() {
        let directory = scratch::ScratchDir::new("concurrent-save");
        let destination = directory.path().join("state");
        let initial = vec![0xFF; FLASH_SIZE];
        let first = vec![0xAA; FLASH_SIZE];
        let second = vec![0x55; FLASH_SIZE];
        save_flash(&destination, &initial, FlashPublish::Replace).expect("write the initial state");
        let barrier = Barrier::new(3);
        thread::scope(|scope| {
            for image in [&first, &second] {
                let destination = &destination;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..4 {
                        save_flash(destination, image, FlashPublish::Replace)
                            .expect("publish flash state");
                    }
                });
            }
            barrier.wait();
            for _ in 0..16 {
                let bytes = fs::read(&destination).expect("read a published state");
                assert!(bytes == initial || bytes == first || bytes == second);
            }
        });
        let bytes = fs::read(&destination).expect("read the final state");
        assert!(bytes == first || bytes == second);
        assert_eq!(
            fs::read_dir(directory.path())
                .expect("list scratch")
                .count(),
            1
        );
    }
}
