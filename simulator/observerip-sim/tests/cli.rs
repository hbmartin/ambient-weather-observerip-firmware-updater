//! Offline CLI regressions using small, synthetic flash and boot images.

#[cfg(unix)]
use std::collections::VecDeque;
use std::ffi::OsString;
#[cfg(unix)]
use std::fmt;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
#[cfg(unix)]
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::thread;
#[cfg(unix)]
use std::time::{Duration, Instant};

use observerip_sim::board::PROGRAM_SRAM_SIZE;
use observerip_sim::boot;
use observerip_sim::image::{ENTRY_ADDRESS, ERASED, FLASH_SIZE, LOAD_ADDRESS};
use observerip_sim::pcap;

#[path = "support/scratch.rs"]
mod scratch;
use scratch::ScratchDir;

fn sim() -> Command {
    Command::new(env!("CARGO_BIN_EXE_observerip-sim"))
}

fn diag(command: &mut Command) -> (Output, String) {
    let output = command.output().expect("run simulator");
    let diagnostics = String::from_utf8(output.stderr.clone()).expect("read diagnostics");
    (output, diagnostics)
}

fn legacy_flash() -> Vec<u8> {
    let mut flash = vec![ERASED; FLASH_SIZE];
    flash[..PROGRAM_SRAM_SIZE].copy_from_slice(include_bytes!("../src/boot/pre-farm-shim.rom"));
    flash
}

/// The legacy shim with the FARM reset fix, which still entered the image directly.
fn farm_fixed_flash() -> Vec<u8> {
    let mut flash = legacy_flash();
    flash[0x7C..0x80].copy_from_slice(&[0x02, 0x00, 0x60, 0x1F]); // LJMP 0x00601F
    flash[0x70..0x7C].copy_from_slice(&[
        0x53, 0x8F, 0xFB, // ANL CSREPR,#~FARM
        0x75, 0xEB, 0xAA, // MOV TA,#0xAA
        0x75, 0xEB, 0x55, // MOV TA,#0x55
        0x75, 0x9D, 0x02, // MOV ACON,#0x02
    ]);
    flash
}

fn current_boot_sector() -> Vec<u8> {
    let mut sector = boot::synthetic();
    sector.resize(PROGRAM_SRAM_SIZE, ERASED);
    sector
}

fn upgrade_shim(source: &Path, destination: &Path) -> Command {
    let mut command = sim();
    command.arg("upgrade-shim").arg(source).arg(destination);
    command
}

fn firmware(directory: &ScratchDir, len: usize) -> PathBuf {
    let mut bytes = vec![ERASED; len];
    bytes[..4].copy_from_slice(b"ASIX");
    bytes[8..12].copy_from_slice(&0x20_u32.to_be_bytes());
    bytes[12..16].copy_from_slice(&u32::try_from(len).expect("small").to_be_bytes());
    bytes[len - 1] = 0x02; // LJMP needs three operand bytes in FLAT mode.
    let path = directory.path().join("fixture.bin");
    fs::write(&path, bytes).expect("write synthetic firmware");
    path
}

#[test]
fn upgrades_earlier_flash_copies_that_reenter_the_firmware_after_watchdog_reset() {
    const CODE: usize = 0x8000;
    for (name, earlier) in [("legacy", legacy_flash()), ("farm", farm_fixed_flash())] {
        let directory = ScratchDir::new(&format!("upgrade-shim-{name}"));
        let source = directory.path().join("module.flash");
        let destination = directory.path().join("module-upgraded.flash");
        let mut earlier = earlier;
        earlier[0x4000] = 0x5A;
        earlier[0x5FFF] = 0x35;
        earlier[FLASH_SIZE - 1] = 0x42;
        let entry = usize::try_from(ENTRY_ADDRESS).expect("small");
        earlier[entry..entry + 4].copy_from_slice(&[0x02, 0x00, 0x80, 0x00]);
        let fixture = [
            0x20, 0xDA, 0x0E, // JB WDCON.2,done
            0x43, 0x8F, 0x04, // ORL CSREPR,#FARM
            0x75, 0xEB, 0xAA, // MOV TA,#0xAA
            0x75, 0xEB, 0x55, // MOV TA,#0x55
            0x75, 0xD8, 0x03, // MOV WDCON,#EWT|RWT
            0x80, 0xFE, // SJMP $
        ];
        earlier[CODE..CODE + fixture.len()].copy_from_slice(&fixture);
        fs::write(&source, &earlier).expect("write earlier state");

        let (output, diagnostics) = diag(
            sim()
                .args(["run", "--flash-state"])
                .arg(&source)
                .args(["--max-instructions", "0"]),
        );
        assert!(output.status.success(), "{name}: {diagnostics}");
        assert!(fs::read(&source).expect("read earlier state") == earlier);

        let (output, diagnostics) = diag(&mut upgrade_shim(&source, &destination));
        assert!(output.status.success(), "{name}: {diagnostics}");
        assert!(fs::read(&source).expect("read the source after upgrading") == earlier);
        let mut expected = earlier;
        expected[..PROGRAM_SRAM_SIZE].copy_from_slice(&current_boot_sector());
        assert!(
            fs::read(&destination).expect("read upgraded state") == expected,
            "{name}: the upgraded boot sector is the current shim"
        );
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&destination)
                .expect("state")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let (output, diagnostics) = diag(
            sim()
                .args(["run", "--flash-state"])
                .arg(&destination)
                .args(["--break", "0x8011", "--max-instructions", "1000000"]),
        );
        assert!(output.status.success(), "{name}: {diagnostics}");
        assert!(
            diagnostics.contains("breakpoint at 0x008011"),
            "{name}: {diagnostics}"
        );
        assert_eq!(
            diagnostics.matches("watchdog reset after").count(),
            1,
            "{name}: {diagnostics}"
        );
    }
}

/// A run that stops before it starts leaves no capture: a --flash-state path
/// that cannot be checked, or a --trace too long to hold. The same capture
/// path then works for a run that starts.
#[test]
fn a_run_that_cannot_start_leaves_no_capture() {
    let directory = ScratchDir::new("capture-start");
    let firmware = firmware(&directory, 0x30);
    let file = directory.path().join("file");
    fs::write(&file, b"").expect("write a plain file");
    let capture = directory.path().join("wire.pcap");
    let run = |extra: &[OsString]| {
        diag(
            sim()
                .arg("run")
                .arg(&firmware)
                .args(["--forward-udp", "127.0.0.1:0:25122"])
                .args(["--max-instructions", "1", "--capture"])
                .arg(&capture)
                .args(extra),
        )
    };
    for (extra, diagnostic) in [
        (
            ["--flash-state".into(), file.join("state").into()],
            "--flash-state",
        ),
        (
            ["--trace".into(), usize::MAX.to_string().into()],
            "capacity",
        ),
    ] {
        let (output, diagnostics) = run(&extra);
        assert!(!output.status.success(), "{diagnostics}");
        assert!(diagnostics.contains(diagnostic), "{diagnostics}");
        assert!(!capture.exists(), "{extra:?} left a capture: {diagnostics}");
    }
    let state = directory.path().join("module.flash");
    let (output, diagnostics) = run(&["--flash-state".into(), state.into()]);
    assert!(output.status.success(), "{diagnostics}");
    let file = fs::File::open(&capture).expect("the capture");
    pcap::read_complete(file).unwrap_or_else(|error| panic!("{error}: {diagnostics}"));
}

/// A capture file that cannot take its header stops the run before it starts
/// and is removed. With the file size limit at 0 and SIGXFSZ ignored, the
/// first write to the file fails with EFBIG, even one of a few bytes that a
/// buffer would otherwise hold until the first poll, which a run of no
/// instructions never reaches.
#[cfg(unix)]
#[test]
fn a_capture_that_cannot_take_its_header_stops_the_run() {
    let directory = ScratchDir::new("capture-full");
    let firmware = firmware(&directory, 0x30);
    let capture = directory.path().join("wire.pcap");
    let (output, diagnostics) = diag(
        Command::new("sh")
            .args(["-c", r#"trap "" XFSZ; ulimit -f 0; exec "$@""#, "sh"])
            .arg(env!("CARGO_BIN_EXE_observerip-sim"))
            .arg("run")
            .arg(&firmware)
            .args(["--forward-udp", "127.0.0.1:0:25122"])
            .args(["--max-instructions", "0", "--capture"])
            .arg(&capture),
    );
    assert!(!output.status.success(), "{diagnostics}");
    assert!(
        diagnostics.contains("capturing the wire to"),
        "{diagnostics}"
    );
    assert!(
        !capture.exists(),
        "the capture was left behind: {diagnostics}"
    );
}

#[test]
fn rejects_invalid_unknown_and_already_upgraded_flash_states() {
    let directory = ScratchDir::new("upgrade-shim-invalid");
    let source = directory.path().join("source.flash");
    let destination = directory.path().join("destination.flash");
    let mut custom = legacy_flash();
    custom[PROGRAM_SRAM_SIZE - 1] ^= 1;
    let mut current = vec![ERASED; FLASH_SIZE];
    current[..PROGRAM_SRAM_SIZE].copy_from_slice(&current_boot_sector());
    for (flash, diagnostic) in [
        (vec![ERASED; FLASH_SIZE - 1], "524288 of a flash state"),
        (custom, "does not contain a recognized earlier boot shim"),
        (current, "already has the current boot shim"),
    ] {
        fs::write(&source, &flash).expect("write state to reject");
        let (output, diagnostics) = diag(&mut upgrade_shim(&source, &destination));
        assert!(!output.status.success(), "{diagnostics}");
        assert!(diagnostics.contains(diagnostic), "{diagnostics}");
        assert!(!destination.exists());
        assert!(fs::read(&source).expect("read rejected state") == flash);
    }
}

#[test]
fn upgrade_never_replaces_an_existing_destination() {
    let directory = ScratchDir::new("upgrade-shim-collision");
    let first = directory.path().join("first.flash");
    let second = directory.path().join("second.flash");
    let destination = directory.path().join("destination.flash");
    let mut flash = legacy_flash();
    flash[0x4000] = 1;
    fs::write(&first, &flash).expect("write first source");
    flash[0x4000] = 2;
    fs::write(&second, &flash).expect("write second source");

    let ((first_output, first_diagnostics), (second_output, second_diagnostics)) =
        thread::scope(|scope| {
            let one = scope.spawn(|| diag(&mut upgrade_shim(&first, &destination)));
            let two = scope.spawn(|| diag(&mut upgrade_shim(&second, &destination)));
            (
                one.join().expect("first upgrade"),
                two.join().expect("second upgrade"),
            )
        });
    let first_won = first_output.status.success();
    assert_ne!(
        first_won,
        second_output.status.success(),
        "{first_diagnostics}\n{second_diagnostics}"
    );
    let winner = if first_won { &first } else { &second };
    let mut expected = fs::read(winner).expect("read the winning source");
    expected[..PROGRAM_SRAM_SIZE].copy_from_slice(&current_boot_sector());
    assert!(fs::read(&destination).expect("read the destination") == expected);

    let (output, diagnostics) = diag(&mut upgrade_shim(&second, &destination));
    assert!(!output.status.success(), "{diagnostics}");
    assert!(
        diagnostics.contains(destination.to_str().expect("test path is UTF-8")),
        "{diagnostics}"
    );
    assert!(fs::read(&destination).expect("read unchanged destination") == expected);
    assert_eq!(
        fs::read_dir(directory.path())
            .expect("list scratch")
            .count(),
        3
    );
}

#[test]
fn flash_states_with_neighboring_names_remain_independent_and_private() {
    let directory = ScratchDir::new("state-path");
    let firmware = firmware(&directory, 0x30);
    let state = directory.path().join("module.flash");
    let neighbor = directory.path().join("module.flash.tmp");
    let create_state = |path: &std::path::Path| {
        let (output, diagnostics) = diag(
            sim()
                .arg("run")
                .arg(&firmware)
                .arg("--flash-state")
                .arg(path)
                .args(["--max-instructions", "0"]),
        );
        assert!(output.status.success(), "{diagnostics}");
    };
    create_state(&neighbor);
    let mut previous = fs::read(&neighbor).expect("read neighboring state");
    assert_eq!(previous.len(), FLASH_SIZE);
    previous[FLASH_SIZE - 1] = 0x42;
    fs::write(&neighbor, &previous).expect("give neighboring state distinct contents");
    create_state(&state);
    assert_eq!(fs::read(&neighbor).expect("neighbor remains"), previous);
    #[cfg(unix)]
    fs::set_permissions(&state, fs::Permissions::from_mode(0o600))
        .expect("restrict existing state");
    let (output, diagnostics) = diag(
        sim()
            .args(["run", "--flash-state"])
            .arg(&state)
            .args(["--max-instructions", "0"]),
    );
    assert!(output.status.success(), "{diagnostics}");
    assert_eq!(fs::read(&neighbor).expect("neighbor remains"), previous);
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&state).expect("state").permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn disassembly_rejects_unmapped_opcodes_and_operands() {
    let directory = ScratchDir::new("disassembly");
    let firmware = firmware(
        &directory,
        FLASH_SIZE - usize::try_from(LOAD_ADDRESS).expect("small"),
    );
    for address in ["0x080000", "0x07FFFF"] {
        let (output, diagnostics) = diag(sim().arg("dis").arg(&firmware).args([address, "1"]));
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(
            diagnostics.contains("unmapped program address 0x080000"),
            "{diagnostics}"
        );
    }
}

#[test]
fn trace_and_budget_distinguish_interrupts_from_retired_instructions() {
    let directory = ScratchDir::new("interrupt");
    let firmware = firmware(&directory, 0x30);
    let boot = directory.path().join("loader.bin");
    let mut program = vec![0; 0x25];
    // MOV IE,#EA|ES0 ; MOV SCON0,#TI ; MOV A,#0x42 (interrupted at 0x000006).
    program[..8].copy_from_slice(&[0x75, 0xA8, 0x90, 0x75, 0x98, 0x02, 0x74, 0x42]);
    fs::write(&boot, program).expect("write boot fixture");

    let (output, diagnostics) = diag(
        sim()
            .arg("run")
            .arg(&firmware)
            .arg("--boot-image")
            .arg(&boot)
            .args(["--max-instructions", "3", "--trace", "4"]),
    );
    assert!(output.status.success(), "{diagnostics}");
    assert!(
        diagnostics.contains("000006  interrupt Uart0 -> 0x000023"),
        "{diagnostics}"
    );
    assert!(diagnostics.contains("000023  00"), "{diagnostics}");
    assert!(diagnostics.contains("3 instructions,"), "{diagnostics}");
    assert!(!diagnostics.contains("MOV A,#0x42"), "{diagnostics}");
}

#[test]
fn trace_keeps_the_executed_bytes_after_a_flash_remap() {
    let directory = ScratchDir::new("remap");
    let firmware = firmware(&directory, 0x30);
    let boot = directory.path().join("loader.bin");
    let mut program = vec![0; 0x4003];
    program[..3].copy_from_slice(&[0x02, 0x40, 0x00]); // LARGE LJMP 0x4000
    program[0x4000..].copy_from_slice(&[0x75, 0x8F, 0x04]); // MOV CSREPR,#FARM
    fs::write(&boot, program).expect("write boot fixture");

    let (output, diagnostics) = diag(
        sim()
            .arg("run")
            .arg(&firmware)
            .arg("--boot-image")
            .arg(&boot)
            .args(["--max-instructions", "2", "--trace", "2"]),
    );
    assert!(output.status.success(), "{diagnostics}");
    assert!(diagnostics.contains("004000  75 8F 04"), "{diagnostics}");
    assert!(diagnostics.contains("MOV CSREPR,#0x04"), "{diagnostics}");
}

#[test]
fn a_reboot_is_printed_only_if_it_precedes_the_fault() {
    let directory = ScratchDir::new("reboot-trace");
    let firmware = firmware(&directory, 0x30);
    let boot = directory.path().join("loader.bin");
    for (program, pc, counters, earlier) in [
        (
            &[
                0x75u8, 0x99, b'X', 0x30, 0x99, 0xfd, 0x75, 0x8f, 2, 0x75, 0x87, 1,
            ][..],
            "000009",
            "31 instructions, 120 clocks",
            false,
        ),
        (
            &[
                0xe5, 0x31, 0x70, 13, 0x75, 0x31, 1, 0x75, 0x99, b'X', 0x30, 0x99, 0xfd, 0x75,
                0x8f, 2, 0, 0x75, 0x87, 1,
            ][..],
            "000011",
            "35 instructions, 125 clocks",
            true,
        ),
    ] {
        fs::write(&boot, program).unwrap();
        for len in ["0", "2"] {
            let state = directory.path().join(format!("{pc}-{len}.flash"));
            let (output, diagnostics) = diag(
                sim()
                    .arg("run")
                    .arg(&firmware)
                    .arg("--boot-image")
                    .arg(&boot)
                    .arg("--flash-state")
                    .arg(&state)
                    .args(["--trace", len]),
            );
            assert!(!output.status.success(), "{diagnostics}");
            assert_eq!(output.stdout, b"X");
            assert!(diagnostics.contains(counters), "{diagnostics}");
            assert!(
                diagnostics.contains(&format!("instruction at 0x{pc}: unsupported STOP/PMM")),
                "{diagnostics}"
            );
            assert_eq!(diagnostics.contains("software reboot"), earlier);
            if earlier {
                assert!(
                    diagnostics
                        .starts_with("observerip-sim: software reboot after 32 instructions")
                );
            }
            assert_eq!(diagnostics.contains(&format!("{pc}  75 87 01")), len == "2");
            assert_eq!(&fs::read(state).unwrap()[..program.len()], program);
        }
    }
}

#[test]
fn trace_includes_the_instruction_that_faulted() {
    let directory = ScratchDir::new("fault-trace");
    let firmware = firmware(&directory, 0x30);
    let boot = directory.path().join("loader.bin");
    // MOV A,#0x01 ; MOV A,0xB1 (the unmodeled SFR read faults and returns zero).
    fs::write(&boot, [0x74, 0x01, 0xE5, 0xB1]).expect("write boot fixture");

    let (output, diagnostics) = diag(
        sim()
            .arg("run")
            .arg(&firmware)
            .arg("--boot-image")
            .arg(&boot)
            .args(["--trace", "1"]),
    );
    assert!(!output.status.success(), "{diagnostics}");
    let mut lines = diagnostics.lines();
    let trace = lines.next().expect("trace row");
    assert!(trace.starts_with("000002  E5 B1"), "{diagnostics}");
    assert!(trace.contains("PC=000004 A=00"), "{diagnostics}");
    assert!(
        lines
            .next()
            .is_some_and(|line| line.starts_with("2 instructions,")),
        "{diagnostics}"
    );
    assert!(
        diagnostics.contains("instruction at 0x000002: unmodeled SFR read 0xb1"),
        "{diagnostics}"
    );
}

#[test]
fn trace_includes_faults_fetching_the_opcode_or_operand() {
    let directory = ScratchDir::new("fetch-fault-trace");
    let state = directory.path().join("module.flash");
    let mut flash = vec![ERASED; FLASH_SIZE];
    flash[..10].copy_from_slice(&[
        0x75, 0xEB, 0xAA, // MOV TA,#0xAA
        0x75, 0xEB, 0x55, // MOV TA,#0x55
        0x75, 0x9D, 0x02, // MOV ACON,#0x02 (FLAT mode)
        0x02, // LJMP to the address below
    ]);
    flash[FLASH_SIZE - 1] = 0x74; // MOV A,#immediate with an unmapped operand.

    for (address, accumulator) in [(0x07FFFF_u32, "FF"), (0x080000, "00")] {
        flash[10..13].copy_from_slice(&address.to_be_bytes()[1..]);
        fs::write(&state, &flash).expect("write flash fixture");
        let (output, diagnostics) = diag(
            sim()
                .args(["run", "--flash-state"])
                .arg(&state)
                .args(["--trace", "1"]),
        );
        assert!(!output.status.success(), "{diagnostics}");
        let mut lines = diagnostics.lines();
        let trace = lines.next().expect("trace row");
        assert!(
            trace.starts_with(&format!(
                "{address:06X}  <unmapped program address 0x080000>"
            )),
            "{diagnostics}"
        );
        assert!(
            trace.contains(&format!("PC=080001 A={accumulator}")),
            "{diagnostics}"
        );
        assert!(
            lines
                .next()
                .is_some_and(|line| line.starts_with("5 instructions,")),
            "{diagnostics}"
        );
        assert!(
            diagnostics.contains(&format!(
                "instruction at {address:#08x}: program read at unmapped address 0x080000"
            )),
            "{diagnostics}"
        );
    }
}

/// Kills and reaps a simulator run when the test ends, however it ends.
#[cfg(unix)]
struct Running(std::process::Child);

#[cfg(unix)]
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
const STDERR_LINES: usize = 64;

#[cfg(unix)]
#[derive(Default)]
struct StderrTail(VecDeque<String>);

#[cfg(unix)]
impl StderrTail {
    fn push(&mut self, line: String) {
        if self.0.len() == STDERR_LINES {
            self.0.pop_front();
        }
        self.0.push_back(line);
    }
}

#[cfg(unix)]
impl fmt::Display for StderrTail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for line in &self.0 {
            writeln!(formatter, "{line}")?;
        }
        Ok(())
    }
}

#[cfg(unix)]
fn time_left(deadline: Instant) -> Result<Duration, RecvTimeoutError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(RecvTimeoutError::Timeout)
}

#[cfg(unix)]
fn recv_stderr_before(
    lines: &Receiver<String>,
    deadline: Instant,
) -> Result<String, RecvTimeoutError> {
    // A buffered message can satisfy recv_timeout even after its deadline.
    let result = lines.recv_timeout(time_left(deadline)?);
    time_left(deadline)?;
    result
}

/// Waits until `deadline` for a line that `matches` accepts, failing with the
/// lines that came instead.
#[cfg(unix)]
fn wait_for_line(
    lines: &Receiver<String>,
    deadline: Instant,
    what: &str,
    matches: impl Fn(&str) -> bool,
) -> String {
    let mut seen = StderrTail::default();
    loop {
        match recv_stderr_before(lines, deadline) {
            Ok(line) if matches(&line) => return line,
            Ok(line) => seen.push(line),
            Err(error) => panic!("no {what} ({error}); stderr:\n{seen}"),
        }
    }
}

#[cfg(unix)]
#[test]
fn an_expired_stderr_deadline_rejects_a_buffered_readiness_line() {
    let (sender, lines) = std::sync::mpsc::sync_channel(1);
    sender.send("ready".to_owned()).expect("queue readiness");
    assert_eq!(
        recv_stderr_before(&lines, Instant::now()),
        Err(RecvTimeoutError::Timeout)
    );
    assert_eq!(lines.try_recv().as_deref(), Ok("ready"));
}

/// Ctrl-C ends a forwarding run the way its limit would: with the final flash
/// save, the trace and the summary.
#[cfg(unix)]
#[test]
fn ctrl_c_saves_the_flash_state_and_prints_the_summary() {
    use std::io::{BufRead as _, BufReader};
    use std::net::{SocketAddr, TcpStream};
    use std::process::Stdio;
    use std::sync::mpsc;

    /// How long each stage may take: starting, and ending after Ctrl-C.
    const STAGE: Duration = Duration::from_secs(30);

    let directory = ScratchDir::new("ctrl-c");
    let firmware = firmware(&directory, 0x30);
    let boot = directory.path().join("loader.bin");
    fs::write(&boot, [0x80, 0xFE]).expect("write boot fixture"); // SJMP $
    let state = directory.path().join("module.flash");
    // The fixture loops forever without an instruction limit, so the guard
    // ends the run if the test fails.
    let deadline = Instant::now() + STAGE;
    let mut run = Running(
        sim()
            .arg("run")
            .arg(&firmware)
            .arg("--boot-image")
            .arg(&boot)
            .arg("--flash-state")
            .arg(&state)
            .args(["--forward", "127.0.0.1:0:80", "--trace", "2"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the simulator"),
    );
    let stderr = run.0.stderr.take().expect("stderr");
    let (sender, lines) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            if sender.send(line).is_err() {
                break;
            }
        }
    });

    let first = wait_for_line(&lines, deadline, "forwarded port", |line| {
        line.starts_with("observerip-sim: forwarding ")
    });
    let address: SocketAddr = first
        .strip_prefix("observerip-sim: forwarding ")
        .and_then(|rest| rest.strip_suffix(" to module port 80"))
        .and_then(|address| address.parse().ok())
        .unwrap_or_else(|| panic!("no forwarded address: {first}"));
    // The run accepts connections only after an instruction, and refuses this
    // one because the module has no lease, so the refusal shows the run started.
    let _connection =
        TcpStream::connect_timeout(&address, time_left(deadline).expect("time left to connect"))
            .expect("connect");
    wait_for_line(&lines, deadline, "refusal", |line| {
        line.contains("refused connection")
    });
    assert!(
        !state.exists(),
        "nothing in flash changed, so nothing saved yet"
    );
    let deadline = Instant::now() + STAGE;
    let interrupt = Command::new("kill")
        .args(["-INT", &run.0.id().to_string()])
        .status()
        .expect("send SIGINT");
    assert!(interrupt.success());

    // The rest of stderr, up to the run's exit.
    let mut rest = StderrTail::default();
    let (mut stopped, mut traced, mut summarized) = (false, false, false);
    loop {
        match recv_stderr_before(&lines, deadline) {
            Ok(line) => {
                stopped |= line.contains("stopped by Ctrl-C");
                traced |= line.contains("SJMP");
                summarized |= line.contains(" instructions, ");
                rest.push(line);
            }
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                panic!("still running after Ctrl-C; stderr:\n{rest}");
            }
        }
    }
    let status = loop {
        let exited = run.0.try_wait().expect("wait for the run");
        // An exit seen after the deadline came too late, even if it is there now.
        let Ok(left) = time_left(deadline) else {
            panic!(
                "the run closed stderr but did not exit in time after Ctrl-C \
                 (last poll: {exited:?}); stderr:\n{rest}"
            );
        };
        if let Some(status) = exited {
            break status;
        }
        // Wake before the deadline, so the next poll can still accept an exit.
        thread::sleep((left / 2).min(Duration::from_millis(10)));
    };
    assert!(status.success(), "{status}: {rest}");
    assert!(stopped, "{rest}");
    assert!(traced, "the trace: {rest}");
    assert!(summarized, "the summary: {rest}");
    assert_eq!(
        fs::read(&state).expect("the final save").len(),
        FLASH_SIZE,
        "{rest}"
    );
}
