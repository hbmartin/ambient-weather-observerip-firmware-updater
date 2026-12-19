//! One observation per machine step, including effects applied before a fault.

use crate::board::{Board, Reset, SystemClock};
use crate::cpu::{Cpu, Step};
use crate::machine::{Machine, StepError};
use std::time::Duration;

/// The result and cumulative counters immediately after one attempted step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepReport {
    /// A board fault carries the executed step. Other errors executed nothing.
    pub result: Result<Step, StepError>,
    /// Reset applied by this step, even when the board also reported a fault.
    pub reset: Option<Reset>,
    /// Elapsed system clocks across all boots.
    pub clocks: u64,
    /// Retired instructions, excluding interrupt entries.
    pub instructions: u64,
    /// Service the LAN once, after observing this step's board effects.
    pub poll: Option<LanPoll>,
}

impl StepReport {
    /// The instruction or interrupt entry that took effect, if any.
    #[must_use]
    pub fn executed(&self) -> Option<Step> {
        match self.result {
            Ok(step) | Err(StepError::Fault { step, .. }) => Some(step),
            Err(_) => None,
        }
    }
}

/// Simulated instant and boot at which an adapter should service its LAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanPoll {
    /// Elapsed simulated time.
    pub at: Duration,
    /// Includes resets applied on the current step and between steps.
    pub resets: usize,
}

fn simulated(clocks: u64, clock: SystemClock) -> Duration {
    let nanos = u128::from(clocks) * 1_000_000_000 / u128::from(clock.hz());
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

/// How a paced adapter should align its host clock with the simulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pace {
    /// Simulation is ahead. Sleep for the difference.
    Wait(Duration),
    /// Host fell behind. Move the origin forward to avoid compressing delays.
    GiveUp(Duration),
    /// Within the five millisecond tolerance.
    Continue,
}

/// Decide without reading a host clock or sleeping.
#[must_use]
pub fn pace(elapsed: Duration, simulated: Duration) -> Pace {
    const SLACK: Duration = Duration::from_millis(5);
    if simulated.saturating_sub(elapsed) > SLACK {
        Pace::Wait(simulated - elapsed)
    } else if elapsed.saturating_sub(simulated) > SLACK {
        Pace::GiveUp(elapsed - simulated)
    } else {
        Pace::Continue
    }
}

struct Schedule {
    interval: u64,
    next: u64,
}

impl Schedule {
    fn due(&mut self, clocks: u64) -> bool {
        if clocks < self.next {
            return false;
        }
        // A long step results in a single poll. Start the next interval here.
        self.next = clocks.saturating_add(self.interval);
        true
    }
}

/// Owns the machine so that no step can overwrite an unobserved reset.
pub struct Runner {
    machine: Machine,
    schedule: Option<Schedule>,
    resets: usize,
}

impl Runner {
    /// Start from power-on state.
    #[must_use]
    pub fn new(board: Board) -> Self {
        Self {
            machine: Machine::new(board),
            schedule: None,
            resets: 0,
        }
    }

    /// Request one poll after the first successful step and then once per
    /// simulated millisecond. The adapter supplies the wire and host clock.
    #[must_use]
    pub fn with_lan(mut self) -> Self {
        self.schedule = Some(Schedule {
            interval: self.board().clock().hz() / 1000,
            next: 0,
        });
        self
    }

    /// Time since power-on, including previous boots.
    pub fn now(&self) -> Duration {
        simulated(self.cpu().clocks(), self.board().clock())
    }

    /// Number of resets since power-on, including those injected between steps.
    /// Identifies the current boot even before its first [LAN poll](LanPoll).
    #[must_use]
    pub fn reset_count(&self) -> usize {
        self.resets
    }

    /// Core state at the current step boundary.
    pub fn cpu(&self) -> &Cpu {
        self.machine.cpu()
    }

    /// Board state at the current step boundary.
    pub fn board(&self) -> &Board {
        self.machine.board()
    }

    /// Attach peripherals, inject frames or collect output between steps.
    pub fn board_mut(&mut self) -> &mut Board {
        self.machine.board_mut()
    }

    /// Apply and report a reset between steps. The next step starts a new report.
    #[must_use]
    pub fn inject_reset(&mut self, kind: Reset) -> Reset {
        self.machine.reset(kind);
        self.resets += 1;
        self.machine.take_reset().expect("reset was just applied")
    }

    /// Attempt one step and collect its effects before returning any error.
    #[inline]
    #[must_use]
    pub fn step(&mut self) -> StepReport {
        let result = self.machine.step();
        let reset = self.machine.take_reset();
        self.resets += usize::from(reset.is_some());
        let clocks = self.cpu().clocks();
        let poll =
            (result.is_ok() && self.schedule.as_mut().is_some_and(|s| s.due(clocks))).then(|| {
                LanPoll {
                    at: self.now(),
                    resets: self.reset_count(),
                }
            });
        StepReport {
            result,
            reset,
            poll,
            clocks,
            instructions: self.cpu().instructions(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board::{Fault, SystemClock};
    use crate::boot::TRAP_OPCODE;
    use crate::cpu::Interrupt;
    use crate::image::{ERASED, FLASH_SIZE};

    fn program(bytes: &[u8]) -> Runner {
        let mut flash = vec![ERASED; FLASH_SIZE].into_boxed_slice();
        flash[..bytes.len()].copy_from_slice(bytes);
        flash[0x23] = TRAP_OPCODE;
        Runner::new(Board::new(flash, SystemClock::Mhz100))
    }

    #[test]
    fn interrupt_entry_advances_time_without_retiring_and_a_trap_executes_nothing() {
        let mut runner = program(&[0x75, 0x98, 2, 0x75, 0xa8, 0x90, 0]);
        for _ in 0..2 {
            runner.step().result.unwrap();
        }
        let nop = runner.step();
        assert_eq!(nop.executed(), Some(Step::Instruction { pc: 6, opcode: 0 }));
        assert_eq!(nop.instructions, 3);
        assert_eq!(nop.clocks, runner.cpu().clocks());
        let entry = runner.step();
        assert_eq!(entry.executed(), Some(Step::Interrupt(Interrupt::Uart0)));
        assert!(entry.clocks > nop.clocks);
        assert_eq!(entry.instructions, nop.instructions);
        let trap = runner.step();
        assert_eq!(
            trap.result,
            Err(StepError::UnhandledInterrupt(Interrupt::Uart0))
        );
        assert_eq!(trap.executed(), None);
        let undefined = program(&[TRAP_OPCODE]).step();
        assert!(matches!(undefined.result, Err(StepError::Undefined(_))));
        assert_eq!(undefined.executed(), None);
    }

    #[test]
    fn only_the_step_applying_the_reboot_reports_it() {
        // Print X, wait for TI, request reboot and fault on PCON. The control
        // sets an IRAM marker, reboots on NOP and skips to PCON after restart.
        let common = [0x75, 0x99, b'X', 0x30, 0x99, 0xfd, 0x75, 0x8f, 2];
        for separate in [false, true] {
            let mut bytes = Vec::new();
            if separate {
                bytes.extend([0xe5, 0x31, 0x70, 13, 0x75, 0x31, 1]);
            }
            bytes.extend(common);
            if separate {
                bytes.push(0);
            }
            bytes.extend([0x75, 0x87, 1]);
            let mut runner = program(&bytes);
            let mut resets = Vec::new();
            let fault = loop {
                let report = runner.step();
                assert!(report.instructions < 50);
                if let Some(reset) = report.reset {
                    resets.push((reset, report.instructions));
                }
                if report.result.is_err() {
                    break report;
                }
            };
            let pc = if separate { 17 } else { 9 };
            assert_eq!(
                fault.result,
                Err(StepError::Fault {
                    step: Step::Instruction { pc, opcode: 0x75 },
                    fault: Fault::UnsupportedPowerMode { pcon: 1 },
                })
            );
            assert_eq!(resets, [(Reset::Reboot, if separate { 32 } else { 31 })]);
            assert_eq!(fault.reset, (!separate).then_some(Reset::Reboot));
            assert_eq!(fault.instructions, if separate { 35 } else { 31 });
            assert_eq!(runner.board_mut().uart0_mut().take_output(), b"X");
        }
    }

    #[test]
    fn injected_reset_is_consumed_before_firmware_runs() {
        let mut runner = program(&[0x75, 0x8f, 2, 0]);
        assert_eq!(runner.inject_reset(Reset::Watchdog), Reset::Watchdog);
        assert_eq!(runner.step().reset, None);
        assert_eq!(runner.step().reset, Some(Reset::Reboot));
        assert_eq!(runner.step().reset, None);
    }

    #[test]
    fn simulated_clock_and_poll_interval_follow_the_board() {
        for (clock, interval) in [
            (SystemClock::Mhz25, 25_000),
            (SystemClock::Mhz50, 50_000),
            (SystemClock::Mhz100, 100_000),
        ] {
            assert_eq!(
                simulated(200_000 * interval, clock),
                Duration::from_secs(200)
            );
            let flash = vec![0; FLASH_SIZE].into_boxed_slice();
            let mut runner = Runner::new(Board::new(flash, clock)).with_lan();
            let first = runner.step();
            assert_eq!(first.poll.unwrap().at, runner.now());
            let schedule = runner.schedule.as_mut().unwrap();
            assert!(!schedule.due(first.clocks + interval - 1));
            assert!(schedule.due(first.clocks + interval));
            assert!(schedule.due(first.clocks + 5 * interval));
            assert!(!schedule.due(first.clocks + 5 * interval + 1));
            assert_eq!(schedule.next, first.clocks + 6 * interval);
        }
    }

    #[test]
    fn polls_follow_successful_steps_and_include_resets() {
        assert_eq!(program(&[0]).step().poll, None);
        for bytes in [&[TRAP_OPCODE][..], &[0x75, 0x87, 1]] {
            let mut runner = program(bytes).with_lan();
            let stop = runner.step();
            assert!(stop.result.is_err());
            assert_eq!(stop.poll, None);
            assert_eq!(runner.schedule.unwrap().next, 0);
        }
        let mut runner = program(&[0x75, 0x8f, 2, 0]).with_lan();
        assert_eq!(runner.inject_reset(Reset::Watchdog), Reset::Watchdog);
        let first = runner.step().poll.unwrap();
        assert_eq!(first.resets, 1);
        runner.schedule.as_mut().unwrap().next = 1;
        let reboot = runner.step().poll.unwrap();
        assert_eq!(reboot.resets, 2);
        assert!(reboot.at > first.at);
        assert_eq!(runner.step().poll, None);
    }

    #[test]
    fn pacing_allows_exactly_five_milliseconds_in_either_direction() {
        let ms = Duration::from_millis;
        assert_eq!(pace(ms(10), ms(15)), Pace::Continue);
        assert_eq!(pace(ms(10), ms(5)), Pace::Continue);
        assert_eq!(pace(ms(10), ms(16)), Pace::Wait(ms(6)));
        assert_eq!(pace(ms(10), ms(4)), Pace::GiveUp(ms(6)));
    }
    #[test]
    fn pacing_waits_when_ahead_and_gives_up_lost_time() {
        let ms = Duration::from_millis;
        assert_eq!(pace(ms(100), ms(150)), Pace::Wait(ms(50)));
        assert_eq!(pace(ms(100), ms(103)), Pace::Continue);
        assert_eq!(pace(ms(100), ms(97)), Pace::Continue);
        assert_eq!(pace(ms(900), ms(150)), Pace::GiveUp(ms(750)));
    }
}
