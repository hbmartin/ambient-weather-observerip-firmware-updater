//! One observation per machine step, including effects applied before a fault.

use crate::board::{Board, Reset};
use crate::cpu::{Cpu, Step};
use crate::machine::{Machine, StepError};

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

/// Owns the machine so that no step can overwrite an unobserved reset.
pub struct Runner {
    machine: Machine,
}

impl Runner {
    /// Start from power-on state.
    #[must_use]
    pub fn new(board: Board) -> Self {
        Self {
            machine: Machine::new(board),
        }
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
        self.machine.take_reset().expect("reset was just applied")
    }

    /// Attempt one step and collect its effects before returning any error.
    #[inline]
    #[must_use]
    pub fn step(&mut self) -> StepReport {
        let result = self.machine.step();
        StepReport {
            result,
            reset: self.machine.take_reset(),
            clocks: self.cpu().clocks(),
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
}
