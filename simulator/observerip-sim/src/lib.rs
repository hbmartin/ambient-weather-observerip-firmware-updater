//! Instruction-level simulator for the Ambient Weather ObserverIP firmware.
//!
//! The ObserverIP is built on an ASIX AX11015-class "1T 80390" network SoC. This crate
//! models the CPU core ([`cpu`]) and the chip's memory map ([`board`]), joined in a
//! [`machine::Machine`], and loads the vendor runtime image ([`image`]).
//! Peripheral behavior follows the public AX11015 datasheet v1.09; see
//! `docs/ObserverIP-Simulator.md` for the evidence behind each model.

pub mod board;
pub mod boot;
pub mod checksum;
pub mod config;
pub mod cpu;
pub mod disasm;
pub mod flash;
pub mod image;
pub mod machine;
pub mod net;
pub mod pcap;
pub mod periph;
pub mod runner;
