#![cfg_attr(target_arch = "x86_64", feature(simd_x86_clflushopt))]

pub mod cli;
pub mod core;
pub mod fpga;
pub mod mining;
pub mod timer;
pub mod ui;

pub use core::memory::HugePageBuffer;
