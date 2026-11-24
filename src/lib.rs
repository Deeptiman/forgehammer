#![feature(simd_x86_clflushopt)]

pub mod cli;
pub mod core;
pub mod ui;
pub mod mining;
pub mod timer;

pub use core::memory::HugePageBuffer;
