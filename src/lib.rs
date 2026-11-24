#![feature(simd_x86_clflushopt)]

pub mod cli;
pub mod core;
pub mod mining;
pub mod timer;
pub mod ui;

pub use core::memory::HugePageBuffer;
