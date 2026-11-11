use crate::core::memory::AllocationMode;
use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    name = "address_mining",
    author = "Hardware Forensics Suite",
    version = "1.0",
    about = "Reverses DRAM bank decoding masks via neighbor sandwich timing and GF(2) matrix reduction."
)]
pub struct Cli {
    /// Verbosity level (-v for summary, -vv for phase logs, -vvv for detailed loop progress)
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub verbosity: u8,

    /// Number of address lane scouts to plant across the memory slab
    #[arg(short, long, default_value_t = 512)]
    pub lanes: usize,

    /// Size of the physical memory slab in Megabytes (MB)
    #[arg(short, long, default_value_t = 1024)]
    pub buffer_size_mb: usize,

    /// HugePage allocation mode (thp, 2mb, 1gb)
    #[arg(short = 'm', long, value_enum, default_value_t = AllocationMode::Explicit1GB)]
    pub mode: AllocationMode,
}
