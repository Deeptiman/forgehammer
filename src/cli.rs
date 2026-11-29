use crate::core::memory::AllocationMode;
use crate::ui::box_table::BoxTable;
use std::env;

#[derive(Debug, Clone)]
pub struct CliConfig {
    pub verbose: bool,
    pub mode_str: String,
    pub mode_explicit: bool,
    pub alloc_mode: AllocationMode,
    pub buffer_size_mb: usize,
    pub calibration_samples: usize,
    pub drama_rounds: u64,
    pub targets_per_bank: usize,
    pub max_address_bit: usize,
    pub row_spacing: u64,
}

impl CliConfig {
    pub fn parse() -> Result<Option<Self>, String> {
        let args: Vec<String> = env::args().collect();

        // If invoked with no arguments, print usage and exit cleanly.
        if args.len() == 1 {
            Self::print_usage();
            return Ok(None);
        }

        let mut verbose = false;
        let mut mode_str = String::new();
        let mut buffer_size_mb: usize = 512;
        let mut calibration_samples: usize = 512;
        let mut drama_rounds: u64 = 100;
        let mut targets_per_bank: usize = 32;
        let mut max_address_bit: usize = 29;
        let mut row_spacing: u64 = 2;

        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--help" | "-h" => {
                    Self::print_usage();
                    return Ok(None);
                }
                "--verbosity" | "-v" => {
                    verbose = true;
                }
                "--mode" if i + 1 < args.len() => {
                    mode_str = args[i + 1].to_ascii_lowercase();
                    i += 1;
                }
                "--buffer-size-mb" if i + 1 < args.len() => {
                    buffer_size_mb = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --buffer-size-mb value: '{}'", args[i + 1]))?;
                    i += 1;
                }
                "--samples" if i + 1 < args.len() => {
                    calibration_samples = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --samples value: '{}'", args[i + 1]))?;
                    i += 1;
                }
                "--rounds" if i + 1 < args.len() => {
                    drama_rounds = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --rounds value: '{}'", args[i + 1]))?;
                    i += 1;
                }
                "--targets-per-bank" if i + 1 < args.len() => {
                    targets_per_bank = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --targets-per-bank value: '{}'", args[i + 1]))?;
                    i += 1;
                }
                "--max-bit" if i + 1 < args.len() => {
                    max_address_bit = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --max-bit value: '{}'", args[i + 1]))?;
                    i += 1;
                }
                "--row-spacing" if i + 1 < args.len() => {
                    let v: u64 = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --row-spacing value: '{}'", args[i + 1]))?;
                    if v == 0 || v % 2 != 0 {
                        return Err("--row-spacing must be a positive even number (2, 4, ...)".into());
                    }
                    row_spacing = v;
                    i += 1;
                }
                unknown => {
                    return Err(format!(
                        "Unknown or incomplete CLI argument: '{}'. Run with --help for usage.",
                        unknown
                    ));
                }
            }
            i += 1;
        }

        let alloc_mode = match mode_str.as_str() {
            "1gb" => AllocationMode::Explicit1GB,
            "" => return Err("Missing required argument '--mode <1gb>'. Run with --help for usage.".into()),
            other => return Err(format!("Unsupported --mode '{}'. Valid options: 1gb", other)),
        };

        if buffer_size_mb == 0 || buffer_size_mb > 1024 || !buffer_size_mb.is_multiple_of(2) {
            return Err(format!(
                "--buffer-size-mb must be an even value between 2 and 1024 MB (got {} MB).",
                buffer_size_mb
            ));
        }
        if calibration_samples < 64 {
            return Err(format!("--samples must be at least 64 (got {}).", calibration_samples));
        }
        if drama_rounds < 10 {
            return Err(format!("--rounds must be at least 10 (got {}).", drama_rounds));
        }
        if targets_per_bank < 4 {
            return Err(format!("--targets-per-bank must be at least 4 (got {}).", targets_per_bank));
        }
        if !(6..=63).contains(&max_address_bit) {
            return Err(format!("--max-bit must be between 6 and 63 (got {}).", max_address_bit));
        }

        Ok(Some(Self {
            verbose,
            mode_str,
            mode_explicit: true,
            alloc_mode,
            buffer_size_mb,
            calibration_samples,
            drama_rounds,
            targets_per_bank,
            max_address_bit,
            row_spacing,
        }))
    }

    pub fn print_summary(&self) {
        let size_bytes = self.buffer_size_mb * 1024 * 1024;
        let slab_bit_span = if size_bytes.is_power_of_two() {
            format!("b00..b{} ({} MB)", size_bytes.trailing_zeros() - 1, self.buffer_size_mb)
        } else {
            format!("{} MB ({} bytes)", self.buffer_size_mb, size_bytes)
        };

        let mode_status = if self.mode_explicit {
            "[OK] Explicit 1GB HugeTLB"
        } else {
            "[OK] Default (1GB HugeTLB)"
        };

        let mut table = BoxTable::new(
            "RUNTIME CONFIGURATIONS",
            ["Parameter", "CLI Flag", "Configured Value", "Validation Status"],
        );

        table.add_row([
            "Allocation Mode",
            "--mode",
            &format!("{} ({:?})", self.mode_str, self.alloc_mode),
            mode_status,
        ]);
        table.add_row([
            "Physical Slab Size",
            "--buffer-size-mb",
            &slab_bit_span,
            "[OK] Aligned (1..1024 MB)",
        ]);
        table.add_row([
            "Calibration Pairs",
            "--samples",
            &format!("{} pairs", self.calibration_samples),
            "[OK] >= 64 pairs",
        ]);
        table.add_row([
            "Alternating Rounds",
            "--rounds",
            &format!("{} rounds/pair", self.drama_rounds),
            "[OK] >= 10 rounds",
        ]);
        table.add_row([
            "Targets Per Bank Pool",
            "--targets-per-bank",
            &format!("{} addresses", self.targets_per_bank),
            "[OK] >= 4 targets",
        ]);
        table.add_row([
            "Max Address Bit Sweep",
            "--max-bit",
            &format!("b{:02} (exclusive upper bound)", self.max_address_bit),
            "[OK] Range [6..63]",
        ]);
        table.add_row([
            "Telemetry Verbosity",
            "--verbosity / -v",
            if self.verbose { "enabled" } else { "disabled" },
            "[OK] Active",
        ]);
        table.add_row([
            "Distance between Aggressor rows",
            "--row-spacing",
            &format!("{}", self.row_spacing),
            "[OK] >= 2 rows",
        ]);

        table.render();
    }

    pub fn print_usage() {
        eprintln!(
            "Usage: forgehammer [OPTIONS]\n\n\
             Options:\n  \
               --mode <1gb>                 Hugepage allocation mode (default: 1gb)\n  \
               --buffer-size-mb <N>         Physical slab size in MB [1..1024] (default: 512)\n  \
               --samples <N>                Random calibration pairs for KDE [>= 64] (default: 512)\n  \
               --rounds <N>                 Alternating access rounds per pair [>= 10] (default: 100)\n  \
               --targets-per-bank <N>       Addresses collected per bank pool [>= 4] (default: 32)\n  \
               --max-bit <N>                Exclusive upper bit index for isolation [6..63] (default: 29)\n  \
               --row-spacing <N>            Distance between two aggressor rows: must be even so a victim row exists between them\n  \
               --verbosity, -v              Enable detailed pagemap & probe builder trace tables"
        );
    }
}
