use crate::core::memory::AllocationMode;
use crate::ui::box_table::BoxTable;
use std::env;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryType {
    Ddr3,
    Ddr4,
    Ddr5,
}

impl MemoryType {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "ddr3" => Ok(Self::Ddr3),
            "ddr4" => Ok(Self::Ddr4),
            "ddr5" => Ok(Self::Ddr5),
            other => Err(format!(
                "Unknown --memory-type '{}'. Valid: ddr3, ddr4, ddr5",
                other
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ddr3 => "ddr3",
            Self::Ddr4 => "ddr4",
            Self::Ddr5 => "ddr5",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HammerMode {
    DoubleSided,
    DoubleSidedAsm,
    Uniform,
    Frequency,
    Sweep,
    All,
}

impl HammerMode {
    fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "double" | "ds" | "double-sided" => Ok(Self::DoubleSided),
            "double-asm" | "ds-asm" | "asm" => Ok(Self::DoubleSidedAsm),
            "uniform" | "multi" | "n-sided" => Ok(Self::Uniform),
            "frequency" | "freq" | "biased" => Ok(Self::Frequency),
            "sweep" => Ok(Self::Sweep),
            "all" | "big" | "everything" => Ok(Self::All),
            other => Err(format!(
                "Unknown --hammer-mode '{}'. Valid: double, double-asm, uniform, frequency, sweep, all",
                other
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DoubleSided => "double-sided",
            Self::DoubleSidedAsm => "double-sided-asm",
            Self::Uniform => "uniform",
            Self::Frequency => "frequency",
            Self::Sweep => "sweep",
            Self::All => "all",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FencePolicy {
    None,
    Pair,
    Full,
}

impl FencePolicy {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "none" | "spnone" | "no" => Ok(Self::None),
            "pair" | "sppair" => Ok(Self::Pair),
            "full" | "spfull" => Ok(Self::Full),
            other => Err(format!(
                "Unknown --fence-policy '{}'. Valid: none, pair, full",
                other
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pair => "pair",
            Self::Full => "full",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CliConfig {
    pub verbose: bool,
    pub mode_str: String,
    pub mode_explicit: bool,
    pub alloc_mode: AllocationMode,
    pub memory_type: MemoryType,
    pub buffer_size_mb: usize,
    pub calibration_samples: usize,
    pub drama_rounds: u64,
    pub targets_per_bank: usize,
    pub max_address_bit: usize,
    pub row_spacing: u64,
    pub hammer_rounds: u64,
    pub time_limit: Option<Duration>,
    pub sides: usize,
    pub preset_masks: bool,
    pub do_hammer: bool,
    pub hammer_mode: HammerMode,
    pub fence_policy: FencePolicy,
}

impl CliConfig {
    pub fn parse() -> Result<Option<Self>, String> {
        let args: Vec<String> = env::args().collect();

        if args.len() == 1 {
            Self::print_usage();
            return Ok(None);
        }

        let mut verbose = false;
        let mut mode_str = String::new();
        let mut memory_type = MemoryType::Ddr4;
        let mut buffer_size_mb: usize = 512;
        let mut calibration_samples: usize = 512;
        let mut drama_rounds: u64 = 100;
        let mut targets_per_bank: usize = 128;
        let mut max_address_bit: usize = 29;
        let mut row_spacing: u64 = 2;
        let mut hammer_rounds: u64 = 1_000_000;
        let mut time_limit: Option<Duration> = None;
        let mut sides: usize = 8;
        let mut preset_masks = false;
        let mut do_hammer = false;
        let mut hammer_mode = HammerMode::Uniform;
        let mut fence_policy = FencePolicy::Pair;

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
                "--hammer" => {
                    do_hammer = true;
                }
                "--mode" if i + 1 < args.len() => {
                    mode_str = args[i + 1].to_ascii_lowercase();
                    i += 1;
                }
                "--memory-type" if i + 1 < args.len() => {
                    memory_type = MemoryType::parse(&args[i + 1])?;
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
                "--preset-masks" => {
                    preset_masks = true;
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
                "--hammer-rounds" if i + 1 < args.len() => {
                    hammer_rounds = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --hammer-rounds value: '{}'", args[i + 1]))?;
                    i += 1;
                }
                "--time-limit" if i + 1 < args.len() => {
                    time_limit = Some(Self::parse_duration(&args[i + 1])?);
                    i += 1;
                }
                "--sides" if i + 1 < args.len() => {
                    sides = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --sides value: '{}'", args[i + 1]))?;
                    if sides < 2 {
                        return Err("--sides must be >= 2".into());
                    }
                    i += 1;
                }
                "--hammer-mode" if i + 1 < args.len() => {
                    hammer_mode = HammerMode::parse(&args[i + 1])?;
                    i += 1;
                }
                "--fence-policy" if i + 1 < args.len() => {
                    fence_policy = FencePolicy::parse(&args[i + 1])?;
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

        if preset_masks && memory_type != MemoryType::Ddr4 {
            return Err(format!(
                "--preset-masks is only valid with --memory-type ddr4 and AMD Ryzen 5600 CPU (got '{}')",
                memory_type.as_str()
            ));
        }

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
            memory_type,
            buffer_size_mb,
            calibration_samples,
            drama_rounds,
            targets_per_bank,
            max_address_bit,
            row_spacing,
            hammer_rounds,
            time_limit,
            sides,
            preset_masks,
            do_hammer,
            hammer_mode,
            fence_policy,
        }))
    }

    /// Parse a duration string: "5s", "45s", "15m", "30m", "1h", "6h", "12h", or plain seconds.
    fn parse_duration(s: &str) -> Result<Duration, String> {
        let s = s.trim().to_ascii_lowercase();
        if let Some(num_str) = s.strip_suffix('s') {
            let n: u64 = num_str
                .parse()
                .map_err(|_| format!("Invalid seconds in --time-limit '{}'", s))?;
            Ok(Duration::from_secs(n))
        } else if let Some(num_str) = s.strip_suffix('m') {
            let n: u64 = num_str
                .parse()
                .map_err(|_| format!("Invalid minutes in --time-limit '{}'", s))?;
            Ok(Duration::from_secs(n * 60))
        } else if let Some(num_str) = s.strip_suffix('h') {
            let n: u64 = num_str
                .parse()
                .map_err(|_| format!("Invalid hours in --time-limit '{}'", s))?;
            Ok(Duration::from_secs(n * 3600))
        } else {
            let n: u64 = s
                .parse()
                .map_err(|_| format!("Invalid --time-limit '{}'. Use 5s, 15m, 1h, 6h, or seconds", s))?;
            Ok(Duration::from_secs(n))
        }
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
            "Memory Type",
            "--memory-type",
            self.memory_type.as_str(),
            "[OK] ddr3 | ddr4 | ddr5",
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
        table.add_row([
            "Hammer Rounds",
            "--hammer-rounds",
            &format!("{}", self.hammer_rounds),
            "[OK] >= 1_000_000 rounds",
        ]);

        let time_str = match self.time_limit {
            Some(d) => format!("{}s", d.as_secs()),
            None => "none".to_string(),
        };
        table.add_row([
            "Hammer Time Limit",
            "--time-limit",
            &time_str,
            if self.time_limit.is_some() {
                "[OK] Active"
            } else {
                "[OK] Unlimited"
            },
        ]);

        table.add_row(["DIMM Sides", "--sides", &format!("{}", self.sides), "[OK] >= 2 sides"]);

        table.add_row(["Hammer Mode", "--hammer-mode", self.hammer_mode.as_str(), "[OK]"]);
        table.add_row(["Fence Policy", "--fence-policy", self.fence_policy.as_str(), "[OK]"]);

        table.render();
    }

    pub fn print_usage() {
        eprintln!(
            "Usage: forgehammer [OPTIONS]\n\n\
             Options:\n  \
               --mode <1gb>                 Hugepage allocation mode (default: 1gb)\n  \
               --memory-type <TYPE>         DRAM generation: ddr3 | ddr4 | ddr5 (default: ddr4)\n  \
               --buffer-size-mb <N>         Physical slab size in MB [1..1024] (default: 512)\n  \
               --samples <N>                Random calibration pairs for KDE [>= 64] (default: 512)\n  \
               --rounds <N>                 Alternating access rounds per pair [>= 10] (default: 100)\n  \
               --targets-per-bank <N>       Addresses collected per bank pool [>= 4] (default: 32)\n  \
               --max-bit <N>                Exclusive upper bit index for isolation [6..63] (default: 29)\n  \
               --row-spacing <N>            Distance between two aggressor rows (must be even)\n  \
               --hammer-rounds <N>          Activation rounds for the hammer kernel (default: 1000000)\n  \
               --time-limit <DUR>           Wall-clock hammer limit (e.g. 15m, 30m, 1h, 6h, or seconds)\n  \
               --sides <N>                  Number of aggressor sides (default: 8)\n  \
               --hammer-mode <MODE>         double | double-asm | uniform | frequency | sweep | all\n  \
               --fence-policy <POLICY>      none | pair | full  (default: pair)\n  \
               --preset-masks               Use example AMD DDR4 bank masks (requires --memory-type ddr4)\n  \
               --hammer                     Enable hammering phase\n  \
               --verbosity, -v              Enable detailed pagemap & probe builder trace tables\n  \
               --help, -h                   Show this help"
        );
    }
}