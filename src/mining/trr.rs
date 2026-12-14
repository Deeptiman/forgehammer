use std::time::{Duration, Instant};

use crate::mining::bitflip::{BitFlip, BitFlipScanner};
use crate::mining::hammer::{FencePolicy, Hammer};
use crate::mining::row_mapper::{DecodedRow, RowMapper};
use crate::ui::box_table::BoxTable;

/// Configuration for aggressor/victim row hammering and TRR probing experiments.
#[derive(Debug, Clone)]
pub struct TrrConfig {
    /// Number of aggressor sides for N-sided / frequency-biased patterns.
    pub sides: usize,
    /// Row index delta between aggressor rows in double-sided selection.
    pub row_spacing: u64,
    /// Target number of hammer rounds per trial.
    pub hammer_rounds: u64,
    /// Optional wall-clock timeout per hammer run.
    pub time_limit: Option<Duration>,
    /// Victim row fill byte pattern prior to flushing and hammering.
    pub fill_byte: u8,
    /// Number of 64-byte cache lines per row to fill and scan.
    pub lines_per_row: usize,
    /// Optional upper bound on rows considered per bank upstream.
    pub max_bank_rows: usize,
    /// Target bank signature/ID associated with `bank_rows`.
    pub target_bank: usize,
    /// Enables verbose scanner output.
    pub verbose: bool,
    /// Cache-line flush/fence policy for non-ASM hammer kernels.
    pub fence_policy: FencePolicy,
}

impl Default for TrrConfig {
    fn default() -> Self {
        Self {
            sides: 2,
            row_spacing: 2,
            hammer_rounds: 1_000_000,
            time_limit: None,
            fill_byte: 0xAA,
            lines_per_row: 64,
            max_bank_rows: 2048,
            target_bank: 0,
            verbose: false,
            fence_policy: FencePolicy::Pair,
        }
    }
}

/// Result summary for a single aggressor/victim hammering trial.
#[derive(Debug)]
pub struct FlipReport {
    pub flips: Vec<BitFlip>,
    pub sides_used: usize,
    pub total_activations: u64,
    pub rounds_done: u64,
    pub fill_byte: u8,
}

/// Result wrapper for a single side count inside a many-sided sweep.
#[derive(Debug)]
pub struct SideTrial {
    pub sides: usize,
    pub report: FlipReport,
}

enum HammerMode {
    DoubleSided,
    DoubleSidedAsm,
    Uniform,
    FrequencyBiased { base_period: usize, repeats: u64 },
}

/// Simulate aggressor/victim selection, row preparation, hammer execution,
/// and victim bit-flip scanning across same-bank rows.
pub struct TargetRowRefresh;

impl TargetRowRefresh {
    /// Runs hammering strategies sequentially over `bank_rows` and stopping as soon as any
    /// strategy observes bit flips.
    pub fn run_all(
        bank_rows: &[DecodedRow],
        cfg: &TrrConfig,
        stop_on_flip: bool,
    ) -> Result<Vec<FlipReport>, String> {
        let mut reports = Vec::new();

        let single_modes = [
            ("double-sided", "DOUBLE-SIDED RESULT", HammerMode::DoubleSided),
            (
                "double-sided-asm",
                "DOUBLE-SIDED ASM RESULT",
                HammerMode::DoubleSidedAsm,
            ),
            ("uniform", "UNIFORM RESULT", HammerMode::Uniform),
            (
                "frequency",
                "FREQUENCY RESULT",
                HammerMode::FrequencyBiased {
                    base_period: 64,
                    repeats: cfg.hammer_rounds,
                },
            ),
        ];

        for (label, report_title, mode) in single_modes {
            println!("[ALL] === {} ===", label);
            match Self::run_mode(bank_rows, cfg, mode) {
                Ok(report) => {
                    Self::print_report(&report, report_title);
                    let found_flips = !report.flips.is_empty();
                    reports.push(report);
                    if stop_on_flip && found_flips {
                        return Ok(reports);
                    }
                }
                Err(err) => eprintln!("[ALL] {} failed: {}", label, err),
            }
        }

        println!("[ALL] === sweep ===");
        let side_counts = [2, 4, 8, 16, 32];
        match Self::run_many_sided_sweep(bank_rows, cfg, &side_counts) {
            Ok(trials) => {
                Self::print_sweep_summary(&trials);
                for trial in trials {
                    reports.push(trial.report);
                }
            }
            Err(err) => eprintln!("[ALL] sweep failed: {}", err),
        }

        Ok(reports)
    }

    /// Runs double-sided hammering using two aggressors at `cfg.row_spacing` and victim row(s).
    pub fn run_double_sided(bank_rows: &[DecodedRow], cfg: &TrrConfig) -> Result<FlipReport, String> {
        Self::run_mode(bank_rows, cfg, HammerMode::DoubleSided)
    }

    /// Runs double-sided hammering using the assembly kernel.
    pub fn run_double_sided_asm(bank_rows: &[DecodedRow], cfg: &TrrConfig) -> Result<FlipReport, String> {
        Self::run_mode(bank_rows, cfg, HammerMode::DoubleSidedAsm)
    }

    /// Runs uniform N-sided hammering across `cfg.sides` aggressors.
    pub fn run_uniform(bank_rows: &[DecodedRow], cfg: &TrrConfig) -> Result<FlipReport, String> {
        Self::run_mode(bank_rows, cfg, HammerMode::Uniform)
    }

    /// Runs frequency-biased hammering over `cfg.sides` aggressors with a weighted activation schedule.
    pub fn run_frequency_biased(
        bank_rows: &[DecodedRow], cfg: &TrrConfig,
        base_period: usize, repeats: u64,
    ) -> Result<FlipReport, String> {
        Self::run_mode(
            bank_rows,
            cfg,
            HammerMode::FrequencyBiased {
                base_period,
                repeats,
            },
        )
    }

    /// Sweeps across `side_counts` using uniform hammering and stops early on first flips.
    pub fn run_many_sided_sweep(
        bank_rows: &[DecodedRow],
        base_cfg: &TrrConfig,
        side_counts: &[usize],
    ) -> Result<Vec<SideTrial>, String> {
        let mut trials = Vec::new();

        for &sides in side_counts {
            let mut trial_cfg = base_cfg.clone();
            trial_cfg.sides = sides;

            match Self::run_uniform(bank_rows, &trial_cfg) {
                Ok(report) => {
                    let had_flips = !report.flips.is_empty();
                    trials.push(SideTrial { sides, report });
                    if had_flips {
                        break;
                    }
                }
                Err(err) => eprintln!("[TRR] sides={} failed: {}", sides, err),
            }
        }

        if trials.is_empty() {
            return Err("Many-sided sweep produced no successful trials".into());
        }
        Ok(trials)
    }

    /// Resolves aggressor/victim rows, runs the selected hammer kernel, and scans victims.
    fn run_mode(
        bank_rows: &[DecodedRow],
        cfg: &TrrConfig,
        mode: HammerMode,
    ) -> Result<FlipReport, String> {
        let (aggressors, victims) = Self::select_targets(bank_rows, cfg, &mode)?;
        let victim_ptrs: Vec<*mut u8> = victims
            .iter()
            .map(|v| v.address.virtual_addr as *mut u8)
            .collect();
        let scan_bytes = cfg.lines_per_row * 64;

        let start = Instant::now();
        let (rounds_done, sides_used, total_activations) = unsafe {
            BitFlipScanner::fill_and_flush(&victim_ptrs, cfg.fill_byte, scan_bytes, cfg.verbose);

            match mode {
                HammerMode::DoubleSided => {
                    let a = aggressors[0].address.virtual_addr;
                    let b = aggressors[1].address.virtual_addr;
                    let rounds = Hammer::hammer_double_sided_with_policy(
                        a,
                        b,
                        cfg.hammer_rounds,
                        cfg.time_limit,
                        cfg.fence_policy,
                    );
                    (rounds, 2, rounds * 2)
                }
                HammerMode::DoubleSidedAsm => {
                    let a = aggressors[0].address.virtual_addr;
                    let b = aggressors[1].address.virtual_addr;
                    let rounds =
                        Hammer::hammer_double_sided_asm(a, b, cfg.hammer_rounds, cfg.time_limit);
                    (rounds, 2, rounds * 2)
                }
                HammerMode::Uniform => {
                    let agg_ptrs: Vec<*const u8> =
                        aggressors.iter().map(|a| a.address.virtual_addr).collect();
                    let rounds = Hammer::hammer_uniform(
                        &agg_ptrs,
                        cfg.hammer_rounds,
                        cfg.time_limit,
                        cfg.fence_policy,
                    );
                    let count = aggressors.len();
                    (rounds, count, rounds * count as u64)
                }
                HammerMode::FrequencyBiased {
                    base_period,
                    repeats,
                } => {
                    let agg_ptrs: Vec<*const u8> =
                        aggressors.iter().map(|a| a.address.virtual_addr).collect();
                    let pattern = Hammer::build_biased_pattern(agg_ptrs.len(), base_period);
                    let rounds = Hammer::hammer_frequency(
                        &agg_ptrs,
                        &pattern,
                        repeats,
                        cfg.time_limit,
                        cfg.fence_policy,
                    );
                    let count = aggressors.len();
                    (rounds, count, rounds * pattern.len() as u64)
                }
            }
        };

        println!(
            "[+] [{}] Hammer wall time: {:.2?}  rounds_done={}",
            Self::mode_tag(&mode),
            start.elapsed(),
            rounds_done
        );

        let flips =
            unsafe { BitFlipScanner::scan(&victim_ptrs, cfg.fill_byte, scan_bytes, cfg.verbose) };

        Ok(FlipReport {
            flips,
            sides_used,
            total_activations,
            rounds_done,
            fill_byte: cfg.fill_byte,
        })
    }

    /// Selects aggressor and victim rows from `RowMapper` for the requested mode.
    fn select_targets(
        bank_rows: &[DecodedRow],
        cfg: &TrrConfig,
        mode: &HammerMode,
    ) -> Result<(Vec<DecodedRow>, Vec<DecodedRow>), String> {
        match mode {
            HammerMode::DoubleSided | HammerMode::DoubleSidedAsm => {
                let (aggressors, victims) =
                    RowMapper::select_aggressors_with_victims(bank_rows, cfg.row_spacing)
                        .ok_or_else(|| {
                            "No double-sided aggressor/victim triple found".to_string()
                        })?;
                if aggressors.len() < 2 || victims.is_empty() {
                    return Err("Expected at least 2 aggressors and 1 victim".into());
                }
                Ok((aggressors, victims))
            }
            HammerMode::Uniform | HammerMode::FrequencyBiased { .. } => {
                let (aggressors, victims) =
                    RowMapper::select_many_sided(bank_rows, cfg.sides)
                    .ok_or_else(|| {
                        "No aggressor/victim set for the requested side count".to_string()
                    })?;
                if victims.is_empty() {
                    return Err("No neighbor victim rows found".into());
                }
                Ok((aggressors, victims))
            }
        }
    }

    fn mode_tag(mode: &HammerMode) -> &'static str {
        match mode {
            HammerMode::DoubleSided => "run_double_sided",
            HammerMode::DoubleSidedAsm => "run_double_sided_asm",
            HammerMode::Uniform => "run_uniform",
            HammerMode::FrequencyBiased { .. } => "run_frequency_biased",
        }
    }

    /// Prints detected victim bit flips (up to 32 rows) and trial activation counters.
    pub fn print_report(report: &FlipReport, title: &str) {
        let mut table = BoxTable::new(title, ["#", "Offset", "Expected", "Found"]);

        if report.flips.is_empty() {
            table.add_row([
                "-".to_string(),
                "-".to_string(),
                format!("{:#04x}", report.fill_byte),
                "none".to_string(),
            ]);
        } else {
            for (i, f) in report.flips.iter().enumerate().take(32) {
                table.add_row([
                    format!("{}", i + 1),
                    format!("{}", f.offset),
                    format!("{:#04x}", f.expected),
                    format!("{:#04x}", f.found),
                ]);
            }
            if report.flips.len() > 32 {
                table.add_row([
                    "...".into(),
                    format!("+{} more", report.flips.len() - 32),
                    "-".into(),
                    "-".into(),
                ]);
            }
        }
        table.render();

        println!(
            "Sides: {} | Rounds done: {} | Activations: {} | Flips: {}",
            report.sides_used,
            report.rounds_done,
            report.total_activations,
            report.flips.len()
        );
    }

    /// Prints a summary table across all trials in a many-sided sweep.
    pub fn print_sweep_summary(trials: &[SideTrial]) {
        let mut table = BoxTable::new(
            "MANY-SIDED TRR SWEEP SUMMARY",
            ["Sides", "Flips", "Rounds", "Activations", "Status"],
        );
        for t in trials {
            let status = if t.report.flips.is_empty() {
                "no flips"
            } else {
                "FLIPS DETECTED"
            };
            table.add_row([
                format!("{}", t.sides),
                format!("{}", t.report.flips.len()),
                format!("{}", t.report.rounds_done),
                format!("{}", t.report.total_activations),
                status.to_string(),
            ]);
        }
        table.render();
    }
}