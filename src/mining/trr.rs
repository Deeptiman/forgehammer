use crate::mining::bitflip::{BitFlip, BitFlipScanner};
use crate::mining::hammer::{FencePolicy, Hammer};
use crate::mining::row_mapper::{DecodedRow, RowMapper};
use crate::ui::box_table::BoxTable;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct TrrConfig {
    pub sides: usize,
    pub row_spacing: u64,
    pub hammer_rounds: u64,
    pub time_limit: Option<Duration>,
    pub fill_byte: u8,
    pub lines_per_row: usize,
    pub max_bank_rows: usize,
    pub target_bank: usize,
    pub verbose: bool,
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

#[derive(Debug)]
pub struct FlipReport {
    pub flips: Vec<BitFlip>,
    pub sides_used: usize,
    pub total_activations: u64,
    pub rounds_done: u64,
    pub fill_byte: u8,
}

#[derive(Debug)]
pub struct SideTrial {
    pub sides: usize,
    pub report: FlipReport,
}

pub struct TargetRowRefresh;

impl TargetRowRefresh {
    /// Run every hammer technique in sequence using pre-collected same-bank rows.
    /// Stops early when bit flips are found if `stop_on_flip` is true.
    pub fn run_all(
        bank_rows: &[DecodedRow],
        cfg: &TrrConfig,
        stop_on_flip: bool,
    ) -> Result<Vec<FlipReport>, String> {
        let mut reports = Vec::new();

        // 1. Double-sided (Rust)
        println!("[ALL] === double-sided ===");
        match Self::run_double_sided(bank_rows, cfg) {
            Ok(r) => {
                Self::print_report(&r, "DOUBLE-SIDED RESULT");
                let flips = r.flips.len();
                reports.push(r);
                if stop_on_flip && flips > 0 {
                    return Ok(reports);
                }
            }
            Err(e) => eprintln!("[ALL] double-sided failed: {}", e),
        }

        // 2. Double-sided ASM
        println!("[ALL] === double-sided-asm ===");
        match Self::run_double_sided_asm(bank_rows, cfg) {
            Ok(r) => {
                Self::print_report(&r, "DOUBLE-SIDED ASM RESULT");
                let flips = r.flips.len();
                reports.push(r);
                if stop_on_flip && flips > 0 {
                    return Ok(reports);
                }
            }
            Err(e) => eprintln!("[ALL] double-sided-asm failed: {}", e),
        }

        // 3. Uniform N-sided
        println!("[ALL] === uniform ===");
        match Self::run_uniform(bank_rows, cfg) {
            Ok(r) => {
                Self::print_report(&r, "UNIFORM RESULT");
                let flips = r.flips.len();
                reports.push(r);
                if stop_on_flip && flips > 0 {
                    return Ok(reports);
                }
            }
            Err(e) => eprintln!("[ALL] uniform failed: {}", e),
        }

        // 4. Frequency-biased
        println!("[ALL] === frequency ===");
        match Self::run_frequency_biased(bank_rows, cfg, 64, cfg.hammer_rounds) {
            Ok(r) => {
                Self::print_report(&r, "FREQUENCY RESULT");
                let flips = r.flips.len();
                reports.push(r);
                if stop_on_flip && flips > 0 {
                    return Ok(reports);
                }
            }
            Err(e) => eprintln!("[ALL] frequency failed: {}", e),
        }

        // 5. Many-sided sweep
        println!("[ALL] === sweep ===");
        let sides = [2, 4, 8, 16, 32];
        match Self::run_many_sided_sweep(bank_rows, cfg, &sides) {
            Ok(trials) => {
                Self::print_sweep_summary(&trials);
                for t in trials {
                    reports.push(t.report);
                }
            }
            Err(e) => eprintln!("[ALL] sweep failed: {}", e),
        }

        Ok(reports)
    }

    /// Minimal, reliable double-sided hammer (2 aggressors + midpoint victim).
    pub fn run_double_sided(bank_rows: &[DecodedRow], cfg: &TrrConfig) -> Result<FlipReport, String> {
        let Some((aggressors, victims)) = RowMapper::select_aggressors_with_victims(bank_rows, cfg.row_spacing) else {
            return Err("No double-sided aggressor/victim triple found".into());
        };
        if aggressors.len() < 2 || victims.is_empty() {
            return Err("Expected at least 2 aggressors and 1 victim".into());
        }

        let victim_ptrs: Vec<*mut u8> = victims.iter().map(|v| v.address.virtual_addr as *mut u8).collect();
        let a = aggressors[0].address.virtual_addr;
        let b = aggressors[1].address.virtual_addr;

        let bytes = cfg.lines_per_row * 64;
        let start = std::time::Instant::now();
        let rounds_done = unsafe {
            BitFlipScanner::fill_and_flush(&victim_ptrs, cfg.fill_byte, bytes, cfg.verbose);
            Hammer::hammer_double_sided_with_policy(a, b, cfg.hammer_rounds, cfg.time_limit, cfg.fence_policy)
        };
        let elapsed = start.elapsed();
        println!(
            "[+] [run_double_sided] Hammer wall time: {:.2?}  rounds_done={}",
            elapsed, rounds_done
        );
        let flips = unsafe { BitFlipScanner::scan(&victim_ptrs, cfg.fill_byte, bytes, cfg.verbose) };

        Ok(FlipReport {
            flips,
            sides_used: 2,
            total_activations: rounds_done * 2,
            rounds_done,
            fill_byte: cfg.fill_byte,
        })
    }

    /// Double-sided hammer using the tight ASM kernel.
    pub fn run_double_sided_asm(bank_rows: &[DecodedRow], cfg: &TrrConfig) -> Result<FlipReport, String> {
        let Some((aggressors, victims)) = RowMapper::select_aggressors_with_victims(bank_rows, cfg.row_spacing) else {
            return Err("No double-sided aggressor/victim triple found".into());
        };
        if aggressors.len() < 2 || victims.is_empty() {
            return Err("Expected at least 2 aggressors and 1 victim".into());
        }

        let victim_ptrs: Vec<*mut u8> = victims.iter().map(|v| v.address.virtual_addr as *mut u8).collect();
        let a = aggressors[0].address.virtual_addr;
        let b = aggressors[1].address.virtual_addr;

        let bytes = cfg.lines_per_row * 64;
        let start = std::time::Instant::now();
        let rounds_done = unsafe {
            BitFlipScanner::fill_and_flush(&victim_ptrs, cfg.fill_byte, bytes, cfg.verbose);
            Hammer::hammer_double_sided_asm(a, b, cfg.hammer_rounds, cfg.time_limit)
        };
        let elapsed = start.elapsed();
        println!(
            "[+] [run_double_sided_asm] Hammer wall time: {:.2?}  rounds_done={}",
            elapsed, rounds_done
        );
        let flips = unsafe { BitFlipScanner::scan(&victim_ptrs, cfg.fill_byte, bytes, cfg.verbose) };

        Ok(FlipReport {
            flips,
            sides_used: 2,
            total_activations: rounds_done * 2,
            rounds_done,
            fill_byte: cfg.fill_byte,
        })
    }

    /// N-sided uniform hammer.
    pub fn run_uniform(bank_rows: &[DecodedRow], cfg: &TrrConfig) -> Result<FlipReport, String> {
        let Some((aggressors, victims)) = RowMapper::select_many_sided(bank_rows, cfg.sides) else {
            return Err("No aggressor/victim set for the requested side count".into());
        };
        if victims.is_empty() {
            return Err("No neighbor victim rows found".into());
        }

        let victim_ptrs: Vec<*mut u8> = victims.iter().map(|v| v.address.virtual_addr as *mut u8).collect();
        let agg_ptrs: Vec<*const u8> = aggressors.iter().map(|a| a.address.virtual_addr).collect();

        let bytes = cfg.lines_per_row * 64;
        let start = std::time::Instant::now();
        let rounds_done = unsafe {
            BitFlipScanner::fill_and_flush(&victim_ptrs, cfg.fill_byte, bytes, cfg.verbose);
            Hammer::hammer_uniform(&agg_ptrs, cfg.hammer_rounds, cfg.time_limit, cfg.fence_policy)
        };
        let elapsed = start.elapsed();
        println!(
            "[+] [run_uniform] Hammer wall time: {:.2?}  rounds_done={}",
            elapsed, rounds_done
        );
        let flips = unsafe { BitFlipScanner::scan(&victim_ptrs, cfg.fill_byte, bytes, cfg.verbose) };

        Ok(FlipReport {
            flips,
            sides_used: aggressors.len(),
            total_activations: rounds_done * aggressors.len() as u64,
            rounds_done,
            fill_byte: cfg.fill_byte,
        })
    }

    /// Frequency-biased hammer.
    pub fn run_frequency_biased(
        bank_rows: &[DecodedRow],
        cfg: &TrrConfig,
        base_period: usize,
        repeats: u64,
    ) -> Result<FlipReport, String> {
        let Some((aggressors, victims)) = RowMapper::select_many_sided(bank_rows, cfg.sides) else {
            return Err("No aggressor/victim set".into());
        };
        if victims.is_empty() {
            return Err("No neighbor victim rows found".into());
        }

        let victim_ptrs: Vec<*mut u8> = victims.iter().map(|v| v.address.virtual_addr as *mut u8).collect();
        let agg_ptrs: Vec<*const u8> = aggressors.iter().map(|a| a.address.virtual_addr).collect();

        let pattern = Hammer::build_biased_pattern(agg_ptrs.len(), base_period);
        let bytes = cfg.lines_per_row * 64;
        let start = std::time::Instant::now();
        let rounds_done = unsafe {
            BitFlipScanner::fill_and_flush(&victim_ptrs, cfg.fill_byte, bytes, cfg.verbose);
            Hammer::hammer_frequency(&agg_ptrs, &pattern, repeats, cfg.time_limit, cfg.fence_policy)
        };
        let elapsed = start.elapsed();
        println!(
            "[+] [run_frequency_biased] Hammer wall time: {:.2?}  rounds_done={}",
            elapsed, rounds_done
        );
        let flips = unsafe { BitFlipScanner::scan(&victim_ptrs, cfg.fill_byte, bytes, cfg.verbose) };

        Ok(FlipReport {
            flips,
            sides_used: aggressors.len(),
            total_activations: rounds_done * pattern.len() as u64,
            rounds_done,
            fill_byte: cfg.fill_byte,
        })
    }

    /// Simple many-sided sweep. Stops on first flips.
    pub fn run_many_sided_sweep(
        bank_rows: &[DecodedRow],
        base_cfg: &TrrConfig,
        side_counts: &[usize],
    ) -> Result<Vec<SideTrial>, String> {
        let mut trials = Vec::new();

        for &sides in side_counts {
            let mut cfg = base_cfg.clone();
            cfg.sides = sides;

            match Self::run_uniform(bank_rows, &cfg) {
                Ok(report) => {
                    let had_flips = !report.flips.is_empty();
                    trials.push(SideTrial { sides, report });
                    if had_flips {
                        break;
                    }
                }
                Err(e) => eprintln!("[TRR] sides={} failed: {}", sides, e),
            }
        }

        if trials.is_empty() {
            return Err("Many-sided sweep produced no successful trials".into());
        }
        Ok(trials)
    }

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