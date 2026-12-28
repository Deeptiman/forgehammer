use forgehammer::cli::{CliConfig, FencePolicy as CliFencePolicy, HammerMode, MemoryType};
use forgehammer::core::kde::{KdeConfig, KdeElectPhaseVerdict, KdeElector};
use forgehammer::core::memory::{AllocationMode, HugePageBuffer};
use forgehammer::core::pagemap::PageMapInspector;
use forgehammer::fpga::fpga_sandbox;
use forgehammer::fpga::fpga_sandbox::{FpgaSandbox, SANDBOX_BASE_WORD, SANDBOX_LEN_WORDS, SYS_CLK_HZ, SYS_CLK_SOURCE, WORD_BYTES};
use forgehammer::mining::address_pair_sampling::{
    AddressPairLatencyReport, AddressPairSamplingConfig, AddressPairSamplingEngine, EXPECTED_ROW_CONFLICT_LATENCY_CYCLES,
};
use forgehammer::mining::bank_function::{BankAddressFunctions, print_bank_pools, print_recovered_bank_xor_masks};
use forgehammer::mining::bank_leakage_threshold::{BankLeakageThresholds, verify_bank_leakage};
use forgehammer::mining::bank_pool::{BankPoolBuilder, BankPoolConfig, BankPoolReport};
use forgehammer::mining::hammer::FencePolicy;
use forgehammer::mining::ras_cas_layout::{LayoutScore, RasCasLayout};
use forgehammer::mining::row_mapper::{DecodedRow, RowMapper};
use forgehammer::mining::trr::{TargetRowRefresh, TrrConfig};
use forgehammer::ui::box_printer::BoxPrinter;
use forgehammer::ui::box_table::BoxTable;
use std::io;
use std::time::Duration;

const CACHE_LINE_BYTES: usize = 64;
const MAX_SCAN_LINES_PER_ROW: usize = 64;
const FPGA_SLICE_WORDS: u32 = 8192;
const FPGA_PATTERN: u32 = 0x55aa_55aa;
const FPGA_BURST_PAIRS: u32 = 100_000;
const SWEEP_SIDES: [usize; 5] = [2, 4, 8, 16, 32];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Pass,
    Warn,
    Fail,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        }
    }

    fn colored_badge(self) -> String {
        match self {
            Status::Pass => "\x1b[1;32m[PASS]\x1b[0m".to_string(),
            Status::Warn => "\x1b[1;33m[WARN]\x1b[0m".to_string(),
            Status::Fail => "\x1b[1;31m[FAIL]\x1b[0m".to_string(),
        }
    }

    fn is_fail(self) -> bool {
        matches!(self, Status::Fail)
    }
}

struct PhaseSummary {
    phase: &'static str,
    status: Status,
    primary: String,
    secondary: String,
}

struct Phase3Result {
    pool_report: BankPoolReport,
    address_functions: BankAddressFunctions,
    layout: RasCasLayout,
    layout_score: LayoutScore,
    coherent_pools: usize,
    distinct_signatures: usize,
    diff_clean_hits: usize,
    diff_trials: usize,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("\x1b[1;31m[FATAL]\x1b[0m {}", err);
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    println!("[ARCH] target={} (ptr_width={} bits)", std::env::consts::ARCH, usize::BITS as usize);
    let Some(cli) = CliConfig::parse()? else {
        return Ok(());
    };
    cli.print_summary();

    if unsafe { libc::geteuid() } != 0 {
        return Err(
            "Root privileges (CAP_SYS_ADMIN) are required to access /dev/mem and /proc/self/pagemap. Re-run with sudo."
                .into(),
        );
    }

    // Short-circuit into FPGA Hardware Sandbox backend when requested.
    if cli.fpga_sandbox {
        let rounds = u32::try_from(cli.hammer_rounds).unwrap_or(u32::MAX);
        return run_fpga_sandbox(rounds, cli.row_stride_bytes)
            .map_err(|e| format!("FPGA sandbox failed: {}", e));
    }

    let size_bytes = cli
        .buffer_size_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| "Buffer size overflow".to_string())?;
    let buffer = HugePageBuffer::allocate(size_bytes, cli.alloc_mode)?;

    let (is_contiguous, segments) = PageMapInspector::check_physical_contiguity(&buffer)?;
    if !is_contiguous {
        let source_note = if cli.mode_explicit {
            format!("--mode {}", cli.mode_str)
        } else {
            "default 1gb mode".to_string()
        };
        eprintln!(
            "[WARN] Slab ({source_note}) spans {segments} non-contiguous physical segments; row-spacing assumptions may be fragmented."
        );
    } else if cli.alloc_mode != AllocationMode::Explicit1GB || cli.mode_explicit {
        println!(
            "[MEM] Slab ({:?}, explicit={}) verified as 1 contiguous physical segment.",
            cli.alloc_mode, cli.mode_explicit
        );
    }

    if cli.verbose {
        PageMapInspector::inspect_buffer_frames(&buffer)?;
        std::thread::sleep(Duration::from_millis(50));
    }

    let mut report_rows: Vec<PhaseSummary> = Vec::with_capacity(4);

    // Phase-1: AddressSampling
    let (phase1, min_required, max_allowed, p1_status) = run_phase1(&cli, &buffer)?;
    report_rows.push(PhaseSummary {
        phase: "Phase-1: AddressSampling",
        status: p1_status,
        primary: format!(
            "{}/{} pairs > {} cyc",
            phase1.conflict_count, phase1.total_sampled, phase1.threshold_cycles
        ),
        secondary: format!("Allowed band: {}..={}", min_required, max_allowed),
    });
    if p1_status.is_fail() {
        print_final_report(&report_rows);
        return Err("Stopping pipeline: Phase-1 AddressSampling failed.".into());
    }

    // Phase-2: KDE election
    let (p2_status, elected, ballots, cutoff, tau) = run_phase2(&cli, &phase1)?;
    report_rows.push(PhaseSummary {
        phase: "Phase-2: KDE election",
        status: p2_status,
        primary: format!("{}/{} elected (tau={} cyc)", elected, ballots, tau),
        secondary: format!("Cutoff: {} cyc", cutoff),
    });
    if p2_status.is_fail() {
        print_final_report(&report_rows);
        return Err("Stopping pipeline: Phase-2 KDE election failed.".into());
    }

    // Phase-3: Bank Pool Discovery and Preview RAS/CAS Layout
    let (p3, p3_status) = run_phase3(&cli, &buffer, tau)?;
    report_rows.push(PhaseSummary {
        phase: "Phase-3: Bank Pool Discovery and Preview RAS/CAS Layout",
        status: p3_status,
        primary: format!(
            "Pools: {} | Masks: {} | Coherent: {}/{}",
            p3.pool_report.pools.len(),
            p3.address_functions.xor_masks.len(),
            p3.coherent_pools,
            p3.distinct_signatures,
        ),
        secondary: format!(
            "RAS b{}..b{} | diff={}/{}",
            p3.layout_score.ras_start_bit,
            p3.layout_score.ras_end_bit,
            p3.diff_clean_hits,
            p3.diff_trials,
        ),
    });
    if p3_status.is_fail() {
        print_final_report(&report_rows);
        return Err("Stopping pipeline: Phase-3 bank/layout check failed.".into());
    }

    // Phase-4: TRR, Hammering
    let num_banks = 1usize << p3.address_functions.xor_masks.len().max(1);
    let target_bank = cli.target_bank.min(num_banks - 1);
    let (rows_collected, flip_count, executed) =
        run_phase4(&cli, &buffer, &p3.layout, &p3.address_functions, target_bank);

    let p4_status = if !executed {
        Status::Fail
    } else if flip_count > 0 {
        Status::Pass
    } else {
        Status::Warn
    };

    report_rows.push(PhaseSummary {
        phase: "Phase-4: TRR, Hammering",
        status: p4_status,
        primary: format!("B{:02}: {} rows | {} flips", target_bank, rows_collected, flip_count),
        secondary: format!("Mode: {:?} | Rounds: {}", cli.hammer_mode, cli.hammer_rounds),
    });

    print_final_report(&report_rows);
    if p4_status.is_fail() {
        return Err("Stopping pipeline: Phase-4 TRR hammering failed to execute.".into());
    }

    Ok(())
}

fn run_phase1(
    cli: &CliConfig,
    buffer: &HugePageBuffer,
) -> Result<(AddressPairLatencyReport, usize, usize, Status), String> {
    if cli.calibration_samples < 64 || !cli.calibration_samples.is_power_of_two() {
        return Err(format!(
            "--samples must be a power of two >= 64 (got {}).",
            cli.calibration_samples
        ));
    }

    let min_required = (((cli.calibration_samples as f64) * 0.04).ceil() as usize)
        .max(16)
        .min(cli.calibration_samples);
    let max_allowed = (((cli.calibration_samples as f64) * 0.35).floor() as usize).max(min_required);

    let cfg = AddressPairSamplingConfig {
        sample_pairs: cli.calibration_samples,
        rounds: cli.drama_rounds,
        threshold_cycles: EXPECTED_ROW_CONFLICT_LATENCY_CYCLES,
        min_conflict_pairs: min_required,
        verbose: cli.verbose,
    };

    let report = unsafe { AddressPairSamplingEngine::run_address_pair_sampling(buffer, cfg)? };
    let in_band = report.conflict_count >= min_required && report.conflict_count <= max_allowed;

    let status = if report.passed && in_band {
        Status::Pass
    } else if report.conflict_count > 0 {
        Status::Warn
    } else {
        Status::Fail
    };

    println!(
        "[PHASE-1] {} ({}/{} pairs > {} cycles)",
        status.label(),
        report.conflict_count,
        report.total_sampled,
        report.threshold_cycles
    );

    Ok((report, min_required, max_allowed, status))
}

fn run_phase2(cli: &CliConfig, phase1: &AddressPairLatencyReport) -> Result<(Status, usize, usize, u64, u64), String> {
    let elector = KdeElector::new(KdeConfig::default());
    let result = elector.run_candidate_election(&phase1.raw_latencies);

    KdeElector::print_kde_telemetry_with_samples(&phase1.raw_latencies, &result);

    let elected_samples = KdeElector::collect_elected_samples(&phase1.samples, result.election_cutoff);
    KdeElector::print_elected_samples(&elected_samples, result.election_cutoff, phase1.total_sampled, cli.verbose);

    let status = match result.verdict {
        KdeElectPhaseVerdict::Failed => Status::Fail,
        _ => match result.verdict.as_str().trim().to_ascii_uppercase().as_str() {
            "PASS" | "PASSED" => Status::Pass,
            "WARN" | "WARNING" => Status::Warn,
            _ => Status::Fail,
        },
    };

    println!(
        "[PHASE-2] {} ({}/{} candidates elected >= {} cycles — {})",
        status.label(),
        result.elected_candidates,
        result.total_ballots,
        result.election_cutoff,
        result.verdict_reason
    );

    if status.is_fail() {
        return Ok((
            Status::Fail,
            result.elected_candidates,
            result.total_ballots,
            result.election_cutoff,
            0,
        ));
    }

    let tau = elected_samples
        .iter()
        .map(|s| s.latency_cycles)
        .filter(|&lat| lat > 0)
        .min()
        .ok_or_else(|| {
            "Cannot determine conflict threshold tau: elected_samples has no positive latencies".to_string()
        })?;

    Ok((
        status,
        result.elected_candidates,
        result.total_ballots,
        result.election_cutoff,
        tau,
    ))
}

fn run_phase3(cli: &CliConfig, buffer: &HugePageBuffer, tau: u64) -> Result<(Phase3Result, Status), String> {
    let pool_cfg = BankPoolConfig {
        drama_rounds: cli.drama_rounds,
        addresses_per_bank: cli.addresses_per_bank,
        verbose: cli.verbose,
    };

    let pool_report = BankPoolBuilder::build_pools(buffer, tau, pool_cfg)?;
    println!(
        "[PHASE-3 STEP-2] complete_pools={} (addresses_per_bank={}, tau={})",
        pool_report.pools.len(),
        cli.addresses_per_bank,
        tau,
    );

    if pool_report.pools.is_empty() {
        return Err("Phase-3 Step-2 failed: no bank pools reached target size".to_string());
    }

    let address_functions = BankAddressFunctions::decode_from_pools(&pool_report.pools, cli.max_address_bit);
    print_recovered_bank_xor_masks(&pool_report.pools, cli.addresses_per_bank, &address_functions.xor_masks);

    let expected_banks = (1usize << address_functions.xor_masks.len()).min(64);
    let pools = BankAddressFunctions::get_bank_pools(buffer, &address_functions, expected_banks, cli.addresses_per_bank)?;
    print_bank_pools(&pools, &address_functions, cli.addresses_per_bank);

    let anchor_pool = pools
        .iter()
        .find(|p| !p.addresses.is_empty())
        .ok_or_else(|| "Phase-3 failed: all partitioned bank pools are empty.".to_string())?;
    let anchor = &anchor_pool.addresses[0];

    let (layout, layout_score) = unsafe {
        RasCasLayout::isolate(
            buffer,
            anchor,
            &address_functions,
            tau,
            cli.drama_rounds,
            cli.max_address_bit,
            cli.verbose,
        )?
    };

    let sample_addr = anchor_pool.addresses.last().unwrap_or(anchor).physical_addr;
    print_layout_and_sample(&layout, &address_functions, sample_addr);

    if !layout_score.passed {
        println!("layout_score.same_bank_lock_pct = {}", layout_score.same_bank_lock_pct);
        println!("layout_score.ras_bits = {}", layout_score.ras_bits);
        println!("layout_score.cas_bits = {}", layout_score.cas_bits);
        println!("layout_score.is_contiguous = {}", layout_score.is_contiguous);
        return Err("Aborting pipeline: RAS / CAS layout isolation gate failed.".into());
    }

    let gate = verify_bank_leakage(
        &address_functions,
        &pool_report.pools,
        cli.addresses_per_bank,
        tau,
        cli.drama_rounds,
        address_functions.xor_masks.len(),
        BankLeakageThresholds::default(),
    );

    let status = if gate.healthy && layout_score.passed {
        Status::Pass
    } else if layout_score.passed || gate.consistent_pools > 0 {
        Status::Warn
    } else {
        Status::Fail
    };

    println!(
        "[PHASE-3 GATE] verdict={} coherent_pools={} distinct_sigs={} same_sig={}/{} diff_sig={}/{}",
        status.label(),
        gate.consistent_pools,
        gate.distinct_signatures,
        gate.same_signature_conflict_hits,
        gate.same_signature_trials,
        gate.diff_signature_clean_hits,
        gate.diff_signature_trials,
    );

    let p3 = Phase3Result {
        pool_report,
        address_functions,
        layout,
        layout_score,
        coherent_pools: gate.consistent_pools,
        distinct_signatures: gate.distinct_signatures,
        diff_clean_hits: gate.diff_signature_clean_hits,
        diff_trials: gate.diff_signature_trials,
    };

    Ok((p3, status))
}

fn print_layout_and_sample(layout: &RasCasLayout, address_functions: &BankAddressFunctions, sample_phys_addr: u64) {
    let coords = layout.decode(sample_phys_addr, address_functions);
    let summary_ui = BoxPrinter::new(89);
    summary_ui.header("DRAM BANK MASKS AND SAMPLE ADDRESS DECODER");
    summary_ui.row(
        "Bank XOR Masks",
        &format!("{}", address_functions.xor_masks.len()),
    );
    let ras_end = if layout.row_mask != 0 {
        63 - layout.row_mask.leading_zeros()
    } else {
        layout.row_shift
    };
    let cas_end = layout.row_shift.saturating_sub(1);

    summary_ui.row("RAS (Row) Mask", &format!("{:#010x} (bits {}..{})", layout.row_mask, layout.row_shift, ras_end));
    summary_ui.row("RAS Row Shift", &format!("bit {}", layout.row_shift));
    summary_ui.row("CAS (Col) Mask", &format!("{:#010x} (bits 6..{})", layout.column_mask, cas_end));
    summary_ui.divider();
    summary_ui.row("Sample Phys Address", &format!("0x{:012x}", sample_phys_addr));
    summary_ui.row("  |- Bank ID", &format!("B{:02} (dec {})", coords.bank, coords.bank));
    summary_ui.row("  |- RAS Row", &format!("{:#06x} (row {})", coords.row, coords.row));
    summary_ui.row("  |- CAS Column", &format!("{:#05x} (col {})", coords.column, coords.column));
    summary_ui.row("  |- Cache-Line Offset", &format!("{} / 64 B (bits 0..5)", coords.byte_offset));
    summary_ui.footer();
}

fn map_fence_policy(policy: CliFencePolicy) -> FencePolicy {
    match policy {
        CliFencePolicy::None => FencePolicy::None,
        CliFencePolicy::Pair => FencePolicy::Pair,
        CliFencePolicy::Full => FencePolicy::Full,
    }
}

fn build_trr_config(
    cli: &CliConfig,
    layout: &RasCasLayout,
    address_functions: &BankAddressFunctions,
    buffer_size: usize,
    target_bank: usize,
) -> (TrrConfig, usize) {
    let row_size = 1usize << layout.row_shift;
    let total_rows_in_slab = buffer_size / row_size;
    let banks = 1usize << address_functions.xor_masks.len().max(1);
    let rows_per_bank = (total_rows_in_slab / banks).max(1);
    let lines_per_row = (row_size / CACHE_LINE_BYTES).clamp(1, MAX_SCAN_LINES_PER_ROW);
    let round_scalar = match cli.memory_type {
        MemoryType::Ddr2 | MemoryType::Ddr3 | MemoryType::Ddr4 => 1,
        MemoryType::Ddr5 => 2,
    };

    let cfg = TrrConfig {
        sides: cli.sides.max(2),
        row_spacing: cli.row_spacing,
        hammer_rounds: cli.hammer_rounds.saturating_mul(round_scalar),
        time_limit: cli.time_limit,
        fill_byte: cli.data_pattern.victim_byte(),
        lines_per_row,
        max_bank_rows: rows_per_bank,
        target_bank,
        verbose: cli.verbose,
        fence_policy: map_fence_policy(cli.fence_policy),
    };

    (cfg, rows_per_bank)
}

fn execute_hammer_mode(mode: HammerMode, bank_rows: &[DecodedRow], cfg: &TrrConfig) -> usize {
    match mode {
        HammerMode::DoubleSided => TargetRowRefresh::run_double_sided(bank_rows, cfg)
            .map(|r| {
                TargetRowRefresh::print_report(&r, "DOUBLE-SIDED HAMMER RESULT");
                r.flips.len()
            })
            .unwrap_or_else(|e| {
                eprintln!("[TRR] double-sided failed: {}", e);
                0
            }),
        HammerMode::DoubleSidedAsm => TargetRowRefresh::run_double_sided_asm(bank_rows, cfg)
            .map(|r| {
                TargetRowRefresh::print_report(&r, "DOUBLE-SIDED ASM HAMMER RESULT");
                r.flips.len()
            })
            .unwrap_or_else(|e| {
                eprintln!("[TRR] double-sided-asm failed: {}", e);
                0
            }),
        HammerMode::Uniform => TargetRowRefresh::run_uniform(bank_rows, cfg)
            .map(|r| {
                TargetRowRefresh::print_report(&r, "MULTI-SIDED HAMMER RESULT");
                r.flips.len()
            })
            .unwrap_or_else(|e| {
                eprintln!("[TRR] uniform failed: {}", e);
                0
            }),
        HammerMode::Frequency => TargetRowRefresh::run_frequency_biased(bank_rows, cfg, 64, cfg.hammer_rounds)
            .map(|r| {
                TargetRowRefresh::print_report(&r, "FREQUENCY-BIASED HAMMER RESULT");
                r.flips.len()
            })
            .unwrap_or_else(|e| {
                eprintln!("[TRR] frequency failed: {}", e);
                0
            }),
        HammerMode::Sweep => TargetRowRefresh::run_many_sided_sweep(bank_rows, cfg, &SWEEP_SIDES)
            .map(|trials| {
                TargetRowRefresh::print_sweep_summary(&trials);
                trials.iter().map(|t| t.report.flips.len()).sum()
            })
            .unwrap_or_else(|e| {
                eprintln!("[TRR] sweep failed: {}", e);
                0
            }),
        HammerMode::All => TargetRowRefresh::run_all(bank_rows, cfg, true)
            .map(|reports| {
                let total: usize = reports.iter().map(|r| r.flips.len()).sum();
                println!(
                    "[ALL] Finished {} techniques | total flips = {}",
                    reports.len(),
                    total
                );
                total
            })
            .unwrap_or_else(|e| {
                eprintln!("[TRR] all-mode failed: {}", e);
                0
            }),
    }
}

fn run_phase4(
    cli: &CliConfig,
    buffer: &HugePageBuffer,
    layout: &RasCasLayout,
    address_functions: &BankAddressFunctions,
    target_bank: usize,
) -> (usize, usize, bool) {
    let (cfg, rows_per_bank) = build_trr_config(cli, layout, address_functions, buffer.size(), target_bank);

    let bank_rows = match RowMapper::collect_bank_rows(buffer, layout, address_functions, target_bank, rows_per_bank) {
        Ok(rows) => {
            println!("[+] Bank B{:02}: collected {} distinct rows", target_bank, rows.len());
            rows
        }
        Err(err) => {
            eprintln!("[WARN] Row mapping failed: {}", err);
            return (0, 0, false);
        }
    };

    if bank_rows.is_empty() {
        eprintln!(
            "[TRR] Skipping hammer modes: no bank rows available for bank B{:02}",
            target_bank
        );
        return (0, 0, false);
    }

    let rows_collected = bank_rows.len();
    let flips = execute_hammer_mode(cli.hammer_mode, &bank_rows, &cfg);

    if flips == 0 {
        println!("[INFO] No bit flips observed on this run.");
    }
    println!();

    (rows_collected, flips, true)
}

fn print_final_report(rows: &[PhaseSummary]) {
    let mut table = BoxTable::new(
        "4-PHASE PIPELINE FINAL REPORT",
        ["Status", "Phase", "Primary Metric", "Secondary Metric"],
    );

    for r in rows {
        table.add_row([
            r.status.colored_badge(),
            r.phase.to_string(),
            r.primary.clone(),
            r.secondary.clone(),
        ]);
    }

    table.render();
    println!();
}

fn run_fpga_sandbox(hammer_rounds: u32, row_stride_bytes: u32) -> io::Result<()> {
    const BANK_MASK_U32: u32 = 0x800 | 0x1000 | 0x2000;

    let sb = FpgaSandbox::open()?;

    println!("[FPGA][CLK] SYS_CLK_HZ={SYS_CLK_HZ:.0} Hz ({SYS_CLK_SOURCE})");

    // 1. Pre-fill and baseline-verify the sandbox region.
    let base_res = sb.sweep_verify(SANDBOX_BASE_WORD, FPGA_SLICE_WORDS, FPGA_PATTERN)?;
    println!("[FPGA] Baseline sweep: {} words | errors={} | cycles={} ({:.1} us)",
        FPGA_SLICE_WORDS, base_res.error_word_count, base_res.cycles, base_res.elapsed_us
    );

    // 2. Dual-aggressor hammer: agg_a = row - 1, victim = row, agg_b = row + 1.
    let stride_words = row_stride_bytes / WORD_BYTES;
    if !row_stride_bytes.is_multiple_of(WORD_BYTES) {
        eprintln!(
            "[FPGA][WARN] row_stride_bytes={} is not aligned to WORD_BYTES={}; truncating to {} words",
            row_stride_bytes, WORD_BYTES, stride_words
        );
    }

    let agg_a = SANDBOX_BASE_WORD;
    let agg_b = agg_a.saturating_add(stride_words.saturating_mul(2));
    let max_word = SANDBOX_BASE_WORD.saturating_add(SANDBOX_LEN_WORDS);
    if agg_b >= max_word {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "agg_b word {:#x} exceeds sandbox end {:#x}",
                agg_b, max_word
            ),
        ));
    }

    let phys_a = FpgaSandbox::word_to_phys(agg_a);
    let phys_victim = FpgaSandbox::word_to_phys(agg_a.saturating_add(stride_words));
    let phys_b = FpgaSandbox::word_to_phys(agg_b);
    let bank_a = phys_a & BANK_MASK_U32;
    let bank_victim = phys_victim & BANK_MASK_U32;
    let bank_b = phys_b & BANK_MASK_U32;

    eprintln!(
        "[FPGA] agg_a=0x{:08x} (b=0x{:x}) vic=0x{:08x} (b=0x{:x}) agg_b=0x{:08x} (b=0x{:x}) delta_bytes={}",
        phys_a,
        bank_a,
        phys_victim,
        bank_victim,
        phys_b,
        bank_b,
        phys_b.saturating_sub(phys_a)
    );
    if !(bank_a == bank_victim && bank_victim == bank_b) {
        eprintln!("[FPGA][WARN] aggressors and victim do not share the same bank mask");
    }

    let mut remaining = hammer_rounds;
    let mut total_cycles: u64 = 0;

    while remaining > 0 {
        let count = remaining.min(FPGA_BURST_PAIRS);
        let h_res = sb.hammer_pair(agg_a, agg_b, count)?;
        total_cycles += h_res.cycles as u64;
        remaining -= count;
    }

    let total_reads = (hammer_rounds as f64) * 2.0;
    let total = (total_cycles as f64) / fpga_sandbox::SYS_CLK_HZ;
    println!(
        "[FPGA] Hammer complete: {} pairs (0x{:08x} / 0x{:08x}) | {:.2}M reads/s | {:.2} ms",
        hammer_rounds,
        phys_a,
        phys_b,
        (total_reads / total) / 1e6,
        total * 1000.0
    );

    // 3. Re-verify the victim region for bitflips.
    let verify_res = sb.sweep_verify(SANDBOX_BASE_WORD, FPGA_SLICE_WORDS, FPGA_PATTERN)?;
    println!(
        "[FPGA] Verify sweep: errors={} | first_err_phys=0x{:08x} | first_err_data=0x{:08x} | cycles={}",
        verify_res.error_word_count,
        verify_res.first_err_phys,
        verify_res.first_err_data,
        verify_res.cycles
    );

    Ok(())
}