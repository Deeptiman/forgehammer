use forgehammer::cli::{CliConfig, FencePolicy as CliFencePolicy, HammerMode, MemoryType};
use forgehammer::core::memory::{AllocationMode, HugePageBuffer};
use forgehammer::core::pagemap::PageMapInspector;
use forgehammer::mining::address_pair_sampling::{AddressSample, AddressPairSamplingConfig, AddressPairSamplingEngine, DEFAULT_PHASE1_THRESHOLD_CYCLES};
use forgehammer::mining::bank_function::{print_recovered_bank_xor_masks, BankAddressFunctions, print_bank_pools};
use forgehammer::mining::bank_mapper::BankMapper;
use forgehammer::mining::bitflip::BitFlipScanner;
use forgehammer::mining::hammer::{FencePolicy, Hammer};
use forgehammer::mining::ras_cas_layout::RasCasLayout;
use forgehammer::mining::row_mapper::{DecodedRow, RowMapper};
use forgehammer::mining::trr::{TargetRowRefresh, TrrConfig};
use forgehammer::mining::verifier::BankConflictVerifier;
use forgehammer::ui::box_printer::BoxPrinter;
use forgehammer::ui::gate::{
    evaluate_clustering_gate, evaluate_kde_gate, evaluate_layout_gate, evaluate_verification_gate,
    evaluate_xor_basis_gate, print_scorecard,
};
use std::time::{Duration, Instant};
use forgehammer::core::kde::{KdeConfig, KdeElector, Phase2Verdict};
use forgehammer::mining::bank_leakage_threshold::{verify_bank_leakage, BankLeakageThresholds};
use forgehammer::mining::bank_pool::{BankPoolBuilder, BankPoolConfig};

fn main() {
    if let Err(err) = run() {
        eprintln!("\x1b[1;31m[FATAL]\x1b[0m {}", err);
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let Some(cli) = CliConfig::parse()? else {
        return Ok(());
    };
    cli.print_summary();

    if unsafe { libc::geteuid() } != 0 {
        return Err(
            "Root privileges (CAP_SYS_ADMIN) are required to read PFNs from /proc/self/pagemap. Re-run with sudo."
                .into(),
        );
    }

    let size_bytes = cli.buffer_size_mb * 1024 * 1024;
    let alloc_mode = match cli.mode_str.as_str() {
        "1gb" => AllocationMode::Explicit1GB,
        _ => AllocationMode::Explicit1GB,
    };
    let buffer = HugePageBuffer::allocate(size_bytes, alloc_mode)?;

    if cli.verbose {
        PageMapInspector::inspect_buffer_frames(&buffer)?;
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    if cli.calibration_samples < 64 {
        return Err(format!("--samples must be at least 64 (got {}).", cli.calibration_samples));
    }

    if !cli.calibration_samples.is_power_of_two() {
        return Err(format!(
            "--samples must be a power of two >= 64 (e.g., 64, 128, 256, 512, 1024; got {}).",
            cli.calibration_samples
        ));
    }

    let min_required = (((cli.calibration_samples as f64) * 0.04).ceil() as usize)
        .max(16)
        .min(cli.calibration_samples);
    let max_allowed = (((cli.calibration_samples as f64) * 0.35).floor() as usize)
        .max(min_required);

    let discovery_cfg = AddressPairSamplingConfig {
        sample_pairs: cli.calibration_samples,
        rounds: cli.drama_rounds,
        threshold_cycles: DEFAULT_PHASE1_THRESHOLD_CYCLES,
        min_conflict_pairs: min_required,
        verbose: cli.verbose,
    };

    let phase1 = unsafe { AddressPairSamplingEngine::run_address_pair_sampling(&buffer, discovery_cfg)? };
    if !phase1.passed || phase1.conflict_count > max_allowed {
        return Err(format!(
            "Phase-1 failed: {}/{} pairs exceeded {} cycles (expected {}..={} pairs in 4%..=35% band).",
            phase1.conflict_count,
            phase1.total_sampled,
            phase1.threshold_cycles,
            min_required,
            max_allowed
        ));
    }
    println!(
        "[PHASE-1] PASSED ({}/{} pairs > {} cycles)",
        phase1.conflict_count, phase1.total_sampled, phase1.threshold_cycles
    );

    let elector = KdeElector::new(KdeConfig::default());
    let result = elector.run_candidate_election(&phase1.raw_latencies);

    KdeElector::print_kde_telemetry_with_samples(&phase1.raw_latencies, &result);

    let elected_samples = KdeElector::collect_elected_samples(&phase1.samples, result.election_cutoff);
    KdeElector::print_elected_samples(
        &elected_samples,
        result.election_cutoff,
        phase1.total_sampled,
        cli.verbose,
    );

    if result.verdict == Phase2Verdict::Failed {
        return Err(format!(
            "Phase-2 failed: {} ({}/{} elected at tau = {} cycles).",
            result.verdict_reason,
            result.elected_candidates,
            result.total_ballots,
            result.election_cutoff
        ));
    }

    println!(
        "[PHASE-2] {} ({}/{} candidates elected >= {} cycles — {})",
        result.verdict.as_str(),
        result.elected_candidates,
        result.total_ballots,
        result.election_cutoff,
        result.verdict_reason
    );

    let tau = elected_samples
        .iter()
        .map(|s| s.latency_cycles)
        .filter(|&lat| lat > 0)
        .min()
        .ok_or_else(|| {
            "Cannot determine conflict threshold tau: elected_samples has no positive latencies"
                .to_string()
        })?;

    let pool_cfg = BankPoolConfig {
        drama_rounds: cli.drama_rounds,
        targets_per_bank: cli.targets_per_bank,
        verbose: cli.verbose,
    };

    let pool_report = BankPoolBuilder::build_pools(&buffer, tau, pool_cfg)?;

    println!(
        "[PHASE-3 STEP-2] complete_pools={} (targets_per_bank={}, tau={})",
        pool_report.pools.len(),
        32,
        tau,
    );

    if pool_report.pools.is_empty() {
        return Err("Phase-3 Step-2 failed: no bank pools reached target size".to_string());
    }

    let address_functions = BankAddressFunctions::decode_from_pools(&pool_report.pools, cli.max_address_bit);
    print_recovered_bank_xor_masks(&pool_report.pools, cli.targets_per_bank, &address_functions.xor_masks);

    let pools = BankAddressFunctions::get_bank_pools(&buffer, &address_functions, 64, cli.targets_per_bank)?;
    print_bank_pools(&pools, &address_functions, cli.targets_per_bank);

    let anchor = &pools[0].addresses[0];
    let (layout, layout_score) = unsafe {
        RasCasLayout::isolate(
            &buffer,
            anchor,
            &address_functions,
            discovery_cfg.threshold_cycles,
            cli.drama_rounds,
            cli.max_address_bit,
            cli.verbose,
        )?
    };

    let sample = pools[0].addresses.last().unwrap_or(anchor);
    let coords = layout.decode(sample.physical_addr, &address_functions);
    let summary_ui = BoxPrinter::new(89);
    summary_ui.header("DRAM BANK MASKS AND SAMPLE ADDRESS DECODER");
    summary_ui.row("Bank XOR Masks", &format!("{}", address_functions.xor_masks.len()));
    let ras_end = if layout.row_mask != 0 {
        63 - layout.row_mask.leading_zeros()
    } else {
        layout.row_shift
    };
    let cas_end = layout.row_shift.saturating_sub(1);

    summary_ui.row(
        "RAS (Row) Mask",
        &format!("{:#010x} (bits {}..{})", layout.row_mask, layout.row_shift, ras_end),
    );
    summary_ui.row("RAS Row Shift", &format!("bit {}", layout.row_shift));
    summary_ui.row(
        "CAS (Col) Mask",
        &format!("{:#010x} (bits 6..{})", layout.column_mask, cas_end),
    );
    summary_ui.divider();
    summary_ui.row("Sample Phys Address", &format!("0x{:012x}", sample.physical_addr));
    summary_ui.row("  |- Bank ID", &format!("B{:02} (dec {})", coords.bank, coords.bank));
    summary_ui.row("  |- RAS Row", &format!("{:#06x} (row {})", coords.row, coords.row));
    summary_ui.row("  |- CAS Column", &format!("{:#05x} (col {})", coords.column, coords.column));
    summary_ui.row("  |- Cache-Line Offset", &format!("{} / 64 B (bits 0..5)", coords.byte_offset));
    summary_ui.footer();

    let layout_gate = evaluate_layout_gate(&layout_score);
    if !layout_gate.is_ok() {
        return Err("Aborting pipeline: RAS / CAS layout isolation gate failed.".into());
    }

    let gate = verify_bank_leakage(
        &address_functions,
        &pool_report.pools,
        cli.targets_per_bank,
        tau,
        cli.drama_rounds,
        address_functions.xor_masks.len(),
        BankLeakageThresholds::default(),
    );

    println!(
        "[PHASE-3 GATE] verdict={} consistent_pools={} distinct_sigs={} same_sig={}/{} diff_sig={}/{}",
        if gate.healthy { "PASS" } else { "FAIL" },
        gate.consistent_pools,
        gate.distinct_signatures,
        gate.same_signature_conflict_hits,
        gate.same_signature_trials,
        gate.diff_signature_clean_hits,
        gate.diff_signature_trials,
    );

    // let (raw_latencies, probe_records) = unsafe {
    //     probe_with_pagemap(&buffer, &discovery_cfg, cli.verbose)?
    // };
    //
    // if cli.verbose {
    //     let pair_samples: Vec<(usize, usize, u64, u64)> = probe_records
    //         .iter()
    //         .map(|r| (r.offset_a, r.offset_b, r.phys_a, r.phys_b))
    //         .collect();
    //
    //     unsafe {
    //         inspect_pairs_bit_view(
    //             buffer.virtual_addr(),
    //             &pair_samples,
    //             discovery_cfg.drama_rounds,
    //         );
    //     }
    // }
    //
    // let base_vaddr = buffer.virtual_addr();
    // let size_bytes = buffer.size();
    // let base_ptr = base_vaddr as *const u8;
    //
    // BankDiscoveryEngine::sweep_latency_distribution(base_ptr, size_bytes, discovery_cfg.calibration_samples, discovery_cfg.drama_rounds);
    // println!("sweep_latency_distribution call finished!");
    // if size_bytes != 0 {
    //     return Ok(())
    // }

    // let discovery = BankDiscoveryEngine::discover(&buffer, discovery_cfg)?;
    //
    // let above_tau = discovery
    //     .raw_latencies
    //     .iter()
    //     .filter(|&&l| l >= discovery.conflict_threshold)
    //     .count();
    // let total_clustered_addrs: usize = discovery.bank_pools.iter().map(|p| p.members.len()).sum();
    // let expected_banks = 1usize.checked_shl(discovery.bank_xor_masks.len() as u32).unwrap_or(0);
    //
    // let kde_gate = evaluate_kde_gate(
    //     discovery.peak_hit,
    //     discovery.peak_conflict,
    //     above_tau,
    //     discovery.raw_latencies.len(),
    // );
    // let clustering_gate = evaluate_clustering_gate(discovery.bank_pools.len(), expected_banks, total_clustered_addrs);
    //
    // if !kde_gate.is_ok() || !clustering_gate.is_ok() {
    //     print_scorecard(&[kde_gate, clustering_gate]);
    //     return Err("Aborting pipeline: Phase 1/2 bank discovery acceptance gate failed.".into());
    // }
    //
    // let functions = BankAddressFunctions {
    //     xor_masks: discovery.bank_xor_masks.clone(),
    // };
    // let buckets = BankMapper::partition_slab(&buffer, &functions, 4096, 128)?;
    // BankMapper::print_buckets(&buckets, &functions, 128);
    //
    // let xor_basis_gate = evaluate_xor_basis_gate(&discovery.bank_xor_masks, buckets.len());
    //
    // if !xor_basis_gate.is_ok() {
    //     print_scorecard(&[kde_gate, clustering_gate, xor_basis_gate]);
    //     return Err("Aborting pipeline: Phase 3 GF(2) XOR basis & mapping gate failed.".into());
    // }
    //
    // let anchor = &buckets[0].addresses[0];
    // let (layout, layout_score) = unsafe {
    //     RasCasLayout::isolate(
    //         &buffer,
    //         anchor,
    //         &functions,
    //         discovery.conflict_threshold,
    //         cli.drama_rounds,
    //         cli.max_address_bit,
    //         cli.verbose,
    //     )?
    // };
    //
    // let verification = BankConflictVerifier::validate_bank_partitions(
    //     &buckets,
    //     cli.calibration_samples,
    //     cli.drama_rounds,
    //     discovery.conflict_threshold,
    //     layout.row_mask,
    //     cli.verbose,
    // );
    //
    // let same_bank_values: Vec<f64> = verification
    //     .same_bank_conflict_ratios
    //     .iter()
    //     .flatten()
    //     .copied()
    //     .collect();
    //
    // let cross_bank_values: Vec<f64> = verification
    //     .cross_bank_leakage_ratios
    //     .iter()
    //     .flatten()
    //     .copied()
    //     .collect();
    //
    // let verify_gate = evaluate_verification_gate(&same_bank_values, &cross_bank_values);
    //
    // let sample = buckets[0].addresses.last().unwrap_or(anchor);
    // let coords = layout.decode(sample.phys_addr, &functions);
    //
    // let summary_ui = BoxPrinter::new(89);
    // summary_ui.header("DRAM BANK MASKS AND SAMPLE ADDRESS DECODER");
    // summary_ui.row("Bank XOR Masks", &format!("{}", functions.xor_masks.len()));
    // let ras_end = if layout.row_mask != 0 {
    //     63 - layout.row_mask.leading_zeros()
    // } else {
    //     layout.row_shift
    // };
    // let cas_end = layout.row_shift.saturating_sub(1);
    //
    // summary_ui.row(
    //     "RAS (Row) Mask",
    //     &format!("{:#010x} (bits {}..{})", layout.row_mask, layout.row_shift, ras_end),
    // );
    // summary_ui.row("RAS Row Shift", &format!("bit {}", layout.row_shift));
    // summary_ui.row(
    //     "CAS (Col) Mask",
    //     &format!("{:#010x} (bits 6..{})", layout.column_mask, cas_end),
    // );
    // summary_ui.divider();
    // summary_ui.row("Sample Phys Address", &format!("0x{:012x}", sample.phys_addr));
    // summary_ui.row("  |- Bank ID", &format!("B{:02} (dec {})", coords.bank, coords.bank));
    // summary_ui.row("  |- RAS Row", &format!("{:#06x} (row {})", coords.row, coords.row));
    // summary_ui.row("  |- CAS Column", &format!("{:#05x} (col {})", coords.column, coords.column));
    // summary_ui.row("  |- Cache-Line Offset", &format!("{} / 64 B (bits 0..5)", coords.byte_offset));
    // summary_ui.footer();
    //
    // let layout_gate = evaluate_layout_gate(&layout_score);
    // if !layout_gate.is_ok() {
    //     return Err("Aborting pipeline: RAS / CAS layout isolation gate failed.".into());
    // }
    //
    // if !cli.do_hammer {
    //     print_scorecard(&[kde_gate, clustering_gate, xor_basis_gate, verify_gate, layout_gate]);
    //     println!("[INFO] --hammer not set; skipping hammering phases.");
    //     println!();
    //     return Ok(());
    // }
    //
    // let target_bank = 0usize;
    // let row_size = 1usize << layout.row_shift;
    // let total_rows_in_slab = buffer.size() / row_size;
    // let banks = 1usize << functions.xor_masks.len();
    // let rows_per_bank = (total_rows_in_slab / banks).max(1);
    //
    // let bank_rows: Vec<DecodedRow> =
    //     match RowMapper::collect_bank_rows(&buffer, &layout, &functions, target_bank, rows_per_bank) {
    //         Ok(rows) => {
    //             println!("[+] Bank B{:02}: collected {} distinct rows", target_bank, rows.len());
    //             rows
    //         }
    //         Err(e) => {
    //             eprintln!("[WARN] Row mapping failed: {}", e);
    //             Vec::new()
    //         }
    //     };
    //
    // // Phase 6: probe mapped double-sided pairs across available spacings
    // let mut p4_flips = 0usize;
    // if !bank_rows.is_empty() {
    //     let available = RowMapper::available_spacings(&bank_rows);
    //     if available.is_empty() {
    //         println!("    No even spacing has a midpoint victim in this bank");
    //     } else {
    //         let mut spacings_to_try: Vec<u64> = Vec::new();
    //         if available.iter().any(|(s, _)| *s == cli.row_spacing) {
    //             spacings_to_try.push(cli.row_spacing);
    //         } else if let Some(&(fallback, count)) = available.first() {
    //             println!(
    //                 "    spacing {} not available; falling back to {} ({} triples)",
    //                 cli.row_spacing, fallback, count
    //             );
    //             spacings_to_try.push(fallback);
    //         }
    //
    //         for &(s, _) in available.iter().take(3) {
    //             if !spacings_to_try.contains(&s) {
    //                 spacings_to_try.push(s);
    //             }
    //         }
    //
    //         let patterns: [u8; 2] = [0xAA, 0x55];
    //         let max_triples_per_spacing = 2usize;
    //         let p4_start = Instant::now();
    //         // When --time-limit is set, split the time budget across P4 pairs so total
    //         // runtime stays bounded rather than multiplying time_limit per pair.
    //         let total_pairs_est = (spacings_to_try.len() * max_triples_per_spacing).max(1) as u64;
    //         let per_pair_limit = cli.time_limit.map(|lim| {
    //             let slice = lim / total_pairs_est.max(1) as u32;
    //             slice.max(Duration::from_millis(100))
    //         });
    //
    //         'spacing_loop: for spacing in spacings_to_try {
    //             let Some((aggressors, victims)) = RowMapper::select_aggressors_with_victims(&bank_rows, spacing)
    //             else {
    //                 println!("    No valid aggressor/victim set for spacing {}", spacing);
    //                 continue;
    //             };
    //
    //             if aggressors.len() < 2 || victims.is_empty() {
    //                 println!(
    //                     "    Insufficient aggressors ({}) or victims ({}) for spacing {}",
    //                     aggressors.len(),
    //                     victims.len(),
    //                     spacing
    //                 );
    //                 continue;
    //             }
    //
    //             let vic_ptrs: Vec<*mut u8> = victims.iter().map(|v| v.address.virt_addr as *mut u8).collect();
    //             let pair_count = (aggressors.len() / 2).min(max_triples_per_spacing).max(1);
    //
    //             for pair_idx in 0..pair_count {
    //                 if let Some(total_lim) = cli.time_limit {
    //                     if p4_start.elapsed() >= total_lim {
    //                         break 'spacing_loop;
    //                     }
    //                 }
    //
    //                 let idx_a = pair_idx * 2;
    //                 let idx_b = idx_a + 1;
    //                 if idx_b >= aggressors.len() {
    //                     break;
    //                 }
    //
    //                 let a = aggressors[idx_a].address.virt_addr as *mut u8;
    //                 let b = aggressors[idx_b].address.virt_addr as *mut u8;
    //                 let pat = patterns[(pair_idx + spacing as usize) % patterns.len()];
    //
    //                 match per_pair_limit {
    //                     Some(d) => println!(
    //                         "[P4] mapped pair #{} (spacing {}, pat {:#04x}) row {:#x}/{:#x}  victim row {:#x}  limit={:.2?}",
    //                         pair_idx,
    //                         spacing,
    //                         pat,
    //                         aggressors[idx_a].coords.row,
    //                         aggressors[idx_b].coords.row,
    //                         victims[0].coords.row,
    //                         d
    //                     ),
    //                     None => println!(
    //                         "[P4] mapped pair #{} (spacing {}, pat {:#04x}) row {:#x}/{:#x}  victim row {:#x}  rounds={}",
    //                         pair_idx,
    //                         spacing,
    //                         pat,
    //                         aggressors[idx_a].coords.row,
    //                         aggressors[idx_b].coords.row,
    //                         victims[0].coords.row,
    //                         cli.hammer_rounds
    //                     ),
    //                 }
    //
    //                 unsafe {
    //                     BitFlipScanner::fill_and_flush(&vic_ptrs, pat, 64, cli.verbose);
    //                     Hammer::hammer_pair_synced(a, b, cli.hammer_rounds, 1024, per_pair_limit);
    //                     let flips = BitFlipScanner::scan(&vic_ptrs, pat, 64, cli.verbose);
    //                     p4_flips += flips.len();
    //                     println!("[P4] pair #{} flips = {} (total = {})", pair_idx, flips.len(), p4_flips);
    //                     for f in &flips {
    //                         println!(
    //                             "  offset {} expected {:#x} found {:#x}",
    //                             f.offset, f.expected, f.found
    //                         );
    //                     }
    //                 }
    //
    //                 if p4_flips > 0 {
    //                     break 'spacing_loop;
    //                 }
    //             }
    //         }
    //     }
    // }
    //
    // let cfg = TrrConfig {
    //     sides: cli.sides.max(2),
    //     row_spacing: cli.row_spacing,
    //     hammer_rounds: cli.hammer_rounds,
    //     time_limit: cli.time_limit,
    //     fill_byte: 0xAA,
    //     lines_per_row: 512,
    //     max_bank_rows: rows_per_bank,
    //     target_bank,
    //     verbose: cli.verbose,
    //     fence_policy: match cli.fence_policy {
    //         CliFencePolicy::None => FencePolicy::None,
    //         CliFencePolicy::Pair => FencePolicy::Pair,
    //         CliFencePolicy::Full => FencePolicy::Full,
    //     },
    // };
    //
    // let mut flip_count = p4_flips;
    //
    // if bank_rows.is_empty() {
    //     eprintln!("[TRR] Skipping hammer modes: no bank rows available for bank B{:02}", target_bank);
    // } else {
    //     match cli.hammer_mode {
    //         HammerMode::DoubleSided => match TargetRowRefresh::run_double_sided(&bank_rows, &cfg) {
    //             Ok(report) => {
    //                 TargetRowRefresh::print_report(&report, "DOUBLE-SIDED HAMMER RESULT");
    //                 flip_count += report.flips.len();
    //             }
    //             Err(e) => eprintln!("[TRR] double-sided failed: {}", e),
    //         },
    //         HammerMode::DoubleSidedAsm => match TargetRowRefresh::run_double_sided_asm(&bank_rows, &cfg) {
    //             Ok(report) => {
    //                 TargetRowRefresh::print_report(&report, "DOUBLE-SIDED ASM HAMMER RESULT");
    //                 flip_count += report.flips.len();
    //             }
    //             Err(e) => eprintln!("[TRR] double-sided-asm failed: {}", e),
    //         },
    //         HammerMode::Uniform => match TargetRowRefresh::run_uniform(&bank_rows, &cfg) {
    //             Ok(report) => {
    //                 TargetRowRefresh::print_report(&report, "MULTI-SIDED HAMMER RESULT");
    //                 flip_count += report.flips.len();
    //             }
    //             Err(e) => eprintln!("[TRR] uniform failed: {}", e),
    //         },
    //         HammerMode::Frequency => {
    //             match TargetRowRefresh::run_frequency_biased(&bank_rows, &cfg, 64, cfg.hammer_rounds) {
    //                 Ok(report) => {
    //                     TargetRowRefresh::print_report(&report, "FREQUENCY-BIASED HAMMER RESULT");
    //                     flip_count += report.flips.len();
    //                 }
    //                 Err(e) => eprintln!("[TRR] frequency failed: {}", e),
    //             }
    //         }
    //         HammerMode::Sweep => {
    //             let sides = [2, 4, 8, 16, 32];
    //             match TargetRowRefresh::run_many_sided_sweep(&bank_rows, &cfg, &sides) {
    //                 Ok(trials) => {
    //                     TargetRowRefresh::print_sweep_summary(&trials);
    //                     flip_count += trials.iter().map(|t| t.report.flips.len()).sum::<usize>();
    //                 }
    //                 Err(e) => eprintln!("[TRR] sweep failed: {}", e),
    //             }
    //         }
    //         HammerMode::All => match TargetRowRefresh::run_all(&bank_rows, &cfg, true) {
    //             Ok(reports) => {
    //                 let n: usize = reports.iter().map(|r| r.flips.len()).sum();
    //                 flip_count += n;
    //                 println!("[ALL] Finished {} techniques | total flips = {}", reports.len(), n);
    //             }
    //             Err(e) => eprintln!("[TRR] all-mode failed: {}", e),
    //         },
    //     }
    // }
    //
    // print_scorecard(&[kde_gate, clustering_gate, xor_basis_gate, verify_gate, layout_gate]);
    //
    // if flip_count == 0 {
    //     println!("[INFO] No bit flips observed on this run.");
    // }
    //
    // println!();
    Ok(())
}