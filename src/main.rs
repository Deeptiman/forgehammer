use forgehammer::cli::CliConfig;
use forgehammer::core::memory::{AllocationMode, HugePageBuffer};
use forgehammer::core::pagemap::PageMapInspector;
use forgehammer::mining::bank_discovery::{BankDiscoveryConfig, BankDiscoveryEngine};
use forgehammer::mining::bank_function::BankAddressFunctions;
use forgehammer::mining::bank_mapper::BankMapper;
use forgehammer::mining::ras_cas_layout::RasCasLayout;
use forgehammer::mining::verifier::BankConflictVerifier;
use forgehammer::ui::box_printer::BoxPrinter;
use forgehammer::ui::gate::{
    evaluate_clustering_gate, evaluate_kde_gate, evaluate_layout_gate, evaluate_verification_gate,
    evaluate_xor_basis_gate, print_scorecard,
};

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

    let discovery_cfg = BankDiscoveryConfig {
        calibration_samples: cli.calibration_samples,
        drama_rounds: cli.drama_rounds,
        targets_per_bank: cli.targets_per_bank,
        max_address_bit: cli.max_address_bit,
        ..BankDiscoveryConfig::default()
    };
    let discovery = BankDiscoveryEngine::discover(&buffer, discovery_cfg)?;

    let above_tau = discovery
        .raw_latencies
        .iter()
        .filter(|&&l| l >= discovery.conflict_threshold)
        .count();
    let total_clustered_addrs: usize = discovery.bank_pools.iter().map(|p| p.members.len()).sum();
    let expected_banks = 1usize.checked_shl(discovery.bank_xor_masks.len() as u32).unwrap_or(0);

    let kde_gate = evaluate_kde_gate(
        discovery.peak_hit,
        discovery.peak_conflict,
        above_tau,
        discovery.raw_latencies.len(),
    );
    let clustering_gate = evaluate_clustering_gate(discovery.bank_pools.len(), expected_banks, total_clustered_addrs);

    if !kde_gate.is_ok() || !clustering_gate.is_ok() {
        print_scorecard(&[kde_gate, clustering_gate]);
        return Err("Aborting pipeline: Phase 1/2 bank discovery acceptance gate failed.".into());
    }

    let functions = BankAddressFunctions {
        xor_masks: discovery.bank_xor_masks.clone(),
    };
    let buckets = BankMapper::partition_slab(&buffer, &functions, 4096, 128)?;
    BankMapper::print_buckets(&buckets, &functions, 128);

    let xor_basis_gate = evaluate_xor_basis_gate(&discovery.bank_xor_masks, buckets.len());

    if !xor_basis_gate.is_ok() {
        print_scorecard(&[kde_gate, clustering_gate, xor_basis_gate]);
        return Err("Aborting pipeline: Phase 3 GF(2) XOR basis & mapping gate failed.".into());
    }

    let verification = BankConflictVerifier::validate_bank_partitions(
        &buckets,
        cli.calibration_samples,
        cli.drama_rounds,
        discovery.conflict_threshold,
    );
    let verify_gate =
        evaluate_verification_gate(&verification.same_bank_conflict_ratios, &verification.cross_bank_leakage_ratios);

    let anchor = &buckets[0].addresses[0];
    let bank_fns = functions;
    let (layout, layout_score) = unsafe {
        RasCasLayout::isolate(
            &buffer,
            anchor,
            &bank_fns,
            discovery.conflict_threshold,
            cli.drama_rounds,
            cli.max_address_bit,
            cli.verbose,
        )?
    };

    let sample = buckets[0].addresses.last().unwrap_or(anchor);
    let coords = layout.decode(sample.phys_addr, &bank_fns);

    let summary_ui = BoxPrinter::new(89);
    summary_ui.header("DRAM BANK MASKS AND SAMPLE ADDRESS DECODER");
    summary_ui.row("Bank XOR Masks", &format!("{}", bank_fns.xor_masks.len()));
    summary_ui.row("RAS (Row) Mask", &format!("{:#010x} (bits 15..28)", layout.row_mask));
    summary_ui.row("RAS Row Shift", &format!("bit {}", layout.row_shift));
    summary_ui.row("CAS (Col) Mask", &format!("{:#010x} (bits 6..14)", layout.column_mask));
    summary_ui.divider();
    summary_ui.row("Sample Phys Address", &format!("0x{:012x}", sample.phys_addr));
    summary_ui.row("  |- Bank ID", &format!("B{:02} (dec {})", coords.bank, coords.bank));
    summary_ui.row("  |- RAS Row", &format!("{:#06x} (row {})", coords.row, coords.row));
    summary_ui.row("  |- CAS Column", &format!("{:#05x} (col {})", coords.column, coords.column));
    summary_ui.row("  |- Cache-Line Offset", &format!("{} / 64 B (bits 0..5)", coords.byte_offset));
    summary_ui.footer();

    let verify_ok = verify_gate.is_ok();
    let layout_gate = evaluate_layout_gate(&layout_score);
    let layout_gate_ok = layout_gate.is_ok();

    print_scorecard(&[kde_gate, clustering_gate, xor_basis_gate, verify_gate, layout_gate]);
    if !verify_ok {
        return Err("Aborting pipeline: Empirical bank verification gate failed.".into());
    }

    if !layout_gate_ok {
        return Err("Aborting pipeline: RAS / CAS layout isolation gate failed.".into());
    }
    println!();

    Ok(())
}
