use forgehammer::cli::CliConfig;
use forgehammer::core::memory::AllocationMode;
use forgehammer::core::memory::HugePageBuffer;
use forgehammer::core::pagemap::PageMapInspector;
use forgehammer::mining::bank_discovery::{BankDiscoveryConfig, BankDiscoveryEngine};
use forgehammer::mining::bank_function::BankAddressFunctions;
use forgehammer::mining::bank_mapper::BankMapper;
use forgehammer::mining::row_address_functions::RowAddressFunctions;
use forgehammer::mining::verifier::BankConflictVerifier;
use forgehammer::ui::box_printer::BoxPrinter;
use forgehammer::ui::gate::{PhaseGateReport, evaluate_kde_gate, evaluate_solver_gate, evaluate_verification_gate};

fn main() {
    if let Err(err) = run() {
        eprintln!("\x1b[1;31m[FATAL]\x1b[0m {}", err);
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = CliConfig::parse()?;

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
    let min_pool_size = discovery.bank_pools.iter().map(|p| p.members.len()).min().unwrap_or(0);

    let kde_gate = evaluate_kde_gate(
        discovery.peak_hit,
        discovery.peak_conflict,
        above_tau,
        discovery.raw_latencies.len(),
    );
    let solver_gate = evaluate_solver_gate(
        discovery.bank_pools.len(),
        cli.targets_per_bank,
        min_pool_size,
        discovery.bank_xor_masks.len(),
    );

    if !kde_gate.is_ok() || !solver_gate.is_ok() {
        print_scorecard(&[kde_gate, solver_gate]);
        return Err("Aborting pipeline: Phase 1/2 bank discovery acceptance gate failed.".into());
    }

    let functions = BankAddressFunctions {
        xor_masks: discovery.bank_xor_masks.clone(),
    };
    let buckets = BankMapper::partition_slab(&buffer, &functions, 4096, 128)?;

    let verification =
        unsafe { BankConflictVerifier::verify_buckets(&buckets, discovery.conflict_threshold, cli.drama_rounds, 32) };
    let verify_gate =
        evaluate_verification_gate(&verification.positive_conflict_ratios, &verification.negative_conflict_ratios);

    let verify_ok = verify_gate.is_ok();
    print_scorecard(&[kde_gate, solver_gate, verify_gate]);
    if !verify_ok {
        return Err("Aborting pipeline: Empirical bank verification gate failed.".into());
    }

    let row_functions = unsafe {
        RowAddressFunctions::isolate(
            &buffer,
            &buckets[0].addresses[0],
            &functions,
            discovery.conflict_threshold,
            cli.drama_rounds,
            cli.max_address_bit,
        )?
    };

    let summary_ui = BoxPrinter::new(83);
    summary_ui.header("DRAM BANK & ROW ADDRESS FUNCTIONS ISOLATED");
    summary_ui.row("Bank XOR Masks", &format!("{}", functions.xor_masks.len()));
    summary_ui.row("Row Mask", &format!("{:#010x}", row_functions.row_mask));
    summary_ui.row("Row Shift", &format!("bit {}", row_functions.row_shift));
    summary_ui.row("Column Mask", &format!("{:#010x}", row_functions.column_mask));
    summary_ui.footer();

    Ok(())
}

fn print_scorecard(reports: &[PhaseGateReport]) {
    let ui = BoxPrinter::new(83);
    ui.header("PIPELINE ACCEPTANCE SCORECARD");
    ui.footer();
    for report in reports {
        report.print();
    }
    println!();
}
