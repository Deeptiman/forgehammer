use crate::core::eval_engine::{EvaluationConfig, EvaluationEngine};
use crate::core::memory::{AllocationMode, HugePageBuffer};
use crate::core::pagemap::PageMapInspector;
use crate::core::transformer::{DramAddressBitConfig, DramAddressBitTransformer};
use crate::ui::box_printer::BoxPrinter;
use crate::cli::Config;

pub mod core {
    pub mod eval_engine;
    pub mod kde;
    pub mod memory;
    pub mod pagemap;
    pub mod transformer;
}
pub mod ui {
    pub mod box_printer;
}

pub mod cli;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::parse();

    // Use config fields directly
    if config.verbose {
        println!("Verbosity enabled");
    }

    // Print parsed CLI parameters via BoxPrinter
    let cli_ui = BoxPrinter::new(83);
    cli_ui.header("FORGEHAMMER DRAM MINING PIPELINE: CLI CONFIGS");
    cli_ui.row("Allocation Mode", &config.mode_str);
    cli_ui.row("Buffer Size", &format!("{} MB", config.buffer_size_mb));
    cli_ui.row("Target Address Lanes", &format!("{} lanes", config.target_lanes));
    cli_ui.footer();

    // STAGE 1: Memory Allocation & Physical Pinning
    let size_bytes = config.buffer_size_mb * 1024 * 1024;
    let alloc_mode = match config.mode_str.as_str() {
        "1gb" => AllocationMode::Explicit1GB,
        _ => AllocationMode::Explicit1GB,
    };

    // Allocate buffer and lock memory via mlock()
    let buffer = HugePageBuffer::allocate(size_bytes, alloc_mode)?;

    // STAGE 2: Pagemap Forensic Inspection & Bitmask Verification
    PageMapInspector::inspect_buffer_frames(&buffer)?;

    // STAGE 3: Evaluation Engine (Spatial Sweep & KDE Valley Thresholding)
    let eval_config = EvaluationConfig {
        num_zones: 32,
        addresses_per_zone: 64,
        target_lanes: config.target_lanes,
        ..Default::default()
    };

    // Runs timing sweep, fits Silverman KDE, and pre-computes per-sample PDF scores
    let eval_result = EvaluationEngine::execute(&buffer, eval_config)?;

    // STAGE 4: Address Bit Transformer (Zero-Recomputation Mask Extraction)
    let trans_config = DramAddressBitConfig {
        min_bit_weight_threshold: 0.50,
    };
    let transformer = DramAddressBitTransformer::new(trans_config);

    // Projects pre-computed KDE densities directly onto PFN XOR bit positions O(N)
    let bank_masks = transformer.process_lanes_with_kde(
        &eval_result.elected_lanes,
        &eval_result.sampled_pairs_with_pdf,
        eval_result.conflict_threshold,
    )?;

    // STAGE 5: Telemetry Summary
    println!("\n[COMPLETE] DRAM Address Mining Pipeline Finished Successfully!");
    println!("  |- Isolated {} DRAM Bank Decoding Bitmasks.", bank_masks.len());

    Ok(())
}
