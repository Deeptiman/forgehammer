use crate::core::eval_engine::{EvaluationConfig, EvaluationEngine};
use crate::core::memory::{AllocationMode, HugePageBuffer};
use crate::core::pagemap::PageMapInspector;
use crate::core::transformer::{DramAddressBitConfig, DramAddressBitTransformer};
use crate::ui::box_printer::BoxPrinter;
use std::env;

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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // ------------------------------------------------------------------------
    // STAGE 0: Parse CLI Arguments
    // ------------------------------------------------------------------------
    let args: Vec<String> = env::args().collect();

    let mut verbose = false;
    let mut mode_str = String::from("1gb");
    let mut buffer_size_mb: usize = 512;
    let mut target_lanes: usize = 512;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--verbosity" | "-v" => {
                verbose = true;
            }
            "--mode" => {
                if i + 1 < args.len() {
                    mode_str = args[i + 1].clone();
                    i += 1;
                }
            }
            "--buffer-size-mb" => {
                if i + 1 < args.len() {
                    buffer_size_mb = args[i + 1].parse().unwrap_or(512);
                    i += 1;
                }
            }
            "--lanes" => {
                if i + 1 < args.len() {
                    target_lanes = args[i + 1].parse().unwrap_or(512);
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    // Print parsed CLI parameters via BoxPrinter
    let cli_ui = BoxPrinter::new(83);
    cli_ui.header("FORGEHAMMER DRAM MINING PIPELINE: CLI CONFIGS");
    cli_ui.row("Verbosity Level", if verbose { "Enabled (Verbose)" } else { "Disabled" });
    cli_ui.row("Allocation Mode", &mode_str);
    cli_ui.row("Buffer Size", &format!("{} MB", buffer_size_mb));
    cli_ui.row("Target Address Lanes", &format!("{} lanes", target_lanes));
    cli_ui.footer();

    // STAGE 1: Memory Allocation & Physical Pinning
    let size_bytes = buffer_size_mb * 1024 * 1024;
    let alloc_mode = match mode_str.as_str() {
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
        target_lanes,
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
