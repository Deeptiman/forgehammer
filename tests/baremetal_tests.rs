use forgehammer::core::eval_engine::{EvaluationConfig, EvaluationEngine};
use forgehammer::core::memory::{AllocationMode, HugePageBuffer};
use forgehammer::core::pagemap::PageMapInspector;
use forgehammer::core::transformer::{DramAddressBitConfig, DramAddressBitTransformer};

#[test]
#[ignore = "Requires root privileges and bare-metal HugeTLB 1GB memory allocation"]
fn test_baremetal_pipeline_execution() -> Result<(), Box<dyn std::error::Error>> {
    let size_bytes = 512 * 1024 * 1024; // 512 MB smoke test slab

    // 1. Allocate & mlock HugeTLB slab
    let buffer = HugePageBuffer::allocate(size_bytes, AllocationMode::Explicit1GB)?;

    // 2. Inspect pagemap
    PageMapInspector::inspect_buffer_frames(&buffer)?;

    // 3. Execute spatial sweep
    let eval_config = EvaluationConfig {
        num_zones: 32,
        addresses_per_zone: 64,
        target_lanes: 512,
        ..Default::default()
    };
    let eval_res = EvaluationEngine::execute(&buffer, eval_config)?;

    // 4. Extract DRAM bitmasks
    let trans_config = DramAddressBitConfig::default();
    let transformer = DramAddressBitTransformer::new(trans_config);
    let masks = transformer.process_lanes_with_kde(
        &eval_res.elected_lanes,
        &eval_res.sampled_pairs_with_pdf,
        eval_res.conflict_threshold,
    )?;

    assert!(
        !masks.is_empty(),
        "Pipeline failed to isolate non-zero DRAM bank masks!"
    );
    Ok(())
}