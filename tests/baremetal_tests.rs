use forgehammer::core::memory::{AllocationMode, HugePageBuffer};
use forgehammer::core::pagemap::PageMapInspector;
use forgehammer::mining::address_pair_sampling::{AddressPairSamplingConfig, AddressPairSamplingEngine};
use forgehammer::mining::bank_function::BankAddressFunctions;
use forgehammer::mining::bank_mapper::BankMapper;
use forgehammer::mining::ras_cas_layout::RasCasLayout;
use forgehammer::mining::verifier::BankConflictVerifier;

#[test]
#[ignore = "Requires root privileges and bare-metal HugeTLB 1GB memory allocation"]
fn test_baremetal_pipeline_execution() -> Result<(), Box<dyn std::error::Error>> {
    let size_bytes = 512 * 1024 * 1024;
    let buffer = HugePageBuffer::allocate(size_bytes, AllocationMode::Explicit1GB)?;

    PageMapInspector::inspect_buffer_frames(&buffer)?;

    let discovery_cfg = AddressPairSamplingConfig::default();
    let discovery = AddressPairSamplingEngine::discover(&buffer, discovery_cfg)?;

    assert!(
        discovery.bank_pools.len() >= 4,
        "Expected at least 4 bank pools, got {}",
        discovery.bank_pools.len()
    );
    assert!(
        !discovery.bank_xor_masks.is_empty(),
        "Pipeline failed to isolate non-zero DRAM bank XOR masks!"
    );

    let functions = BankAddressFunctions {
        xor_masks: discovery.bank_xor_masks,
    };
    let buckets = BankMapper::partition_slab(&buffer, &functions, 4096, 128)?;
    assert!(
        buckets.len().is_power_of_two(),
        "Expected power-of-2 mapped bank buckets, got {}",
        buckets.len()
    );

    let (layout, score) = unsafe {
        RasCasLayout::isolate(
            &buffer,
            &buckets[0].addresses[0],
            &functions,
            discovery.conflict_threshold,
            100,
            29,
            false,
        )?
    };
    assert_ne!(layout.row_mask, 0, "Pipeline failed to isolate non-zero DRAM row mask!");
    assert!(score.passed, "RAS / CAS layout gate failed: {:?}", score.passed);

    let verification = BankConflictVerifier::validate_bank_partitions(
        &buckets,
        32,
        100,
        discovery.conflict_threshold,
        layout.row_mask,
        false,
    );
    // let avg_pos = verification.same_bank_conflict_ratios.iter().sum::<Option<f64>>()
    //     / verification.same_bank_conflict_ratios.len().max(1) as f64;
    // assert!(avg_pos >= 0.85, "Same-bank conflict ratio too low: {:.1}%", avg_pos * 100.0);

    Ok(())
}