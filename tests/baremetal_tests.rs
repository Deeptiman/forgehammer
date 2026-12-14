use forgehammer::core::kde::{KdeConfig, KdeElector, KdeElectPhaseVerdict};
use forgehammer::core::memory::{AllocationMode, HugePageBuffer};
use forgehammer::core::pagemap::PageMapInspector;
use forgehammer::mining::address_pair_sampling::{
    AddressPairSamplingConfig, AddressPairSamplingEngine, DEFAULT_PHASE1_THRESHOLD_CYCLES,
};
use forgehammer::mining::bank_function::BankAddressFunctions;
use forgehammer::mining::bank_leakage_threshold::{verify_bank_leakage, BankLeakageThresholds};
use forgehammer::mining::bank_pool::{BankPoolBuilder, BankPoolConfig};
use forgehammer::mining::ras_cas_layout::RasCasLayout;
use forgehammer::mining::row_mapper::RowMapper;

#[test]
#[ignore = "Requires root privileges and bare-metal HugeTLB 1GB memory allocation"]
fn test_baremetal_pipeline_execution() -> Result<(), String> {
    let size_bytes = 512 * 1024 * 1024;
    let buffer = HugePageBuffer::allocate(size_bytes, AllocationMode::Explicit1GB)?;

    let (is_contiguous, segments) = PageMapInspector::check_physical_contiguity(&buffer)?;
    assert!(
        is_contiguous,
        "Expected contiguous physical slab for Explicit1GB, got {segments} segments"
    );
    PageMapInspector::inspect_buffer_frames(&buffer)?;

    // Phase-1: AddressSampling
    let discovery_cfg = AddressPairSamplingConfig {
        sample_pairs: 512,
        rounds: 100,
        threshold_cycles: DEFAULT_PHASE1_THRESHOLD_CYCLES,
        min_conflict_pairs: 21,
        verbose: false,
    };
    let phase1 = unsafe { AddressPairSamplingEngine::run_address_pair_sampling(&buffer, discovery_cfg)? };
    assert!(phase1.passed, "Phase-1 address pair sampling did not pass");
    assert!(phase1.conflict_count > 0, "Expected non-zero conflict pairs in Phase-1");

    // Phase-2: KDE election
    let elector = KdeElector::new(KdeConfig::default());
    let kde_res = elector.run_candidate_election(&phase1.raw_latencies);
    assert_ne!(
        kde_res.verdict,
        KdeElectPhaseVerdict::Failed,
        "Phase-2 KDE election failed: {}",
        kde_res.verdict_reason
    );

    let elected_samples =
        KdeElector::collect_elected_samples(&phase1.samples, kde_res.election_cutoff);
    let tau = elected_samples
        .iter()
        .map(|s| s.latency_cycles)
        .filter(|&lat| lat > 0)
        .min()
        .ok_or_else(|| "No positive latencies in elected KDE samples".to_string())?;

    // Phase-3: Bank Pool Discovery and Preview RAS/CAS Layout
    let pool_cfg = BankPoolConfig {
        drama_rounds: 100,
        addresses_per_bank: 32,
        verbose: false,
    };
    let pool_report = BankPoolBuilder::build_pools(&buffer, tau, pool_cfg)?;
    assert!(
        !pool_report.pools.is_empty(),
        "Expected non-empty bank pools from BankPoolBuilder"
    );

    let functions = BankAddressFunctions::decode_from_pools(&pool_report.pools, 29);
    assert!(
        !functions.xor_masks.is_empty(),
        "Pipeline failed to isolate non-zero DRAM bank XOR masks"
    );

    let pools = BankAddressFunctions::get_bank_pools(&buffer, &functions, 64, 32)?;
    assert!(!pools.is_empty(), "Expected non-empty decoded bank pools");

    let anchor = &pools[0].addresses[0];
    let (layout, score) = unsafe {
        RasCasLayout::isolate(
            &buffer,
            anchor,
            &functions,
            phase1.threshold_cycles,
            100,
            29,
            false,
        )?
    };
    assert_ne!(layout.row_mask, 0, "Pipeline failed to isolate non-zero DRAM row mask");
    assert!(score.passed, "RAS / CAS layout isolation gate failed");

    let leakage = verify_bank_leakage(
        &functions,
        &pool_report.pools,
        32,
        tau,
        100,
        functions.xor_masks.len(),
        BankLeakageThresholds::default(),
    );
    assert!(leakage.healthy, "Bank leakage check failed");

    // Phase-4: Row Mapping check on Bank B00
    let row_size = 1usize << layout.row_shift;
    let total_rows = buffer.size() / row_size;
    let banks = 1usize << functions.xor_masks.len().max(1);
    let rows_per_bank = (total_rows / banks).max(1);

    let bank_rows = RowMapper::collect_bank_rows(&buffer, &layout, &functions, 0, rows_per_bank)?;
    assert!(!bank_rows.is_empty(), "Expected collected rows for Bank B00");

    Ok(())
}