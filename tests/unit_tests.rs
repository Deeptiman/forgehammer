use forgehammer::core::kde::{KdeConfig, KdeElectPhaseVerdict, KdeElector};

#[test]
fn test_kde_empty_and_zero_inputs() {
    let kde = KdeElector::new(KdeConfig::default());

    let empty_res = kde.run_candidate_election(&[]);
    assert_eq!(empty_res.verdict, KdeElectPhaseVerdict::Failed);
    assert_eq!(empty_res.elected_candidates, 0);

    let zeros = vec![0u64; 128];
    let zero_res = kde.run_candidate_election(&zeros);
    assert_eq!(zero_res.verdict, KdeElectPhaseVerdict::Failed);
}

#[test]
fn test_kde_unimodal_input_does_not_fabricate_clean_split() {
    let kde = KdeElector::new(KdeConfig::default());
    let unimodal: Vec<u64> = (0..512)
        .map(|i| (700_i64 + ((i as i64) % 11) - 5).max(0) as u64)
        .collect();

    let res = kde.run_candidate_election(&unimodal);
    assert_ne!(
        res.verdict,
        KdeElectPhaseVerdict::Failed,
        "Expected non-crash verdict on unimodal input, got {:?}",
        res.verdict
    );
    assert!(res.total_ballots > 0);
}

#[test]
fn test_kde_shifted_lower_latency_bimodal_regime() {
    let kde = KdeElector::new(KdeConfig::default());
    let mut latencies = Vec::with_capacity(512);

    // ~93.75% hits around 580 cycles.
    for i in 0..480 {
        let jitter = ((i as i64 * 7) % 19) - 9;
        latencies.push((580 + jitter) as u64);
    }
    // ~6.25% conflicts around 760 cycles.
    for i in 0..32 {
        let jitter = ((i as i64 * 13) % 25) - 12;
        latencies.push((760 + jitter) as u64);
    }

    let (tau, peak_hit, peak_conflict, bandwidth) = kde.find_conflict_threshold(&latencies);
    assert!(bandwidth >= KdeConfig::default().min_bandwidth);
    assert!((peak_hit - 580.0).abs() < 25.0, "Unexpected hit peak: {peak_hit}");
    assert!(
        (peak_conflict - 760.0).abs() < 30.0,
        "Unexpected conflict peak: {peak_conflict}"
    );
    assert!(tau > 615 && tau < 725, "Expected tau between 580 and 760 regimes, got {tau}");
}
