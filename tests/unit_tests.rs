use forgehammer::core::kde::{KdeConfig, KdeElector};
use rand::RngExt;

#[test]
fn test_kde_noise_and_outlier_rejection() {
    let mut rng = rand::rng();
    let mut sample_latencies = Vec::new();

    // 1. 500 Cache Hits (~90 cycles + Gaussian jitter)
    for _ in 0..500 {
        let jitter: i64 = rng.random_range(-20..=20);
        sample_latencies.push((90i64 + jitter).max(10) as u64);
    }

    // 2. 500 Row Conflicts (~2100 cycles + Gaussian jitter)
    for _ in 0..500 {
        let jitter: i64 = rng.random_range(-150..=150);
        sample_latencies.push((2100i64 + jitter).max(1000) as u64);
    }

    // 3. Inject 10 extreme SMI/NMI context switch outliers (>10,000 cycles)
    // > SMI: System Management Interrupt
    // > NMI: Non-Maskable Interrupt
    for _ in 0..10 {
        sample_latencies.push(rng.random_range(10000..=25000));
    }

    let config = KdeConfig::default();
    let kde = KdeElector::new(config);

    let (tau_conflict, peak_hit, peak_conflict, bandwidth) =
        kde.find_conflict_threshold(&sample_latencies);

    //  CASE-> 1: Silverman Bandwidth Stability 
    assert!(
        bandwidth > 10.0 && bandwidth < 120.0,
        "Bandwidth h exploded due to outliers: {}", bandwidth
    );

    //  CASE-> 2: Resolved Modal Peaks
    assert!(
        (peak_hit - 90.0).abs() < 40.0,
        "Mode 1 (Hit Peak) shifted unexpectedly: {}", peak_hit
    );
    assert!(
        (peak_conflict - 2100.0).abs() < 250.0,
        "Mode 2 (Conflict Peak) shifted unexpectedly: {}", peak_conflict
    );

    //  CASE-> 3: True Valley Threshold (tau_conflict)
    assert!(
        tau_conflict > 500 && tau_conflict < 1800,
        "KDE Valley tau out of bimodal bounds despite outlier filtering: {} cycles", tau_conflict
    );

    //  CASE-> 4: Outlier Density Suppression
    let samples_f64: Vec<f64> = sample_latencies.iter().map(|&x| x as f64).collect();
    let pdf_at_outlier = kde.estimate_pdf(&samples_f64, 15000.0, bandwidth);
    let pdf_at_conflict_peak = kde.estimate_pdf(&samples_f64, peak_conflict, bandwidth);

    // Print diagnostic values if debugging:
    println!("PDF at 15000 cycles: {}", pdf_at_outlier);
    println!("PDF at Conflict Peak: {}", pdf_at_conflict_peak);
    println!("Ratio: {}", pdf_at_outlier / pdf_at_conflict_peak);

    // Ensure outlier density is at least 2 orders of magnitude below conflict density
    assert!(
        pdf_at_outlier < (pdf_at_conflict_peak * 0.01),
        "Outlier density at 15000 cycles ({}) was not suppressed relative to conflict peak ({})",
        pdf_at_outlier, pdf_at_conflict_peak
    );
}