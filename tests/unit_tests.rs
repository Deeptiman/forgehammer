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

    let (tau_conflict, peak_hit, peak_conflict, bandwidth) = kde.find_conflict_threshold(&sample_latencies);

    //  CASE-> 1: Silverman Bandwidth Stability
    assert!(
        bandwidth > 10.0 && bandwidth < 600.0,
        "Bandwidth (h) exploded unexpectedly beyond bounds: {}",
        bandwidth
    );

    //  CASE-> 2: Resolved Modal Peaks
    assert!(
        (peak_hit - 90.0).abs() < 40.0,
        "Mode 1 (Hit Peak) shifted unexpectedly: {}",
        peak_hit
    );
    assert!(
        (peak_conflict - 2100.0).abs() < 250.0,
        "Mode 2 (Conflict Peak) shifted unexpectedly: {}",
        peak_conflict
    );

    //  CASE-> 3: True Valley Threshold (tau_conflict)
    assert!(
        tau_conflict > 500 && tau_conflict < 1800,
        "KDE Valley tau out of bimodal bounds despite outlier filtering: {} cycles",
        tau_conflict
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
        pdf_at_outlier,
        pdf_at_conflict_peak
    );
}
/// Computes the GF(2) matrix rank and extracts canonical basis vectors using Gaussian Elimination.
pub fn compute_gf2_rank_and_basis(masks: &[u64]) -> (usize, Vec<u64>) {
    let mut basis = masks.to_vec();
    let mut rank = 0;

    // Iterate through bits 63 down to 0
    for bit in (0..64).rev() {
        let bit_mask = 1u64 << bit;

        // Find a row with a 1 at the target bit position starting from current rank index
        if let Some(pivot_idx) = (rank..basis.len()).find(|&i| (basis[i] & bit_mask) != 0) {
            // Swap pivot row into current rank position
            basis.swap(rank, pivot_idx);

            // Eliminate bit from all other rows below the pivot
            for i in (rank + 1)..basis.len() {
                if (basis[i] & bit_mask) != 0 {
                    basis[i] ^= basis[rank];
                }
            }
            rank += 1;
        }
    }

    // Retain non-zero reduced basis vectors and sort them
    basis.retain(|&x| x != 0);
    basis.sort();

    (rank, basis)
}

#[test]
fn test_verify_dram_mask_subspace_rank() {
    // Extracted 11 physical masks from your timing sweep run
    let extracted_masks: Vec<u64> = vec![
        0x0000000000001000, // Bit 12
        0x0000000000002000, // Bit 13
        0x0000000000004000, // Bit 14
        0x0000000000008000, // Bit 15
        0x0000000000010000, // Bit 16
        0x0000000000020000, // Bit 17
        0x0000000000040000, // Bit 18
        0x0000000000100000, // Bit 20
        0x0000000000200000, // Bit 21
        0x0000000000400000, // Bit 22
        0x0000000000800000, // Bit 23
    ];

    let (rank, canonical_basis) = compute_gf2_rank_and_basis(&extracted_masks);

    println!("[GF(2) Gaussian Elimination Check]");
    println!("  |- Input Mask Count : {}", extracted_masks.len());
    println!("  |- Subspace Rank   : {}", rank);
    println!("  |- Canonical Basis :");
    for (idx, mask) in canonical_basis.iter().enumerate() {
        println!("      [{}] 0x{:016x}", idx, mask);
    }

    // Assert that all 11 masks are strictly linearly independent over GF(2)
    assert_eq!(
        rank,
        extracted_masks.len(),
        "Linear dependence detected! Rank ({}) does not match input mask count ({}).",
        rank,
        extracted_masks.len()
    );
}
