use std::collections::BTreeSet;
use crate::mining::address_pair_sampling::Address;
use crate::mining::bank_function::BankAddressFunctions;
use crate::mining::bank_pool::BankPool;
use crate::timer::measure_clean_pair;

/// Thresholds for verifying that recovered bank XOR functions isolate banks
/// cleanly with healthy conflict/non-conflict timing rates.
#[derive(Clone, Copy, Debug)]
pub struct BankLeakageThresholds {
    /// Minimum number of pools with `>= min_members` whose members all share one signature.
    pub min_members_pools_with_same_signature: usize,
    /// Minimum fraction of same-signature held-out pairs that conflict (`latency > max_conflict_latency`).
    pub same_signature_min_ratio: f64,
    /// Minimum fraction of different-signature held-out pairs that stay clean (`latency <= max_conflict_latency`).
    pub diff_signature_min_ratio: f64,
}

impl Default for BankLeakageThresholds {
    fn default() -> Self {
        Self {
            min_members_pools_with_same_signature: 6,
            same_signature_min_ratio: 0.90,
            diff_signature_min_ratio: 0.85,
        }
    }
}

/// Diagnostic summary of bank-signature purity and pairwise timing conflict health.
#[derive(Clone, Debug)]
pub struct BankLeakageReport {
    pub healthy: bool,
    pub consistent_pools: usize,
    pub distinct_signatures: usize,
    pub same_signature_conflict_hits: usize,
    pub same_signature_trials: usize,
    pub diff_signature_clean_hits: usize,
    pub diff_signature_trials: usize,
}

#[derive(Default)]
struct TimingCounts {
    same_signature_conflict_hits: usize,
    same_signature_trials: usize,
    diff_signature_clean_hits: usize,
    diff_signature_trials: usize,
}

/// Checks whether `address_functions` maps pools consistently and achieves healthy
/// same-bank conflict vs. cross-bank clean timing rates on held-out probes.
pub fn verify_bank_leakage(
    address_functions: &BankAddressFunctions,
    pools: &[BankPool],
    targets_per_bank: usize,
    max_conflict_latency: u64,
    rounds: u64,
    expected_masks: usize,
    thresholds: BankLeakageThresholds,
) -> BankLeakageReport {
    let min_members = targets_per_bank.max(2);
    let (consistent_pool_counts, distinct_signatures) =
        count_consistent_pools_and_signatures(address_functions, pools, min_members);

    let timing = unsafe {
        probe_conflict_timing(address_functions, pools, max_conflict_latency, rounds)
    };

    let same_ratio = pass_ratio(timing.same_signature_conflict_hits, timing.same_signature_trials);
    let diff_ratio = pass_ratio(timing.diff_signature_clean_hits, timing.diff_signature_trials);

    let target_coverage = (1usize << expected_masks).max(1) / 2;
    let min_distinct_sigs = target_coverage.min(consistent_pool_counts);

    let mask_count_ok = address_functions.xor_masks.len() == expected_masks;
    let pools_ok = consistent_pool_counts >= thresholds.min_members_pools_with_same_signature;
    let sigs_ok = distinct_signatures >= min_distinct_sigs;
    let same_ok = same_ratio >= thresholds.same_signature_min_ratio;
    let diff_ok = diff_ratio >= thresholds.diff_signature_min_ratio;

    let healthy = mask_count_ok && pools_ok && sigs_ok && same_ok && diff_ok;

    if !healthy {
        println!(
            "[BANK-LEAKAGE CHECK] mask_count_ok={} ({}/{}) pools_ok={} ({}/{}) sigs_ok={} ({}/{}) same_ok={} ({:.2}) diff_ok={} ({:.2})",
            mask_count_ok,
            address_functions.xor_masks.len(),
            expected_masks,
            pools_ok,
            consistent_pool_counts,
            thresholds.min_members_pools_with_same_signature,
            sigs_ok,
            distinct_signatures,
            min_distinct_sigs,
            same_ok,
            same_ratio,
            diff_ok,
            diff_ratio,
        );
    }

    BankLeakageReport {
        healthy,
        consistent_pools: consistent_pool_counts,
        distinct_signatures,
        same_signature_conflict_hits: timing.same_signature_conflict_hits,
        same_signature_trials: timing.same_signature_trials,
        diff_signature_clean_hits: timing.diff_signature_clean_hits,
        diff_signature_trials: timing.diff_signature_trials,
    }
}

/// Counts pools with `>= min_members` whose members all share one signature,
/// returning `(consistent_pool_count, distinct_signature_count)`.
fn count_consistent_pools_and_signatures(
    address_functions: &BankAddressFunctions,
    pools: &[BankPool],
    min_members: usize,
) -> (usize, usize) {
    let mut consistent_pool = 0usize;
    let mut seen_sigs = BTreeSet::new();

    for pool in pools {
        if pool.members.len() < min_members {
            continue;
        }
        let sigs: BTreeSet<usize> = pool
            .members
            .iter()
            .map(|m| address_functions.bank_signature(m.physical_addr))
            .collect();
        if sigs.len() == 1 {
            consistent_pool += 1;
            seen_sigs.extend(sigs);
        }
    }

    (consistent_pool, seen_sigs.len())
}

/// Measures pairwise timing across held-out secondary members (`index 1`, falling back to `0`)
/// and tallies conflict (`latency > max_conflict_latency`) vs. clean (`<=`) rates by signature match.
unsafe fn probe_conflict_timing(
    address_functions: &BankAddressFunctions,
    pools: &[BankPool],
    max_conflict_latency: u64,
    rounds: u64,
) -> TimingCounts {
    let mut counts = TimingCounts::default();

    let probes: Vec<&Address> = pools
        .iter()
        .filter_map(|p| p.members.get(1).or_else(|| p.members.first()))
        .collect();

    for i in 0..probes.len() {
        for j in (i + 1)..probes.len() {
            let a = probes[i];
            let b = probes[j];
            let latency = unsafe { measure_clean_pair(a.virtual_addr, b.virtual_addr, rounds) };

            if address_functions.bank_signature(a.physical_addr)
                == address_functions.bank_signature(b.physical_addr)
            {
                counts.same_signature_trials += 1;
                if latency > max_conflict_latency {
                    counts.same_signature_conflict_hits += 1;
                }
            } else {
                counts.diff_signature_trials += 1;
                if latency <= max_conflict_latency {
                    counts.diff_signature_clean_hits += 1;
                }
            }
        }
    }

    counts
}

/// Computes `hits / trials` safely without producing `NaN` when `trials == 0`.
#[inline]
fn pass_ratio(hits: usize, trials: usize) -> f64 {
    if trials == 0 {
        1.0
    } else {
        hits as f64 / trials as f64
    }
}