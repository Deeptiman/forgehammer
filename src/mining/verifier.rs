use crate::mining::bank_mapper::BankSignatureBucket;
use crate::timer::latency::measure_clean_pair;

/// Result summary for empirical DRAM bank-function validation.
pub struct BankVerificationReport {
    /// Intra-bucket same-bank conflict rates (expected: ~1.00).
    /// Measures how reliably peer addresses within the same signature bucket
    /// trigger row-buffer conflicts (`> tau`) against their bucket anchor.
    pub same_bank_conflict_ratios: Vec<f64>,

    /// Inter-bucket cross-bank leakage rates (expected: ~0.00).
    /// Measures whether anchors from distinct signature buckets accidentally
    /// share the same physical DRAM bank (`> tau`), indicating a missing XOR mask.
    pub cross_bank_leakage_ratios: Vec<f64>,
}

pub struct BankConflictVerifier;

impl BankConflictVerifier {
    /// Runs both empirical validation passes against the partitioned signature buckets.
    pub fn validate_bank_partitions(
        buckets: &[BankSignatureBucket],
        sample_pairs: usize,
        rounds: u64,
        tau: u64,
    ) -> BankVerificationReport {
        let same_bank_conflict_ratios = Self::test_intra_bucket_same_bank_conflicts(buckets, sample_pairs, rounds, tau);
        let cross_bank_leakage_ratios = Self::test_inter_bucket_cross_bank_leakage(buckets, rounds, tau);

        BankVerificationReport {
            same_bank_conflict_ratios,
            cross_bank_leakage_ratios,
        }
    }

    /// **Positive Conflict Test (Intra-Bucket Same-Bank Check):**
    /// Compares each bucket's anchor (`addresses[0]`) against up to `sample_pairs` peers
    /// in the same bucket. Because all members share a bank signature, every pair should
    /// thrash the same row buffer (`latency > tau`), yielding a ratio near `1.0`.
    fn test_intra_bucket_same_bank_conflicts(
        buckets: &[BankSignatureBucket],
        sample_pairs: usize,
        rounds: u64,
        tau: u64,
    ) -> Vec<f64> {
        let mut same_bank_ratios = Vec::with_capacity(buckets.len());

        for bucket in buckets {
            let Some((anchor, peers)) = bucket.addresses.split_first() else {
                continue;
            };
            if peers.is_empty() {
                continue;
            }

            let checks = peers.len().min(sample_pairs);
            let mut same_bank_conflicts = 0usize;

            for peer in &peers[..checks] {
                if unsafe { measure_clean_pair(anchor.virt_addr, peer.virt_addr, rounds) } > tau {
                    same_bank_conflicts += 1;
                }
            }

            same_bank_ratios.push(same_bank_conflicts as f64 / checks as f64);
        }

        same_bank_ratios
    }

    /// **Negative Conflict Test (Inter-Bucket Cross-Bank Leakage Check):**
    /// Compares the anchor of bucket `i` against the anchor of every other bucket `j != i`.
    /// Distinct signature buckets must map to independent physical banks with separate row
    /// buffers (`latency <= tau`), yielding a leakage ratio near `0.0`.
    fn test_inter_bucket_cross_bank_leakage(buckets: &[BankSignatureBucket], rounds: u64, tau: u64) -> Vec<f64> {
        let mut cross_bank_ratios = Vec::with_capacity(buckets.len());

        for (i, bucket_a) in buckets.iter().enumerate() {
            let Some(anchor_a) = bucket_a.addresses.first() else {
                continue;
            };

            let mut cross_bank_conflicts = 0usize;
            let mut checks = 0usize;

            for (j, bucket_b) in buckets.iter().enumerate() {
                if i == j {
                    continue;
                }
                let Some(anchor_b) = bucket_b.addresses.first() else {
                    continue;
                };

                if unsafe { measure_clean_pair(anchor_a.virt_addr, anchor_b.virt_addr, rounds) } > tau {
                    cross_bank_conflicts += 1;
                }
                checks += 1;
            }

            if checks > 0 {
                cross_bank_ratios.push(cross_bank_conflicts as f64 / checks as f64);
            }
        }

        cross_bank_ratios
    }
}
