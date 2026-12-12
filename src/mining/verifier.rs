use crate::mining::bank_mapper::BankSignatureBucket;
use crate::timer::latency::measure_clean_pair;
use crate::ui::box_table::BoxTable;

const ANCHORS_PER_BUCKET: usize = 3;
const INTER_BUCKET_PAIRS_PER_SIDE: usize = 2;

/// Result summary for empirical DRAM bank-function validation.
///
/// Entries are aligned 1:1 with `buckets` (`None` when a bucket lacks enough
/// eligible addresses/pairs to compute a ratio).
pub struct BankVerificationReport {
    /// Intra-bucket same-bank conflict rates (expected: ~1.00).
    /// Only cross-row pairs are scored.
    pub same_bank_conflict_ratios: Vec<Option<f64>>,

    /// Inter-bucket cross-bank leakage rates (expected: ~0.00).
    pub cross_bank_leakage_ratios: Vec<Option<f64>>,
}

pub struct BankConflictVerifier;

impl BankConflictVerifier {
    /// Validates bank bucket partitions empirically using timing measurements
    /// against `tau`.
    ///
    /// When `dump_pairs` is true, prints up to 8 scored (cross-row)
    /// intra-bucket pairs per bucket.
    ///
    /// `row_mask` is the RAS bit mask from the layout. A pair is same-row
    /// when `(anchor ^ peer) & row_mask == 0` and is skipped.
    pub fn validate_bank_partitions(
        buckets: &[BankSignatureBucket],
        sample_pairs: usize,
        rounds: u64,
        tau: u64,
        row_mask: u64,
        dump_pairs: bool,
    ) -> BankVerificationReport {
        let same_bank_conflict_ratios = Self::test_intra_bucket_same_bank_conflicts(
            buckets,
            sample_pairs,
            rounds,
            tau,
            row_mask,
            dump_pairs,
        );
        let cross_bank_leakage_ratios =
            Self::test_inter_bucket_cross_bank_leakage(buckets, rounds, tau);

        BankVerificationReport {
            same_bank_conflict_ratios,
            cross_bank_leakage_ratios,
        }
    }

    /// Picks up to `count` evenly spaced anchor indices across `0..len`.
    fn anchor_indices(len: usize, count: usize) -> Vec<usize> {
        if len == 0 || count == 0 {
            return Vec::new();
        }
        let k = count.min(len);
        if k == 1 {
            return vec![0];
        }
        (0..k)
            .map(|i| (i * (len - 1)) / (k - 1))
            .collect()
    }

    /// Generates a strided ordering of candidate peer indices so sampling
    /// spans the bucket rather than clustering at index 0.
    fn strided_indices(len: usize, skip_idx: usize) -> Vec<usize> {
        if len <= 1 {
            return Vec::new();
        }
        let step = if len >= 16 { 7 } else { 1 };
        let gcd_ok = Self::gcd(len, step) == 1;
        let stride = if gcd_ok { step } else { 1 };

        let mut out = Vec::with_capacity(len - 1);
        let mut idx = 0usize;
        for _ in 0..len {
            if idx != skip_idx {
                out.push(idx);
            }
            idx = (idx + stride) % len;
        }
        out
    }

    const fn gcd(mut a: usize, mut b: usize) -> usize {
        while b != 0 {
            let r = a % b;
            a = b;
            b = r;
        }
        a
    }

    /// Measures median latency over a small odd number of clean-pair probes
    /// to dampen single-sample timing jitter near `tau`.
    fn probe_pair_median(virt_a: *const u8, virt_b: *const u8, rounds: u64) -> u64 {
        let mut samples = [
            unsafe { measure_clean_pair(virt_a, virt_b, rounds) },
            unsafe { measure_clean_pair(virt_a, virt_b, rounds) },
            unsafe { measure_clean_pair(virt_a, virt_b, rounds) },
        ];
        samples.sort_unstable();
        samples[1]
    }

    /// Positive conflict test.
    ///
    /// Evaluates cross-row pairs across multiple evenly spaced anchors per
    /// bucket. Pairs with `(anchor ^ peer) & row_mask == 0` are same-row and
    /// skipped.
    fn test_intra_bucket_same_bank_conflicts(
        buckets: &[BankSignatureBucket],
        sample_pairs: usize,
        rounds: u64,
        tau: u64,
        row_mask: u64,
        dump_pairs: bool,
    ) -> Vec<Option<f64>> {
        let mut same_bank_ratios = Vec::with_capacity(buckets.len());

        let mut dump = if dump_pairs {
            Some(BoxTable::new(
                "PHASE 4 PAIR DUMP (cross-row only, first 8 per bucket)",
                [
                    "Bucket",
                    "Anchor Phys",
                    "Peer Phys",
                    "XOR Delta",
                    "Row",
                    "Latency",
                    "Tau",
                    "Result",
                ],
            ))
        } else {
            None
        };

        for bucket in buckets {
            let addrs = &bucket.addresses;
            if addrs.len() < 2 || sample_pairs == 0 {
                same_bank_ratios.push(None);
                continue;
            }

            let anchor_idxs = Self::anchor_indices(addrs.len(), ANCHORS_PER_BUCKET);
            let target_per_anchor = (sample_pairs / anchor_idxs.len()).max(1);

            let mut scored = 0usize;
            let mut conflicts = 0usize;
            let mut dumped = 0usize;

            'anchor_loop: for &a_idx in &anchor_idxs {
                let anchor = &addrs[a_idx];
                let mut anchor_scored = 0usize;

                for p_idx in Self::strided_indices(addrs.len(), a_idx) {
                    if scored >= sample_pairs || anchor_scored >= target_per_anchor {
                        break;
                    }
                    let peer = &addrs[p_idx];
                    let delta = anchor.physical_addr ^ peer.physical_addr;

                    // Same row: no RAS bits differ.
                    if delta & row_mask == 0 {
                        continue;
                    }

                    let latency = Self::probe_pair_median(anchor.virtual_addr, peer.virtual_addr, rounds);
                    let conflict = latency > tau;
                    if conflict {
                        conflicts += 1;
                    }
                    scored += 1;
                    anchor_scored += 1;

                    if let Some(table) = dump.as_mut() {
                        if dumped < 8 {
                            table.add_row([
                                format!("B{:02}", bucket.signature),
                                format!("{:#012x}", anchor.physical_addr),
                                format!("{:#012x}", peer.physical_addr),
                                format!("{:#012x}", delta),
                                "cross".to_string(),
                                format!("{}", latency),
                                format!("{}", tau),
                                if conflict { "CONFLICT" } else { "HIT" }.to_string(),
                            ]);
                            dumped += 1;
                        }
                    }

                    if scored >= sample_pairs {
                        break 'anchor_loop;
                    }
                }
            }

            if scored > 0 {
                same_bank_ratios.push(Some(conflicts as f64 / scored as f64));
            } else {
                same_bank_ratios.push(None);
            }
        }

        if let Some(table) = dump {
            table.render();
        }

        same_bank_ratios
    }

    /// Negative conflict test.
    /// Distinct signature buckets must not share a row buffer.
    fn test_inter_bucket_cross_bank_leakage(
        buckets: &[BankSignatureBucket],
        rounds: u64,
        tau: u64,
    ) -> Vec<Option<f64>> {
        let mut cross_bank_ratios = Vec::with_capacity(buckets.len());

        for (i, bucket_a) in buckets.iter().enumerate() {
            if bucket_a.addresses.is_empty() {
                cross_bank_ratios.push(None);
                continue;
            }

            let mut cross_bank_conflicts = 0usize;
            let mut checks = 0usize;

            for (j, bucket_b) in buckets.iter().enumerate() {
                if i == j || bucket_b.addresses.is_empty() {
                    continue;
                }

                let pairs_a = bucket_a.addresses.len().min(INTER_BUCKET_PAIRS_PER_SIDE);
                let pairs_b = bucket_b.addresses.len().min(INTER_BUCKET_PAIRS_PER_SIDE);
                let pair_count = pairs_a.min(pairs_b).max(1);

                for k in 0..pair_count {
                    let addr_a = &bucket_a.addresses[k % bucket_a.addresses.len()];
                    let addr_b = &bucket_b.addresses[k % bucket_b.addresses.len()];
                    let latency = Self::probe_pair_median(addr_a.virtual_addr, addr_b.virtual_addr, rounds);
                    if latency > tau {
                        cross_bank_conflicts += 1;
                    }
                    checks += 1;
                }
            }

            if checks > 0 {
                cross_bank_ratios.push(Some(cross_bank_conflicts as f64 / checks as f64));
            } else {
                cross_bank_ratios.push(None);
            }
        }

        cross_bank_ratios
    }
}