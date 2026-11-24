use crate::mining::bank_mapper::BankSignatureBucket;
use crate::timer::latency::measure_clean_pair;
use crate::ui::box_printer::BoxPrinter;

pub struct BankVerificationReport {
    pub positive_conflict_ratios: Vec<f64>,
    pub negative_conflict_ratios: Vec<f64>,
}

pub struct BankConflictVerifier;

impl BankConflictVerifier {
    /// # Safety
    /// Every `BankAddress::virt_addr` inside `buckets` must be non-null, properly aligned,
    /// and point to resident, mapped memory valid for volatile reads and `clflushopt`.
    pub unsafe fn verify_buckets(
        buckets: &[BankSignatureBucket],
        tau: u64,
        rounds: u64,
        sample_pairs: usize,
    ) -> BankVerificationReport {
        let mut positive_conflict_ratios = Vec::new();
        let mut negative_conflict_ratios = Vec::new();

        for bucket in buckets {
            if bucket.addresses.len() < 2 {
                continue;
            }
            let anchor = bucket.addresses[0].virt_addr;
            let peers = &bucket.addresses[1..];
            let checks = peers.len().min(sample_pairs);
            let mut conflicts = 0usize;

            for peer in &peers[..checks] {
                if unsafe { measure_clean_pair(anchor, peer.virt_addr, rounds) } > tau {
                    conflicts += 1;
                }
            }
            positive_conflict_ratios.push(conflicts as f64 / checks.max(1) as f64);
        }

        for i in 0..buckets.len() {
            if buckets[i].addresses.is_empty() {
                continue;
            }
            let anchor_a = buckets[i].addresses[0].virt_addr;
            let mut cross_conflict = 0usize;
            let mut checks = 0usize;

            for (j, other) in buckets.iter().enumerate() {
                if i == j || other.addresses.is_empty() {
                    continue;
                }
                let anchor_b = other.addresses[0].virt_addr;
                if unsafe { measure_clean_pair(anchor_a, anchor_b, rounds) } > tau {
                    cross_conflict += 1;
                }
                checks += 1;
            }
            if checks > 0 {
                negative_conflict_ratios.push(cross_conflict as f64 / checks as f64);
            }
        }

        Self::print_report(&positive_conflict_ratios, &negative_conflict_ratios);

        BankVerificationReport {
            positive_conflict_ratios,
            negative_conflict_ratios,
        }
    }

    fn print_report(pos: &[f64], neg: &[f64]) {
        let ui = BoxPrinter::new(83);
        ui.header("EMPIRICAL BANK PARTITION VERIFICATION CONTROLS");
        let avg_pos = if pos.is_empty() {
            0.0
        } else {
            pos.iter().sum::<f64>() / pos.len() as f64
        };
        let max_neg = neg.iter().copied().fold(0.0_f64, f64::max);
        ui.row(
            "Positive Control (Same-Bank Conflict)",
            &format!("{:.1}% avg across {} banks", avg_pos * 100.0, pos.len()),
        );
        ui.row(
            "Negative Control (Cross-Bank Leakage)",
            &format!("{:.1}% max cross-bank hit", max_neg * 100.0),
        );
        ui.footer();
    }
}
