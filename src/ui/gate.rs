use crate::mining::ras_cas_layout::LayoutScore;
use crate::ui::box_table::BoxTable;

const CACHE_LINE_BITS: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateVerdict {
    Pass,
    Warn,
    Fail,
}

impl GateVerdict {
    pub fn badge(self) -> &'static str {
        match self {
            GateVerdict::Pass => "\x1b[1;32m[PASS]\x1b[0m",
            GateVerdict::Warn => "\x1b[1;33m[WARN]\x1b[0m",
            GateVerdict::Fail => "\x1b[1;31m[FAIL]\x1b[0m",
        }
    }

    pub fn is_ok(self) -> bool {
        !matches!(self, GateVerdict::Fail)
    }
}

pub struct PhaseGateReport {
    pub phase_name: &'static str,
    pub verdict: GateVerdict,
    pub accuracy_pct: f64,
    pub primary_metric: String,
    pub secondary_metric: String,
}

impl PhaseGateReport {
    pub fn is_ok(&self) -> bool {
        self.verdict.is_ok()
    }
}

pub fn evaluate_kde_gate(peak_hit: f64, peak_conflict: f64, above_tau: usize, total_samples: usize) -> PhaseGateReport {
    let separation = peak_conflict - peak_hit;
    let conflict_pct = (above_tau as f64 / total_samples.max(1) as f64) * 100.0;
    let sep_score = (separation / 120.0).clamp(0.0, 1.0) * 100.0;

    let verdict = if separation >= 80.0 && (2.0..=25.0).contains(&conflict_pct) {
        GateVerdict::Pass
    } else if separation >= 45.0 && (1.0..=40.0).contains(&conflict_pct) {
        GateVerdict::Warn
    } else {
        GateVerdict::Fail
    };

    PhaseGateReport {
        phase_name: "Phase 1: KDE Bimodal Separation",
        verdict,
        accuracy_pct: sep_score,
        primary_metric: format!("Hit/Conflict Gap: {:.1} cycles", separation),
        secondary_metric: format!(
            "Row Conflict Rate: {:.1}% ({}/{} pairs)",
            conflict_pct, above_tau, total_samples
        ),
    }
}

pub fn evaluate_clustering_gate(
    discovered_pools: usize,
    expected_pools: usize,
    total_clustered_addrs: usize,
) -> PhaseGateReport {
    let coverage_pct = if expected_pools > 0 {
        ((discovered_pools as f64 / expected_pools as f64) * 100.0).min(100.0)
    } else {
        0.0
    };

    let is_pow2 = discovered_pools.is_power_of_two();
    let verdict = if discovered_pools == expected_pools && is_pow2 {
        GateVerdict::Pass
    } else if discovered_pools >= (expected_pools * 3) / 4 {
        GateVerdict::Warn
    } else {
        GateVerdict::Fail
    };

    let pow2_label = if is_pow2 { "yes" } else { "no" };

    PhaseGateReport {
        phase_name: "Phase 2: Bank Pool Clustering",
        verdict,
        accuracy_pct: coverage_pct,
        primary_metric: format!(
            "Initial Pools: {}/{} found (power-of-2: {})",
            discovered_pools, expected_pools, pow2_label
        ),
        secondary_metric: format!(
            "Seeded Anchors: {} addresses across {} pools",
            total_clustered_addrs, discovered_pools
        ),
    }
}

pub fn evaluate_xor_basis_gate(xor_masks: &[u64], populated_buckets: usize) -> PhaseGateReport {
    let xor_mask_count = xor_masks.len();
    let expected_banks = 1usize.checked_shl(xor_mask_count as u32).unwrap_or(0);
    let union_bits = xor_masks.iter().fold(0u64, |acc, &m| acc | m).count_ones();

    let bucket_fill_pct = if expected_banks > 0 {
        ((populated_buckets as f64 / expected_banks as f64) * 100.0).min(100.0)
    } else {
        0.0
    };

    let verdict = if xor_mask_count >= 3 && populated_buckets == expected_banks {
        GateVerdict::Pass
    } else if xor_mask_count >= 3 && populated_buckets > 0 {
        GateVerdict::Warn
    } else {
        GateVerdict::Fail
    };

    PhaseGateReport {
        phase_name: "Phase 3: GF(2) XOR Basis & Mapping",
        verdict,
        accuracy_pct: bucket_fill_pct,
        primary_metric: format!("GF(2) XOR Basis: {} masks ({} hashed addr bits)", xor_mask_count, union_bits),
        secondary_metric: format!(
            "Mapped Signatures: {}/{} bank buckets (2^{} = {})",
            populated_buckets, expected_banks, xor_mask_count, expected_banks
        ),
    }
}

pub fn evaluate_verification_gate(pos_ratios: &[f64], neg_ratios: &[f64]) -> PhaseGateReport {
    let avg_pos = if pos_ratios.is_empty() {
        0.0
    } else {
        pos_ratios.iter().sum::<f64>() / pos_ratios.len() as f64
    };
    let max_neg = neg_ratios.iter().copied().fold(0.0_f64, f64::max);
    let accuracy_pct = ((avg_pos + (1.0 - max_neg)) * 0.5 * 100.0).clamp(0.0, 100.0);

    let verdict = if avg_pos >= 0.85 && max_neg <= 0.15 {
        GateVerdict::Pass
    } else if avg_pos >= 0.70 && max_neg <= 0.25 {
        GateVerdict::Warn
    } else {
        GateVerdict::Fail
    };

    PhaseGateReport {
        phase_name: "Phase 4: Empirical Bank Verification",
        verdict,
        accuracy_pct,
        primary_metric: format!("Same-Bank Conflict Rate: {:.1}%", avg_pos * 100.0),
        secondary_metric: format!("Cross-Bank Leakage: {:.1}% max", max_neg * 100.0),
    }
}

pub fn evaluate_layout_gate(score: &LayoutScore) -> PhaseGateReport {
    let verdict = if score.passed {
        GateVerdict::Pass
    } else if score.same_bank_lock_pct >= 90.0 && score.ras_bits > 0 && score.cas_bits > 0 {
        GateVerdict::Warn
    } else {
        GateVerdict::Fail
    };

    let layout_state = if score.is_contiguous {
        "contiguous"
    } else {
        "non-contiguous"
    };

    let cache_line_bytes = 1usize << CACHE_LINE_BITS;
    let cas_start_bit = CACHE_LINE_BITS;
    let cas_end_bit = score.ras_start_bit.saturating_sub(1);
    let cas_cols = 1usize << score.cas_bits;
    let ras_rows = 1usize << score.ras_bits;

    PhaseGateReport {
        phase_name: "Phase 5: RAS / CAS Layout",
        verdict,
        accuracy_pct: score.same_bank_lock_pct,
        primary_metric: format!(
            "CAS Slice [b{:02}..b{:02}]: {} bits ({} cols × {}B = {} KB)",
            cas_start_bit, cas_end_bit, score.cas_bits, cas_cols, cache_line_bytes, score.row_buffer_kb
        ),
        secondary_metric: format!(
            "RAS Slice [b{:02}..b{:02}]: {} bits ({} rows, {})",
            score.ras_start_bit, score.ras_end_bit, score.ras_bits, ras_rows, layout_state
        ),
    }
}

pub fn evaluate_row_mapping_gate(
    rows_collected: usize,
    rows_expected: usize,
    spacing_available: bool,
    aggressors: usize,
    victims: usize,
) -> PhaseGateReport {
    let coverage = if rows_expected > 0 {
        ((rows_collected as f64 / rows_expected as f64) * 100.0).min(100.0)
    } else {
        0.0
    };

    let accuracy = if aggressors >= 2 && victims == 0 {
        50.0
    } else if aggressors >= 2 && victims >= 1 {
        100.0
    } else {
        0.0
    };

    let verdict = if spacing_available && aggressors >= 2 && victims >= 1 {
        GateVerdict::Pass
    } else if rows_collected > 0 && !spacing_available && accuracy == 50.0 {
        GateVerdict::Warn
    } else {
        GateVerdict::Fail
    };

    PhaseGateReport {
        phase_name: "Phase 6: Row Mapping",
        verdict,
        accuracy_pct: accuracy,
        primary_metric: format!("Rows collected: {}/{} ({:.0}%)", rows_collected, rows_expected, coverage),
        secondary_metric: format!("Aggressors: {} Victims: {}", aggressors, victims),
    }
}

pub fn print_scorecard(reports: &[PhaseGateReport]) {
    let mut table = BoxTable::new(
        "PIPELINE ACCEPTANCE SCORECARD",
        [
            "Status",
            "Pipeline Phase",
            "Score",
            "Primary Metric",
            "Secondary Metric",
        ],
    );

    for r in reports {
        table.add_row([
            r.verdict.badge().to_string(),
            r.phase_name.to_string(),
            format!("{:>5.1}%", r.accuracy_pct),
            r.primary_metric.clone(),
            r.secondary_metric.clone(),
        ]);
    }

    table.render();
    println!();
}

