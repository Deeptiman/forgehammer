use crate::mining::bank_function::BankAddressFunctions;
use crate::mining::bank_leakage_threshold::BankLeakageReport;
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

/// Phase-1: AddressSampling
pub fn evaluate_address_sampling_gate(
    conflict_count: usize,
    total_sampled: usize,
    threshold_cycles: u64,
    min_required: usize,
    max_allowed: usize,
    passed: bool,
) -> PhaseGateReport {
    let conflict_pct = (conflict_count as f64 / total_sampled.max(1) as f64) * 100.0;
    let in_band = conflict_count >= min_required && conflict_count <= max_allowed;

    let verdict = if passed && in_band {
        GateVerdict::Pass
    } else if conflict_count > 0 {
        GateVerdict::Warn
    } else {
        GateVerdict::Fail
    };

    let score = if passed && in_band {
        100.0
    } else if conflict_count > 0 {
        50.0
    } else {
        0.0
    };

    PhaseGateReport {
        phase_name: "Phase-1: AddressSampling",
        verdict,
        accuracy_pct: score,
        primary_metric: format!("Conflicts: {}/{} ({:.1}%)", conflict_count, total_sampled, conflict_pct),
        secondary_metric: format!("Threshold >{} cyc (band {}..={})", threshold_cycles, min_required, max_allowed),
    }
}

/// Phase-2: KDE election
pub fn evaluate_kde_gate(
    peak_hit: f64,
    peak_conflict: f64,
    elected_candidates: usize,
    total_ballots: usize,
    election_cutoff: u64,
    verdict_ok: bool,
) -> PhaseGateReport {
    let separation = (peak_conflict - peak_hit).max(0.0);
    let sep_score = (separation / 120.0).clamp(0.0, 1.0) * 100.0;

    let verdict = if verdict_ok && separation >= 80.0 {
        GateVerdict::Pass
    } else if verdict_ok || separation >= 45.0 {
        GateVerdict::Warn
    } else {
        GateVerdict::Fail
    };

    PhaseGateReport {
        phase_name: "Phase-2: KDE election",
        verdict,
        accuracy_pct: sep_score,
        primary_metric: format!("Elected: {}/{} (tau={})", elected_candidates, total_ballots, election_cutoff),
        secondary_metric: format!("Peak Gap: {:.1} cyc", separation),
    }
}

/// Phase-3: Bank Pool Discovery and Preview RAS/CAS Layout
pub fn evaluate_bank_pool_and_layout_gate(
    pools_count: usize,
    address_functions: &BankAddressFunctions,
    layout_score: &LayoutScore,
    leakage: &BankLeakageReport,
) -> PhaseGateReport {
    let mask_count = address_functions.xor_masks.len();
    let diff_ratio_pct = if leakage.diff_signature_trials > 0 {
        (leakage.diff_signature_clean_hits as f64 / leakage.diff_signature_trials as f64) * 100.0
    } else {
        100.0
    };

    let verdict = if leakage.healthy && layout_score.passed && pools_count > 0 && mask_count >= 3 {
        GateVerdict::Pass
    } else if pools_count > 0 && mask_count >= 3 {
        GateVerdict::Warn
    } else {
        GateVerdict::Fail
    };

    let score = if layout_score.same_bank_lock_pct > 0.0 {
        ((layout_score.same_bank_lock_pct + diff_ratio_pct) * 0.5).clamp(0.0, 100.0)
    } else {
        diff_ratio_pct.clamp(0.0, 100.0)
    };

    let cas_end_bit = layout_score.ras_start_bit.saturating_sub(1);
    let cache_line_bytes = 1usize << CACHE_LINE_BITS;

    PhaseGateReport {
        phase_name: "Phase-3: Bank Pool Discovery and Preview RAS/CAS Layout",
        verdict,
        accuracy_pct: score,
        primary_metric: format!(
            "Pools: {} | Masks: {} | Consistent: {}/{}",
            pools_count, mask_count, leakage.consistent_pools, leakage.distinct_signatures
        ),
        secondary_metric: format!(
            "RAS b{:02}..b{:02} | CAS b{:02}..b{:02} ({}B)",
            layout_score.ras_start_bit, layout_score.ras_end_bit, CACHE_LINE_BITS, cas_end_bit, cache_line_bytes
        ),
    }
}

/// Phase-4: TRR, Hammering
pub fn evaluate_trr_hammering_gate(
    bank_rows_collected: usize,
    flips_found: usize,
    hammer_executed: bool,
) -> PhaseGateReport {
    let verdict = if flips_found > 0 {
        GateVerdict::Pass
    } else if hammer_executed && bank_rows_collected > 0 {
        GateVerdict::Warn
    } else {
        GateVerdict::Fail
    };

    let score = if flips_found > 0 {
        100.0
    } else if hammer_executed && bank_rows_collected > 0 {
        50.0
    } else {
        0.0
    };

    PhaseGateReport {
        phase_name: "Phase-4: TRR, Hammering",
        verdict,
        accuracy_pct: score,
        primary_metric: format!("Rows: {} | Flips: {}", bank_rows_collected, flips_found),
        secondary_metric: if hammer_executed {
            "Hammer completed".to_string()
        } else {
            "Not executed".to_string()
        },
    }
}

pub fn print_scorecard(reports: &[PhaseGateReport]) {
    let mut table = BoxTable::new(
        "FORGEHAMMER EXECUTION REPORT",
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
