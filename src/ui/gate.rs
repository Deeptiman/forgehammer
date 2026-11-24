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
    pub detail: String,
}

impl PhaseGateReport {
    pub fn is_ok(&self) -> bool {
        self.verdict.is_ok()
    }

    pub fn print(&self) {
        println!(
            "  {} {:<34} | Accuracy: {:>5.1}% | {}",
            self.verdict.badge(),
            self.phase_name,
            self.accuracy_pct,
            self.detail
        );
    }
}

pub fn evaluate_kde_gate(
    peak_hit: f64,
    peak_conflict: f64,
    above_tau: usize,
    total_samples: usize,
) -> PhaseGateReport {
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
        detail: format!(
            "Gap: {:.1} cyc | Conflict Share: {:.1}% ({}/{})",
            separation, conflict_pct, above_tau, total_samples
        ),
    }
}

pub fn evaluate_solver_gate(
    pool_count: usize,
    targets_per_bank: usize,
    min_pool_size: usize,
    mask_count: usize,
) -> PhaseGateReport {
    let is_pow2 = pool_count >= 4 && pool_count.is_power_of_two();
    let expected_masks = if pool_count > 0 {
        pool_count.ilog2() as usize
    } else {
        0
    };
    let fill_ratio = (min_pool_size as f64 / targets_per_bank.max(1) as f64) * 100.0;

    let verdict = if is_pow2 && mask_count == expected_masks && min_pool_size == targets_per_bank {
        GateVerdict::Pass
    } else if pool_count >= 4 && mask_count > 0 {
        GateVerdict::Warn
    } else {
        GateVerdict::Fail
    };

    PhaseGateReport {
        phase_name: "Phase 2/3: Clustering & XOR Rank",
        verdict,
        accuracy_pct: fill_ratio.min(100.0),
        detail: format!(
            "Pools: {} (pow2={}) | Masks: {}/{} expected",
            pool_count, is_pow2, mask_count, expected_masks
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

    let verdict = if avg_pos >= 0.90 && max_neg <= 0.10 {
        GateVerdict::Pass
    } else if avg_pos >= 0.75 && max_neg <= 0.20 {
        GateVerdict::Warn
    } else {
        GateVerdict::Fail
    };

    PhaseGateReport {
        phase_name: "Phase 4: Empirical Bank Verification",
        verdict,
        accuracy_pct,
        detail: format!(
            "Pos Conflict: {:.1}% | Max Neg Leakage: {:.1}%",
            avg_pos * 100.0,
            max_neg * 100.0
        ),
    }
}