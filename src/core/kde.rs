use crate::mining::address_pair_sampling::{AddressSample, EXPECTED_ROW_CONFLICT_LATENCY_CYCLES};
use crate::ui::box_printer::BoxPrinter;
use crate::ui::box_table::BoxTable;
use std::f64::consts::PI;

#[derive(Clone, Copy, Debug)]
pub struct KdeConfig {
    pub grid_step: f64,
    pub min_bandwidth: f64,
    pub max_value_cutoff: f64,
    pub bandwidth_scale: f64,
    pub min_regime_separation: f64,
}

impl Default for KdeConfig {
    fn default() -> Self {
        Self {
            grid_step: 2.0,
            min_bandwidth: 3.0,
            #[cfg(not(target_arch = "riscv32"))]
            max_value_cutoff: 2_000.0,
            #[cfg(target_arch = "riscv32")]
            max_value_cutoff: 20_000.0,
            bandwidth_scale: 0.55,
            min_regime_separation: 60.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdeElectPhaseVerdict {
    Passed,
    Warn,
    Failed,
}

impl KdeElectPhaseVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "PASSED",
            Self::Warn => "WARN",
            Self::Failed => "FAILED",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SampleQuantiles {
    pub q10: f64,
    pub q25: f64,
    pub q50: f64,
    pub q75: f64,
    pub q90: f64,
}

impl SampleQuantiles {
    pub fn from_values(values: &[f64]) -> Option<Self> {
        if values.is_empty() {
            return None;
        }
        let mut sorted = values.to_vec();
        sorted.sort_by(|a, b| a.total_cmp(b));
        Some(Self::from_sorted(&sorted))
    }

    pub fn from_sorted(sorted: &[f64]) -> Self {
        let at = |q: f64| -> f64 {
            let idx = (((sorted.len() - 1) as f64) * q).round() as usize;
            sorted[idx.min(sorted.len() - 1)]
        };

        Self {
            q10: at(0.10),
            q25: at(0.25),
            q50: at(0.50),
            q75: at(0.75),
            q90: at(0.90),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct KdeElectionResult {
    pub election_cutoff: u64,
    pub baseline_mode: f64,
    pub contention_mode: f64,
    pub bandwidth: f64,
    pub total_ballots: usize,
    pub elected_candidates: usize,
    pub used_quantile_prior: bool,
    pub verdict: KdeElectPhaseVerdict,
    pub verdict_reason: &'static str,
}

pub struct KdeElector {
    config: KdeConfig,
}

impl KdeElector {
    pub fn new(config: KdeConfig) -> Self {
        Self { config }
    }

    fn filter_samples(&self, values: &[u64]) -> Vec<f64> {
        let bounded: Vec<f64> = values
            .iter()
            .copied()
            .filter(|&v| v > 0 && (v as f64) <= self.config.max_value_cutoff)
            .map(|v| v as f64)
            .collect();

        // Never drop the entire distribution when live cycles exceed max_value_cutoff.
        if bounded.len() >= 10 {
            return bounded;
        }

        values.iter().copied().filter(|&v| v > 0).map(|v| v as f64).collect()
    }

    pub fn silverman_bandwidth(&self, values: &[f64]) -> f64 {
        let n = values.len();
        if n <= 1 {
            return self.config.min_bandwidth;
        }

        let nf = n as f64;
        let mean = values.iter().sum::<f64>() / nf;
        let variance = values.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / ((n - 1) as f64);
        let std_dev = variance.sqrt();

        let mut sorted = values.to_vec();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let q = SampleQuantiles::from_sorted(&sorted);
        let iqr = q.q75 - q.q25;

        let scale = if iqr > 0.0 { std_dev.min(iqr / 1.34) } else { std_dev };
        let bandwidth = self.config.bandwidth_scale * 1.06 * scale * nf.powf(-0.2);
        bandwidth.max(self.config.min_bandwidth)
    }

    pub fn estimate_pdf(&self, values: &[f64], x: f64, bandwidth: f64) -> f64 {
        if values.is_empty() {
            return 0.0;
        }
        let bw = bandwidth.max(self.config.min_bandwidth);
        let n = values.len() as f64;
        let inv_bw = 1.0 / bw;
        let norm = 1.0 / (n * bw * (2.0 * PI).sqrt());

        let sum: f64 = values
            .iter()
            .map(|&v| {
                let u = (x - v) * inv_bw;
                (-0.5 * u * u).exp()
            })
            .sum();
        norm * sum
    }

    fn quantile_prior_cutoff(sorted: &[f64], quantile: f64) -> u64 {
        if sorted.is_empty() {
            #[cfg(not(target_arch = "riscv32"))]
            return EXPECTED_ROW_CONFLICT_LATENCY_CYCLES;
            #[cfg(target_arch = "riscv32")]
            return EXPECTED_ROW_CONFLICT_LATENCY_CYCLES;
        }
        let idx = (((sorted.len() - 1) as f64) * quantile).round() as usize;
        sorted[idx.min(sorted.len() - 1)].max(0.0) as u64
    }

    /// Estimates a bimodal separation cutoff across 1D scalar observations:
    /// `(election_cutoff, baseline_mode, contention_mode, bandwidth, used_quantile_prior)`.
    pub fn find_separation_cutoff(&self, values: &[u64]) -> (u64, f64, f64, f64, bool) {
        let filtered = self.filter_samples(values);

        if filtered.len() < 10 {
            #[cfg(not(target_arch = "riscv32"))]
            return (800, 715.0, 927.0, self.config.min_bandwidth, true);
            #[cfg(target_arch = "riscv32")]
            return (2575, 2519.0, 2603.0, self.config.min_bandwidth, true);
        }

        let mut sorted = filtered.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let min_val = sorted[0];
        let max_val = sorted[sorted.len() - 1];
        let bandwidth = self.silverman_bandwidth(&filtered);

        let fallback = |base_mode: f64, contention_mode: f64| -> (u64, f64, f64, f64, bool) {
            let cutoff = Self::quantile_prior_cutoff(&sorted, 0.90);
            (cutoff, base_mode, contention_mode, bandwidth, true)
        };

        if (max_val - min_val) <= f64::EPSILON {
            return (max_val as u64, min_val, max_val, bandwidth, true);
        }

        let step = self.config.grid_step.max(0.5);
        let mut grid_x = Vec::new();
        let mut pdf_y = Vec::new();
        let mut x = min_val;
        while x <= max_val {
            grid_x.push(x);
            pdf_y.push(self.estimate_pdf(&filtered, x, bandwidth));
            x += step;
        }

        if pdf_y.len() < 3 {
            return fallback(min_val, max_val);
        }

        let peaks: Vec<(f64, f64)> = (1..(pdf_y.len() - 1))
            .filter(|&i| pdf_y[i] > pdf_y[i - 1] && pdf_y[i] > pdf_y[i + 1])
            .map(|i| (grid_x[i], pdf_y[i]))
            .collect();

        if peaks.len() < 2 {
            return fallback(min_val, max_val);
        }

        let Some(&(baseline_mode, _)) = peaks.iter().max_by(|a, b| a.1.total_cmp(&b.1)) else {
            return fallback(min_val, max_val);
        };

        let Some(&(contention_mode, _)) = peaks
            .iter()
            .filter(|&&(px, _)| px > baseline_mode + self.config.min_regime_separation)
            .max_by(|a, b| a.1.total_cmp(&b.1))
        else {
            return fallback(baseline_mode, max_val);
        };

        let mut min_density_x = (baseline_mode + contention_mode) * 0.5;
        let mut min_density = f64::INFINITY;
        for (&gx, &density) in grid_x.iter().zip(pdf_y.iter()) {
            if gx > baseline_mode && gx < contention_mode && density < min_density {
                min_density = density;
                min_density_x = gx;
            }
        }

        (min_density_x as u64, baseline_mode, contention_mode, bandwidth, false)
    }

    /// Runs candidate election over pre-sampled scalar values from Phase-1.
    pub fn run_candidate_election(&self, values: &[u64]) -> KdeElectionResult {
        let (election_cutoff, baseline_mode, contention_mode, bandwidth, used_quantile_prior) =
            self.find_separation_cutoff(values);
        let total_ballots = values.len();
        let elected_candidates = values.iter().filter(|&&v| v >= election_cutoff).count();

        let ratio = if total_ballots == 0 {
            0.0
        } else {
            elected_candidates as f64 / total_ballots as f64
        };
        let mode_gap = contention_mode - baseline_mode;
        let min_elected = (((total_ballots as f64) * 0.03).ceil() as usize)
            .max(12)
            .min(total_ballots);

        #[cfg(target_arch = "x86_64")]
        let min_hard_elected = 8;
        #[cfg(target_arch = "riscv32")]
        let min_hard_elected = 4;

        let (verdict, verdict_reason) = if total_ballots == 0 || elected_candidates < min_hard_elected || ratio > 0.45 {
            (
                KdeElectPhaseVerdict::Failed,
                if elected_candidates < 8 {
                    "too few elected candidates"
                } else {
                    "over elected candidates than expected"
                },
            )
        } else if used_quantile_prior
            || mode_gap < self.config.min_regime_separation
            || elected_candidates < min_elected
            || ratio > 0.35
        {
            (
                KdeElectPhaseVerdict::Warn,
                if used_quantile_prior {
                    "density curve did not show two distinct peaks"
                } else if mode_gap < self.config.min_regime_separation {
                    "two modes found but the gap between them was smaller"
                } else if elected_candidates < min_elected {
                    "too few elected candidates"
                } else {
                    "too many elected candidates"
                },
            )
        } else {
            (KdeElectPhaseVerdict::Passed, "bimodal separation and candidate ratio healthy")
        };

        KdeElectionResult {
            election_cutoff,
            baseline_mode,
            contention_mode,
            bandwidth,
            total_ballots,
            elected_candidates,
            used_quantile_prior,
            verdict,
            verdict_reason,
        }
    }

    /// Backwards-compatible 4-tuple wrapper: `(election_cutoff, baseline_mode, contention_mode, bandwidth)`.
    pub fn find_conflict_threshold(&self, values: &[u64]) -> (u64, f64, f64, f64) {
        let (cutoff, base_m, cont_m, bw, _) = self.find_separation_cutoff(values);
        (cutoff, base_m, cont_m, bw)
    }

    pub fn print_kde_telemetry_with_samples(values: &[u64], result: &KdeElectionResult) {
        let filtered_f64: Vec<f64> = values.iter().copied().filter(|&v| v > 0).map(|v| v as f64).collect();
        let q = SampleQuantiles::from_values(&filtered_f64);

        let kde_box = BoxPrinter::new(93);
        kde_box.header("KDE CANDIDATE ELECTION");
        kde_box.row("Candidate Pool", &format!("{}", result.total_ballots));
        kde_box.row("Kernel Bandwidth (h)", &format!("{:.4}", result.bandwidth));
        kde_box.row("Baseline Regime Mode", &format!("{:.1}", result.baseline_mode));
        kde_box.row("Contention Regime Mode", &format!("{:.1}", result.contention_mode));
        if let Some(sq) = q {
            kde_box.row(
                "Quantiles (q10/q25/q50/q75/q90)",
                &format!("{:.0} / {:.0} / {:.0} / {:.0} / {:.0}", sq.q10, sq.q25, sq.q50, sq.q75, sq.q90),
            );
        }
        kde_box.row("Election Cutoff (tau)", &format!("{}", result.election_cutoff));
        kde_box.row("Elected Candidates (>= tau)", &format!("{}", result.elected_candidates));
        kde_box.row(
            "Election Verdict",
            &format!("{} ({})", result.verdict.as_str(), result.verdict_reason),
        );
        kde_box.footer();
    }

    pub fn collect_elected_samples(samples: &[AddressSample], election_cutoff: u64) -> Vec<AddressSample> {
        samples
            .iter()
            .copied()
            .filter(|s| s.latency_cycles >= election_cutoff)
            .collect()
    }

    pub fn print_elected_samples(elected: &[AddressSample], election_cutoff: u64, max_rows: usize, verbose: bool) {
        if !verbose {
            return;
        }

        let mut table = BoxTable::new(
            &format!("ELECTED SAMPLES (>= {} CYC)", election_cutoff),
            ["#", "Phys A", "Phys B", "Phys A XOR Phys B", "Latency"],
        );

        if elected.is_empty() {
            table.add_row([
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
            ]);
            table.render();
            return;
        }

        for (idx, s) in elected.iter().enumerate().take(max_rows) {
            table.add_row([
                format!("{}", idx + 1),
                format!("{:#012x}", s.phys_a),
                format!("{:#012x}", s.phys_b),
                format!("{:#012x}", s.phys_a ^ s.phys_b),
                format!("{} cyc", s.latency_cycles),
            ]);
        }

        table.render();
    }
}
