use std::f64::consts::PI;
use rand::RngExt;
use crate::timer::measure_clean_pair;
use crate::ui::box_printer::BoxPrinter;

#[derive(Clone, Copy, Debug)]
pub struct KdeConfig {
    pub grid_step: f64,
    pub min_bandwidth: f64,
    pub max_latency_cutoff: u64,
    pub bandwidth_scale: f64,
}

impl Default for KdeConfig {
    fn default() -> Self {
        Self {
            grid_step: 2.0,
            min_bandwidth: 3.0,
            max_latency_cutoff: 2000,
            bandwidth_scale: 0.55,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct LatencyPercentiles {
    pub p10: f64,
    pub p25: f64,
    pub p50: f64,
    pub p75: f64,
    pub p90: f64,
}

impl LatencyPercentiles {
    pub fn from_samples(samples: &[f64]) -> Option<Self> {
        if samples.is_empty() {
            return None;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_by(|a, b| a.total_cmp(b));

        let at = |q: f64| -> f64 {
            let idx = ((sorted.len() - 1) as f64 * q).round() as usize;
            sorted[idx.min(sorted.len() - 1)]
        };

        Some(Self {
            p10: at(0.10),
            p25: at(0.25),
            p50: at(0.50),
            p75: at(0.75),
            p90: at(0.90),
        })
    }
}

/// Samples `samples` distinct 64-byte cache-line pairs across `[base_ptr, base_ptr + slab_bytes)`.
///
/// # Safety
/// `base_ptr` must be non-null and valid for reads and cache-line flushes across `slab_bytes`.
pub unsafe fn sweep_latency_distribution(
    base_ptr: *const u8,
    slab_bytes: usize,
    samples: usize,
    rounds: u64,
) -> Vec<u64> {
    let total_lines = slab_bytes / 64;
    if total_lines < 2 || samples == 0 {
        return Vec::new();
    }

    let mut rng = rand::rng();
    let mut latencies = Vec::with_capacity(samples);
    let max_attempts = samples.saturating_mul(8).max(16);
    let mut attempts = 0usize;

    while latencies.len() < samples && attempts < max_attempts {
        attempts += 1;
        let off_a = rng.random_range(0..total_lines) * 64;
        let off_b = rng.random_range(0..total_lines) * 64;
        if off_a == off_b {
            continue;
        }

        let latency = unsafe {
            let ptr_a = base_ptr.add(off_a);
            let ptr_b = base_ptr.add(off_b);
            measure_clean_pair(ptr_a, ptr_b, rounds)
        };
        latencies.push(latency);
    }

    latencies
}

pub struct KdeElector {
    config: KdeConfig,
}

impl KdeElector {
    pub fn new(config: KdeConfig) -> Self {
        Self { config }
    }

    pub fn silverman_bandwidth(&self, samples: &[f64]) -> f64 {
        let n = samples.len() as f64;
        if n <= 1.0 {
            return self.config.min_bandwidth;
        }

        let mean = samples.iter().sum::<f64>() / n;
        let variance = samples.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
        let std_dev = variance.sqrt();

        let mut sorted = samples.to_vec();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let q1_idx = (sorted.len() as f64 * 0.25) as usize;
        let q3_idx = (sorted.len() as f64 * 0.75) as usize;
        let iqr = sorted[q3_idx] - sorted[q1_idx];

        let scale = if iqr > 0.0 {
            std_dev.min(iqr / 1.34)
        } else {
            std_dev
        };
        let bandwidth = self.config.bandwidth_scale * 1.06 * scale * n.powf(-0.2);
        bandwidth.max(self.config.min_bandwidth)
    }

    pub fn estimate_pdf(&self, samples: &[f64], x: f64, bandwidth: f64) -> f64 {
        let n = samples.len() as f64;
        let inv_bandwidth = 1.0 / bandwidth;
        let norm_factor = 1.0 / (n * bandwidth * (2.0 * PI).sqrt());

        let sum: f64 = samples
            .iter()
            .map(|&s| {
                let u = (x - s) * inv_bandwidth;
                (-0.5 * u * u).exp()
            })
            .sum();
        norm_factor * sum
    }

    /// Returns `(valley_threshold, peak_hit, peak_conflict, bandwidth)`.
    pub fn find_conflict_threshold(&self, raw_latencies: &[u64]) -> (u64, f64, f64, f64) {
        let filtered: Vec<f64> = raw_latencies
            .iter()
            .copied()
            .filter(|&lat| lat > 0 && lat <= self.config.max_latency_cutoff)
            .map(|lat| lat as f64)
            .collect();

        if filtered.len() < 10 {
            return (800, 715.0, 927.0, self.config.min_bandwidth);
        }

        let bandwidth = self.silverman_bandwidth(&filtered);
        let min_val = filtered.iter().copied().fold(f64::INFINITY, f64::min);
        let max_val = filtered.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let step = self.config.grid_step.max(0.5);

        let mut grid_x = Vec::new();
        let mut pdf_y = Vec::new();
        let mut curr = min_val;
        while curr <= max_val {
            grid_x.push(curr);
            pdf_y.push(self.estimate_pdf(&filtered, curr, bandwidth));
            curr += step;
        }

        let mut peaks: Vec<(f64, f64)> = Vec::new();
        for i in 1..pdf_y.len().saturating_sub(1) {
            if pdf_y[i] > pdf_y[i - 1] && pdf_y[i] > pdf_y[i + 1] {
                peaks.push((grid_x[i], pdf_y[i]));
            }
        }

        if peaks.len() < 2 {
            let mut sorted = filtered.clone();
            sorted.sort_by(|a, b| a.total_cmp(b));
            let fallback = sorted[(sorted.len() as f64 * 0.90) as usize];
            return (fallback as u64, min_val, max_val, bandwidth);
        }

        let &(peak_hit, _) = peaks.iter().max_by(|a, b| a.1.total_cmp(&b.1)).unwrap();

        let peak_conflict = peaks
            .iter()
            .filter(|&&(x, _)| x > peak_hit + 60.0)
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .map(|&(x, _)| x)
            .unwrap_or(max_val);

        let mut valley_x = (peak_hit + peak_conflict) * 0.5;
        let mut min_density = f64::MAX;
        for (&x, &density) in grid_x.iter().zip(pdf_y.iter()) {
            if x > peak_hit && x < peak_conflict && density < min_density {
                min_density = density;
                valley_x = x;
            }
        }

        (valley_x as u64, peak_hit, peak_conflict, bandwidth)
    }

    pub fn print_kde_telemetry_with_samples(
        raw_latencies: &[u64],
        threshold: u64,
        peak_hit: f64,
        peak_conflict: f64,
        bandwidth: f64,
        total_samples: usize,
        filtered_count: usize,
    ) {
        let filtered_f64: Vec<f64> = raw_latencies
            .iter()
            .copied()
            .filter(|&lat| lat > 0)
            .map(|lat| lat as f64)
            .collect();
        let pct = LatencyPercentiles::from_samples(&filtered_f64);

        let kde_box = BoxPrinter::new(83);
        kde_box.header("LATENCY DISTRIBUTION & THRESHOLD USING KERNEL DENSITY ESTIMATION (KDE)");
        kde_box.row("Total Probed Candidates", &format!("{} pairs", total_samples));
        kde_box.row("Silverman Bandwidth (h)", &format!("{:.4}", bandwidth));
        kde_box.row("Resolved Hit Mode (Mode 1)", &format!("{:.1} cycles", peak_hit));
        kde_box.row("Resolved Conflict Mode (Mode 2)", &format!("{:.1} cycles", peak_conflict));
        if let Some(p) = pct {
            kde_box.row(
                "Percentiles (p10/p25/p50/p75/p90)",
                &format!(
                    "{:.0} / {:.0} / {:.0} / {:.0} / {:.0} cycles",
                    p.p10, p.p25, p.p50, p.p75, p.p90
                ),
            );
        }
        kde_box.row("Calculated Valley Threshold (tau)", &format!("{} cycles", threshold));
        kde_box.row("Elected High-Contention Candidates", &format!("{} pairs", filtered_count));
        kde_box.footer();
    }

    pub fn print_kde_telemetry(
        threshold: u64,
        peak_hit: f64,
        peak_conflict: f64,
        bandwidth: f64,
        total_samples: usize,
        filtered_count: usize,
    ) {
        Self::print_kde_telemetry_with_samples(
            &[],
            threshold,
            peak_hit,
            peak_conflict,
            bandwidth,
            total_samples,
            filtered_count,
        );
    }
}