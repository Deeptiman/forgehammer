use crate::ui::box_printer::BoxPrinter;
use std::f64::consts::PI;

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

        let scale = if iqr > 0.0 { std_dev.min(iqr / 1.34) } else { std_dev };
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

        let mut grid_x = Vec::new();
        let mut pdf_y = Vec::new();
        let mut curr = min_val;
        while curr <= max_val {
            grid_x.push(curr);
            pdf_y.push(self.estimate_pdf(&filtered, curr, bandwidth));
            curr += self.config.grid_step;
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

        // Primary hit mode is the highest-density peak (~87.5% - 93.75% of samples)
        let &(peak_hit, _) = peaks.iter().max_by(|a, b| a.1.total_cmp(&b.1)).unwrap();

        // Conflict mode is the highest-density peak strictly to the right of peak_hit (+60 cyc min separation)
        let peak_conflict = peaks
            .iter()
            .filter(|&&(x, _)| x > peak_hit + 60.0)
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .map(|&(x, _)| x)
            .unwrap_or(max_val);

        // Locate minimum PDF density valley strictly between peak_hit and peak_conflict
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

    pub fn print_kde_telemetry(
        threshold: u64,
        peak_hit: f64,
        peak_conflict: f64,
        bandwidth: f64,
        total_samples: usize,
        filtered_count: usize,
    ) {
        let kde_box = BoxPrinter::new(83);
        kde_box.header("LATENCY DISTRIBUTION & THRESHOLD USING KERNEL DENSITY ESTIMATION (KDE)");
        kde_box.row("Total Probed Candidates", &format!("{} pairs", total_samples));
        kde_box.row("Silverman Bandwidth (h)", &format!("{:.4}", bandwidth));
        kde_box.row("Resolved Hit Mode (Mode 1)", &format!("{:.1} cycles", peak_hit));
        kde_box.row("Resolved Conflict Mode (Mode 2)", &format!("{:.1} cycles", peak_conflict));
        kde_box.row("Calculated Valley Threshold (tau)", &format!("{} cycles", threshold));
        kde_box.row("Elected High-Contention Candidates", &format!("{} pairs", filtered_count));
        kde_box.footer();
    }
}
