use std::f64::consts::PI;
pub use crate::ui::box_printer::BoxPrinter;

pub struct KdeConfig {
    pub grid_step: f64,
    pub min_bandwidth: f64,
    pub default_fallback_percentile: f64,
}

impl Default for KdeConfig {
    fn default() -> Self {
        Self {
            grid_step: 2.0, // Evaluate Probability Density Function (PDF) every 2 clock cycles.
            min_bandwidth: 1.5,
            default_fallback_percentile: 0.75,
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

    // Calculate optimal bandwidth (h) => Silverman's Rule of Thumb:
    // (h) => 1.06 * std_dev * n^(-1/5)
    pub fn silverman_bandwidth(&self, samples: &[f64]) -> f64 {
        let n = samples.len() as f64;
        if n <= 1.0 {
            return self.config.min_bandwidth;
        }

        let mean = samples.iter().sum::<f64>() / n;
        let variance = samples.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
        let std_dev = variance.sqrt();

        let bandwidth = 1.06 * std_dev * n.powf(-0.2);
        bandwidth.max(self.config.min_bandwidth)
    }

    // Evaluate Gaussian Kernel Density function f(x) at point x.
    pub fn estimate_pdf(&self, samples: &[f64], x: f64, bandwidth: f64) -> f64 {
        let n = samples.len() as f64;
        let inv_bandwidth = 1.0 / bandwidth;
        let norm_factor = 1.0 / (n * bandwidth * (2.0 * PI).sqrt());

        let sum: f64 = samples.iter().map(|&s| {
            let u = (x - s) * inv_bandwidth;
            (-0.5 * u * u).exp()
        }).sum();
        norm_factor * sum
    }

    pub fn find_conflict_threshold(&self, raw_latencies: &[u64]) -> (u64, f64, f64, f64) {
        if raw_latencies.is_empty() {
            return (180, 40.0, 220.0, 0.0);
        }

        let samples_f64: Vec<f64> = raw_latencies.iter().map(|&x| x as f64).collect();
        let bandwidth = self.silverman_bandwidth(&samples_f64);

        let min_val = *raw_latencies.iter().min().unwrap() as f64;
        let max_val = *raw_latencies.iter().max().unwrap() as f64;

        let mut grid_x = Vec::new();
        let mut pdf_y = Vec::new();

        let mut curr_val = min_val;
        while curr_val <= max_val {
            grid_x.push(curr_val);
            pdf_y.push(self.estimate_pdf(&samples_f64, curr_val, bandwidth));
            curr_val += self.config.grid_step;
        }

        // Find local maxima -> Bimodal peaks
        let mut peaks = Vec::new();
        for i in 1..(pdf_y.len() - 1) {
            if pdf_y[i] > pdf_y[i - 1] && pdf_y[i] > pdf_y[i + 1] {
                peaks.push((grid_x[i], pdf_y[i]));
            }
        }

        // Handle unimodal fallback.
        if peaks.len() < 2 {
            let mut sorted = raw_latencies.to_vec();
            sorted.sort_unstable();
            let idx = (sorted.len() as f64 * self.config.default_fallback_percentile) as usize;
            let fallback_threshold = sorted[idx.min(sorted.len() - 1)];
            return (fallback_threshold, min_val, max_val, bandwidth);
        }

        // Sort peaks by cycle count
        peaks.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());

        let peak_hit = peaks[0].0;
        let peak_conflict = peaks[peaks.len() - 1].0;

        // Find the local minimum (valley) between the primary Hit peak and Conflict peak.
        let mut valley_x = peak_hit;
        let mut min_density = f64::MAX;

        for (x, density) in grid_x.iter().zip(pdf_y.iter()) {
            if *x > peak_hit && *x < peak_conflict {
                if *density < min_density {
                    min_density = *density;
                    valley_x = *x;
                }
            }
        }
        (valley_x as u64, peak_hit, peak_conflict, bandwidth)
    }

    pub fn print_kde_telemetry(threshold: u64, peak_hit: u64, peak_conflict: u64,
                               bandwidth: f64, total_samples: usize, filtered_count: usize) {
        let kde_box = BoxPrinter::new(74);
        kde_box.header("KDE LATENCY VARIANCE & BIMODAL FITTING");
        kde_box.row("Total Probed Candidates", &format!("{} pairs", total_samples));
        kde_box.row("Silverman Bandwidth (h)", &format!("{:.4}", bandwidth));
        kde_box.row("Resolved Hit Peak (Mode 1)", &format!("{:.1} cycles", peak_hit));
        kde_box.row("Resolved Conflict Peak (Mode 2)", &format!("{:.1} cycles", peak_conflict));
        kde_box.row("Calculated Valley Threshold (tau)", &format!("{} cycles", threshold));
        kde_box.row("Elected High-Contention Candidates", &format!("{} pairs", filtered_count));
        kde_box.footer();
    }
}

