use std::collections::HashMap;

pub struct Crossplane {
    pub address_lanes: Vec<u64>,
    pub address_collision_pair: Vec<(usize, usize)>,
    pub bank_crossings: HashMap<usize, Vec<usize>>,
}

impl Crossplane {
    pub fn execute(recon: super::recon::ReconPhase, mut inspect: super::inspect::InspectTelemetry,
                   verbosity: u8) -> Result<Self, String> {
        if verbosity >= 1 {
            println!("[CROSSPLANE] Mapping Latency Distribution & Applying Dynamic Thresholding ...");
        }

        inspect.latencies.retain(|&lat| lat < 1000);
        inspect.latencies.sort_unstable();
        let total_sample = inspect.latencies.len();

        let p50_lat = inspect.latencies[total_sample * 50 / 100];
        let p95_lat = inspect.latencies[total_sample * 95 / 100];
        let p99_lat = inspect.latencies[total_sample * 99 / 100];
        let min_lat = inspect.latencies.first().copied().unwrap_or(0);
        let max_lat = inspect.latencies.last().copied().unwrap_or(0);

        if verbosity >= 1 {
            println!(" |- Min Latency Observed : {} cycles", min_lat);
            println!(" |- p50 Median Latency : {} cycles", p50_lat);
            println!(" |- p95 Latency Threshold : {} cycles", p95_lat);
            println!(" |- p99 Latency Threshold : {} cycles", p99_lat);
            println!(" |- Max Latency Observed : {} cycles", max_lat);
            println!(" |- Baseline (p50) Hit : {} cycles", p50_lat);
            Self::print_ascii_histogram(&inspect.latencies);
        }

        let num_lanes = recon.address_lanes.len();
        let mut address_collision_pair: Vec<(usize, usize)> = Vec::new();
        let mut bank_crossings: HashMap<usize, Vec<usize>> = HashMap::with_capacity(num_lanes);

        for i in 0..num_lanes {
            bank_crossings.insert(i, Vec::new());
        }

        // The tight band-pass window targeting true Ryzen hardware conflicts
        let lower_bound = p50_lat + 55;
        let upper_bound = p50_lat + 105;

        if verbosity >= 1 {
            println!(" |- Band-Pass Window   : {} to {} cycles (Targeting true bank conflicts)", lower_bound, upper_bound);
        }

        let mut edge_set = std::collections::HashSet::new();
        // Iterate through all raw pairwise inspection probes collected during the telemetry phase.
        // Each tuple contains index i (first address lane), index j (second address lane) and
        // their measured sandwich probe latency in CPU cycles.
        for &(i, j, latency) in &inspect.raw_probes {

            // Filter out fast, normal memory hits and OS noise. 
            // If the measured latency falls cleanly within our isolated secondary peak, 
            // it confirms a physical row conflict / bank collision.
            if latency >= lower_bound && latency <= upper_bound {
                let pair = if i < j { (i, j) } else { (j, i) };
                if edge_set.insert(pair) {
                    address_collision_pair.push(pair);
                    bank_crossings.get_mut(&i).unwrap().push(j);
                    bank_crossings.get_mut(&j).unwrap().push(i);
                }
            }
        }

        let total_pairs = (num_lanes * (num_lanes - 1)) / 2;
        let density = (address_collision_pair.len() as f64 / total_pairs as f64) * 100.0;

        if verbosity >= 1 {
            println!(" |- Mapped Bank Crossings: {}", address_collision_pair.len());
            println!(" └─ Crossing Complete: Crossing Density: {:.2}%\n", density);
        }

        Ok(Self{
            address_lanes: recon.address_lanes,
            address_collision_pair,
            bank_crossings,
        })
    }

    /// Prints an ASCII histogram to visually locate the bimodal bank-conflict peak
    fn print_ascii_histogram(latencies: &[u64]) {
        println!("  |- Latency Histogram (Locate the secondary spike):");

        // Define common cycle buckets for memory access
        let buckets = [300, 350, 400, 450, 500, 550, 600, 650, 700, 750, 800, 900];
        let mut counts = vec![0; buckets.len()];

        for &lat in latencies {
            for (i, &bucket) in buckets.iter().enumerate() {
                if lat <= bucket {
                    counts[i] += 1;
                    break;
                }
            }
        }

        let max_count = *counts.iter().max().unwrap_or(&1).max(&1);

        for (i, &bucket) in buckets.iter().enumerate() {
            let prev = if i == 0 { 0 } else { buckets[i - 1] };
            let bar_length = (counts[i] as f64 / max_count as f64 * 40.0) as usize;
            let bar = "█".repeat(bar_length);
            println!("     {:4} - {:4} cycles | {:5} | {}", prev, bucket, counts[i], bar);
        }
    }
}