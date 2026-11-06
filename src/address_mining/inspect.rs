use std::arch::x86_64::{_mm_clflush, _mm_lfence, _mm_mfence, _mm_pause, __rdtscp};

pub struct InspectTelemetry {
    pub raw_probes: Vec<(usize, usize, u64)>,
    pub latencies: Vec<u64>,
}

impl InspectTelemetry {
    pub fn execute(recon: &super::recon::ReconPhase, verbosity: u8) -> Result<Self, String> {
        let num_lanes = recon.address_lanes.len();
        let total_pairs = (num_lanes * (num_lanes - 1)) / 2;

        if verbosity >= 2 {
            println!("[INSPECT] Executing Pairwise Neighbor Probing Across Lanes ({} total pairs)...", total_pairs);
            println!("  |- Multi-Pass Filter : Active (5 iterations per pair, minimum latency kept)");
        }

        let mut raw_probes = Vec::with_capacity(total_pairs);
        let mut latencies_only = Vec::with_capacity(total_pairs);
        let progress_step = total_pairs / 4;
        let mut pair_idx = 0;

        for i in 0..num_lanes {
            for j in (i + 1)..num_lanes {
                let p1 = recon.virtual_ptrs[i];
                let p2 = recon.virtual_ptrs[j];

                // The returned latency is now mathematically stripped of CPU jitter
                let latency = Self::measure_neighbour_latency(p1, p2);

                raw_probes.push((i, j, latency));
                latencies_only.push(latency);
                pair_idx += 1;

                if verbosity >= 1 && pair_idx % progress_step == 0 {
                    let pct = (pair_idx * 100) / total_pairs;
                    println!("  [PROGRESS] Interrogation... {}% completed", pct);
                }
            }
        }

        if verbosity >= 1 {
            println!("  └─ Inspection Complete: Collected {} hardened timing samples.\n", total_pairs);
        }

        Ok(Self { raw_probes, latencies: latencies_only })
    }

    #[inline(always)]
    fn measure_neighbour_latency(p1: *const u8, p2: *const u8) -> u64 {
        let mut min_latency = u64::MAX;
        let mut aux: u32 = 0;

        // Execute the sandwich probe 5 times to filter out positive-skewed noise
        for _ in 0..5 {
            unsafe {
                _mm_clflush(p1);
                _mm_clflush(p2);
                _mm_mfence();
                _mm_lfence();

                std::ptr::read_volatile(p1);
                _mm_mfence();
                _mm_lfence();

                std::ptr::read_volatile(p2);
                _mm_mfence();
                _mm_lfence();

                _mm_clflush(p1);
                _mm_mfence();

                for _ in 0..100 {
                    _mm_pause();
                }
                _mm_lfence();

                let start = __rdtscp(&mut aux);
                _mm_lfence();

                std::ptr::read_volatile(p1);

                let end = __rdtscp(&mut aux);
                _mm_lfence();

                let latency = end.saturating_sub(start);
                if latency < min_latency {
                    min_latency = latency;
                }
            }
        }

        min_latency
    }
}