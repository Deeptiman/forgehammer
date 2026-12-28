use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::{PageMapConfig, PageMapFrameInfo, PageMapInspector};
use crate::timer::measure_clean_pair;
use crate::ui::box_table::BoxTable;
use rand::RngExt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

const CACHE_LINE_BYTES: usize = 64;
#[cfg(not(target_arch = "riscv32"))]
pub const EXPECTED_ROW_CONFLICT_LATENCY_CYCLES: u64 = 950;
#[cfg(target_arch = "riscv32")]
pub const EXPECTED_ROW_CONFLICT_LATENCY_CYCLES: u64 = 3838;

const MIN_CONFLICT_PERCENTAGE: f64 = 4.0;
const MAX_CONFLICT_PERCENTAGE: f64 = 35.0;
const MIN_CONFLICT_FLOOR: usize = 16;

#[derive(Clone, Copy, Debug)]
pub struct Address {
    pub virtual_addr: *const u8,
    pub physical_addr: u64,
    pub page_offset: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct AddressSample {
    pub offset_a: usize,
    pub offset_b: usize,
    pub phys_a: u64,
    pub phys_b: u64,
    pub latency_cycles: u64,
    pub above_threshold: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct AddressPairSamplingConfig {
    pub sample_pairs: usize,
    pub rounds: u64,
    pub threshold_cycles: u64,
    pub min_conflict_pairs: usize,
    pub verbose: bool,
}

impl Default for AddressPairSamplingConfig {
    fn default() -> Self {
        Self {
            sample_pairs: 512,
            rounds: 100,
            threshold_cycles: EXPECTED_ROW_CONFLICT_LATENCY_CYCLES,
            min_conflict_pairs: MIN_CONFLICT_FLOOR,
            verbose: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AddressPairLatencyReport {
    pub threshold_cycles: u64,
    pub total_sampled: usize,
    pub conflict_count: usize,
    pub passed: bool,
    pub samples: Vec<AddressSample>,
    pub conflict_samples: Vec<AddressSample>,
    pub raw_latencies: Vec<u64>,
    pub min_cycles: u64,
    pub median_cycles: u64,
    pub max_cycles: u64,
    pfn_cache: AddressPfnCache,
}

impl AddressPairLatencyReport {
    pub fn pfn_cache(&self) -> &AddressPfnCache {
        &self.pfn_cache
    }
}

#[derive(Debug, Clone)]
pub struct AddressPfnCache {
    page_size: usize,
    phys_bases: Vec<u64>,
}

impl AddressPfnCache {
    pub fn load(base_vaddr: u64, slab_bytes: usize, pm_cfg: &PageMapConfig) -> Result<Self, String> {
        let page_size = pm_cfg.page_size as usize;
        let total_pages = slab_bytes / page_size;
        if total_pages == 0 {
            return Err("Slab smaller than one OS page.".into());
        }

        // Check if base_vaddr is backed by a registered ReservedMem (/dev/mem) slab.
        if let Some((vbase, pbase, size)) = PageMapInspector::reserved_memory_range()
            && base_vaddr >= vbase
            && base_vaddr + slab_bytes as u64 <= vbase + size
        {
            let start_phys = pbase + (base_vaddr - vbase);
            let page_mask = !((page_size as u64) - 1);
            let phys_bases = (0..total_pages)
                .map(|idx| (start_phys + (idx * page_size) as u64) & page_mask)
                .collect();
            return Ok(Self { page_size, phys_bases });
        }

        // Existing /proc/self/pagemap path stays as-is for THP / 2MB / 1GB:
        let _ = PageMapInspector::virtual_to_physical(base_vaddr)?;

        let mut file =
            File::open("/proc/self/pagemap").map_err(|e| format!("Failed to open /proc/self/pagemap: {}", e))?;
        let start_offset = (base_vaddr / pm_cfg.page_size) * 8;
        file.seek(SeekFrom::Start(start_offset))
            .map_err(|e| format!("Failed to seek /proc/self/pagemap: {}", e))?;

        let mut raw_bytes = vec![0u8; total_pages * 8];
        file.read_exact(&mut raw_bytes)
            .map_err(|e| format!("Failed to bulk-read /proc/self/pagemap: {}", e))?;

        let page_mask = !((page_size as u64) - 1);
        let mut phys_bases = vec![0u64; total_pages];
        let mut resident = 0usize;

        let (chunks, _) = raw_bytes.as_chunks::<8>();
        for (idx, chunk) in chunks.iter().enumerate() {
            let vaddr = base_vaddr + (idx * page_size) as u64;
            let info = PageMapFrameInfo::decode(vaddr, u64::from_le_bytes(*chunk), pm_cfg);
            if info.resident {
                phys_bases[idx] = info.physical_addr & page_mask;
                resident += 1;
            }
        }

        if resident == 0 {
            return Err("No resident pages found in /proc/self/pagemap for slab.".into());
        }

        Ok(Self { page_size, phys_bases })
    }

    #[inline]
    pub fn resolve_phys(&self, byte_offset: usize) -> Option<u64> {
        let page_idx = byte_offset / self.page_size;
        let base = *self.phys_bases.get(page_idx)?;
        if base == 0 {
            return None;
        }
        Some(base | ((byte_offset % self.page_size) as u64))
    }
}

pub struct AddressPairSamplingEngine;

impl AddressPairSamplingEngine {
    pub fn verify_residency(buffer: &HugePageBuffer) -> Result<(), String> {
        if buffer.phys_base().is_some() {
            return Ok(());
        }
        let base_vaddr = buffer.virtual_addr();
        let cfg = PageMapConfig::default();
        let raw = PageMapInspector::read_raw_entry(base_vaddr, &cfg)?;
        let info = PageMapFrameInfo::decode(base_vaddr, raw, &cfg);
        if !info.resident {
            return Err(format!(
                "Fatal: Base virtual address {:#x} is non-resident in physical RAM.",
                base_vaddr
            ));
        }
        Ok(())
    }

    fn compute_pass_bounds(total_sampled: usize, cfg: &AddressPairSamplingConfig) -> (usize, usize) {
        if total_sampled == 0 {
            return (0, 0);
        }
        let n = total_sampled as f64;
        let pct_min = ((n * (MIN_CONFLICT_PERCENTAGE / 100.0)).ceil() as usize).max(1);
        let min_bound = pct_min
            .max(MIN_CONFLICT_FLOOR.min(cfg.min_conflict_pairs))
            .min(total_sampled);
        let max_bound = ((n * (MAX_CONFLICT_PERCENTAGE / 100.0)).floor() as usize).max(min_bound);
        (min_bound, max_bound)
    }

    fn evaluate_pass(conflict_count: usize, total_sampled: usize, cfg: &AddressPairSamplingConfig) -> bool {
        if total_sampled == 0 {
            return false;
        }
        let (min_bound, max_bound) = Self::compute_pass_bounds(total_sampled, cfg);
        conflict_count >= min_bound && conflict_count <= max_bound
    }

    fn summarize_latencies(raw_latencies: &[u64]) -> (u64, u64, u64) {
        if raw_latencies.is_empty() {
            return (0, 0, 0);
        }
        let mut sorted = raw_latencies.to_vec();
        sorted.sort_unstable();
        (sorted[0], sorted[sorted.len() / 2], sorted[sorted.len() - 1])
    }

    /// # Safety
    /// Raw sampling helper when callers already hold a base pointer and slab length.
    pub unsafe fn sample_raw_latencies(
        base_ptr: *const u8,
        slab_bytes: usize,
        sample_pairs: usize,
        rounds: u64,
    ) -> Vec<u64> {
        let mut rng = rand::rng();
        let total_lines = slab_bytes / CACHE_LINE_BYTES;
        if total_lines < 2 || sample_pairs == 0 {
            return Vec::new();
        }

        let mut latencies = Vec::with_capacity(sample_pairs);
        let max_attempts = sample_pairs.saturating_mul(8).max(16);
        let mut attempts = 0usize;

        while latencies.len() < sample_pairs && attempts < max_attempts {
            attempts += 1;
            let off_a = rng.random_range(0..total_lines) * CACHE_LINE_BYTES;
            let off_b = rng.random_range(0..total_lines) * CACHE_LINE_BYTES;
            if off_a == off_b {
                continue;
            }
            let lat = unsafe { measure_clean_pair(base_ptr.add(off_a), base_ptr.add(off_b), rounds) };
            latencies.push(lat);
        }

        latencies
    }

    /// # Safety
    /// Phase-1 entry point: samples 64B cache-line pairs with resolved physical addresses
    /// and checks whether conflict hits fall within the 4%..=35% pass band.
    pub unsafe fn run_address_pair_sampling(
        buffer: &HugePageBuffer,
        config: AddressPairSamplingConfig,
    ) -> Result<AddressPairLatencyReport, String> {
        let base_vaddr = buffer.virtual_addr();
        let size_bytes = buffer.size();
        if size_bytes < CACHE_LINE_BYTES * 2 {
            return Err("Slab too small to sample distinct 64B cache-line pairs.".into());
        }
        if config.sample_pairs == 0 {
            return Err("Phase-1 sample_pairs must be greater than 0.".into());
        }

        Self::verify_residency(buffer)?;

        let pm_cfg = PageMapConfig::default();
        let pfn_cache = AddressPfnCache::load(base_vaddr, size_bytes, &pm_cfg)?;
        let base_ptr = base_vaddr as *const u8;
        let total_lines = size_bytes / CACHE_LINE_BYTES;

        let mut rng = rand::rng();
        let mut samples = Vec::with_capacity(config.sample_pairs);
        let mut conflict_samples = Vec::new();
        let mut raw_latencies = Vec::with_capacity(config.sample_pairs);

        let max_attempts = config.sample_pairs.saturating_mul(16).max(32);
        let mut attempts = 0usize;

        while samples.len() < config.sample_pairs && attempts < max_attempts {
            attempts += 1;
            let off_a = rng.random_range(0..total_lines) * CACHE_LINE_BYTES;
            let off_b = rng.random_range(0..total_lines) * CACHE_LINE_BYTES;
            if off_a == off_b {
                continue;
            }

            let (Some(phys_a), Some(phys_b)) = (pfn_cache.resolve_phys(off_a), pfn_cache.resolve_phys(off_b)) else {
                continue;
            };

            let latency_cycles = unsafe { measure_clean_pair(base_ptr.add(off_a), base_ptr.add(off_b), config.rounds) };
            let above_threshold = latency_cycles > config.threshold_cycles;

            let sample = AddressSample {
                offset_a: off_a,
                offset_b: off_b,
                phys_a,
                phys_b,
                latency_cycles,
                above_threshold,
            };

            if above_threshold {
                conflict_samples.push(sample);
            }
            raw_latencies.push(latency_cycles);
            samples.push(sample);
        }

        let (min_cycles, median_cycles, max_cycles) = Self::summarize_latencies(&raw_latencies);
        let total_sampled = samples.len();
        let conflict_count = conflict_samples.len();
        let passed = Self::evaluate_pass(conflict_count, total_sampled, &config);

        let report = AddressPairLatencyReport {
            threshold_cycles: config.threshold_cycles,
            total_sampled,
            conflict_count,
            passed,
            samples,
            conflict_samples,
            raw_latencies,
            min_cycles,
            median_cycles,
            max_cycles,
            pfn_cache,
        };

        Self::print_phase1_report(&report, &config, config.sample_pairs, config.verbose);
        Ok(report)
    }

    fn print_phase1_report(
        report: &AddressPairLatencyReport,
        config: &AddressPairSamplingConfig,
        sample_pairs: usize,
        verbose: bool,
    ) {
        let ratio = if report.total_sampled == 0 {
            0.0
        } else {
            (report.conflict_count as f64 / report.total_sampled as f64) * 100.0
        };
        let (min_bound, max_bound) = Self::compute_pass_bounds(report.total_sampled, config);

        let mut summary = BoxTable::new("ADDRESS RAW SAMPLING", ["Metric", "Value"]);
        summary.add_row(["Threshold", &format!("> {} cycles", report.threshold_cycles)]);
        summary.add_row(["Pass Band (4%..=35%)", &format!("{}..={} pairs", min_bound, max_bound)]);
        summary.add_row(["Sampled Pairs", &format!("{}", report.total_sampled)]);
        summary.add_row([
            "Conflict Hits (> Threshold)",
            &format!("{} ({:.1}%)", report.conflict_count, ratio),
        ]);
        summary.add_row([
            "Latency (Min / Med / Max)",
            &format!("{} / {} / {} cyc", report.min_cycles, report.median_cycles, report.max_cycles),
        ]);
        summary.render();

        if verbose {
            let mut rows = BoxTable::new(
                &format!("ADDRESS PAIR CONFLICT ABOVE THRESHOLD (> {} CYC)", report.threshold_cycles),
                ["#", "Phys A", "Phys B", "Phys A XOR Phys B", "Latency"],
            );

            let above_iter = report.samples.iter().filter(|s| s.above_threshold).take(sample_pairs);
            let mut shown = 0usize;

            for s in above_iter {
                shown += 1;
                rows.add_row([
                    format!("{}", shown),
                    format!("{:#012x}", s.phys_a),
                    format!("{:#012x}", s.phys_b),
                    format!("{:#012x}", s.phys_a ^ s.phys_b),
                    format!("{} cyc", s.latency_cycles),
                ]);
            }

            if shown == 0 {
                rows.add_row([
                    "-".to_string(),
                    "-".to_string(),
                    "-".to_string(),
                    "-".to_string(),
                    "-".to_string(),
                    "none > TAU".to_string(),
                ]);
            }

            rows.render();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_raw_latencies_collects_requested_count() {
        let slab = vec![0xAAu8; 64 * 128]; // 8 KB
        let lats = unsafe { AddressPairSamplingEngine::sample_raw_latencies(slab.as_ptr(), slab.len(), 12, 16) };
        assert_eq!(lats.len(), 12);
        assert!(lats.iter().all(|&c| c > 0));
    }

    #[test]
    fn pass_band_scales_across_sample_sizes() {
        let cfg = AddressPairSamplingConfig::default();
        assert_eq!(AddressPairSamplingEngine::compute_pass_bounds(256, &cfg), (16, 89));
        assert_eq!(AddressPairSamplingEngine::compute_pass_bounds(512, &cfg), (21, 179));
        assert_eq!(AddressPairSamplingEngine::compute_pass_bounds(1024, &cfg), (41, 358));
        assert_eq!(AddressPairSamplingEngine::compute_pass_bounds(2048, &cfg), (82, 716));
    }
}
