use std::collections::HashSet;
use std::ffi::c_void;
use std::sync::Arc;
use rand::{Rng, RngExt};

use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::{PageMapFrameInfo, PageMapInspector, PageMapConfig};
use crate::core::kde::{KdeConfig, KdeElector};
use crate::ui::box_printer::BoxPrinter;

pub struct EvaluationConfig {
    pub num_zones: usize,
    pub addresses_per_zone: usize,
    pub target_lanes: usize,
    pub kde_config: KdeConfig,
}

impl Default for EvaluationConfig {
    fn default() -> Self {
        Self {
            num_zones: 32,
            addresses_per_zone: 64,
            target_lanes: 512,
            kde_config: KdeConfig::default(),
        }
    }
}

pub struct EvaluationResult {
    pub raw_latencies: Vec<u64>,
    pub conflict_threshold: u64,
    pub peak_hit: f64,
    pub peak_conflict: f64,
    pub bandwidth: f64,
    pub high_contention_addresses: Vec<(u64, u64)>, // Key: vaddr, Val: latency
    pub elected_lanes: Vec<u64>, // Linearly independent virtual addresses
}

pub struct EvaluationEngine;

impl EvaluationEngine {
    // Execute the full DRAM hardware evaluation pipeline:
    // 1. Pagemap verification & physical residency check.
    // 2. Spatial zone grouped sampling
    // 3. Parallel clflush + rdtscp latency sweep
    // 4. KDE bimodal threshold extraction
    // 5. GF(2) Gram-Schmidt basis elimination for lane selection
    pub fn execute(huge_page_buffer: HugePageBuffer, config: EvaluationConfig) -> Result<EvaluationResult, String> {
        let base_vaddr = huge_page_buffer.virtual_addr();
        let size_bytes = huge_page_buffer.size();
        let pagemap_config = PageMapConfig::default();

        let total_pages = size_bytes / pagemap_config.page_size as usize;
        let pages_per_zone = total_pages / config.num_zones;

        // Step 1: Base Pagemap Verification
        let base_raw = PageMapInspector::read_raw_entry(base_vaddr, &pagemap_config)?;
        let base_info = PageMapFrameInfo::decode(base_vaddr, base_raw, &pagemap_config);

        if !base_info.resident {
            return Err(format!(
                "Fatal: Base virtual address {:#x} is non-resident in physical RAM.",
                base_vaddr
            ));
        }

        let eval_ui = BoxPrinter::new(83);
        eval_ui.header("EVALUATION ENGINE: GROUPED SAMPLING & TIMING SWEEP");
        eval_ui.row("Target Address Lanes", &format!("{}", config.target_lanes));
        eval_ui.row("Spatial Zones", &format!("{} zones", config.num_zones));
        eval_ui.row("Candidates / Zone", &format!("{} candidates", config.addresses_per_zone));
        eval_ui.row("Total Probed Pairs", &format!("{}", config.num_zones * config.addresses_per_zone));
        eval_ui.footer();

        // Step 2: Grouped Spatial Address Candidate Generation
        let zones: Vec<Vec<u64>> = (0..config.num_zones)
            .into_iter()
            .map(|z| {
            let mut rng = rand::rng();
            let start_page = z * pages_per_zone;
            let end_page = if z == config.num_zones - 1 {
                total_pages
            } else {
                (z + 1) * pages_per_zone
            };

                let mut candidates = Vec::with_capacity(config.addresses_per_zone);
                for _ in 0..config.addresses_per_zone {
                    let page_idx = rng.random_range(start_page..end_page);
                    let infra_offset = (rng.random_range(0..(pagemap_config.page_size/64)) * 64) as usize;
                    let vaddr = base_vaddr + (page_idx * pagemap_config.page_size as usize) as u64 + infra_offset as u64;
                    candidates.push(vaddr);
                }
                candidates
        }).collect();

        // Step 3: Parallel Timing Sweep across Spatial Zones
        let sampled_results: Vec<(u64, u64)> = zones
            .into_iter()
            .flat_map(|zone_cadidates|{
                let ref_addr = zone_cadidates[0];
                let mut pairs = Vec::with_capacity(zone_cadidates.len());
                for &cand_addr in &zone_cadidates {
                    let addr_lat = Self::probe_pair_latency(ref_addr, cand_addr);
                    pairs.push((cand_addr, addr_lat));
                }
                pairs
            }).collect();

        let raw_latencies: Vec<u64> = sampled_results.iter().map(|&(_, lat)| lat).collect();

        // Step 4: Run KDE Bimodal Valley Finder
        let kde_elector = KdeElector::new(config.kde_config);
        let (conflict_threshold, peak_hit, peak_conflict, bandwidth) = kde_elector.find_conflict_threshold(&raw_latencies);

        // Filter candidates exceeding the dynamic KDE conflict threshold
        let mut high_contention_addresses: Vec<(u64, u64)> = sampled_results
            .into_iter()
            .filter(|&(_, lat)| lat >=conflict_threshold)
            .collect();

        // Sort descending by access latency
        high_contention_addresses.sort_by(|a, b| b.1.cmp(&a.1));

        // Step 5: GF(2) Gram-Schmidt Basis Elimination
        let mut elected_lanes = Vec::with_capacity(config.target_lanes);
        let mut basis_vectors: Vec<u64> = Vec::new();

        for &(vaddr, _lat) in &high_contention_addresses {
            if elected_lanes.len() >= config.target_lanes {
                break;
            }

            if let Ok((_phys, pfn)) = PageMapInspector::virtual_to_physical_silently(vaddr) {
                let mut delta = pfn;
                for &b in &basis_vectors {
                    delta = std::cmp::min(delta, delta ^ b);
                }

                if delta != 0 {
                    basis_vectors.push(delta);
                    basis_vectors.sort_by(|a, b| b.cmp(a));
                    elected_lanes.push(vaddr);
                }
            }
        }

        // Print KDE & Basis Summary
        let kde_ui = BoxPrinter::new(83);
        kde_ui.header("KDE LATENCY VARIANCE & GF(2) ELECTION TELEMETRY");
        kde_ui.row("Probed Sample Count", &format!("{} pairs", raw_latencies.len()));
        kde_ui.row("Silverman Bandwidth (h)", &format!("{:.4}", bandwidth));
        kde_ui.row("Resolved Hit Mode (Mode 1)", &format!("{:.1} cycles", peak_hit));
        kde_ui.row("Resolved Conflict Mode (Mode 2)", &format!("{:.1} cycles", peak_conflict));
        kde_ui.row("Calculated Valley Threshold (tau)", &format!("{} cycles", conflict_threshold));
        kde_ui.row("Candidates Above Threshold", &format!("{} pairs", high_contention_addresses.len()));
        kde_ui.row("Elected Orthogonal Lanes", &format!("{} / {}", elected_lanes.len(), config.target_lanes));
        kde_ui.footer();

        Ok(EvaluationResult{
            raw_latencies,
            conflict_threshold,
            peak_hit,
            peak_conflict,
            bandwidth,
            high_contention_addresses,
            elected_lanes,
        })
    }

    #[inline(always)]
    fn probe_pair_latency(addr1: u64, addr2: u64) -> u64 {
        unsafe {
            let mut aux: u32 = 0;
            core::arch::x86_64::_mm_clflush(addr1 as *const u8);
            core::arch::x86_64::_mm_clflush(addr2 as *const u8);
            core::arch::x86_64::_mm_mfence();

            let _v1 = std::ptr::read_volatile(addr1 as *const u8);

            let t0 = core::arch::x86_64::__rdtscp(&mut aux);
            let _v2 = std::ptr::read_volatile(addr2 as *const u8);
            let t1 = core::arch::x86_64::__rdtscp(&mut aux);

            core::arch::x86_64::_mm_mfence();
            t1.wrapping_sub(t0)
        }
    }
}




