use crate::core::pagemap::PageMapInspector;
use crate::ui::box_printer::BoxPrinter;
use std::collections::HashMap;

pub struct DramAddressBitConfig {
    pub min_bit_weight_threshold: f64,
}

impl Default for DramAddressBitConfig {
    fn default() -> Self {
        Self {
            min_bit_weight_threshold: 0.65,
        }
    }
}

pub struct DramAddressBitTransformer {
    config: DramAddressBitConfig,
}

impl DramAddressBitTransformer {
    pub fn new(config: DramAddressBitConfig) -> Self {
        Self { config }
    }

    pub fn process_lanes_with_kde(
        &self,
        elected_vaddrs: &[u64],
        sampled_pairs_with_pdf: &[(u64, u64, u64, f64)],
        conflict_threshold: u64,
    ) -> Result<Vec<u64>, String> {
        if elected_vaddrs.is_empty() {
            return Err("Insufficient elected lanes for Zero-Recomputation Address Bit Projection".into());
        }

        // 1. Pre-resolve PFNs into a lookup cache
        let mut pfn_cache: HashMap<u64, u64> = HashMap::new();
        for &(vaddr_a, vaddr_b, _, _) in sampled_pairs_with_pdf {
            if !pfn_cache.contains_key(&vaddr_a) {
                if let Ok((_, pfn)) = PageMapInspector::virtual_to_physical_silently(vaddr_a) {
                    pfn_cache.insert(vaddr_a, pfn);
                }
            }
            if !pfn_cache.contains_key(&vaddr_b) {
                if let Ok((_, pfn)) = PageMapInspector::virtual_to_physical_silently(vaddr_b) {
                    pfn_cache.insert(vaddr_b, pfn);
                }
            }
        }

        // 2. Accumulate weights for single PFN bits and pairwise XORs
        let mut bit_weights = [0.0f64; 64];
        let mut pair_weights = vec![vec![0.0f64; 64]; 64];
        let mut conflict_count = 0u64;

        for &(vaddr_a, vaddr_b, latency, pdf_score) in sampled_pairs_with_pdf {
            if latency >= conflict_threshold {
                conflict_count += 1;
                if let (Some(&pfn_a), Some(&pfn_b)) = (pfn_cache.get(&vaddr_a), pfn_cache.get(&vaddr_b)) {
                    let phys_a = pfn_a << 12;
                    let phys_b = pfn_b << 12;
                    let xor_delta = (phys_a ^ phys_b) & !0xFFFu64;

                    let mut active_bits = Vec::new();
                    for bit in 12..64 {
                        if (xor_delta & (1u64 << bit)) != 0 {
                            bit_weights[bit] += pdf_score;
                            active_bits.push(bit);
                        }
                    }

                    // Co-occurrence accumulation for multi-bit XOR functions
                    for i in 0..active_bits.len() {
                        for j in (i + 1)..active_bits.len() {
                            let b1 = active_bits[i];
                            let b2 = active_bits[j];
                            pair_weights[b1][b2] += pdf_score;
                            pair_weights[b2][b1] += pdf_score;
                        }
                    }
                }
            }
        }

        // 3. Normalize Bit Attention Weights (0.0 to 1.0)
        let max_weight = bit_weights.iter().cloned().fold(0.0f64, f64::max).max(1e-6);
        let normalized_weights: Vec<f64> = bit_weights
            .iter()
            .map(|&w| (w / max_weight).max(0.0))
            .collect();

        // 4. Extract Physical Bank Decoding Bitmasks (Single & XOR Multi-Bit)
        let mut extracted_masks = Vec::new();
        let mut used_bits = [false; 64];

        // First pass: Detect correlated XOR pairs
        for b1 in 12..64 {
            if normalized_weights[b1] >= self.config.min_bit_weight_threshold && !used_bits[b1] {
                let mut xor_mask = 1u64 << b1;
                for b2 in (b1 + 1)..64 {
                    if normalized_weights[b2] >= self.config.min_bit_weight_threshold && !used_bits[b2] {
                        let pair_norm = pair_weights[b1][b2] / max_weight;
                        if pair_norm >= 0.50 {
                            xor_mask |= 1u64 << b2;
                            used_bits[b2] = true;
                        }
                    }
                }
                extracted_masks.push(xor_mask);
                used_bits[b1] = true;
            }
        }

        // 5. Render Telemetry via BoxPrinter
        let trans_ui = BoxPrinter::new(85);
        trans_ui.header("DRAM ADDRESS BIT TRANSFORMER: EMPIRICAL BIT MATRIX");
        trans_ui.row("Processed Samples", &format!("{} pairs", sampled_pairs_with_pdf.len()));
        trans_ui.row("Conflict Pair Count", &format!("{} pairs", conflict_count));
        trans_ui.row("Cached PFN Lookups", &format!("{} addresses", pfn_cache.len()));
        trans_ui.row("KDE Valley Threshold (tau)", &format!("{} cycles", conflict_threshold));
        trans_ui.row("Active Bit Cutoff Threshold", &format!("{:.2}", self.config.min_bit_weight_threshold));
        trans_ui.row("Resolved DRAM Bank Masks", &format!("{} masks", extracted_masks.len()));
        trans_ui.divider();

        for (idx, &mask) in extracted_masks.iter().enumerate() {
            let label = format!("  |- DRAM Mask [{}]", idx);
            let active_bits = Self::active_bit_indices(mask);
            let val_str = format!("{:#018x} (Active Bits: {:?})", mask, active_bits);
            trans_ui.row(&label, &val_str);
        }
        trans_ui.footer();

        Ok(extracted_masks)
    }

    fn active_bit_indices(mask: u64) -> Vec<u32> {
        (0..64).filter(|&bit| (mask & (1u64 << bit)) != 0).collect()
    }
}