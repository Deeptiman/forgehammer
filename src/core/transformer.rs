use crate::core::pagemap::PageMapInspector;
use crate::ui::box_printer::BoxPrinter;

pub struct DramAddressBitConfig {
    pub min_bit_weight_threshold: f64,
}

impl Default for DramAddressBitConfig {
    fn default() -> Self {
        Self {
            // Normalized bit relevance cut-off (0.0 to 1.0)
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
        sampled_pairs_with_pdf: &[(u64, u64, u64, f64)], // vaddr_a, vaddr_b, latency, precomputed_pdf
        conflict_threshold: u64,
    ) -> Result<Vec<u64>, String> {
        if elected_vaddrs.is_empty() {
            return Err("Insufficient elected lanes for Zero-Recomputation Address Bit Projection".into());
        }

        let mut bit_weights = [0.0f64; 64];

        for &(vaddr_a, vaddr_b, latency, pdf_score) in sampled_pairs_with_pdf {
            if let (Ok((_, pfn_a)), Ok((_, pfn_b))) = (
                PageMapInspector::virtual_to_physical_silently(vaddr_a),
                PageMapInspector::virtual_to_physical_silently(vaddr_b),
                ) {
                let xor_delta = pfn_a ^ pfn_b;

                // Directly apply pre-computed pdf_score: High contention (+), Low contention (-)
                let weight = if latency >= conflict_threshold {
                    pdf_score
                } else {
                    -pdf_score
                };

                // Accumulate attention weight across active bit positions
                for bit in 0..64 {
                    if (xor_delta & (1u64 << bit)) != 0 {
                        bit_weights[bit] += weight
                    }
                }
            }
        }

        // Normalize Bit Attention Weights (0.0 to 1.0)
        let max_weight = bit_weights.iter().cloned().fold(0.0f64, f64::max).max(1e-6);
        let normalized_weights: Vec<f64> = bit_weights
            .iter()
            .map(|&w| (w/max_weight).max(0.0))
            .collect();

        // Extract Active DRAM Bank Decoding Bitmasks
        let mut extracted_masks = Vec::new();
        let mut current_mask = 0u64;

        for bit in 0..64 {
            if normalized_weights[bit] >= self.config.min_bit_weight_threshold {
                current_mask |= 1u64 << bit;
            } else if current_mask != 0{
                if current_mask.count_ones() >= 2 {
                    extracted_masks.push(current_mask);
                }
                current_mask = 0;
            }
        }

        if current_mask.count_ones() >= 0 {
            extracted_masks.push(current_mask);
        }

        // Render Telemetry via BoxPrinter
        let trans_ui = BoxPrinter::new(83);
        trans_ui.header("DRAM ADDRESS BIT TRANSFORMER: EMPIRICAL BIT MATRIX");
        trans_ui.row("Processed Samples", &format!("{} pairs", sampled_pairs_with_pdf.len()));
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
