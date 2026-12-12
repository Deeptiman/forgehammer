use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::PageMapConfig;
use crate::mining::address_pair_sampling::{Address, AddressPfnCache, AddressSample};
use crate::ui::box_table::BoxTable;
use rand::seq::SliceRandom;

const MIN_DRAM_BIT: usize = 6;
const CACHE_LINE_OFFSET_MASK: u64 = 0x3F;
const MIN_EVEN_PARITY_RATIO: f64 = 0.85;
const MIN_ISOLATED_HIT_RATIO: f64 = 0.15;
const MAX_SUPPORTED_BANK_BITS: usize = 12;
const RANSAC_SUBSET_TRIALS: usize = 64;
const RANSAC_SUBSET_SIZE: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BasisRow {
    pivot_bit: usize,
    row_bits: u64,
}

#[derive(Clone, Debug)]
pub struct BankAddressFunctions {
    pub xor_masks: Vec<u64>,
}

impl BankAddressFunctions {
    pub fn from_masks(masks: Vec<u64>) -> Result<Self, String> {
        let normalized = normalize_independent_masks(&masks, MAX_SUPPORTED_BANK_BITS);
        if normalized.is_empty() {
            return Err("Provided bank XOR mask list is empty or linearly dependent".into());
        }
        Ok(Self {
            xor_masks: normalized,
        })
    }

    pub fn from_elected_samples(
        elected_samples: &[AddressSample],
        max_column_bit: usize,
        verbose: bool,
    ) -> Result<Self, String> {
        let deltas = collect_sample_deltas(elected_samples);
        let rref_basis = reduce_to_rref(&deltas, MIN_DRAM_BIT, max_column_bit);
        if verbose {
            print_rref_matrix(&rref_basis, MIN_DRAM_BIT, max_column_bit);
        }

        let mut candidates = extract_column_masks(&rref_basis, MIN_DRAM_BIT, max_column_bit);

        // If full-set RREF hits near-full rank due to timing outliers, sample smaller
        // subsets so clean low-rank subspaces can expose multi-bit nullspace masks.
        if candidates.len() < 3 && deltas.len() > RANSAC_SUBSET_SIZE {
            let subset_candidates =
                recover_subset_nullspace_masks(&deltas, MIN_DRAM_BIT, max_column_bit);
            candidates.extend(subset_candidates);
        }

        if !deltas.is_empty() {
            let delta_count = deltas.len() as f64;
            for row in &rref_basis {
                let bit = 1u64 << row.pivot_bit;
                if candidates.iter().any(|&m| (m & bit) != 0) {
                    continue;
                }
                let hits = deltas.iter().filter(|&&d| (d & bit) != 0).count() as f64;
                let ratio = hits / delta_count;
                if ratio >= MIN_ISOLATED_HIT_RATIO {
                    candidates.push(bit);
                }
            }
        }

        let xor_masks = select_valid_independent_masks(&candidates, &deltas, MAX_SUPPORTED_BANK_BITS);

        if xor_masks.len() < 3 {
            return Err(format!(
                "Recovered only {} bank XOR masks dynamically (expected >= 3); increase --samples or pass explicit masks from caller",
                xor_masks.len()
            ));
        }

        Ok(Self { xor_masks })
    }

    #[inline]
    pub fn bank_signature(&self, phys_addr: u64) -> usize {
        let mut signature = 0usize;
        for (column_bit, &mask) in self.xor_masks.iter().enumerate() {
            let parity = ((phys_addr & mask).count_ones() & 1) as usize;
            signature |= parity << column_bit;
        }
        signature
    }
}

#[derive(Clone, Debug)]
pub struct BankSignatureBucket {
    pub signature: usize,
    pub addresses: Vec<Address>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase3Verdict {
    Passed,
    Warn,
    Failed,
}

impl Phase3Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "PASSED",
            Self::Warn => "WARN",
            Self::Failed => "FAILED",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BankPoolConfig {
    pub max_column_bit: usize,
    pub stride_bytes: usize,
    pub addresses_per_bank: usize,
    /// Optional caller-supplied masks resolved in `main.rs` (e.g. AMD DDR4 example preset).
    /// When `None`, `BankPoolBuilder` builds masks dynamically via GF(2) RREF.
    pub preset_masks: Option<Vec<u64>>,
    pub verbose: bool,
}

impl Default for BankPoolConfig {
    fn default() -> Self {
        Self {
            max_column_bit: 28,
            stride_bytes: 64,
            addresses_per_bank: 32,
            preset_masks: None,
            verbose: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BankPoolReport {
    pub functions: BankAddressFunctions,
    pub buckets: Vec<BankSignatureBucket>,
    pub bank_pool: Vec<Address>,
    pub non_empty_buckets: usize,
    pub verdict: Phase3Verdict,
    pub verdict_reason: &'static str,
}

pub struct BankPoolBuilder;

impl BankPoolBuilder {
    pub fn build_from_elected(
        buffer: &HugePageBuffer,
        elected_samples: &[AddressSample],
        config: BankPoolConfig,
        cached_pfn: Option<&AddressPfnCache>,
    ) -> Result<BankPoolReport, String> {
        let functions = match config.preset_masks {
            Some(masks) => BankAddressFunctions::from_masks(masks)?,
            None => BankAddressFunctions::from_elected_samples(
                elected_samples,
                config.max_column_bit,
                config.verbose,
            )?,
        };

        let buckets = Self::partition_slab(
            buffer,
            &functions,
            config.stride_bytes.max(4096),
            config.addresses_per_bank.max(128),
            cached_pfn,
        )?;

        let non_empty_buckets = buckets.iter().filter(|b| !b.addresses.is_empty()).count();
        let bank_pool: Vec<Address> = buckets
            .iter()
            .flat_map(|b| b.addresses.iter().copied()).collect();

        let (verdict, verdict_reason) = if bank_pool.is_empty() || non_empty_buckets == 0 {
            (Phase3Verdict::Failed, "no addresses populated in bank pool")
        } else if non_empty_buckets < (buckets.len() / 2).max(1)
            || bank_pool.len() < config.addresses_per_bank.max(4)
        {
            (Phase3Verdict::Warn, "sparse bank signature coverage")
        } else {
            (Phase3Verdict::Passed, "bank signatures and pool populated")
        };

        if config.verbose {
            Self::print_buckets(&buckets, &functions, config.addresses_per_bank);
        }

        Ok(BankPoolReport {
            functions,
            buckets,
            bank_pool,
            non_empty_buckets,
            verdict,
            verdict_reason,
        })
    }

    pub fn partition_slab(
        buffer: &HugePageBuffer,
        functions: &BankAddressFunctions,
        stride_bytes: usize,
        addresses_per_bank: usize,
        cached_pfn: Option<&AddressPfnCache>,
    ) -> Result<Vec<BankSignatureBucket>, String> {
        let num_banks = 1usize << functions.xor_masks.len();
        let mut bank_signature_bucket: Vec<BankSignatureBucket> = (0..num_banks)
            .map(|signature| BankSignatureBucket {
                signature,
                addresses: Vec::with_capacity(addresses_per_bank),
            }).collect();

        let base_vaddr = buffer.virtual_addr();
        let base_ptr = base_vaddr as *const u8;
        let size_bytes = buffer.size();

        let owned_cache;
        let pfn_lookup = match cached_pfn {
            Some(cache) => cache,
            None => {
                let pm_cfg = PageMapConfig::default();
                owned_cache = AddressPfnCache::load(base_vaddr, size_bytes, &pm_cfg)?;
                &owned_cache
            }
        };

        let mut offset = 0usize;
        while offset < size_bytes {
            if bank_signature_bucket.iter().all(|b| b.addresses.len() >= addresses_per_bank) {
                break;
            }
            if let Some(phys_addr) = pfn_lookup.resolve_phys(offset) {
                let signature = functions.bank_signature(phys_addr);
                if signature < bank_signature_bucket.len() && bank_signature_bucket[signature].addresses.len() < addresses_per_bank {
                    bank_signature_bucket[signature].addresses.push(Address {
                        virtual_addr: unsafe { base_ptr.add(offset) },
                        physical_addr: phys_addr,
                        page_offset: offset,
                    });
                }
            }
            offset = offset.saturating_add(stride_bytes);
        }
        Ok(bank_signature_bucket)
    }

    pub fn print_buckets(
        buckets: &[BankSignatureBucket],
        functions: &BankAddressFunctions,
        max_per_bucket: usize,
    ) {
        let sig_bits = functions.xor_masks.len().max(1);
        let mut table = BoxTable::new(
            "PHASE-3: BANK POOL PARTITIONED BY SIGNATURE",
            [
                "#",
                "Signature (Dec)",
                "Signature (Bin)",
                "Count",
                "Target",
                "First Virtual Addr",
                "First Physical Addr",
                "Offset Range",
            ],
        );

        for (idx, bucket) in buckets.iter().enumerate() {
            let count = bucket.addresses.len();
            let sig_bin = format!("0b{:0width$b}", bucket.signature, width = sig_bits);

            let (first_virt, first_phys, offset_span) =
                match (bucket.addresses.first(), bucket.addresses.last()) {
                    (Some(first), Some(last)) => (
                        format!("{:#016x}", first.virtual_addr as usize),
                        format!("{:#018x}", first.physical_addr),
                        format!("{:#x} .. {:#x}", first.page_offset, last.page_offset),
                    ),
                    _ => (String::from("-"), String::from("-"), String::from("empty")),
                };

            table.add_row([
                format!("{}", idx + 1),
                format!("B{:02} -> ({})", bucket.signature, bucket.signature),
                sig_bin,
                format!("{}", count),
                format!("{}", max_per_bucket),
                first_virt,
                first_phys,
                offset_span,
            ]);
        }

        table.render();
    }
}

fn collect_sample_deltas(elected_samples: &[AddressSample]) -> Vec<u64> {
    let raw_count = elected_samples.len();
    let mut zero_or_cl_only = 0usize;
    let mut union_bits = 0u64;

    let deltas: Vec<u64> = elected_samples
        .iter()
        .filter_map(|s| {
            let delta = (s.phys_a ^ s.phys_b) & !CACHE_LINE_OFFSET_MASK;
            if delta == 0 {
                zero_or_cl_only += 1;
                None
            } else {
                union_bits |= delta;
                Some(delta)
            }
        })
        .collect();

    eprintln!(
        "[RREF-IN] elected_samples={} -> non_zero_deltas={} (dropped_zero_or_cl={}), union_mask={:#018x}, first_3={:?}",
        raw_count,
        deltas.len(),
        zero_or_cl_only,
        union_bits,
        &deltas[..deltas.len().min(3)]
    );

    deltas
}

fn reduce_to_rref(rows: &[u64], min_column_bit: usize, max_column_bit: usize) -> Vec<BasisRow> {
    let total_cols = max_column_bit.saturating_sub(min_column_bit) + 1;
    let col_window_mask = if total_cols >= 64 {
        u64::MAX
    } else {
        ((1u64 << total_cols) - 1) << min_column_bit
    };

    let mut row_vec: Vec<u64> = rows.to_vec();
    let mut basis: Vec<BasisRow> = Vec::new();
    let mut free_cols: Vec<usize> = Vec::new();

    for column_bit in min_column_bit..=max_column_bit {
        let column_bit_mask = 1u64 << column_bit;

        let Some(pivot_row_idx) = row_vec.iter().position(|&r| (r & column_bit_mask) != 0) else {
            free_cols.push(column_bit);
            continue;
        };

        let pivot_row = row_vec.swap_remove(pivot_row_idx);
        for row in &mut row_vec {
            if (*row & column_bit_mask) != 0 {
                *row ^= pivot_row;
            }
        }

        for existing in &mut basis {
            if (existing.row_bits & column_bit_mask) != 0 {
                existing.row_bits ^= pivot_row;
            }
        }

        basis.push(BasisRow {
            pivot_bit: column_bit,
            row_bits: pivot_row,
        });
    }

    let leftover_outside_window: u64 = row_vec
        .iter()
        .copied()
        .fold(0u64, |acc, r| acc | (r & !col_window_mask));

    eprintln!(
        "[RREF-OUT] cols={}..={} (span={}) | input_rows={} | rank/pivots={} | free_cols({}): {:?} | leftover_rows={} | leftover_outside_window={:#018x}",
        min_column_bit,
        max_column_bit,
        total_cols,
        rows.len(),
        basis.len(),
        free_cols.len(),
        free_cols,
        row_vec.len(),
        leftover_outside_window
    );

    basis
}


fn extract_column_masks(
    basis: &[BasisRow],
    min_column_bit: usize,
    max_column_bit: usize,
) -> Vec<u64> {
    let mut column_masks = Vec::new();

    for column_bit in min_column_bit..=max_column_bit {
        if basis.iter().any(|b| b.pivot_bit == column_bit) {
            continue;
        }

        let mut xor_mask = 1u64 << column_bit;
        for row in basis {
            if (row.row_bits & (1u64 << column_bit)) != 0 {
                xor_mask |= 1u64 << row.pivot_bit;
            }
        }

        if xor_mask.count_ones() >= 2 {
            column_masks.push(xor_mask);
        }
    }

    column_masks
}

fn recover_subset_nullspace_masks(
    deltas: &[u64],
    min_column_bit: usize,
    max_column_bit: usize,
) -> Vec<u64> {
    let mut rng = rand::rng();
    let mut indices: Vec<usize> = (0..deltas.len()).collect();
    let mut found = Vec::new();
    let k = RANSAC_SUBSET_SIZE.min(deltas.len());

    for _ in 0..RANSAC_SUBSET_TRIALS {
        indices.shuffle(&mut rng);
        let subset: Vec<u64> = indices[..k].iter().map(|&idx| deltas[idx]).collect();
        let sub_basis = reduce_to_rref(&subset, min_column_bit, max_column_bit);
        found.extend(extract_column_masks(&sub_basis, min_column_bit, max_column_bit));
    }

    found.sort_unstable();
    found.dedup();
    found
}

fn even_parity_ratio(deltas: &[u64], mask: u64) -> f64 {
    if deltas.is_empty() {
        return 1.0;
    }
    let even_count = deltas
        .iter()
        .filter(|&&d| ((d & mask).count_ones() & 1) == 0)
        .count() as f64;
    even_count / (deltas.len() as f64)
}

fn normalize_independent_masks(masks: &[u64], max_bits: usize) -> Vec<u64> {
    let mut basis_rows: Vec<u64> = Vec::new();
    let mut independent = Vec::new();

    for &mask in masks {
        if mask == 0 || independent.len() >= max_bits {
            continue;
        }
        let mut reduced = mask;
        for &b in &basis_rows {
            let msb_bit = 1u64 << (63 - b.leading_zeros());
            if (reduced & msb_bit) != 0 {
                reduced ^= b;
            }
        }
        if reduced != 0 {
            basis_rows.push(reduced);
            basis_rows.sort_unstable_by_key(|&r| std::cmp::Reverse(r.leading_zeros()));
            independent.push(mask);
        }
    }

    independent
}

fn select_valid_independent_masks(
    candidates: &[u64],
    deltas: &[u64],
    max_bits: usize,
) -> Vec<u64> {
    let mut scored: Vec<(f64, u64)> = candidates
        .iter()
        .copied()
        .filter(|&m| m != 0 && m.count_ones() >= 2)
        .map(|m| (even_parity_ratio(deltas, m), m))
        .filter(|&(ratio, _)| ratio >= MIN_EVEN_PARITY_RATIO)
        .collect();

    scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let ranked_masks: Vec<u64> = scored.into_iter().map(|(_, m)| m).collect();
    normalize_independent_masks(&ranked_masks, max_bits)
}

fn format_binary_nibbles(val: u64, max_col_bit: usize) -> String {
    let total_column_bits = ((max_col_bit + 4) & !3).max(32);
    let mut out = String::with_capacity(2 + total_column_bits + (total_column_bits / 4));
    out.push_str("0b");

    for column_bit in (0..total_column_bits).rev() {
        if column_bit != total_column_bits - 1 && (column_bit + 1) % 4 == 0 {
            out.push('_');
        }
        out.push(if (val & (1u64 << column_bit)) != 0 { '1' } else { '0' });
    }
    out
}

fn print_rref_matrix(basis: &[BasisRow], min_col_bit: usize, max_col_bit: usize) {
    let bit_header: String = (min_col_bit..=max_col_bit)
        .rev()
        .map(|b| format!("{:02}", b))
        .collect::<Vec<_>>()
        .join(" ");

    let mut table = BoxTable::new(
        "GF(2) REDUCED ROW ECHELON FORM (RREF) BASIS MATRIX",
        ["#", "Pivot", &bit_header, "Hex Row", "Binary Row", "Set Bits"],
    );

    for (idx, row) in basis.iter().enumerate() {
        let bit_cells: String = (min_col_bit..=max_col_bit)
            .rev()
            .map(|column_bit| {
                if (row.row_bits & (1u64 << column_bit)) != 0 {
                    " 1"
                } else {
                    " ·"
                }
            })
            .collect::<Vec<_>>()
            .join(" ");

        let set_bits: Vec<String> = (min_col_bit..=max_col_bit)
            .filter(|&b| (row.row_bits & (1u64 << b)) != 0)
            .map(|b| format!("{}", b)).collect();

        table.add_row([
            format!("{}", idx + 1),
            format!("b{:02}", row.pivot_bit),
            bit_cells,
            format!("{:#010x}", row.row_bits),
            format_binary_nibbles(row.row_bits, max_col_bit),
            set_bits.join(", "),
        ]);
    }

    table.render();
}