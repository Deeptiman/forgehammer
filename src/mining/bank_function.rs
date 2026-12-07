use crate::mining::bank_discovery::BankPool;
use crate::ui::box_table::BoxTable;

const MIN_DRAM_BIT: usize = 6;
const CACHE_LINE_OFFSET_MASK: u64 = 0x3F;
const MIN_EVEN_PARITY_RATIO: f64 = 0.85;
const MIN_ISOLATED_HIT_RATIO: f64 = 0.15;

pub const DEFAULT_BS_MASKS: [u64; 4] = [
    0x02228000,
    0x04450000,
    0x11104000,
    0x00003000,
];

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
    pub fn from_masks(masks: Vec<u64>) -> Self {
        Self { xor_masks: masks }
    }

    pub fn decode_from_pools(
        pools: &[BankPool],
        max_column_bit: usize,
        use_bs_masks: bool,
    ) -> Result<Self, String> {
        if use_bs_masks {
            return Ok(Self {
                xor_masks: DEFAULT_BS_MASKS.to_vec(),
            });
        }

        let deltas = collect_same_bank_deltas(pools);
        let rref_basis = reduce_to_rref(&deltas, MIN_DRAM_BIT, max_column_bit);
        print_rref_matrix(&rref_basis, MIN_DRAM_BIT, max_column_bit);

        let mut candidates = extract_coupled_masks(&rref_basis, MIN_DRAM_BIT, max_column_bit);

        // Also check single-bit pivots that show high activation across deltas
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
                    println!("  [+] isolated pivot b{} ratio {:.2}", row.pivot_bit, ratio);
                    candidates.push(bit);
                }
            }
        }

        let xor_masks = filter_and_dedup_masks(&candidates, &deltas);

        if xor_masks.len() < 3 {
            println!(" [+] XOR Mask is less than 3, very small count");
            return Err(format!(
                "Recovered only {} bank XOR masks (expected >= 3); increase --samples or --targets-per-bank or pass --bs-masks",
                xor_masks.len()
            ));
        }

        Ok(Self { xor_masks })
    }

    #[inline]
    pub fn bank_signature(&self, phys_addr: u64) -> usize {
        let mut sig = 0usize;
        for (i, &mask) in self.xor_masks.iter().enumerate() {
            let parity = ((phys_addr & mask).count_ones() & 1) as usize;
            sig |= parity << i;
        }
        sig
    }
}

fn collect_same_bank_deltas(pools: &[BankPool]) -> Vec<u64> {
    let mut deltas = Vec::new();
    for pool in pools {
        let Some((anchor, others)) = pool.members.split_first() else {
            continue;
        };
        for member in others {
            let delta = (member.phys_addr ^ anchor.phys_addr) & !CACHE_LINE_OFFSET_MASK;
            if delta != 0 {
                deltas.push(delta);
            }
        }
    }
    deltas
}

fn reduce_to_rref(rows: &[u64], min_column_bit: usize, max_column_bit: usize) -> Vec<BasisRow> {
    let mut working: Vec<u64> = rows.to_vec();
    let mut basis: Vec<BasisRow> = Vec::new();

    for column_bit in min_column_bit..=max_column_bit {
        let column_bit_mask = 1u64 << column_bit;

        let Some(pivot_row_idx) = working.iter().position(|&r| (r & column_bit_mask) != 0) else {
            continue;
        };

        let pivot_row = working.swap_remove(pivot_row_idx);
        for row in &mut working {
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

    basis
}

fn extract_coupled_masks(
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

fn filter_and_dedup_masks(candidates: &[u64], deltas: &[u64]) -> Vec<u64> {
    let mut valid: Vec<u64> = candidates
        .iter()
        .copied()
        .filter(|&m| m != 0 && m.count_ones() >= 2)
        .filter(|&m| even_parity_ratio(deltas, m) >= MIN_EVEN_PARITY_RATIO)
        .collect();

    valid.sort_unstable();
    valid.dedup();
    valid
}

fn format_binary_nibbles(val: u64, max_col_bit: usize) -> String {
    let total_bits = ((max_col_bit + 4) & !3).max(32);
    let mut out = String::with_capacity(2 + total_bits + (total_bits / 4));
    out.push_str("0b");

    for bit in (0..total_bits).rev() {
        if bit != total_bits - 1 && (bit + 1) % 4 == 0 {
            out.push('_');
        }
        out.push(if (val & (1u64 << bit)) != 0 { '1' } else { '0' });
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
            .map(|b| {
                if (row.row_bits & (1u64 << b)) != 0 {
                    " 1"
                } else {
                    " ·"
                }
            })
            .collect::<Vec<_>>()
            .join(" ");

        let set_bits: Vec<String> = (min_col_bit..=max_col_bit)
            .filter(|&b| (row.row_bits & (1u64 << b)) != 0)
            .map(|b| format!("{}", b))
            .collect();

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_masks_are_preserved_verbatim() {
        let baf = BankAddressFunctions::decode_from_pools(&[], 28, true).unwrap();
        assert_eq!(baf.xor_masks, DEFAULT_BS_MASKS);
    }

    #[test]
    fn signature_matches_expected_parity() {
        let baf = BankAddressFunctions::from_masks(vec![0x00003000]);
        // Bits 12 and 13 both set -> popcount = 2 -> even parity (0)
        assert_eq!(baf.bank_signature(0x00003000), 0);
        // Only bit 12 set -> popcount = 1 -> odd parity (1)
        assert_eq!(baf.bank_signature(0x00001000), 1);
    }
}