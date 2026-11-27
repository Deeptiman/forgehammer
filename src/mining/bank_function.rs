use crate::mining::bank_discovery::BankPool;
use crate::ui::box_table::BoxTable;

const MIN_DRAM_BIT: usize = 6;
const CACHE_LINE_OFFSET_MASK: u64 = 0x3F;

#[derive(Clone, Copy, Debug)]
struct BasisRow {
    pivot_bit: usize,
    row_bits: u64,
}

pub struct BankAddressFunctions {
    pub xor_masks: Vec<u64>,
}

impl BankAddressFunctions {
    pub fn decode_from_pools(pools: &[BankPool], max_column_bit: usize) -> Self {
        let deltas = collect_same_bank_deltas(pools);
        let rref_basis = reduce_to_rref(deltas, MIN_DRAM_BIT, max_column_bit);
        print_rref_matrix(&rref_basis, MIN_DRAM_BIT, max_column_bit);
        let mut xor_masks = extract_coupled_masks(&rref_basis, MIN_DRAM_BIT, max_column_bit);
        canonicalize_masks(&mut xor_masks);
        Self { xor_masks }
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

fn reduce_to_rref(mut rows: Vec<u64>, min_column_bit: usize, max_column_bit: usize) -> Vec<BasisRow> {
    let mut basis: Vec<BasisRow> = Vec::new();

    for column_bit in min_column_bit..=max_column_bit {
        let column_bit_mask = 1u64 << column_bit;

        let Some(pivot_row_idx) = rows.iter().position(|&r| (r & column_bit_mask) != 0) else {
            continue;
        };

        let pivot_row = rows.swap_remove(pivot_row_idx);
        for row in &mut rows {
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

fn extract_coupled_masks(basis: &[BasisRow], min_column_bit: usize, max_column_bit: usize) -> Vec<u64> {
    let mut column_masks = Vec::new();

    for column_bit in min_column_bit..=max_column_bit {
        let is_pivot_column = basis.iter().any(|b| b.pivot_bit == column_bit);
        if is_pivot_column {
            continue;
        }

        let column_xor_mask = 1u64 << column_bit;
        let mut xor_mask = column_xor_mask;

        for row in basis {
            if (row.row_bits & column_xor_mask) != 0 {
                xor_mask |= 1u64 << row.pivot_bit;
            }
        }

        if xor_mask.count_ones() >= 2 {
            column_masks.push(xor_mask);
        }
    }
    column_masks
}

fn canonicalize_masks(masks: &mut Vec<u64>) {
    masks.sort_unstable();
    for i in 0..masks.len() {
        for j in 0..masks.len() {
            if i != j && (masks[j] ^ masks[i]).count_ones() < masks[j].count_ones() {
                masks[j] ^= masks[i];
            }
        }
    }
    masks.retain(|&m| m != 0);
    masks.sort_unstable();
    masks.dedup();
}

fn format_binary_nibbles(val: u64, max_col_bit: usize) -> String {
    // Round bit width up to a multiple of 4 (minimum 32 bits to match 8-digit hex)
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
            .map(|b| if (row.row_bits & (1u64 << b)) != 0 { " 1" } else { " ·" })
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
