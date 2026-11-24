use crate::mining::bank_discovery::BankPool;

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
    pub fn decode_from_pools(pools: &[BankPool], max_bit: usize) -> Self {
        let deltas = collect_same_bank_deltas(pools);
        let rref_basis = reduce_to_rref(deltas, MIN_DRAM_BIT, max_bit);
        let mut xor_masks = extract_coupled_masks(&rref_basis, MIN_DRAM_BIT, max_bit);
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

fn reduce_to_rref(mut rows: Vec<u64>, min_bit: usize, max_bit: usize) -> Vec<BasisRow> {
    let mut basis: Vec<BasisRow> = Vec::new();

    for bit in min_bit..=max_bit {
        let bit_flag = 1u64 << bit;

        let Some(pivot_idx) = rows.iter().position(|&r| (r & bit_flag) != 0) else  {
            continue;
        };

        let pivot_row = rows.swap_remove(pivot_idx);

        for row in &mut rows {
            if (*row & bit_flag) != 0 {
                *row ^= pivot_row;
            }
        }

        for existing in &mut basis {
            if (existing.row_bits & bit_flag) != 0 {
                existing.row_bits ^= pivot_row;
            }
        }

        basis.push(BasisRow{
            pivot_bit: bit,
            row_bits: pivot_row,
        });
    }
    basis
}

fn extract_coupled_masks(basis: &[BasisRow], min_bit: usize, max_bit: usize) -> Vec<u64> {
    let mut masks = Vec::new();

    for row_bit in min_bit..=max_bit {
        let is_pivot_row = basis.iter().any(|b| b.pivot_bit == row_bit);
        if is_pivot_row {
            continue;
        }

        let row_bit_flag = 1u64 << row_bit;
        let mut xor_mask = row_bit_flag;

        for row in basis {
            if (row.row_bits & row_bit_flag) != 0 {
                xor_mask |= 1u64 << row.pivot_bit;
            }
        }

        if xor_mask.count_ones() >= 2 {
            masks.push(xor_mask);
        }
    }
    masks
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

