use std::collections::BTreeSet;
use crate::mining::address_pair_sampling::Address;
use crate::mining::bank_pool::BankPool;
use crate::timer::measure_clean_pair;
use crate::ui::box_printer::BoxPrinter;
use crate::ui::box_table::BoxTable;

const MIN_DRAM_BIT: usize = 6;
const CACHE_LINE_OFFSET_MASK: u64 = 0x3F;

const MIN_COMPLETE_POOL_MEMBERS: usize = 32;

#[derive(Clone, Copy, Debug)]
struct BasisRow {
    pivot_bit: usize,
    row_bits: u64,
}

#[derive(Clone, Debug)]
pub struct BankAddressFunctions {
    pub xor_masks: Vec<u64>,
}

impl BankAddressFunctions {
    pub fn decode_from_pools(pools: &[BankPool], max_column_bit: usize) -> Self {
        let deltas = collect_same_bank_deltas(pools, MIN_DRAM_BIT, max_column_bit);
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

fn pool_anchor_deltas(pool: &BankPool) -> Vec<u64> {
    let Some((anchor, others)) = pool.members.split_first() else {
        return Vec::new();
    };
    others.iter()
        .map(|member| {
            (member.physical_addr ^ anchor.physical_addr) & !CACHE_LINE_OFFSET_MASK
        })
        .filter(|&changed_bits| changed_bits != 0)
        .collect()
}

fn collect_same_bank_deltas(
    pools: &[BankPool],
    min_column_bit: usize,
    max_column_bit: usize,
) -> Vec<u64> {
    let mut scored: Vec<(usize, usize, Vec<u64>)> = Vec::new();

    for pool in pools {
        if pool.members.len() < MIN_COMPLETE_POOL_MEMBERS {
            println!(
                "[GF2-FILTER] B{:02}: skipped (members={} < {})",
                pool.bank_id,
                pool.members.len(),
                MIN_COMPLETE_POOL_MEMBERS
            );
            continue;
        }

        let pool_deltas = pool_anchor_deltas(pool);
        if pool_deltas.is_empty() {
            continue;
        }

        let rank = reduce_to_rref(pool_deltas.clone(), min_column_bit, max_column_bit).len();
        scored.push((pool.bank_id, rank, pool_deltas));
    }

    let Some(clean_rank) = scored.iter().map(|(_, rank, _)| *rank).min() else {
        return Vec::new();
    };

    let mut deltas = Vec::new();
    for (bank_id, rank, pool_deltas) in scored {
        if rank <= clean_rank {
            println!("[GF2-FILTER] B{:02}: kept (rank={})", bank_id, rank);
            deltas.extend(pool_deltas);
        } else {
            println!(
                "[GF2-FILTER] B{:02}: dropped outlier (rank={} > clean_rank={})",
                bank_id, rank, clean_rank
            );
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

fn extract_coupled_masks(
    basis: &[BasisRow],
    min_column_bit: usize,
    max_column_bit: usize,
) -> Vec<u64> {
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

pub fn print_recovered_bank_xor_masks(pools: &[BankPool], targets_per_bank: usize, xor_masks: &[u64]) {
    let ui = BoxPrinter::new(123);
    ui.header("RECOVERED BANK XOR HASH FUNCTIONS");
    ui.row("Initial Clustered Pools", &format!("{} banks", pools.len()));
    ui.row("Targets / Bank Pool", &format!("{} addresses", targets_per_bank));
    ui.row("Recovered XOR Masks", &format!("{}", xor_masks.len()));

    if xor_masks.is_empty() {
        ui.row("Signature", "none (no coupled masks recovered)");
        ui.footer();
        return;
    }

    let mask_count = xor_masks.len();
    let formula = format!(
        "sig = Σ_XOR_MASKS{{i=0..{}}} [ ((phys_addr & mask[i]).count_ones() & 1) << i ]  (0..{} banks)",
        mask_count - 1,
        (1usize << mask_count) - 1
    );
    ui.row("Signature", &formula);

    for (i, &mask) in xor_masks.iter().enumerate() {
        let bits: Vec<u32> = (0..64).filter(|&b| ((mask >> b) & 1) == 1).collect();
        ui.row(
            &format!(" Bank/Rank Mask [{i}]"),
            &format!("{:#010x} (bits {:?})", mask, bits),
        );
    }
    ui.footer();
}

#[derive(Clone, Copy, Debug)]
pub struct Phase3GateThresholds {
    pub min_pure_pools: usize,
    pub same_sig_min_ratio: f64,
    pub diff_sig_min_ratio: f64,
}

impl Default for Phase3GateThresholds {
    fn default() -> Self {
        Self {
            min_pure_pools: 6,
            same_sig_min_ratio: 0.90,
            diff_sig_min_ratio: 0.85,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Phase3GateReport {
    pub passed: bool,
    pub pure_kept_pools: usize,
    pub distinct_signatures: usize,
    pub same_sig_conflict_hits: usize,
    pub same_sig_trials: usize,
    pub diff_sig_clean_hits: usize,
    pub diff_sig_trials: usize,
}

#[derive(Default)]
struct TimingCounts {
    same_sig_conflict_hits: usize,
    same_sig_trials: usize,
    diff_sig_clean_hits: usize,
    diff_sig_trials: usize,
}

pub fn evaluate_recovered_address_functions(
    funcs: &BankAddressFunctions,
    pools: &[BankPool],
    targets_per_bank: usize,
    tau: u64,
    rounds: u64,
    expected_masks: usize,
    thresholds: Phase3GateThresholds,
) -> Phase3GateReport {
    let min_members = targets_per_bank.max(2);
    let (pure_kept_pools, distinct_signatures) =
        count_signature_per_pool_members(funcs, pools, min_members);

    let timing = unsafe { measure_heldout_timing(funcs, pools, tau, rounds) };

    let same_ratio = pass_ratio(timing.same_sig_conflict_hits, timing.same_sig_trials);
    let diff_ratio = pass_ratio(timing.diff_sig_clean_hits, timing.diff_sig_trials);

    // Distinct signatures cannot exceed the number of pure pools kept in this run
    let target_coverage = (1usize << expected_masks).max(1) / 2;
    let min_distinct_sigs = target_coverage.min(pure_kept_pools);

    let mask_count_ok = funcs.xor_masks.len() == expected_masks;
    let pools_ok = pure_kept_pools >= thresholds.min_pure_pools;
    let sigs_ok = distinct_signatures >= min_distinct_sigs;
    let same_ok = same_ratio >= thresholds.same_sig_min_ratio;
    let diff_ok = diff_ratio >= thresholds.diff_sig_min_ratio;

    let passed = mask_count_ok && pools_ok && sigs_ok && same_ok && diff_ok;

    if !passed {
        println!(
            "[PHASE-3 GATE DETAIL] mask_count_ok={} ({}/{}) pools_ok={} ({}/{}) sigs_ok={} ({}/{}) same_ok={} ({:.2}) diff_ok={} ({:.2})",
            mask_count_ok,
            funcs.xor_masks.len(),
            expected_masks,
            pools_ok,
            pure_kept_pools,
            thresholds.min_pure_pools,
            sigs_ok,
            distinct_signatures,
            min_distinct_sigs,
            same_ok,
            same_ratio,
            diff_ok,
            diff_ratio,
        );
    }

    Phase3GateReport {
        passed,
        pure_kept_pools,
        distinct_signatures,
        same_sig_conflict_hits: timing.same_sig_conflict_hits,
        same_sig_trials: timing.same_sig_trials,
        diff_sig_clean_hits: timing.diff_sig_clean_hits,
        diff_sig_trials: timing.diff_sig_trials,
    }
}

fn count_signature_per_pool_members(
    funcs: &BankAddressFunctions,
    pools: &[BankPool],
    min_members: usize,
) -> (usize, usize) {
    let mut pure_pools = 0usize;
    let mut seen_sigs = BTreeSet::new();

    for pool in pools {
        if pool.members.len() < min_members {
            continue;
        }
        let sigs: BTreeSet<usize> = pool
            .members
            .iter()
            .map(|m| funcs.bank_signature(m.physical_addr))
            .collect();
        if sigs.len() == 1 {
            pure_pools += 1;
            seen_sigs.extend(sigs);
        }
    }

    (pure_pools, seen_sigs.len())
}

unsafe fn measure_heldout_timing(
    funcs: &BankAddressFunctions,
    pools: &[BankPool],
    tau: u64,
    rounds: u64,
) -> TimingCounts {
    let mut counts = TimingCounts::default();

    // Prefer secondary members (index 1) so pool anchors (index 0) stay held out
    let probes: Vec<&Address> = pools
        .iter()
        .filter_map(|p| p.members.get(1).or_else(|| p.members.first()))
        .collect();

    for i in 0..probes.len() {
        for j in (i + 1)..probes.len() {
            let a = probes[i];
            let b = probes[j];
            let lat = unsafe { measure_clean_pair(a.virtual_addr, b.virtual_addr, rounds) };

            if funcs.bank_signature(a.physical_addr) == funcs.bank_signature(b.physical_addr) {
                counts.same_sig_trials += 1;
                if lat > tau {
                    counts.same_sig_conflict_hits += 1;
                }
            } else {
                counts.diff_sig_trials += 1;
                if lat <= tau {
                    counts.diff_sig_clean_hits += 1;
                }
            }
        }
    }

    counts
}

#[inline]
fn pass_ratio(hits: usize, trials: usize) -> f64 {
    if trials == 0 {
        1.0
    } else {
        hits as f64 / trials as f64
    }
}
