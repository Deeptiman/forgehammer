use std::collections::BTreeSet;
use crate::mining::address_pair_sampling::Address;
use crate::mining::bank_pool::BankPool;
use crate::timer::measure_clean_pair;
use crate::ui::box_printer::BoxPrinter;
use crate::ui::box_table::BoxTable;

const MIN_DRAM_BIT: usize = 6;
const CACHE_LINE_OFFSET_MASK: u64 = 0x3F;

const MIN_COMPLETE_POOL_MEMBERS: usize = 32;

/// A single reduced row in the GF(2) Reduced Row Echelon Form (RREF) basis.
///
/// `pivot_bit` is the bit index where this basis row owns a leading `1`,
/// and `row_bits` holds the full GF(2) bit-vector after elimination across pivot columns.
#[derive(Clone, Copy, Debug)]
struct BasisRow {
    pivot_bit: usize,
    row_bits: u64,
}

/// Recovered GF(2) linear bank-selection masks (`sig = parity(phys_addr & mask[i]) << i`).
#[derive(Clone, Debug)]
pub struct BankAddressFunctions {
    /// Independent XOR parity masks over physical address bits.
    pub xor_masks: Vec<u64>,
}

impl BankAddressFunctions {
    /// Recovers bank XOR hash masks from timing-clustered same-bank pools:
    /// 1. Local sweep scores each pool's GF(2) rank to filter out noisy/outlier pools.
    /// 2. Global sweep runs RREF over combined clean deltas to build `BasisRow`s.
    /// 3. Non-pivot columns give coupled XOR masks, simplified to the fewer set bits.
    pub fn decode_from_pools(pools: &[BankPool], max_column_bit: usize) -> Self {
        let clean_deltas = collect_clean_bank_deltas(pools, MIN_DRAM_BIT, max_column_bit);
        let row_basis = apply_rref(clean_deltas, MIN_DRAM_BIT, max_column_bit);
        let mut xor_masks = extract_masks_with_multiple_address_bits(&row_basis, MIN_DRAM_BIT, max_column_bit);
        normalize_extracted_masks(&mut xor_masks);

        print_rref_matrix(&row_basis, MIN_DRAM_BIT, max_column_bit);
        Self { xor_masks }
    }

    /// Computes the bank signature for a physical address by taking the GF(2) parity
    /// (XOR-sum of set bits) under each recovered mask.
    #[inline]
    pub fn bank_signature(&self, phys_addr: u64) -> usize {
        let mut signature = 0usize;
        for (i, &mask) in self.xor_masks.iter().enumerate() {
            let parity = ((phys_addr & mask).count_ones() & 1) as usize;
            signature |= parity << i;
        }
        signature
    }
}

/// Collects non-zero XOR bit differences (`member ^ anchor`) between each non-anchor pool member
/// and `pool.members[0]`.
fn collect_pool_members_xor_diffs(pool: &BankPool) -> Vec<u64> {
    let Some((anchor, others)) = pool.members.split_first() else {
        return Vec::new();
    };
    others
        .iter()
        .map(|member| (member.physical_addr ^ anchor.physical_addr) & !CACHE_LINE_OFFSET_MASK)
        .filter(|&changed_bits| changed_bits != 0)
        .collect()
}

/// Local rank sweep for a single pool.
///
/// Returns only the GF(2) rank (independent basis-row count) of this pool's anchor-XOR deltas.
///
/// Used to rank and filter across all pools without keeping per-pool bases.
fn compute_pool_independent_basis_row_count(pool: &BankPool, min_column_bit: usize, max_column_bit: usize) -> usize {
    let deltas = collect_pool_members_xor_diffs(pool);
    if deltas.is_empty() {
        return 0;
    }
    apply_rref(deltas, min_column_bit, max_column_bit).len()
}

/// Filters pools using local GF(2) ranks and merges deltas from pools at `clean_rank`
/// into a single vector for the global RREF pass.
///
/// Pools with `rank > clean_rank` contain extra independent bit patterns (typically from
/// a cross-bank outlier member sneaking in during timing clustering) and are dropped.
fn collect_clean_bank_deltas(
    pools: &[BankPool],
    min_column_bit: usize,
    max_column_bit: usize,
) -> Vec<u64> {
    let mut xor_diff_sets: Vec<(usize, usize, Vec<u64>)> = Vec::new();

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

        let basis_rows_count = compute_pool_independent_basis_row_count(pool, min_column_bit, max_column_bit);
        if basis_rows_count == 0 {
            continue;
        }

        let pool_xor_diffs = collect_pool_members_xor_diffs(pool);
        xor_diff_sets.push((pool.bank_id, basis_rows_count, pool_xor_diffs));
    }

    let Some(max_independent_basis_rows) = xor_diff_sets.iter().map(|(_, basis_rows_count, _)| *basis_rows_count).min() else {
        return Vec::new();
    };

    let mut combined_deltas = Vec::new();
    for (bank_id, basis_rows, pool_deltas) in xor_diff_sets {
        if basis_rows <= max_independent_basis_rows {
            println!("[GF2-FILTER] B{:02}: kept (rank={})", bank_id, basis_rows);
            combined_deltas.extend(pool_deltas);
        } else {
            println!(
                "[GF2-FILTER] B{:02}: dropped outlier (rank={} > clean_rank={})",
                bank_id, basis_rows, max_independent_basis_rows
            );
        }
    }

    combined_deltas
}

/// GF(2) Gaussian elimination using Reduced Row Echelon Form (RREF).
///
/// Iterates bit columns from `min_column_bit` to `max_column_bit`, promoting the first remaining
/// row with a `1` at `column_bit` into `basis` and XOR-eliminating that bit from both remaining
/// candidate rows and already-placed basis rows.
fn apply_rref(
    mut rows: Vec<u64>,
    min_column_bit: usize,
    max_column_bit: usize,
) -> Vec<BasisRow> {
    let mut basis: Vec<BasisRow> = Vec::new();

    for column_bit in min_column_bit..=max_column_bit {
        let column_bit_mask = 1u64 << column_bit;

        let Some(pivot_row_idx) = rows.iter().position(|&r| (r & column_bit_mask) != 0) else {
            // No remaining row has a `1` here: this bit column is a free variable.
            continue;
        };

        let pivot_row = rows.swap_remove(pivot_row_idx);

        // Eliminate `column_bit` from all remaining candidate rows.
        for row in &mut rows {
            if (*row & column_bit_mask) != 0 {
                *row ^= pivot_row;
            }
        }

        // Back/forward-eliminate `column_bit` from existing basis rows to maintain RREF.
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

/// Extracts linear parity masks corresponding to non-pivot columns in `basis`.
///
/// Each free column `c` combines `1 << c` with `1 << row.pivot_bit` for every basis row that
/// has a `1` in column `c`, producing a parity mask over coupled address bits.
fn extract_masks_with_multiple_address_bits(basis: &[BasisRow], min_column_bit: usize, max_column_bit: usize) -> Vec<u64> {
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

        // Ignore single-bit trivial masks; bank hash functions XOR multiple address bits.
        if xor_mask.count_ones() >= 2 {
            column_masks.push(xor_mask);
        }
    }
    column_masks
}

/// Normalizes extracted masks by reducing popcount (set-bit weight) via pairwise XOR
/// when doing so lowers a mask's Hamming weight, then sorting and deduplicating.
fn normalize_extracted_masks(masks: &mut Vec<u64>) {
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

/// Formats `val` as a nibble-grouped binary string (`0b...`) padded to a multiple of 4 bits.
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

/// Print the GF(2) RREF basis matrix in a formatted CLI box table.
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

/// Prints a summary box of the recovered bank XOR hash masks and signature formula.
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

/// Configurable pass/fail thresholds for the Phase-3 bank-hash gate check.
#[derive(Clone, Copy, Debug)]
pub struct Phase3GateThresholds {
    /// Minimum number of pools with `>= min_members` whose members all share one signature.
    pub min_pure_pools: usize,
    /// Minimum fraction of same-signature held-out pairs that measure as a conflict (`lat > tau`).
    pub same_sig_min_ratio: f64,
    /// Minimum fraction of different-signature held-out pairs that measure clean (`lat <= tau`).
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

/// Outcome report produced by `evaluate_recovered_address_functions`.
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

/// Evaluates recovered bank hash functions against pool signature purity,
/// signature coverage, and held-out hardware timing probes.
pub fn evaluate_recovered_address_functions(
    address_funcs: &BankAddressFunctions,
    pools: &[BankPool],
    targets_per_bank: usize,
    tau: u64,
    rounds: u64,
    expected_masks: usize,
    thresholds: Phase3GateThresholds,
) -> Phase3GateReport {
    let min_members = targets_per_bank.max(2);
    let (pure_kept_pools, distinct_signatures) =
        count_pure_pools_and_signatures(address_funcs, pools, min_members);

    let timing = unsafe { probe_conflict_timing(address_funcs, pools, tau, rounds) };

    let same_ratio = pass_ratio(timing.same_sig_conflict_hits, timing.same_sig_trials);
    let diff_ratio = pass_ratio(timing.diff_sig_clean_hits, timing.diff_sig_trials);

    let target_coverage = (1usize << expected_masks).max(1) / 2;
    let min_distinct_sigs = target_coverage.min(pure_kept_pools);

    let mask_count_ok = address_funcs.xor_masks.len() == expected_masks;
    let pools_ok = pure_kept_pools >= thresholds.min_pure_pools;
    let sigs_ok = distinct_signatures >= min_distinct_sigs;
    let same_ok = same_ratio >= thresholds.same_sig_min_ratio;
    let diff_ok = diff_ratio >= thresholds.diff_sig_min_ratio;

    let passed = mask_count_ok && pools_ok && sigs_ok && same_ok && diff_ok;

    if !passed {
        println!(
            "[PHASE-3 GATE DETAIL] mask_count_ok={} ({}/{}) pools_ok={} ({}/{}) sigs_ok={} ({}/{}) same_ok={} ({:.2}) diff_ok={} ({:.2})",
            mask_count_ok,
            address_funcs.xor_masks.len(),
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

/// Counts pools with `>= min_members` whose members all hash to a single identical signature,
/// and returns `(pure_pool_count, distinct_signature_count)`.
fn count_pure_pools_and_signatures(
    address_functions: &BankAddressFunctions,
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
            .map(|m| address_functions.bank_signature(m.physical_addr))
            .collect();
        if sigs.len() == 1 {
            pure_pools += 1;
            seen_sigs.extend(sigs);
        }
    }

    (pure_pools, seen_sigs.len())
}

/// Measures pairwise timing across held-out secondary members (`index 1`, falling back to `0`)
/// and compares observed conflict/clean behavior against `funcs.bank_signature`.
unsafe fn probe_conflict_timing(address_functions: &BankAddressFunctions, pools: &[BankPool],
                                max_conflict_latency: u64, rounds: u64) -> TimingCounts {
    let mut counts = TimingCounts::default();

    let probes: Vec<&Address> = pools
        .iter()
        .filter_map(|p| p.members.get(1).or_else(|| p.members.first()))
        .collect();

    for i in 0..probes.len() {
        for j in (i + 1)..probes.len() {
            let a = probes[i];
            let b = probes[j];
            let latency = unsafe { measure_clean_pair(a.virtual_addr, b.virtual_addr, rounds) };

            if address_functions.bank_signature(a.physical_addr) == address_functions.bank_signature(b.physical_addr) {
                counts.same_sig_trials += 1;
                if latency > max_conflict_latency {
                    counts.same_sig_conflict_hits += 1;
                }
            } else {
                counts.diff_sig_trials += 1;
                if latency <= max_conflict_latency {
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