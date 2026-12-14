use crate::core::pagemap::PageMapInspector;
use crate::HugePageBuffer;
use crate::mining::address_pair_sampling::Address;
use crate::mining::bank_pool::BankPool;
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

pub struct BankSignatureMap {
    pub signature: usize,
    pub addresses: Vec<Address>,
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

    pub fn get_bank_pools(buffer: &HugePageBuffer, address_functions: &BankAddressFunctions,
                          stride_bytes: usize, max_per_bucket: usize) -> Result<Vec<BankSignatureMap>, String> {
        let num_banks = 1usize << address_functions.xor_masks.len();
        let mut buckets: Vec<BankSignatureMap> = (0..num_banks)
            .map(|sig| BankSignatureMap {
                signature: sig,
                addresses: Vec::with_capacity(max_per_bucket),
            }).collect();

        let base_vaddr = buffer.virtual_addr();
        let base_ptr = base_vaddr as *const u8;
        let size_bytes = buffer.size();

        let mut offset = 0usize;
        while offset < size_bytes {
            if buckets.iter().all(|b| b.addresses.len() >= max_per_bucket) {
                break;
            }
            let vaddr = base_vaddr + offset as u64;
            let (_phys_page, pfn) = PageMapInspector::virtual_to_physical(vaddr)?;
            let phys_addr = (pfn << 12) | ((offset as u64) & 0xFFF);
            let sig = address_functions.bank_signature(phys_addr);

            if buckets[sig].addresses.len() < max_per_bucket {
                buckets[sig].addresses.push(Address {
                    virtual_addr: unsafe { base_ptr.add(offset) },
                    physical_addr: phys_addr,
                    page_offset: offset,
                });
            }
            offset += stride_bytes;
        }
        Ok(buckets)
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

pub fn print_bank_pools(pools: &[BankSignatureMap], address_functions: &BankAddressFunctions,
                        max_address_per_pool: usize) {
    let sig_bits = address_functions.xor_masks.len().max(1);
    let mut table = BoxTable::new(
        "BANK POOL PARTITIONED BY UNIQUE SIGNATURE",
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

    for (idx, pool) in pools.iter().enumerate() {
        let count = pool.addresses.len();
        let sig_bin = format!("0b{:0width$b}", pool.signature, width = sig_bits);

        let (first_virtual, first_physical, offset_span) = 
            match (pool.addresses.first(), pool.addresses.last()) {
            (Some(first), Some(last)) => (
                format!("{:#016x}", first.virtual_addr as usize),
                format!("{:#018x}", first.physical_addr),
                format!("{:#x} .. {:#x}", first.page_offset, last.page_offset),
            ),
            _ => (String::from("-"), String::from("-"), String::from("empty")),
        };

        table.add_row([
            format!("{}", idx + 1),
            format!("B{:02} -> ({})", pool.signature, pool.signature),
            sig_bin,
            format!("{}", count),
            format!("{}", max_address_per_pool),
            first_virtual,
            first_physical,
            offset_span,
        ]);
    }

    table.render();
}
