use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::PageMapConfig;
use crate::mining::address_pair_sampling::{Address, AddressPfnCache, AddressSample};
use crate::ui::box_table::BoxTable;
use std::arch::x86_64::{_mm_clflush, _mm_lfence, _rdtsc};
use std::ptr::{read_volatile, write_volatile};

const MIN_DRAM_BIT: usize = 6;
const CACHE_LINE_OFFSET_MASK: u64 = 0x3F;
const MIN_EVEN_PARITY_RATIO: f64 = 0.80;
const MAX_SUPPORTED_BANK_BITS: usize = 12;
const MAX_POOLS: usize = 16;
const TARGET_POOL_ADDRS: usize = 32;
const PROBE_ROUNDS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BasisRow {
    pivot_bit: usize,
    row_bits: u64,
}

#[derive(Clone, Debug)]
pub struct BankPool {
    pub bank_id: usize,
    pub anchor: Address,
    pub members: Vec<Address>,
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

    pub fn from_same_bank_deltas(
        deltas: &[u64],
        max_column_bit: usize,
        verbose: bool,
    ) -> Result<Self, String> {
        let rref_basis = reduce_to_rref(deltas.to_vec(), MIN_DRAM_BIT, max_column_bit);
        if verbose {
            print_rref_matrix(&rref_basis, MIN_DRAM_BIT, max_column_bit);
        }

        let candidates = extract_column_masks(&rref_basis, MIN_DRAM_BIT, max_column_bit);
        let xor_masks = select_valid_independent_masks(&candidates, deltas, MAX_SUPPORTED_BANK_BITS);

        eprintln!(
            "[RREF-MASKS] candidates={} -> selected_xor_masks={}: {:?}",
            candidates.len(),
            xor_masks.len(),
            xor_masks
                .iter()
                .map(|m| format!("{:#010x}", m))
                .collect::<Vec<_>>()
        );

        if xor_masks.len() < 3 {
            return Err(format!(
                "Recovered only {} bank XOR masks dynamically (expected >= 3); increase --samples or pass preset masks from main.rs",
                xor_masks.len()
            ));
        }

        Ok(Self { xor_masks })
    }

    #[inline]
    pub fn bank_signature(&self, phys_addr: u64) -> usize {
        let mut sig = 0usize;
        for (bit, &mask) in self.xor_masks.iter().enumerate() {
            let parity = ((phys_addr & mask).count_ones() & 1) as usize;
            sig |= parity << bit;
        }
        sig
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
    /// Optional caller-supplied masks resolved in `main.rs`.
    pub preset_masks: Option<Vec<u64>>,
    pub verbose: bool,
}

impl Default for BankPoolConfig {
    fn default() -> Self {
        Self {
            max_column_bit: 29,
            stride_bytes: 4096,
            addresses_per_bank: 32,
            preset_masks: None,
            verbose: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BankPoolReport {
    pub functions: BankAddressFunctions,
    pub pools: Vec<BankPool>,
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
        let base_vaddr = buffer.virtual_addr();
        let base_ptr = base_vaddr as *const u8;
        let size_bytes = buffer.size();
        let stride = config.stride_bytes.max(64);
        let max_per_bucket = config.addresses_per_bank.max(1);

        let mut owned_cache = None;
        let lookup = resolve_pfn_cache(buffer, cached_pfn, &mut owned_cache)?;

        let (functions, pools) = match config.preset_masks {
            Some(masks) => (BankAddressFunctions::from_masks(masks)?, Vec::new()),
            None => {
                let pools = unsafe {
                    build_bank_pools(
                        base_vaddr,
                        base_ptr,
                        size_bytes,
                        elected_samples,
                        lookup,
                        stride,
                        config.verbose,
                    )?
                };
                let deltas = collect_same_bank_deltas(&pools);
                let funcs = BankAddressFunctions::from_same_bank_deltas(
                    &deltas,
                    config.max_column_bit,
                    config.verbose,
                )?;
                (funcs, pools)
            }
        };

        let buckets = partition_slab_with_lookup(
            base_ptr,
            size_bytes,
            &functions,
            stride,
            max_per_bucket,
            lookup,
        );

        let non_empty_buckets = buckets.iter().filter(|b| !b.addresses.is_empty()).count();
        let bank_pool: Vec<Address> = buckets
            .iter()
            .flat_map(|b| b.addresses.iter().copied())
            .collect();

        let (verdict, verdict_reason) = if bank_pool.is_empty() || non_empty_buckets == 0 {
            (Phase3Verdict::Failed, "no addresses populated in bank pool")
        } else if non_empty_buckets < (buckets.len() / 2).max(1)
            || bank_pool.len() < max_per_bucket.min(4)
        {
            (Phase3Verdict::Warn, "sparse bank signature coverage")
        } else {
            (Phase3Verdict::Passed, "bank signatures and pool populated")
        };

        if config.verbose {
            Self::print_buckets(&buckets, &functions, max_per_bucket);
        }

        Ok(BankPoolReport {
            functions,
            pools,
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
        max_per_bucket: usize,
        cached_pfn: Option<&AddressPfnCache>,
    ) -> Result<Vec<BankSignatureBucket>, String> {
        let mut owned_cache = None;
        let lookup = resolve_pfn_cache(buffer, cached_pfn, &mut owned_cache)?;

        Ok(partition_slab_with_lookup(
            buffer.virtual_addr() as *const u8,
            buffer.size(),
            functions,
            stride_bytes.max(64),
            max_per_bucket.max(1),
            lookup,
        ))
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
                format!("{}", bucket.addresses.len()),
                format!("{}", max_per_bucket),
                first_virt,
                first_phys,
                offset_span,
            ]);
        }

        table.render();
    }
}

fn resolve_pfn_cache<'a>(
    buffer: &HugePageBuffer,
    cached_pfn: Option<&'a AddressPfnCache>,
    owned: &'a mut Option<AddressPfnCache>,
) -> Result<&'a AddressPfnCache, String> {
    if let Some(cache) = cached_pfn {
        return Ok(cache);
    }
    let cache =
        AddressPfnCache::load(buffer.virtual_addr(), buffer.size(), &PageMapConfig::default())?;
    *owned = Some(cache);
    Ok(owned.as_ref().unwrap())
}

fn partition_slab_with_lookup(
    base_ptr: *const u8,
    size_bytes: usize,
    functions: &BankAddressFunctions,
    stride_bytes: usize,
    max_per_bucket: usize,
    lookup: &AddressPfnCache,
) -> Vec<BankSignatureBucket> {
    let num_banks = 1usize << functions.xor_masks.len();
    let mut buckets: Vec<BankSignatureBucket> = (0..num_banks)
        .map(|sig| BankSignatureBucket {
            signature: sig,
            addresses: Vec::with_capacity(max_per_bucket),
        })
        .collect();

    let mut offset = 0usize;
    while offset < size_bytes {
        if buckets.iter().all(|b| b.addresses.len() >= max_per_bucket) {
            break;
        }
        if let Some(phys_addr) = lookup.resolve_phys(offset) {
            let sig = functions.bank_signature(phys_addr);
            if sig < buckets.len() && buckets[sig].addresses.len() < max_per_bucket {
                buckets[sig].addresses.push(Address {
                    virtual_addr: unsafe { base_ptr.add(offset) },
                    physical_addr: phys_addr,
                    page_offset: offset,
                });
            }
        }
        offset = offset.saturating_add(stride_bytes);
    }
    buckets
}

unsafe fn median_pair_latency(ptr_a: *const u8, ptr_b: *const u8, rounds: usize) -> u64 {
    let n = rounds.max(5);
    let mut samples = Vec::with_capacity(n);
    for _ in 0..n {
        unsafe {
            _mm_clflush(ptr_a);
            _mm_clflush(ptr_b);
            _mm_lfence();

            let t0 = _rdtsc();
            let _va = read_volatile(ptr_a);
            let _vb = read_volatile(ptr_b);
            _mm_lfence();
            let t1 = _rdtsc();
            samples.push(t1.saturating_sub(t0));
        }
    }
    samples.sort_unstable();
    samples[n / 2]
}

fn find_offset_for_phys(
    lookup: &AddressPfnCache,
    size_bytes: usize,
    target_phys: u64,
) -> Option<usize> {
    let target_masked = target_phys & !CACHE_LINE_OFFSET_MASK;
    let mut offset = 0usize;
    while offset < size_bytes {
        if let Some(p) = lookup.resolve_phys(offset)
            && (p & !CACHE_LINE_OFFSET_MASK) == target_masked
        {
            return Some(offset);
        }
        offset = offset.saturating_add(64);
    }
    None
}

fn make_slab_addr(
    base_ptr: *const u8,
    size_bytes: usize,
    lookup: &AddressPfnCache,
    phys: u64,
    seen_phys: &mut Vec<u64>,
) -> Option<Address> {
    let aligned_phys = phys & !CACHE_LINE_OFFSET_MASK;
    if seen_phys.contains(&aligned_phys) {
        return None;
    }
    let offset = find_offset_for_phys(lookup, size_bytes, aligned_phys)?;
    let virt = unsafe { base_ptr.add(offset) };
    unsafe { write_volatile(virt as *mut u64, 0x5a5a_5a5a_a5a5_a5a5) };
    seen_phys.push(aligned_phys);
    Some(Address {
        virtual_addr: virt,
        physical_addr: aligned_phys,
        page_offset: offset,
    })
}

unsafe fn build_bank_pools(
    base_vaddr: u64,
    base_ptr: *const u8,
    size_bytes: usize,
    elected_samples: &[AddressSample],
    lookup: &AddressPfnCache,
    stride_bytes: usize,
    verbose: bool,
) -> Result<Vec<BankPool>, String> {
    let conflict_threshold = elected_samples
        .iter()
        .map(|s| s.latency_cycles)
        .filter(|&lat| lat > 0)
        .min()
        .ok_or_else(|| {
            "Cannot determine conflict threshold: elected_samples contains no positive latency measurements"
                .to_string()
        })?;

    let mut sorted: Vec<&AddressSample> = elected_samples.iter().collect();
    sorted.sort_by(|a, b| b.latency_cycles.cmp(&a.latency_cycles));

    let mut pools: Vec<BankPool> = Vec::new();
    let mut seen_phys: Vec<u64> = Vec::new();

    // Seed each pool B00..B15 from a conflict pair (A0, A1).
    for sample in sorted {
        if pools.len() >= MAX_POOLS {
            break;
        }
        let Some(a0) = make_slab_addr(base_ptr, size_bytes, lookup, sample.phys_a, &mut seen_phys)
        else {
            continue;
        };
        let Some(a1) = make_slab_addr(base_ptr, size_bytes, lookup, sample.phys_b, &mut seen_phys)
        else {
            continue;
        };
        let bank_id = pools.len();
        pools.push(BankPool {
            bank_id,
            anchor: a0,
            members: vec![a1],
        });
    }

    if pools.is_empty() {
        return Err("No seeded bank anchor pairs could be resolved into the slab".to_string());
    }

    // Total addresses in pool includes anchor (A0) + members (starting with A1).
    let max_members_after_anchor = TARGET_POOL_ADDRS.saturating_sub(1);
    let mut offset = 0usize;
    while offset < size_bytes {
        if pools
            .iter()
            .all(|p| p.members.len() >= max_members_after_anchor)
        {
            break;
        }
        if let Some(phys_addr) = lookup.resolve_phys(offset)
            && !seen_phys.contains(&(phys_addr & !CACHE_LINE_OFFSET_MASK))
        {
            let cand_ptr = unsafe { base_ptr.add(offset) };
            unsafe { write_volatile(cand_ptr as *mut u64, 0x5a5a_5a5a_a5a5_a5a5) };

            let mut best_pool: Option<(usize, u64)> = None;
            for (idx, pool) in pools.iter().enumerate() {
                if pool.members.len() >= max_members_after_anchor {
                    continue;
                }
                let lat =
                    unsafe { median_pair_latency(pool.anchor.virtual_addr, cand_ptr, PROBE_ROUNDS) };
                if lat >= conflict_threshold && best_pool.is_none_or(|(_, best)| lat > best) {
                    best_pool = Some((idx, lat));
                }
            }

            if let Some((idx, _)) = best_pool {
                seen_phys.push(phys_addr & !CACHE_LINE_OFFSET_MASK);
                pools[idx].members.push(Address {
                    virtual_addr: cand_ptr,
                    physical_addr: phys_addr & !CACHE_LINE_OFFSET_MASK,
                    page_offset: offset,
                });
            }
        }
        offset = offset.saturating_add(stride_bytes.max(4096));
    }

    if verbose {
        print_seeded_anchor_pairs(base_vaddr, &pools);
        print_derived_bank_pools(&pools, TARGET_POOL_ADDRS, size_bytes);
    }

    Ok(pools)
}

fn print_seeded_anchor_pairs(base_vaddr: u64, pools: &[BankPool]) {
    let mut table = BoxTable::new(
        "SEEDED BANK ANCHOR PAIRS",
        [
            "#",
            "Pool",
            "Anchor",
            "Base Ptr",
            "Offset",
            "Virtual Address",
            "Physical Address",
        ],
    );

    let mut row_num = 1usize;
    for pool in pools {
        let bank_label = format!("B{:02}", pool.bank_id);
        table.add_row([
            format!("{}", row_num),
            bank_label.clone(),
            String::from("A0"),
            format!("{:#014x}", base_vaddr),
            format!("{:#010x}", pool.anchor.page_offset),
            format!("{:#016x}", pool.anchor.virtual_addr as usize),
            format!("{:#018x}", pool.anchor.physical_addr),
        ]);
        row_num += 1;

        if let Some(a1) = pool.members.first() {
            table.add_row([
                format!("{}", row_num),
                bank_label,
                String::from("A1"),
                format!("{:#014x}", base_vaddr),
                format!("{:#010x}", a1.page_offset),
                format!("{:#016x}", a1.virtual_addr as usize),
                format!("{:#018x}", a1.physical_addr),
            ]);
            row_num += 1;
        }
    }

    table.render();
}

fn print_derived_bank_pools(pools: &[BankPool], target_addrs: usize, slab_size_bytes: usize) {
    let mut table = BoxTable::new(
        "DERIVED BANK POOLS",
        [
            "#",
            "Bank",
            "Target Addrs",
            "Collected Addrs",
            "Added Addrs",
            "Anchor Virtual Address",
            "Anchor Physical Address",
            "Bank Address Space",
        ],
    );

    let slab_f = slab_size_bytes.max(1) as f64;
    for (idx, pool) in pools.iter().enumerate() {
        let collected = 1 + pool.members.len();
        let added = collected.saturating_sub(2);

        let mut min_off = pool.anchor.page_offset;
        let mut max_off = pool.anchor.page_offset;
        for m in &pool.members {
            min_off = min_off.min(m.page_offset);
            max_off = max_off.max(m.page_offset);
        }
        let span_bytes = max_off.saturating_sub(min_off) as f64;
        let span_mb = span_bytes / (1024.0 * 1024.0);
        let span_pct = (span_bytes / slab_f) * 100.0;

        table.add_row([
            format!("{}", idx + 1),
            format!("B{:02}", pool.bank_id),
            format!("{}", target_addrs),
            format!("{}", collected),
            format!("+{}", added),
            format!("{:#018x}", pool.anchor.virtual_addr as usize),
            format!("{:#019x}", pool.anchor.physical_addr),
            format!("{:.1} MB ({:.1}%)", span_mb, span_pct),
        ]);
    }

    table.render();
}

// anchor ^ rest_all_phys_addr (cache-line aligned)
fn collect_same_bank_deltas(pools: &[BankPool]) -> Vec<u64> {
    let mut deltas = Vec::new();
    let mut union_bits = 0u64;

    for pool in pools {
        let anchor_phys = pool.anchor.physical_addr & !CACHE_LINE_OFFSET_MASK;
        for member in &pool.members {
            let member_phys = member.physical_addr & !CACHE_LINE_OFFSET_MASK;
            let delta = anchor_phys ^ member_phys;
            if delta != 0 {
                union_bits |= delta;
                deltas.push(delta);
            }
        }
    }

    eprintln!(
        "[RREF-IN] pools={} -> deltas={}, union_mask={:#018x}, first_3={:?}",
        pools.len(),
        deltas.len(),
        union_bits,
        &deltas[..deltas.len().min(3)]
    );

    deltas
}

fn reduce_to_rref(
    mut rows: Vec<u64>,
    min_column_bit: usize,
    max_column_bit: usize,
) -> Vec<BasisRow> {
    let total_cols = max_column_bit.saturating_sub(min_column_bit) + 1;
    let col_window_mask = if total_cols >= 64 {
        u64::MAX
    } else {
        ((1u64 << total_cols) - 1) << min_column_bit
    };

    let input_rows = rows.len();
    let mut basis: Vec<BasisRow> = Vec::new();
    let mut free_cols: Vec<usize> = Vec::new();

    for column_bit in min_column_bit..=max_column_bit {
        let column_bit_mask = 1u64 << column_bit;

        let Some(pivot_row_idx) = rows.iter().position(|&r| (r & column_bit_mask) != 0) else {
            free_cols.push(column_bit);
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

    let leftover_outside_window: u64 = rows
        .iter()
        .copied()
        .fold(0u64, |acc, r| acc | (r & !col_window_mask));

    eprintln!(
        "[RREF-OUT] cols={}..={} (span={}) | input_rows={} | rank/pivots={} | free_cols({}): {:?} | leftover_rows={} | leftover_outside_window={:#018x}",
        min_column_bit,
        max_column_bit,
        total_cols,
        input_rows,
        basis.len(),
        free_cols.len(),
        free_cols,
        rows.len(),
        leftover_outside_window
    );

    basis
}

fn extract_column_masks(
    basis: &[BasisRow],
    min_column_bit: usize,
    max_column_bit: usize,
) -> Vec<u64> {
    let mut masks = Vec::new();

    for col in min_column_bit..=max_column_bit {
        if basis.iter().any(|b| b.pivot_bit == col) {
            continue;
        }
        let free_bit = 1u64 << col;
        let mut xor_mask = free_bit;
        for row in basis {
            if (row.row_bits & free_bit) != 0 {
                xor_mask |= 1u64 << row.pivot_bit;
            }
        }
        if xor_mask.count_ones() >= 2 {
            masks.push(xor_mask);
        }
    }

    masks
}

fn even_parity_ratio(deltas: &[u64], mask: u64) -> f64 {
    if deltas.is_empty() {
        return 0.0;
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

    let ranked: Vec<u64> = scored.into_iter().map(|(_, m)| m).collect();
    normalize_independent_masks(&ranked, max_bits)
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
            .map(|col| {
                if (row.row_bits & (1u64 << col)) != 0 {
                    " 1"
                } else {
                    " ·"
                }
            })
            .collect::<Vec<_>>()
            .join(" ");

        let set_bits: Vec<String> = (0..64usize)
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