use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::{PageMapConfig, PageMapFrameInfo, PageMapInspector};
use crate::mining::address_pair_sampling::Address;
use crate::ui::box_printer::BoxPrinter;
use rand::RngExt;
use crate::timer::measure_clean_pair;

const CACHE_LINE_BYTES: usize = 64;
const SEED_MAX_MISSES: usize = 512;
const SEED_MAX_POOLS: usize = 64;
const DEFAULT_ADDRESSES_PER_BANK: usize = 32;

#[derive(Clone, Debug)]
pub struct BankPool {
    pub bank_id: usize,
    pub members: Vec<Address>,
}

#[derive(Debug, Clone)]
pub struct BankPoolConfig {
    pub drama_rounds: u64,
    pub addresses_per_bank: usize,
    pub verbose: bool,
}

impl Default for BankPoolConfig {
    fn default() -> Self {
        Self {
            drama_rounds: 100,
            addresses_per_bank: DEFAULT_ADDRESSES_PER_BANK,
            verbose: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BankPoolReport {
    pub pools: Vec<BankPool>,
}

pub struct BankPoolBuilder;

impl BankPoolBuilder {
    pub fn build_pools(
        buffer: &HugePageBuffer,
        tau: u64,
        config: BankPoolConfig,
    ) -> Result<BankPoolReport, String> {
        let base_vaddr = buffer.virtual_addr();
        let size_bytes = buffer.size();
        verify_residency(base_vaddr)?;

        let base_ptr = base_vaddr as *const u8;
        let targets_per_bank = config.addresses_per_bank.max(2);

        let mut pools = unsafe {
            seed_bank_anchors(
                base_ptr,
                size_bytes,
                tau,
                config.drama_rounds,
                config.verbose,
            )?
        };

        unsafe {
            populate_bank_pools(
                base_ptr,
                size_bytes,
                &mut pools,
                tau,
                config.drama_rounds,
                targets_per_bank,
                config.verbose,
            )?;
        }

        Ok(BankPoolReport { pools })
    }
}

fn verify_residency(base_vaddr: u64) -> Result<(), String> {
    let cfg = PageMapConfig::default();
    let raw = PageMapInspector::read_raw_entry(base_vaddr, &cfg)?;
    let info = PageMapFrameInfo::decode(base_vaddr, raw, &cfg);
    if !info.resident {
        return Err(format!(
            "Fatal: Base virtual address {:#x} is non-resident in physical RAM.",
            base_vaddr
        ));
    }
    Ok(())
}

#[inline]
fn build_bank_address(base_ptr: *const u8, byte_offset: usize) -> Result<Address, String> {
    let virt_addr = unsafe { base_ptr.add(byte_offset) };
    let (_phys_page, pfn) = PageMapInspector::virtual_to_physical(virt_addr as u64)?;
    let phys_addr = (pfn << 12) | ((byte_offset as u64) & 0xFFF);
    Ok(Address {
        virtual_addr: virt_addr,
        physical_addr: phys_addr,
        page_offset: byte_offset,
    })
}

unsafe fn seed_bank_anchors(
    base_ptr: *const u8,
    slab_bytes: usize,
    tau: u64,
    rounds: u64,
    verbose: bool,
) -> Result<Vec<BankPool>, String> {
    let mut rng = rand::rng();
    let total_lines = slab_bytes / CACHE_LINE_BYTES;
    if total_lines < 2 {
        return Err("Slab too small to sample distinct 64B cache lines".to_string());
    }

    let mut pools: Vec<BankPool> = Vec::new();
    let mut consecutive_misses = 0usize;

    while consecutive_misses < SEED_MAX_MISSES && pools.len() < SEED_MAX_POOLS {
        let off_a = rng.random_range(0..total_lines) * CACHE_LINE_BYTES;
        let off_b = rng.random_range(0..total_lines) * CACHE_LINE_BYTES;
        if off_a == off_b {
            continue;
        }

        let ptr_a = unsafe { base_ptr.add(off_a) };
        let ptr_b = unsafe { base_ptr.add(off_b) };

        if unsafe { measure_clean_pair(ptr_a, ptr_b, rounds) } <= tau
            || unsafe { measure_clean_pair(ptr_a, ptr_b, rounds) } <= tau
        {
            consecutive_misses += 1;
            continue;
        }

        let already_known = pools.iter().any(|p| {
            let m0 = p.members[0].virtual_addr;
            let m1 = p.members[1].virtual_addr;
            unsafe {
                (measure_clean_pair(ptr_a, m0, rounds) > tau
                    && measure_clean_pair(ptr_a, m1, rounds) > tau)
                    || (measure_clean_pair(ptr_b, m0, rounds) > tau
                    && measure_clean_pair(ptr_b, m1, rounds) > tau)
            }
        });

        if already_known {
            consecutive_misses += 1;
            continue;
        }

        let bank_id = pools.len();
        pools.push(BankPool {
            bank_id,
            members: vec![
                build_bank_address(base_ptr, off_a)?,
                build_bank_address(base_ptr, off_b)?,
            ],
        });
        consecutive_misses = 0;
    }

    if verbose {
        print_seeded_anchors(base_ptr, &pools);
    }

    Ok(pools)
}

unsafe fn populate_bank_pools(
    base_ptr: *const u8,
    slab_bytes: usize,
    pools: &mut Vec<BankPool>,
    tau: u64,
    rounds: u64,
    targets_per_bank: usize,
    verbose: bool,
) -> Result<(), String> {
    let mut rng = rand::rng();
    let total_lines = slab_bytes / CACHE_LINE_BYTES;
    let max_misses = targets_per_bank * 32;

    for pool in pools.iter_mut() {
        let mut consecutive_misses = 0usize;

        while pool.members.len() < targets_per_bank && consecutive_misses < max_misses {
            let probe_offset = rng.random_range(0..total_lines) * CACHE_LINE_BYTES;
            if pool.members.iter().any(|m| m.page_offset == probe_offset) {
                continue;
            }

            let probe_ptr = unsafe { base_ptr.add(probe_offset) };
            let unanimous_conflict = pool
                .members
                .iter()
                .all(|m| unsafe { measure_clean_pair(probe_ptr, m.virtual_addr, rounds) } > tau);

            if unanimous_conflict {
                pool.members.push(build_bank_address(base_ptr, probe_offset)?);
                consecutive_misses = 0;
            } else {
                consecutive_misses += 1;
            }
        }
    }

    if verbose {
        print_derived_bank_pools(pools, targets_per_bank, slab_bytes);
    }

    Ok(())
}

fn print_seeded_anchors(base_ptr: *const u8, pools: &[BankPool]) {
    let cols = [
        ("#", 5),
        ("Pool", 6),
        ("Anchor", 6),
        ("Base Ptr", 16),
        ("Offset", 12),
        ("Virtual Address", 18),
        ("Physical Address", 18),
    ];

    let ui = BoxPrinter::new(99);
    ui.table_header("SEEDED BANK ANCHOR PAIRS", &cols);

    let base_str = format!("{:#014x}", base_ptr as usize);
    let mut row_num = 1usize;

    for pool in pools {
        let pool_str = format!("B{:02}", pool.bank_id);
        for (anchor_idx, addr) in pool.members.iter().take(2).enumerate() {
            let num_str = format!("{}", row_num);
            let anchor_str = format!("A{}", anchor_idx);
            let offset_str = format!("0x{:08x}", addr.page_offset);
            let virt_str = format!("0x{:014x}", addr.virtual_addr as usize);
            let phys_str = format!("0x{:016x}", addr.physical_addr);

            ui.table_row(&[
                (&num_str, 5),
                (&pool_str, 6),
                (&anchor_str, 6),
                (&base_str, 16),
                (&offset_str, 12),
                (&virt_str, 18),
                (&phys_str, 18),
            ]);

            row_num += 1;
        }
    }

    ui.table_footer(&cols);
}

fn print_derived_bank_pools(pools: &[BankPool], targets_per_bank: usize, slab_bytes: usize) {
    let cols = [
        ("#", 4),
        ("Bank", 6),
        ("Target", 8),
        ("Collected", 10),
        ("Added", 7),
        ("Anchor Virtual", 18),
        ("Anchor Physical", 18),
        ("Bank Address Space", 20),
    ];

    let ui = BoxPrinter::new(112);
    ui.table_header("DERIVED BANK POOLS", &cols);

    let slab_f = slab_bytes.max(1) as f64;
    for (idx, pool) in pools.iter().enumerate() {
        let collected = pool.members.len();
        let added = collected.saturating_sub(2);
        let anchor = &pool.members[0];

        let mut min_off = anchor.page_offset;
        let mut max_off = anchor.page_offset;
        for m in &pool.members {
            min_off = min_off.min(m.page_offset);
            max_off = max_off.max(m.page_offset);
        }

        let span_bytes = max_off.saturating_sub(min_off) as f64;
        let span_mb = span_bytes / (1024.0 * 1024.0);
        let span_pct = (span_bytes / slab_f) * 100.0;

        let num_str = format!("{}", idx + 1);
        let bank_str = format!("B{:02}", pool.bank_id);
        let target_str = format!("{}", targets_per_bank);
        let collected_str = format!("{}", collected);
        let added_str = format!("+{}", added);
        let virt_str = format!("0x{:014x}", anchor.virtual_addr as usize);
        let phys_str = format!("0x{:016x}", anchor.physical_addr);
        let span_str = format!("{:.1} MB ({:.1}%)", span_mb, span_pct);

        ui.table_row(&[
            (&num_str, 4),
            (&bank_str, 6),
            (&target_str, 8),
            (&collected_str, 10),
            (&added_str, 7),
            (&virt_str, 18),
            (&phys_str, 18),
            (&span_str, 20),
        ]);
    }

    ui.table_footer(&cols);
}