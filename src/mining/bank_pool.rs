use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::{PageMapConfig, PageMapFrameInfo, PageMapInspector};
use crate::mining::address_pair_sampling::Address;
use crate::ui::box_printer::BoxPrinter;
use rand::RngExt;
use std::arch::x86_64::{_mm_clflush, _mm_lfence, _rdtsc};
use std::ptr::read_volatile;

const CACHE_LINE_BYTES: usize = 64;
const SEED_MAX_MISSES: usize = 512;
const SEED_MAX_POOLS: usize = 64;

#[derive(Clone, Debug)]
pub struct BankPool {
    pub bank_id: usize,
    pub members: Vec<Address>,
}

#[derive(Debug, Clone)]
pub struct BankPoolConfig {
    pub drama_rounds: u64,
    pub verbose: bool,
}

impl Default for BankPoolConfig {
    fn default() -> Self {
        Self {
            drama_rounds: 100,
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
    pub fn seed_anchors(
        buffer: &HugePageBuffer,
        tau: u64,
        config: BankPoolConfig,
    ) -> Result<BankPoolReport, String> {
        let base_vaddr = buffer.virtual_addr();
        let size_bytes = buffer.size();
        verify_residency(base_vaddr)?;

        let base_ptr = base_vaddr as *const u8;
        let pools = unsafe {
            seed_bank_anchors(
                base_ptr,
                size_bytes,
                tau,
                config.drama_rounds,
            )?
        };

        print_seeded_anchors(base_ptr, &pools);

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

unsafe fn measure_clean_pair(ptr_a: *const u8, ptr_b: *const u8, rounds: u64) -> u64 {
    let n = rounds.max(1);
    let mut total_cycles = 0u64;
    for _ in 0..n {
        unsafe {
            _mm_clflush(ptr_a);
            _mm_clflush(ptr_b);
            _mm_lfence();

            let t0 = _rdtsc();
            let _va = read_volatile(ptr_a);
            _mm_lfence();
            let _vb = read_volatile(ptr_b);
            _mm_lfence();
            let t1 = _rdtsc();
            total_cycles = total_cycles.saturating_add(t1.saturating_sub(t0));
        }
    }
    total_cycles / n
}

unsafe fn seed_bank_anchors(
    base_ptr: *const u8,
    slab_bytes: usize,
    tau: u64,
    rounds: u64,
) -> Result<Vec<BankPool>, String> {
    let mut rng = rand::rng();
    let total_lines = slab_bytes / 64;
    let mut pools: Vec<BankPool> = Vec::new();
    let mut consecutive_misses = 0usize;

    println!("Conflict Threshold: {}", tau);
    println!("Total Lines: {}", total_lines);
    eprintln!(
        "[SEED-START] base={:#x} slab_bytes={} total_lines={} tau={} rounds={} max_pools=64 max_misses=512",
        base_ptr as usize, slab_bytes, total_lines, tau, rounds
    );

    while consecutive_misses < 512 && pools.len() < 64 {
        let off_a = rng.random_range(0..total_lines) * 64;
        let off_b = rng.random_range(0..total_lines) * 64;
        if off_a == off_b {
            continue;
        }

        let ptr_a = unsafe { base_ptr.add(off_a) };
        let ptr_b = unsafe { base_ptr.add(off_b) };

        if unsafe { measure_clean_pair(ptr_a, ptr_b, rounds) } <= tau
            || unsafe { measure_clean_pair(ptr_a, ptr_b, rounds) } <= tau
        {
            consecutive_misses += 1;
            eprintln!(
                "[SEED-MISS-CONFLICT] off_a={:#010x} off_b={:#010x} tau={} streak={}",
                off_a, off_b, tau, consecutive_misses
            );
            continue;
        }

        let already_known = pools.iter().any(|p| {
            let m0 = p.members[0].virtual_addr;
            let m1 = p.members[1].virtual_addr;
            unsafe {
                (measure_clean_pair(ptr_a, m0, rounds) > tau && measure_clean_pair(ptr_a, m1, rounds) > tau)
                    || (measure_clean_pair(ptr_b, m0, rounds) > tau && measure_clean_pair(ptr_b, m1, rounds) > tau)
            }
        });

        if already_known {
            consecutive_misses += 1;
            continue;
        }

        let addr_a = build_bank_address(base_ptr, off_a);
        let addr_b = build_bank_address(base_ptr, off_b);

        println!("[SEED-HIT] ...... ");

        pools.push(BankPool {
            bank_id: 0,
            members: vec![
                addr_a?,
                addr_b?,
            ],
        });
        consecutive_misses = 0;
    }
    Ok(pools)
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

    for (pool_idx, pool) in pools.iter().enumerate() {
        let pool_str = format!("B{:02}", pool_idx);
        for (anchor_idx, addr) in pool.members.iter().enumerate() {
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
