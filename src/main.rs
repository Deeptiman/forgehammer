use clap::Parser;
use crate::core::memory::{HugePageBuffer};
use crate::core::pagemap::PageMap;

pub mod cli;

pub mod core;            // Memory allocation & hugepage management (HugePageBuffer, PageMap)
pub mod address_mining;  // The core forensic mining engine

fn main() -> Result<(), String> {
    // Parse command-line parameters
    let args = cli::Cli::parse();

    if args.verbosity >= 1 {
        println!("[BOOT] Initializing Hardware Address Mining Suite...");
        println!("  |- Target Address Lanes : {}", args.lanes);
        println!("  |- Memory Slab Size     : {} MB", args.buffer_size_mb);
        println!("  |- Allocation Mode      : {:?}", args.mode);
        println!("  |- Verbosity Level      : {}", args.verbosity);
    }

    // 1. Allocate the physical memory buffer using the CLI slab size and allocation mode
    let buffer_bytes = args.buffer_size_mb * 1024 * 1024;

    // Calls your updated allocator: mmap -> fault-in -> mlock -> pagemap physical resolution
    let hugepage_buffer = HugePageBuffer::allocate(buffer_bytes, args.mode)?;

    PageMap::inspect_buffer_frames(hugepage_buffer.virtual_addr() as *const u8, hugepage_buffer.size())?;

    if args.verbosity >= 1 {
        println!("  |- Base Virtual Addr    : {:#x}", hugepage_buffer.virtual_addr());
        println!("  |- Base Physical Addr   : {:#x}", hugepage_buffer.physical_addr());
    }

    const MEMORY_SLAB_CACHE_LINES: usize = 15493;
    const CACHE_LINE_SIZE: usize = 64;
    let memory_slab_bytes = MEMORY_SLAB_CACHE_LINES * CACHE_LINE_SIZE;
    let max_samples = 512;
    let mut virtual_ptrs = Vec::with_capacity(max_samples);
    for i in 0..max_samples {
        //let random_bytes = rng.random_range(0..max_offset);
        //let offset = random_bytes & !(cache_line - 1);
        let offset = (i * memory_slab_bytes) % hugepage_buffer.size();
        let vaddr = hugepage_buffer.virtual_addr() + offset as u64;
        virtual_ptrs.push(vaddr as *const u8);
        println!("  |- Memory Address    :{} => {:#x} => v[{:#018x}]", i, offset, vaddr);
    }

    println!(" ============================================================== ");

    // let num_lanes = virtual_ptrs.len();
    // for i in 0..num_lanes {
    //     for j in (i + 1)..num_lanes {
    //         let p1 = virtual_ptrs[i];
    //         let p2 = virtual_ptrs[j];
    //         println!("  |-> Memory Address    :{:<8}<-->{:<8} => v_i[{:p}] => v_j[{:p}]", i, j, p1, p2);
    //     }
    //     println!(" ------------------------------------------------------- ");
    // }

    // 2. Execute the complete address mining pipeline with runtime parameters
    // (Recon -> Inspect -> Crossplane -> AddressSampler)
    // let decoder_masks = address_mining::run_address_mining(
    //     &hugepage_buffer,
    //     args.lanes,
    //     args.verbosity)?;

    // 3. Output the final extracted hardware decoding masks
    // println!("\n[SUCCESS] Mining complete! Extracted {} independent hardware address decoding masks:", decoder_masks.len());
    // for (idx, mask) in decoder_masks.iter().enumerate() {
    //     println!("  |- Mask [{}]: {:#018x}", idx, mask);
    // }

    Ok(())
}