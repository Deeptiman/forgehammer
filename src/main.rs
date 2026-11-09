use clap::Parser;
use crate::core::memory::{HugePageBuffer};
use crate::core::pagemap::PageMapInspector;

pub mod cli;

pub mod core;            // Memory allocation & hugepage management (HugePageBuffer, PageMap)
pub mod address_mining;  // The core forensic mining engine

pub mod ui;

fn main() -> Result<(), String> {
    let args = cli::Cli::parse();

    println!("[BOOT] Initializing Physical DRAM Bank Mapping Suite (forgehammer)...");
    println!("  |- Target Address Lanes : {}", args.lanes);
    println!("  |- Memory Slab Size     : {} MB", args.buffer_size_mb);
    println!("  |- Allocation Mode      : {:?}", args.mode);

    // 1. Allocate the physical memory buffer using the CLI slab size and allocation mode
    let buffer_bytes = args.buffer_size_mb * 1024 * 1024;

    // Calls your updated allocator: mmap -> fault-in -> mlock -> pagemap physical resolution
    let huge_page_buffer = HugePageBuffer::allocate(buffer_bytes, args.mode)?;
    let virtual_addr = huge_page_buffer.virtual_addr();
    let phys_addr = huge_page_buffer.physical_addr();
    println!("  |- Base Virtual Addr    : {:#x}", virtual_addr);
    println!("  |- Base Physical Addr   : {:#x}", phys_addr);

   _ = PageMapInspector::inspect_buffer_frames(&huge_page_buffer);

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