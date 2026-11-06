use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

pub struct PageMap;

impl PageMap {
    pub fn virt_to_phys(virt_addr: u64) -> Result<u64, String> {
        let path = PathBuf::from("/proc/self/pagemap");
        let page_size = 4096u64;

        let page_index = virt_addr / page_size;
        let offset_in_page = virt_addr % page_size;
        let pagemap_entry_offset = page_index * 8;

        let mut file = File::open(&path)
            .map_err(|e| format!("Failed to open /proc/self/pagemap: {}", e))?;

        file.seek(SeekFrom::Start(pagemap_entry_offset))
            .map_err(|e| format!("Failed to seek in /proc/self/pagemap: {}", e))?;

        let mut entry_bytes = [0u8; 8];
        file.read_exact(&mut entry_bytes[..])
            .map_err(|e| format!("Failed to read pagemap entry: {}", e))?;

        let entry = u64::from_ne_bytes(entry_bytes);

        let soft_dirty = (entry & (1u64 << 56)) != 0;
        let exclusive  = (entry & (1u64 << 55)) != 0;
        let file_shared= (entry & (1u64 << 60)) != 0;
        let swapped    = (entry & (1u64 << 61)) != 0;
        let mlocked    = (entry & (1u64 << 62)) != 0;
        let present    = (entry & (1u64 << 63)) != 0;
        let pfn        = entry & ((1u64 << 55) - 1);

        println!("┌─────────────────────────────────────────────────────────────┐");
        println!("│                  PAGEMAP FORENSIC INSPECT                   │");
        println!("├─────────────────────────────────────────────────────────────┤");
        println!("│ Virtual Address      : {:#018x} ({} dec)", virt_addr, virt_addr);
        println!("│ Page Size            : {:#010x} ({} dec)", page_size, page_size);
        println!("│ Page Index           : {:#018x} ({} dec)", page_index, page_index);
        println!("│ Offset in Page       : {:#010x} ({} dec)", offset_in_page, offset_in_page);
        println!("│ Pagemap File Offset  : {:#018x} ({} dec)", pagemap_entry_offset, pagemap_entry_offset);
        println!("├─────────────────────────────────────────────────────────────┤");
        println!("│ Raw Pagemap Entry    : {:#018x}", entry);
        println!("│   |- [Bit 63] Present  : {} (Page is resident in physical RAM)", present);
        println!("│   |- [Bit 62] Mlocked  : {} (Page is locked into RAM via mlock())", mlocked);
        println!("│   |- [Bit 61] Swapped  : {} (Page has been migrated to swap space)", swapped);
        println!("│   |- [Bit 60] File/Shr : {} (Page is file-backed or shared mapping)", file_shared);
        println!("│   |- [Bit 56] Soft-Dirty: {} (Page has been written to recently)", soft_dirty);
        println!("│   |- [Bit 55] Exclusive: {} (Page has a single exclusive process owner)", exclusive);
        println!("│   |- [Bits 54-00] PFN  : {:#014x} ({} dec)", pfn, pfn);

        if !present {
            println!("└─────────────────────────────────────────────────────────────┘");
            return Err("Page is not present in physical RAM".into());
        }

        let phys_addr = (pfn << 12) | offset_in_page;

        println!("├─────────────────────────────────────────────────────────────┤");
        println!("│ Physical Frame Number: {:#018x}", pfn);
        println!("│ Physical Address     : {:#018x} ({} dec)", phys_addr, phys_addr);
        println!("└─────────────────────────────────────────────────────────────┘");

        Ok(phys_addr)
    }

    /// Inspects the allocated memory slab frame-by-frame with a dedicated [63..55] Flags column.
    pub fn inspect_buffer_frames(buffer_ptr: *const u8, size_bytes: usize) -> Result<(), String> {
        let page_size = 4096u64;
        let total_pages = size_bytes / page_size as usize;
        let base_virt = buffer_ptr as u64;
        let end_virt = base_virt + size_bytes as u64 - 1;

        let max_samples = 512;
        let lanes_to_plant = std::cmp::min(max_samples, total_pages);

        let base_phys = Self::virt_to_phys_silent(base_virt)?.0;
        let base_pfn = base_phys >> 12;
        let end_phys = Self::virt_to_phys_silent(end_virt)?.0;
        let end_pfn = end_phys >> 12;

        println!("lanes_to_plant => {}", lanes_to_plant);

        println!("\n┌─────────────────────────────────────────────────────────────┐");
        println!("│              SLAB PHYSICAL MEMORY MAPPING SUMMARY           │");
        println!("├─────────────────────────────────────────────────────────────┤");
        println!("│ Virtual Slab Range   : {:#018x} -> {:#018x}", base_virt, end_virt);
        println!("│ Physical Slab Range  : {:#018x} -> {:#018x}", base_phys, end_phys);
        println!("│ PFN Range            : {:#014x} -> {:#014x}", base_pfn, end_pfn);
        println!("│ Total Pages (4KB)    : {} ({:.2} MB)", total_pages, (size_bytes as f64) / (1024.0 * 1024.0));
        println!("└─────────────────────────────────────────────────────────────┘");

        println!("\n┌──────────────────────────────────────────────────────────────────────────────────┐");
        println!("│                        SLAB FRAME-BY-FRAME PAGEMAP INSPECTION                      │");
        println!("├──────────┬──────────────────────┬──────────────────────┬───────────────┬─────────────────────────────────────────────────────┤");
        println!("│ Page #   │ Virtual Address      │ Physical Address     │ PFN           │ [63...55] │ Data (Hex)        │    Data (Binary)    │");
        println!("├──────────┼──────────────────────┼──────────────────────┼───────────────┼───────────│───────────────────│─────────────────────┤");

        for i in 0..total_pages {
            let virt_addr = unsafe { buffer_ptr.byte_add(i * page_size as usize) as u64 };

            match Self::virt_to_phys_silent(virt_addr) {
                Ok((phys_addr, flags_str)) => {
                    let pfn = phys_addr >> 12;
                    let raw_data = unsafe { *(virt_addr as *const u64) };
                    if i < 10 || i >= total_pages - 5 {
                        println!("│ {:<8} │ {:#018x}   │ {:#018x}   │ {:#014x} │ {:<7}   │ {:#018x}      │ {:064b} │",
                                 i, virt_addr, phys_addr, pfn, flags_str, raw_data, raw_data
                        );
                    } else if i == 10 {
                        println!("│ ...      │ ...                   │ ...            │ ...         │ ... │ ... │ ...     │");
                    }
                }
                Err(e) => {
                    eprintln!("│ {:<8} │ {:#018x} │ FAULT: {:<43} │", i, virt_addr, e);
                }
            }
        }
        println!("└──────────┴────────────────────┴────────────────────┴────────────────┴─────────┘\n");

        Ok(())
    }

    /// Internal resolver returning both physical address and formatted [63..55] flags
    pub fn virt_to_phys_silent(virt_addr: u64) -> Result<(u64, String), String> {
        let page_size = 4096u64;
        let page_index = virt_addr / page_size;
        let offset = virt_addr % page_size;
        let entry_offset = page_index * 8;

        let mut file = File::open(PathBuf::from("/proc/self/pagemap"))
            .map_err(|e| format!("Failed to open pagemap: {}", e))?;
        file.seek(SeekFrom::Start(entry_offset))
            .map_err(|e| format!("Failed to seek pagemap: {}", e))?;

        let mut buf = [0u8; 8];
        file.read_exact(&mut buf[..])
            .map_err(|e| format!("Failed to read pagemap entry: {}", e))?;
        let entry = u64::from_ne_bytes(buf);

        if (entry & (1u64 << 63)) == 0 {
            return Err("Not present".into());
        }

        // Format active flags:
        // RESIDENT : R
        // MLOCKED : L
        // SWAPPED : S
        // FILE_DESCRIPTOR : F
        // SOFT_DIRTY : S
        // EXCLUSIVE : E
        let mut flags = String::new();
        flags.push(if (entry & (1u64 << 63)) != 0 { 'R' } else { '-' });
        flags.push(if (entry & (1u64 << 62)) != 0 { 'L' } else { '-' });
        flags.push(if (entry & (1u64 << 61)) != 0 { 'S' } else { '-' });
        flags.push(if (entry & (1u64 << 60)) != 0 { 'F' } else { '-' });
        flags.push(if (entry & (1u64 << 56)) != 0 { 'D' } else { '-' });
        flags.push(if (entry & (1u64 << 55)) != 0 { 'E' } else { '-' });

        let pfn = entry & ((1u64 << 55) - 1);
        Ok(((pfn << 12) | offset, flags))
    }
}