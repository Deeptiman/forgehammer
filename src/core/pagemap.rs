use crate::core::memory::HugePageBuffer;
use crate::ui::box_table::BoxTable;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::Mutex;

// Stores (virt_base, phys_base, size_bytes) for the active ReservedMem slab.
static RESERVED_MEMORY_RANGE: Mutex<Option<(u64, u64, u64)>> = Mutex::new(None);
const RESERVED_MEMORY_FORGEHAMMER_BASE: u64 = 0x4400_0000;
const RESERVED_MEMORY_FORGEHAMMER_SIZE: u64 = 0x0200_0000; // 32 MB (forgehammer@44000000)


#[derive(Debug, Clone, Copy)]
pub struct PageMapConfig {
    pub page_size: u64,
    pub pfn_mask: u64,
    pub present_mask: u64,
    pub mlocked_mask: u64,
    pub swapped_mask: u64,
    pub file_shared_mask: u64,
    pub soft_dirty_mask: u64,
    pub exclusive_mask: u64,
}

impl Default for PageMapConfig {
    fn default() -> Self {
        Self {
            page_size: 4096,
            pfn_mask: (1u64 << 55) - 1,
            present_mask: 1u64 << 63,
            mlocked_mask: 1u64 << 62,
            swapped_mask: 1u64 << 61,
            file_shared_mask: 1u64 << 60,
            soft_dirty_mask: 1u64 << 56,
            exclusive_mask: 1u64 << 55,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PageMapFrameInfo {
    pub virtual_addr: u64,
    pub physical_addr: u64,
    pub pfn: u64,
    pub page_index: u64,
    pub offset_in_page: u64,
    pub pagemap_entry_offset: u64,
    pub raw_entry: u64,
    pub resident: bool,
    pub mlocked: bool,
    pub swapped: bool,
    pub file_shared: bool,
    pub soft_dirty: bool,
    pub exclusive: bool,
}

impl PageMapFrameInfo {
    pub fn decode(vaddr: u64, raw_entry: u64, config: &PageMapConfig) -> Self {
        let page_index = vaddr / config.page_size;
        let offset_in_page = vaddr % config.page_size;
        let pfn = raw_entry & config.pfn_mask;
        let physical_addr = (pfn * config.page_size) + offset_in_page;

        Self {
            virtual_addr: vaddr,
            physical_addr,
            pfn,
            page_index,
            offset_in_page,
            pagemap_entry_offset: page_index * 8,
            raw_entry,
            resident: (raw_entry & config.present_mask) != 0,
            mlocked: (raw_entry & config.mlocked_mask) != 0,
            swapped: (raw_entry & config.swapped_mask) != 0,
            file_shared: (raw_entry & config.file_shared_mask) != 0,
            soft_dirty: (raw_entry & config.soft_dirty_mask) != 0,
            exclusive: (raw_entry & config.exclusive_mask) != 0,
        }
    }

    pub fn flags_str(&self) -> String {
        format!(
            "{}{}{}{}{}{}",
            if self.resident { 'R' } else { '-' },
            if self.mlocked { 'M' } else { '-' },
            if self.swapped { 'S' } else { '-' },
            if self.file_shared { 'F' } else { '-' },
            if self.soft_dirty { 'D' } else { '-' },
            if self.exclusive { 'E' } else { '-' },
        )
    }
}

pub struct PageMapInspector;

impl PageMapInspector {
    pub fn read_raw_entry(vaddr: u64, config: &PageMapConfig) -> Result<u64, String> {
        let page_index = vaddr / config.page_size;
        let mut file =
            File::open("/proc/self/pagemap").map_err(|e| format!("Failed to open /proc/self/pagemap: {}", e))?;

        file.seek(SeekFrom::Start(page_index * 8))
            .map_err(|e| format!("Failed to seek pagemap entry: {}", e))?;

        let mut entry_bytes = [0u8; 8];
        file.read_exact(&mut entry_bytes)
            .map_err(|e| format!("Failed to read pagemap entry: {}", e))?;

        Ok(u64::from_le_bytes(entry_bytes))
    }

    pub fn inspect_buffer_frames(huge_page_buffer: &HugePageBuffer) -> Result<Vec<(usize, u64)>, String> {
        let config = PageMapConfig::default();
        let virtual_addr = huge_page_buffer.virtual_addr();
        let size_bytes = huge_page_buffer.size();
        let total_pages = size_bytes / config.page_size as usize;

        let base_virt = virtual_addr;
        let end_virt = virtual_addr + (size_bytes as u64) - 1;

        // Direct path for /dev/mem reserved physical memory (bypasses pagemap PFN=0 masking)
        if let Some(phys_base) = huge_page_buffer.phys_base() {
            let len = huge_page_buffer.size() as u64;
            if phys_base == RESERVED_MEMORY_FORGEHAMMER_BASE
                && len <= RESERVED_MEMORY_FORGEHAMMER_SIZE
            {
                let phys_end = phys_base + (size_bytes as u64) - 1;
                let pfn_start = phys_base / config.page_size;
                let pfn_end = phys_end / config.page_size;

                let mut summary_table =
                    BoxTable::new("PHYSICAL MEMORY RANGE SUMMARY (RESERVED /dev/mem)", ["Metric", "Range / Value"]);
                summary_table.add_row([
                    "Virtual Slab Range",
                    &format!("{:#018x} -> {:#018x}", base_virt, end_virt),
                ]);
                summary_table.add_row([
                    "Physical Slab Range",
                    &format!("{:#018x} -> {:#018x}", phys_base, phys_end),
                ]);
                summary_table.add_row([
                    "PFN Range",
                    &format!("{:#014x} -> {:#014x}", pfn_start, pfn_end),
                ]);
                summary_table.add_row([
                    "Total Pages (4KB)",
                    &format!("{} ({:.2} MB)", total_pages, (size_bytes as f64) / (1024.0 * 1024.0)),
                ]);
                summary_table.add_row(["Contiguity", "Direct physical mapping"]);
                summary_table.render();

                let mut phys_mappings = Vec::with_capacity(total_pages);
                for i in 0..total_pages {
                    let offset = i * config.page_size as usize;
                    phys_mappings.push((offset, phys_base + offset as u64));
                }
                return Ok(phys_mappings);
            }
        }

        let base_raw = Self::read_raw_entry(base_virt, &config)?;
        let base_info = PageMapFrameInfo::decode(base_virt, base_raw, &config);

        let end_raw = Self::read_raw_entry(end_virt, &config)?;
        let end_info = PageMapFrameInfo::decode(end_virt, end_raw, &config);

        // 1. Forensic Inspection Table
        let mut pagemap_telemetry_ui = BoxTable::new("PAGEMAP ENTRY DECODING & PAGE FLAGS", ["Field", "Decoded Value"]);
        pagemap_telemetry_ui.add_row(["Virtual Address", &format!("{:#018x}", base_info.virtual_addr)]);
        pagemap_telemetry_ui.add_row([
            "Page Size",
            &format!("{:#010x} ({} dec)", config.page_size, config.page_size),
        ]);
        pagemap_telemetry_ui.add_row(["Page Index", &format!("{:#018x}", base_info.page_index)]);
        pagemap_telemetry_ui.add_row(["Offset in Page", &format!("{:#010x}", base_info.offset_in_page)]);
        pagemap_telemetry_ui.add_row([
            "Pagemap File Offset",
            &format!("{:#018x}", base_info.pagemap_entry_offset),
        ]);
        pagemap_telemetry_ui.add_row(["Raw Pagemap Entry", &format!("{:#018x}", base_info.raw_entry)]);
        pagemap_telemetry_ui.add_row([
            "  ├─ [Bit 63] Resident (R)",
            &format!("{} (Page is resident in physical RAM)", base_info.resident),
        ]);
        pagemap_telemetry_ui.add_row([
            "  ├─ [Bit 62] Mlocked (M)",
            &format!("{} (Page is locked into RAM via mlock())", base_info.mlocked),
        ]);
        pagemap_telemetry_ui.add_row([
            "  ├─ [Bit 61] Swapped (S)",
            &format!("{} (Page has been migrated to swap space)", base_info.swapped),
        ]);
        pagemap_telemetry_ui.add_row([
            "  ├─ [Bit 60] File-Backup (F)",
            &format!("{} (Page is file-backed or shared mapping)", base_info.file_shared),
        ]);
        pagemap_telemetry_ui.add_row([
            "  ├─ [Bit 56] Soft-Dirty (D)",
            &format!("{} (Page has been written to recently)", base_info.soft_dirty),
        ]);
        pagemap_telemetry_ui.add_row([
            "  ├─ [Bit 55] Exclusive (E)",
            &format!("{} (Page has a single exclusive process owner)", base_info.exclusive),
        ]);
        pagemap_telemetry_ui.add_row([
            "  └─ [Bits 54-00] PFN",
            &format!("{:#014x} ({} dec)", base_info.pfn, base_info.pfn),
        ]);
        pagemap_telemetry_ui.add_divider();
        pagemap_telemetry_ui.add_row(["Physical Frame Number", &format!("{:#018x}", base_info.pfn)]);
        pagemap_telemetry_ui.add_row(["Physical Address", &format!("{:#018x}", base_info.physical_addr)]);
        pagemap_telemetry_ui.render();

        // 2. Physical Memory Mapping Summary Table
        let mut summary_table = BoxTable::new("PHYSICAL MEMORY RANGE SUMMARY", ["Metric", "Range / Value"]);
        summary_table.add_row([
            "Virtual Slab Range",
            &format!("{:#018x} -> {:#018x}", base_virt, end_virt),
        ]);
        summary_table.add_row([
            "Physical Slab Range",
            &format!("{:#018x} -> {:#018x}", base_info.physical_addr, end_info.physical_addr),
        ]);
        summary_table.add_row([
            "PFN Range",
            &format!("{:#014x} -> {:#014x}", base_info.pfn, end_info.pfn),
        ]);
        summary_table.add_row([
            "Total Pages (4KB)",
            &format!("{} ({:.2} MB)", total_pages, (size_bytes as f64) / (1024.0 * 1024.0)),
        ]);
        summary_table.render();

        // 3. Page Table Entries Matrix (single bulk read to avoid per-page syscalls and cache pollution)
        let mut pte = BoxTable::new(
            "PAGE TABLE ENTRIES & DATA PATTERN MATRIX",
            [
                "Page #",
                "Virtual Address",
                "Physical Address",
                "Physical Frame Number (PFN)",
                "[63...55]",
                "Data Written In Page",
            ],
        );

        let mut pagemap_file =
            File::open("/proc/self/pagemap").map_err(|e| format!("Failed to open /proc/self/pagemap: {}", e))?;
        let start_pagemap_offset = (base_virt / config.page_size) * 8;
        pagemap_file
            .seek(SeekFrom::Start(start_pagemap_offset))
            .map_err(|e| format!("Failed to seek pagemap entry: {}", e))?;

        let mut raw_entries = vec![0u8; total_pages * 8];
        pagemap_file
            .read_exact(&mut raw_entries)
            .map_err(|e| format!("Failed to bulk-read pagemap entries: {}", e))?;

        let mut phys_mappings = Vec::with_capacity(total_pages);

        let (chunks, _) = raw_entries.as_chunks::<8>();
        for (i, chunk) in chunks.iter().enumerate() {
            let offset = i * config.page_size as usize;
            let page_vaddr = base_virt + offset as u64;
            let raw_entry = u64::from_le_bytes(*chunk);
            let info = PageMapFrameInfo::decode(page_vaddr, raw_entry, &config);

            phys_mappings.push((offset, info.physical_addr));

            if i < 10 || i >= total_pages - 5 {
                let raw_data = unsafe { *(page_vaddr as *const u64) };
                pte.add_row([
                    format!("{}", i),
                    format!("{:#018x}", info.virtual_addr),
                    format!("{:#018x}", info.physical_addr),
                    format!("{:#012x}", info.pfn),
                    info.flags_str(),
                    format!("{:#018x}", raw_data),
                ]);
            } else if i == 10 {
                pte.add_row(["...", "...", "...", "...", "...", "..."]);
            }
        }
        pte.render();

        Ok(phys_mappings)
    }

    /// Register the reserved memory slab (base vaddr, size_bytes, phys_base).
    pub fn register_reserved_memory_range(virtual_base: u64, physical_base: u64, size_bytes: usize) {
        if let Ok(mut reserved) = RESERVED_MEMORY_RANGE.lock() {
            *reserved = Some((virtual_base, physical_base, size_bytes as u64));
        }
    }

    pub fn clear_reserved_memory_range() {
        if let Ok(mut reserved_memory) = RESERVED_MEMORY_RANGE.lock() {
            *reserved_memory = None;
        }
    }

    pub fn reserved_memory_range() -> Option<(u64, u64, u64)> {
        RESERVED_MEMORY_RANGE.lock().ok().and_then(|g| *g)
    }

    pub fn virtual_to_physical(vaddr: u64) -> Result<(u64, u64), String> {
        // Applies only to ReservedMem mode
        if let Ok(reserved) = RESERVED_MEMORY_RANGE.lock()
            && let Some((vbase, pbase, size)) = *reserved
            && vaddr >= vbase
            && vaddr < vbase + size
        {
            let phys = pbase + (vaddr - vbase);
            return Ok((phys, phys / 4096));
        }

        // And all other modes translate with PageMap
        let config = PageMapConfig::default();
        let raw_entry = Self::read_raw_entry(vaddr, &config)?;
        let info = PageMapFrameInfo::decode(vaddr, raw_entry, &config);

        if !info.resident {
            return Err(format!("Virtual address {:#018x} is non-resident (swapped or unmapped)", vaddr));
        }

        Ok((info.physical_addr, info.pfn))
    }

    /// Checks whether all 4KB frames backing `huge_page_buffer` forms a single
    /// contiguous physical PFN run. Returns `(is_contiguous, contiguous_segments)`.
    pub fn check_physical_contiguity(huge_page_buffer: &HugePageBuffer) -> Result<(bool, usize), String> {
        // Direct /dev/mem mappings into the configured `reserved-memory` are physically contiguous
        // so skip pagemap/PFN walking and return a single segment because both base and slab length
        // fit within it.
        if let Some(phys_base) = huge_page_buffer.phys_base() {
            let len = huge_page_buffer.size() as u64;
            if phys_base == RESERVED_MEMORY_FORGEHAMMER_BASE
                && len <= RESERVED_MEMORY_FORGEHAMMER_SIZE
            {
                let segment = 1;
                return Ok((true, segment));
            }
        }

        let config = PageMapConfig::default();
        let base_virt = huge_page_buffer.virtual_addr();
        let size_bytes = huge_page_buffer.size();
        let total_pages = size_bytes / config.page_size as usize;
        if total_pages <= 1 {
            return Ok((true, 1));
        }

        let mut pagemap_file =
            File::open("/proc/self/pagemap").map_err(|e| format!("Failed to open /proc/self/pagemap: {}", e))?;
        let start_offset = (base_virt / config.page_size) * 8;
        pagemap_file
            .seek(SeekFrom::Start(start_offset))
            .map_err(|e| format!("Failed to seek pagemap entry: {}", e))?;

        let mut raw_entries = vec![0u8; total_pages * 8];
        pagemap_file
            .read_exact(&mut raw_entries)
            .map_err(|e| format!("Failed to bulk-read pagemap entries: {}", e))?;

        let mut segments = 1usize;
        let mut prev_pfn: Option<u64> = None;

        let (chunks, _) = raw_entries.as_chunks::<8>();
        for chunk in chunks.iter() {
            let raw = u64::from_le_bytes(*chunk);
            let pfn = raw & config.pfn_mask;
            if let Some(prev) = prev_pfn
                && pfn != prev + 1
            {
                segments += 1;
            }
            prev_pfn = Some(pfn);
        }

        Ok((segments == 1, segments))
    }
}
