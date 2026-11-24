use crate::core::memory::HugePageBuffer;
use crate::ui::box_printer::BoxPrinter;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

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

        let base_raw = Self::read_raw_entry(base_virt, &config)?;
        let base_info = PageMapFrameInfo::decode(base_virt, base_raw, &config);

        let end_raw = Self::read_raw_entry(end_virt, &config)?;
        let end_info = PageMapFrameInfo::decode(end_virt, end_raw, &config);

        // 1. Forensic Inspection Box
        let box_ui = BoxPrinter::new(83);
        box_ui.header("PAGEMAP ENTRY DECODING & BITMASK TELEMETRY");
        box_ui.row("Virtual Address", &format!("{:#018x}", base_info.virtual_addr));
        box_ui.row("Page Size", &format!("{:#010x} ({} dec)", config.page_size, config.page_size));
        box_ui.row("Page Index", &format!("{:#018x}", base_info.page_index));
        box_ui.row("Offset in Page", &format!("{:#010x}", base_info.offset_in_page));
        box_ui.row("Pagemap File Offset", &format!("{:#018x}", base_info.pagemap_entry_offset));
        box_ui.row("Raw Pagemap Entry", &format!("{:#018x}", base_info.raw_entry));
        box_ui.row(
            "  |- [Bit 63] Resident (R)",
            &format!("{} (Page is resident in physical RAM)", base_info.resident),
        );
        box_ui.row(
            "  |- [Bit 62] Mlocked (M)",
            &format!("{} (Page is locked into RAM via mlock())", base_info.mlocked),
        );
        box_ui.row(
            "  |- [Bit 61] Swapped (S)",
            &format!("{} (Page has been migrated to swap space)", base_info.swapped),
        );
        box_ui.row(
            "  |- [Bit 60] File-Backup (F)",
            &format!("{} (Page is file-backed or shared mapping)", base_info.file_shared),
        );
        box_ui.row(
            "  |- [Bit 56] Soft-Dirty (D)",
            &format!("{} (Page has been written to recently)", base_info.soft_dirty),
        );
        box_ui.row(
            "  |- [Bit 55] Exclusive (E)",
            &format!("{} (Page has a single exclusive process owner)", base_info.exclusive),
        );
        box_ui.row(
            "  |- [Bits 54-00] PFN",
            &format!("{:#014x} ({} dec)", base_info.pfn, base_info.pfn),
        );
        box_ui.divider();
        box_ui.row("Physical Frame Number", &format!("{:#018x}", base_info.pfn));
        box_ui.row("Physical Address", &format!("{:#018x}", base_info.physical_addr));
        box_ui.footer();

        // 2. Physical Memory Mapping Summary Box
        let summary_ui = BoxPrinter::new(74);
        summary_ui.header("PHYSICAL MEMORY RANGE SUMMARY");
        summary_ui.row("Virtual Slab Range", &format!("{:#018x} -> {:#018x}", base_virt, end_virt));
        summary_ui.row(
            "Physical Slab Range",
            &format!("{:#018x} -> {:#018x}", base_info.physical_addr, end_info.physical_addr),
        );
        summary_ui.row("PFN Range", &format!("{:#014x} -> {:#014x}", base_info.pfn, end_info.pfn));
        summary_ui.row(
            "Total Pages (4KB)",
            &format!("{} ({:.2} MB)", total_pages, (size_bytes as f64) / (1024.0 * 1024.0)),
        );
        summary_ui.footer();

        // 3. Printing Page Table Entries (single bulk read to avoid per-page syscalls and cache pollution)
        let table_cols = [
            ("Page #", 8),
            ("Virtual Address", 20),
            ("Physical Address", 20),
            ("PFN", 14),
            ("[63...55]", 9),
            ("Data (Hex)", 18),
        ];

        let table_ui = BoxPrinter::new(104);
        table_ui.table_header("PAGE TABLE ENTRIES & DATA PATTERN MATRIX", &table_cols);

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
                let page_str = format!("{}", i);
                let vaddr_str = format!("{:#018x}", info.virtual_addr);
                let phys_str = format!("{:#018x}", info.physical_addr);
                let pfn_str = format!("{:#012x}", info.pfn);
                let flags_str = info.flags_str();
                let data_str = format!("{:#018x}", raw_data);

                table_ui.table_row(&[
                    (&page_str, 8),
                    (&vaddr_str, 20),
                    (&phys_str, 20),
                    (&pfn_str, 14),
                    (&flags_str, 9),
                    (&data_str, 18),
                ]);
            } else if i == 10 {
                table_ui.table_ellipsis(&table_cols);
            }
        }

        table_ui.table_footer(&table_cols);

        Ok(phys_mappings)
    }

    pub fn virtual_to_physical_silently(vaddr: u64) -> Result<(u64, u64), String> {
        let config = PageMapConfig::default();
        let raw_entry = Self::read_raw_entry(vaddr, &config)?;
        let info = PageMapFrameInfo::decode(vaddr, raw_entry, &config);

        if !info.resident {
            return Err(format!("Virtual address {:#018x} is non-resident (swapped or unmapped)", vaddr));
        }

        Ok((info.physical_addr, info.pfn))
    }
}
