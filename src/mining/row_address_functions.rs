use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::PageMapInspector;
use crate::mining::bank_discovery::BankAddress;
use crate::mining::bank_function::BankAddressFunctions;
use crate::timer::latency::measure_clean_pair;

pub struct RowAddressFunctions {
    pub row_mask: u64,
    pub row_shift: u32,
    pub column_mask: u64,
}

impl RowAddressFunctions {
    /// # Safety
    /// `anchor.virt_addr` and every derived offset within `buffer` must point to valid,
    /// resident, mapped memory readable for the duration of the latency measurements.
    pub unsafe fn isolate(
        buffer: &HugePageBuffer,
        anchor: &BankAddress,
        functions: &BankAddressFunctions,
        tau: u64,
        rounds: u64,
        max_address_bit: usize,
    ) -> Result<Self, String> {
        let base_vaddr = buffer.virtual_addr();
        let base_ptr = base_vaddr as *const u8;
        let size_bytes = buffer.size();
        let mut row_mask = 0u64;

        for bit in 6..=max_address_bit {
            let bit_flag = 1u64 << bit;
            let mut probe_delta = bit_flag;

            for &xor_mask in &functions.xor_masks {
                if (probe_delta & xor_mask).count_ones() % 2 != 0 {
                    let partner = xor_mask & !bit_flag;
                    if partner != 0 {
                        probe_delta ^= 1u64 << partner.trailing_zeros();
                    }
                }
            }

            let target_phys = anchor.phys_addr ^ probe_delta;
            if let Some(target_offset) = Self::find_offset_for_phys(base_vaddr, size_bytes, anchor.offset, target_phys)?
            {
                let target_ptr = unsafe { base_ptr.add(target_offset) };
                let min_lat = (0..3)
                    .map(|_| unsafe { measure_clean_pair(anchor.virt_addr, target_ptr, rounds) })
                    .min()
                    .unwrap_or(0);

                if min_lat > tau {
                    row_mask |= bit_flag;
                }
            }
        }

        if row_mask == 0 {
            return Err("Failed to isolate any orthogonal row bits.".to_string());
        }

        let row_shift = row_mask.trailing_zeros();
        let column_mask = ((1u64 << row_shift) - 1) & !0x3Fu64;

        Ok(Self {
            row_mask,
            row_shift,
            column_mask,
        })
    }

    fn find_offset_for_phys(
        base_vaddr: u64,
        size_bytes: usize,
        anchor_offset: usize,
        target_phys: u64,
    ) -> Result<Option<usize>, String> {
        let subpage = (target_phys & 0xFFF) as usize;
        let target_pfn = target_phys >> 12;

        let (_, anchor_pfn) = PageMapInspector::virtual_to_physical_silently(base_vaddr + anchor_offset as u64)?;
        let pfn_delta = target_pfn as i64 - anchor_pfn as i64;
        let candidate_page_offset = (anchor_offset as i64 & !0xFFF) + (pfn_delta << 12);

        if candidate_page_offset >= 0 && (candidate_page_offset as usize) < size_bytes {
            let cand_offset = (candidate_page_offset as usize) | subpage;
            let (_, check_pfn) = PageMapInspector::virtual_to_physical_silently(base_vaddr + cand_offset as u64)?;
            if check_pfn == target_pfn {
                return Ok(Some(cand_offset));
            }
        }

        Ok(None)
    }
}
