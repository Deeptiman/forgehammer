use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::PageMapInspector;
use crate::mining::address_pair_sampling::Address;
use crate::mining::bank_function::BankAddressFunctions;
use crate::mining::ras_cas_layout::{DramCoordinates, RasCasLayout};

const CACHE_LINE: usize = 64;

#[derive(Debug, Clone)]
pub struct DecodedRow {
    pub address: Address,
    pub coords: DramCoordinates,
}

pub struct ContiguousSlabMap {
    pub base_virt: u64,
    pub base_phys: u64,
    pub page_size: usize,
}

impl ContiguousSlabMap {
    pub fn from_buffer(buffer: &HugePageBuffer) -> Result<Self, String> {
        let base_virt = buffer.virtual_addr();
        let (base_phys, _) = PageMapInspector::virtual_to_physical(base_virt)?;
        Ok(Self {
            base_virt,
            base_phys,
            page_size: buffer.size(),
        })
    }

    #[inline]
    pub fn virt_to_phys(&self, virt_addr: u64) -> Option<u64> {
        if virt_addr < self.base_virt || virt_addr >= self.base_virt + self.page_size as u64 {
            return None;
        }
        Some(self.base_phys + (virt_addr - self.base_virt))
    }

    #[inline]
    pub fn phys_to_virt(&self, phys_addr: u64) -> Option<u64> {
        if phys_addr < self.base_phys || phys_addr >= self.base_phys + self.page_size as u64 {
            return None;
        }
        Some(self.base_virt + (phys_addr - self.base_phys))
    }

    #[inline]
    pub fn offset_to_phys(&self, offset: usize) -> Option<u64> {
        if offset >= self.page_size {
            return None;
        }
        Some(self.base_phys + offset as u64)
    }
}

pub struct RowMapper;

impl RowMapper {
    pub fn collect_bank_rows(
        buffer: &HugePageBuffer,
        layout: &RasCasLayout,
        bank_fns: &BankAddressFunctions,
        target_bank: usize,
        max_rows: usize,
    ) -> Result<Vec<DecodedRow>, String> {
        let translator = ContiguousSlabMap::from_buffer(buffer)?;
        let mut rows = Vec::new();
        let mut seen_rows = std::collections::HashSet::new();

        let mut offset = 0usize;
        while offset + CACHE_LINE <= buffer.size() && rows.len() < max_rows {
            let virt = translator.base_virt + offset as u64;
            let Some(phys) = translator.offset_to_phys(offset) else {
                break;
            };

            if offset == 0 {
                let (actual_phys, _) = PageMapInspector::virtual_to_physical(virt)?;
                if actual_phys != phys {
                    return Err("Slab is not physically contiguous, cannot use fast translator".into());
                }
            }

            let coords = layout.decode(phys, bank_fns);
            let bank = bank_fns.bank_signature(phys);

            if bank == target_bank && seen_rows.insert(coords.row) {
                rows.push(DecodedRow {
                    address: Address {
                        virtual_addr: unsafe { (translator.base_virt as *const u8).add(offset) },
                        physical_addr: phys,
                        page_offset: offset,
                    },
                    coords,
                });
            }
            offset += CACHE_LINE;
        }

        rows.sort_by_key(|r| r.coords.row);
        Ok(rows)
    }

    pub fn select_aggressors_with_victims(
        bank_rows: &[DecodedRow],
        row_spacing: u64,
    ) -> Option<(Vec<DecodedRow>, Vec<DecodedRow>)> {
        let row_set: std::collections::HashSet<u64> = bank_rows.iter().map(|r| r.coords.row).collect();

        for a in bank_rows {
            let target = a.coords.row.checked_add(row_spacing)?;
            let mid = a.coords.row.checked_add(row_spacing / 2)?;

            if row_set.contains(&target) && row_set.contains(&mid) {
                let aggressors: Vec<DecodedRow> = bank_rows
                    .iter()
                    .filter(|r| r.coords.row == a.coords.row || r.coords.row == target)
                    .cloned()
                    .collect();
                let victims: Vec<DecodedRow> = bank_rows.iter().filter(|r| r.coords.row == mid).cloned().collect();
                return Some((aggressors, victims));
            }
        }
        None
    }

    pub fn select_many_sided(bank_rows: &[DecodedRow], sides: usize) -> Option<(Vec<DecodedRow>, Vec<DecodedRow>)> {
        if sides < 2 || bank_rows.len() < sides + 1 {
            return None;
        }
        let row_set: std::collections::HashSet<u64> = bank_rows.iter().map(|r| r.coords.row).collect();

        for start in 0..=bank_rows.len() - sides {
            let window = &bank_rows[start..start + sides];
            let agg_rows: std::collections::HashSet<u64> = window.iter().map(|r| r.coords.row).collect();

            let mut victims = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for agg in window {
                for delta in [1i64, -1i64] {
                    let Some(n) = (agg.coords.row as i64).checked_add(delta) else {
                        continue;
                    };
                    if n < 0 {
                        continue;
                    }
                    let n = n as u64;
                    if row_set.contains(&n) && !agg_rows.contains(&n) && seen.insert(n) {
                        if let Some(r) = bank_rows.iter().find(|r| r.coords.row == n) {
                            victims.push(r.clone());
                        }
                    }
                }
            }
            if !victims.is_empty() {
                return Some((window.to_vec(), victims));
            }
        }
        None
    }

    pub fn available_spacings(decoded_rows: &[DecodedRow]) -> Vec<(u64, usize)> {
        let row_set: std::collections::HashSet<u64> = decoded_rows.iter().map(|r| r.coords.row).collect();

        let mut found = Vec::new();
        for spacing in (2..=32).step_by(2) {
            let count = decoded_rows
                .iter()
                .filter(|a| {
                    let target = a.coords.row + spacing;
                    let mid = a.coords.row + spacing / 2;
                    row_set.contains(&target) && row_set.contains(&mid)
                })
                .count();
            if count > 0 {
                found.push((spacing, count));
            }
        }
        found
    }

    // (keep the other select_* helpers you already have if you still use them)
}

