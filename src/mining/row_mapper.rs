use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::PageMapInspector;
use crate::mining::address_pair_sampling::Address;
use crate::mining::bank_function::BankAddressFunctions;
use crate::mining::ras_cas_layout::{DramCoordinates, RasCasLayout};
use std::collections::{HashMap, HashSet};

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
        let end = self.base_virt.checked_add(self.page_size as u64)?;
        if virt_addr < self.base_virt || virt_addr >= end {
            return None;
        }
        Some(self.base_phys + (virt_addr - self.base_virt))
    }

    #[inline]
    pub fn phys_to_virt(&self, phys_addr: u64) -> Option<u64> {
        let end = self.base_phys.checked_add(self.page_size as u64)?;
        if phys_addr < self.base_phys || phys_addr >= end {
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

    fn verify_sample_contiguity(&self, sample_step: usize) -> Result<(), String> {
        let step = sample_step.max(4096);
        let mut offset = 0usize;
        while offset < self.page_size {
            let virt = self.base_virt + offset as u64;
            let expected_phys = self.base_phys + offset as u64;
            let (actual_phys, _) = PageMapInspector::virtual_to_physical(virt)?;
            if actual_phys != expected_phys {
                return Err("Slab is not physically contiguous, cannot use fast translator".into());
            }
            offset = offset.saturating_add(step);
        }
        Ok(())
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
        translator.verify_sample_contiguity(4096)?;

        let mut rows = Vec::new();
        let mut seen_rows = HashSet::new();
        let mut offset = 0usize;
        while offset + CACHE_LINE <= buffer.size() && rows.len() < max_rows {
            let Some(phys) = translator.offset_to_phys(offset) else {
                break;
            };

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
        if row_spacing < 2 || row_spacing % 2 != 0 {
            return None;
        }

        let by_row = Self::index_unique_rows(bank_rows);
        let half = row_spacing / 2;

        for row in bank_rows.iter().map(|r| r.coords.row) {
            let Some(mid_row) = row.checked_add(half) else {
                continue;
            };
            let Some(high_row) = row.checked_add(row_spacing) else {
                continue;
            };

            if let (Some(&lo), Some(&mid), Some(&hi)) = (
                by_row.get(&row),
                by_row.get(&mid_row),
                by_row.get(&high_row),
            ) {
                let aggressors = vec![bank_rows[lo].clone(), bank_rows[hi].clone()];
                let victims = vec![bank_rows[mid].clone()];
                return Some((aggressors, victims));
            }
        }
        None
    }

    pub fn select_many_sided(bank_rows: &[DecodedRow], sides: usize) -> Option<(Vec<DecodedRow>, Vec<DecodedRow>)> {
        if sides < 2 || bank_rows.len() < sides + 1 {
            return None;
        }
        let by_row = Self::index_unique_rows(bank_rows);

        for start in 0..=bank_rows.len() - sides {
            let window = &bank_rows[start..start + sides];
            let agg_rows: HashSet<u64> = window.iter().map(|r| r.coords.row).collect();

            let mut victims = Vec::new();
            let mut seen_victims = HashSet::new();

            for agg in window {
                for delta in [-1i64, 1i64] {
                    let neighbor = (agg.coords.row as i128) + (delta as i128);
                    if neighbor < 0 {
                        continue;
                    }
                    let neighbor = neighbor as u64;
                    if !agg_rows.contains(&neighbor)
                        && seen_victims.insert(neighbor)
                        && let Some(&idx) = by_row.get(&neighbor)
                    {
                        victims.push(bank_rows[idx].clone());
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
        let row_set: HashSet<u64> = decoded_rows.iter().map(|r| r.coords.row).collect();

        let mut found = Vec::new();
        for spacing in (2..=32).step_by(2) {
            let half = spacing / 2;
            let count = decoded_rows
                .iter()
                .filter(|a| {
                    a.coords
                        .row
                        .checked_add(half)
                        .and_then(|mid| a.coords.row.checked_add(spacing).map(|hi| (mid, hi)))
                        .is_some_and(|(mid, hi)| row_set.contains(&mid) && row_set.contains(&hi))
                })
                .count();
            if count > 0 {
                found.push((spacing, count));
            }
        }
        found
    }

    fn index_unique_rows(bank_rows: &[DecodedRow]) -> HashMap<u64, usize> {
        let mut map = HashMap::with_capacity(bank_rows.len());
        for (idx, row) in bank_rows.iter().enumerate() {
            map.entry(row.coords.row).or_insert(idx);
        }
        map
    }
}
