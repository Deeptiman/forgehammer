use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::PageMapInspector;
use crate::mining::address_pair_sampling::Address;
use crate::mining::bank_function::BankAddressFunctions;
use crate::timer::latency::measure_row_conflict;
use crate::ui::box_table::BoxTable;

const CACHE_LINE_BITS: u32 = 6;
const PAGE_SHIFT: u32 = 12;
const PAGE_MASK: usize = (1 << PAGE_SHIFT) - 1;
const MAX_PROBE_PASSES: usize = 8;

#[cfg(target_arch = "riscv32")]
const RISCV_CSR_CTRL_OFFSET: usize = 0x00;
#[cfg(target_arch = "riscv32")]
const RISCV_CSR_ADDR_A_OFFSET: usize = 0x04;
#[cfg(target_arch = "riscv32")]
const RISCV_CSR_ADDR_B_OFFSET: usize = 0x08;
#[cfg(target_arch = "riscv32")]
const RISCV_CSR_LATENCY_OFFSET: usize = 0x0c;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RasCasLayout {
    pub row_mask: u64,
    pub row_shift: u32,
    pub column_mask: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DramCoordinates {
    pub bank: usize,
    pub row: u64,
    pub column: u64,
    pub byte_offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitRole {
    Column,
    Row,
    OutOfSlab,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SameBankProbe {
    pub target_bit: usize,
    pub anchor_bank: usize,
    pub foreign_bank: usize,
    pub cancel_bits: Vec<u32>,
    pub delta_mask: u64,
    pub probed_bank: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitProbeResult {
    pub probe: SameBankProbe,
    pub role: BitRole,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LayoutScore {
    pub passed: bool,
    pub same_bank_lock_pct: f64,
    pub cas_bits: u32,
    pub row_buffer_kb: usize,
    pub ras_bits: u32,
    pub ras_start_bit: u32,
    pub ras_end_bit: u32,
    pub is_contiguous: bool,
}

impl RasCasLayout {
    /// # Safety
    /// `buffer` and `anchor` must reference valid, mapped physical memory within the active slab.
    pub unsafe fn isolate(
        buffer: &HugePageBuffer,
        anchor: &Address,
        bank_fns: &BankAddressFunctions,
        tau: u64,
        rounds: u64,
        max_address_bit: usize,
        verbose: bool,
    ) -> Result<(Self, LayoutScore), String> {
        let base_vaddr = buffer.virtual_addr();
        let (_, anchor_pfn) = PageMapInspector::virtual_to_physical(base_vaddr + anchor.page_offset as u64)?;
        let anchor_page_base = anchor.page_offset & !PAGE_MASK;
        let slab_size = buffer.size();

        let mut row_mask = 0u64;
        let mut results = Vec::new();

        let mut trace_table = if verbose {
            Some(BoxTable::new(
                &format!(
                    "UNIFIED SAME-BANK PROBE BUILDER TRACE (Anchor Bank B{:02})",
                    bank_fns.bank_signature(anchor.physical_addr)
                ),
                [
                    "Target",
                    "Step",
                    "Bank Mask",
                    "Shared Bit",
                    "Parity",
                    "Action",
                    "Delta Mask",
                    "Active Bits",
                    "Bank",
                ],
            ))
        } else {
            None
        };

        for test_bit in (CACHE_LINE_BITS as usize)..=max_address_bit {
            let probe = SameBankProbe::build(anchor.physical_addr, test_bit, bank_fns, trace_table.as_mut());
            let target_phys = anchor.physical_addr ^ probe.delta_mask;

            let bit_role =
                match Self::resolve_buffer_ptr(base_vaddr, anchor_pfn, anchor_page_base, slab_size, target_phys)? {
                    Some(target_ptr) => {
                        let is_conflict =
                            unsafe { Self::probe_row_conflict(anchor.virtual_addr, target_ptr, tau, rounds) };
                        if is_conflict {
                            row_mask |= 1u64 << test_bit;
                            BitRole::Row
                        } else {
                            BitRole::Column
                        }
                    }
                    None => BitRole::OutOfSlab,
                };

            if let Some(table) = trace_table.as_mut() {
                Self::append_outcome_row(table, &probe, bit_role, max_address_bit);
                if test_bit < max_address_bit {
                    table.add_divider();
                }
            }

            results.push(BitProbeResult { probe, role: bit_role });
        }

        row_mask = Self::promote_canceling_columns(row_mask, &results);

        if row_mask == 0 {
            return Err("Failed to isolate any orthogonal RAS (row) bits.".to_string());
        }

        if let Some(table) = trace_table {
            table.render();
        }

        let layout = Self::from_row_mask(row_mask);
        let score = layout.evaluate(&results);

        Self::render_summary_table(&results, max_address_bit);

        Ok((layout, score))
    }

    #[inline]
    unsafe fn probe_row_conflict(anchor_ptr: *const u8, target_ptr: *const u8, tau: u64, rounds: u64) -> bool {
        #[cfg(target_arch = "x86_64")]
        unsafe {
            let (is_conflict, _latency) = measure_row_conflict(anchor_ptr, target_ptr, tau, rounds);
            is_conflict
        }

        #[cfg(target_arch = "riscv32")]
        unsafe {
            let (is_conflict, _latency) = measure_row_conflict(anchor_ptr, target_ptr, tau, rounds);
            let _ = (
                RISCV_CSR_CTRL_OFFSET,
                RISCV_CSR_ADDR_A_OFFSET,
                RISCV_CSR_ADDR_B_OFFSET,
                RISCV_CSR_LATENCY_OFFSET,
            );
            is_conflict
        }
    }

    pub fn from_row_mask(row_mask: u64) -> Self {
        let row_shift = if row_mask == 0 { 0 } else { row_mask.trailing_zeros() };
        let column_mask = if row_shift <= CACHE_LINE_BITS {
            0
        } else {
            ((1u64 << row_shift) - 1) & !((1u64 << CACHE_LINE_BITS) - 1)
        };

        Self {
            row_mask,
            row_shift,
            column_mask,
        }
    }

    pub fn promote_canceling_columns(mut row_mask: u64, results: &[BitProbeResult]) -> u64 {
        loop {
            let mut promoted = false;
            for entry in results {
                if entry.role != BitRole::Column {
                    continue;
                }
                let bit = entry.probe.target_bit;
                let bit_flag = 1u64 << bit;
                if (row_mask & bit_flag) != 0 {
                    continue;
                }
                let cancelled_a_row = entry.probe.cancel_bits.iter().any(|&c| (row_mask & (1u64 << c)) != 0);
                if cancelled_a_row {
                    row_mask |= bit_flag;
                    promoted = true;
                }
            }
            if !promoted {
                break;
            }
        }
        row_mask
    }

    pub fn decode(&self, phys_addr: u64, bank_fns: &BankAddressFunctions) -> DramCoordinates {
        DramCoordinates {
            bank: bank_fns.bank_signature(phys_addr),
            row: (phys_addr & self.row_mask) >> self.row_shift,
            column: (phys_addr & self.column_mask) >> CACHE_LINE_BITS,
            byte_offset: phys_addr & ((1 << CACHE_LINE_BITS) - 1),
        }
    }

    fn resolve_buffer_ptr(
        base_vaddr: u64,
        anchor_pfn: u64,
        anchor_page_base: usize,
        slab_size: usize,
        target_phys: u64,
    ) -> Result<Option<*const u8>, String> {
        let target_pfn = target_phys >> PAGE_SHIFT;
        let page_offset = (target_phys as usize) & PAGE_MASK;

        let pfn_diff = target_pfn as isize - anchor_pfn as isize;
        let byte_delta = match pfn_diff.checked_shl(PAGE_SHIFT) {
            Some(delta) => delta,
            None => return Ok(None),
        };

        let Some(candidate_page_base) = anchor_page_base.checked_add_signed(byte_delta) else {
            return Ok(None);
        };

        let candidate_offset = candidate_page_base | page_offset;
        if candidate_offset >= slab_size {
            return Ok(None);
        }

        let (_, actual_pfn) = PageMapInspector::virtual_to_physical(base_vaddr + candidate_offset as u64)?;
        if actual_pfn != target_pfn {
            return Ok(None);
        }

        let ptr = unsafe { (base_vaddr as *const u8).add(candidate_offset) };
        Ok(Some(ptr))
    }

    fn append_outcome_row(table: &mut BoxTable, probe: &SameBankProbe, bit_role: BitRole, max_address_bit: usize) {
        let (timing_verdict, outcome_action) = match bit_role {
            BitRole::Row => ("\x1b[1;33mCONFLICT\x1b[0m", "\x1b[1;36mRAS (Row)\x1b[0m"),
            BitRole::Column => ("\x1b[1;32mHIT\x1b[0m", "\x1b[1;32mCAS (Col)\x1b[0m"),
            BitRole::OutOfSlab => ("SKIP", "Out of slab"),
        };

        let active_bits_str = (0..=max_address_bit)
            .filter(|&b| (probe.delta_mask & (1u64 << b)) != 0)
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(", ");

        table.add_row([
            String::new(),
            "└─ Outcome".to_string(),
            "-".to_string(),
            "-".to_string(),
            timing_verdict.to_string(),
            outcome_action.to_string(),
            format!("{:#010x}", probe.delta_mask),
            active_bits_str,
            format!("B{:02}", probe.probed_bank),
        ]);
    }

    fn render_summary_table(results: &[BitProbeResult], max_address_bit: usize) {
        let mut table = BoxTable::new(
            "RAS / CAS LAYOUT MAPPING",
            [
                "Test Bit",
                "Anchor Bank",
                "Probed Bank",
                "Probe Delta",
                "1-Bit Flip Jump",
                "Cancel Bit(s)",
                "Active Bits",
                "Domain",
            ],
        );

        for entry in results {
            let p = &entry.probe;
            let xor_jump = p.anchor_bank ^ p.foreign_bank;

            let flip_str = if xor_jump == 0 {
                format!("B{:02} (same bank)", p.foreign_bank)
            } else {
                format!("B{:02} -> B{:02}", p.anchor_bank, p.foreign_bank)
            };

            let cancel_str = if p.cancel_bits.is_empty() {
                String::from("-")
            } else {
                p.cancel_bits
                    .iter()
                    .map(|b| format!("b{:02}", b))
                    .collect::<Vec<_>>()
                    .join(", ")
            };

            let active_bits: Vec<String> = (0..=max_address_bit)
                .filter(|&b| (p.delta_mask & (1u64 << b)) != 0)
                .map(|b| format!("b{:02}", b))
                .collect();

            let role_str = match entry.role {
                BitRole::Row => "RAS (Row)",
                BitRole::Column => "CAS (Col)",
                BitRole::OutOfSlab => "Out of slab",
            };

            table.add_row([
                format!("b{:02}", p.target_bit),
                format!("B{:02}", p.anchor_bank),
                format!("B{:02}", p.probed_bank),
                format!("{:#010x}", p.delta_mask),
                flip_str,
                cancel_str,
                active_bits.join(", "),
                role_str.to_string(),
            ]);
        }

        table.render();
    }

    pub fn evaluate(&self, results: &[BitProbeResult]) -> LayoutScore {
        let in_slab: Vec<&BitProbeResult> = results.iter().filter(|r| r.role != BitRole::OutOfSlab).collect();

        let locked = in_slab
            .iter()
            .filter(|r| r.probe.probed_bank == r.probe.anchor_bank)
            .count();

        let same_bank_lock_pct = if in_slab.is_empty() {
            0.0
        } else {
            (locked as f64 / in_slab.len() as f64) * 100.0
        };

        let cas_bits = self.column_mask.count_ones();
        let row_buffer_kb = if cas_bits + CACHE_LINE_BITS < usize::BITS {
            (1usize << (cas_bits + CACHE_LINE_BITS)) / 1024
        } else {
            0
        };

        let (ras_bits, ras_start_bit, ras_end_bit, is_contiguous) = if self.row_mask == 0 {
            (0, 0, 0, false)
        } else {
            let bits = self.row_mask.count_ones();
            let start = self.row_shift;
            let end = 63 - self.row_mask.leading_zeros();
            let expected_mask = ((1u64 << (end + 1)) - 1) & !((1u64 << start) - 1);
            (bits, start, end, self.row_mask == expected_mask)
        };

        #[cfg(target_arch = "x86_64")]
        let passed = same_bank_lock_pct == 100.0 && is_contiguous && ras_bits > 0 && cas_bits > 0;

        #[cfg(target_arch = "riscv32")]
        let passed = same_bank_lock_pct == 100.0 && is_contiguous && ras_bits > 0;

        LayoutScore {
            passed,
            same_bank_lock_pct,
            cas_bits,
            row_buffer_kb,
            ras_bits,
            ras_start_bit,
            ras_end_bit,
            is_contiguous,
        }
    }
}

impl SameBankProbe {
    pub fn build(
        anchor_phys: u64,
        target_bit: usize,
        bank_fns: &BankAddressFunctions,
        mut trace_table: Option<&mut BoxTable>,
    ) -> Self {
        let anchor_bank = bank_fns.bank_signature(anchor_phys);
        let target_flag = 1u64 << target_bit;
        let foreign_bank = bank_fns.bank_signature(anchor_phys ^ target_flag);

        let mut delta_mask = target_flag;
        let mut cancel_bits = Vec::new();
        let mut used_partners = 0u64;

        if let Some(ref mut t) = trace_table {
            t.add_row([
                format!("b{:02}", target_bit),
                "Init".to_string(),
                "-".to_string(),
                "-".to_string(),
                "-".to_string(),
                format!("Set target b{:02}", target_bit),
                format!("{:#010x}", delta_mask),
                fmt_bit_list(delta_mask),
                format!("B{:02}", foreign_bank),
            ]);
        }

        for _pass in 0..MAX_PROBE_PASSES {
            if bank_fns.bank_signature(anchor_phys ^ delta_mask) == anchor_bank {
                break;
            }

            let mut changed_in_pass = false;

            for (mask_idx, &xor_mask) in bank_fns.xor_masks.iter().enumerate() {
                if bank_fns.bank_signature(anchor_phys ^ delta_mask) == anchor_bank {
                    break;
                }

                let overlap = delta_mask & xor_mask;
                let overlap_ones = overlap.count_ones();
                let flips_bank = overlap_ones % 2 != 0;

                let action = if flips_bank {
                    let candidates = xor_mask & !target_flag;
                    let fresh_candidates = candidates & !used_partners;
                    let chosen_pool = if fresh_candidates != 0 {
                        fresh_candidates
                    } else {
                        candidates
                    };

                    if chosen_pool != 0 {
                        let partner_bit = chosen_pool.trailing_zeros();
                        delta_mask ^= 1u64 << partner_bit;
                        used_partners |= 1u64 << partner_bit;
                        cancel_bits.push(partner_bit);
                        changed_in_pass = true;
                        format!("Toggle b{:02}", partner_bit)
                    } else {
                        "No partner bit".to_string()
                    }
                } else {
                    "Keep".to_string()
                };

                if let Some(ref mut t) = trace_table {
                    let current_bank = bank_fns.bank_signature(anchor_phys ^ delta_mask);
                    let parity_str = if flips_bank {
                        format!("ODD  ({})", overlap_ones)
                    } else {
                        format!("EVEN ({})", overlap_ones)
                    };

                    t.add_row([
                        String::new(),
                        format!("├─ Mask {}", mask_idx),
                        format!("{:#010x}", xor_mask),
                        fmt_bit_list(overlap),
                        parity_str,
                        action,
                        format!("{:#010x}", delta_mask),
                        fmt_bit_list(delta_mask),
                        format!("B{:02}", current_bank),
                    ]);
                }
            }

            if !changed_in_pass {
                break;
            }
        }

        let probed_bank = bank_fns.bank_signature(anchor_phys ^ delta_mask);

        Self {
            target_bit,
            anchor_bank,
            foreign_bank,
            cancel_bits,
            delta_mask,
            probed_bank,
        }
    }
}

fn fmt_bit_list(val: u64) -> String {
    let bits: Vec<String> = (0..64)
        .filter(|&b| (val & (1u64 << b)) != 0)
        .map(|b| b.to_string())
        .collect();
    if bits.is_empty() {
        "-".to_string()
    } else {
        bits.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_bank_fns() -> BankAddressFunctions {
        BankAddressFunctions {
            xor_masks: vec![0x0000_3000, 0x0222_8000, 0x0445_0000, 0x1110_4000],
        }
    }

    #[test]
    fn probe_locks_back_to_anchor_bank() {
        let fns = sample_bank_fns();
        let anchor_phys = 0x1000_0000u64;
        let anchor_bank = fns.bank_signature(anchor_phys);

        // Bit 12 is in mask 0x0000_3000 (alongside bit 13)
        let probe = SameBankProbe::build(anchor_phys, 12, &fns, None);
        assert_eq!(probe.anchor_bank, anchor_bank);
        assert_eq!(probe.probed_bank, anchor_bank);
        assert_ne!(probe.delta_mask, 0);
    }

    #[test]
    fn promotion_propagates_across_cancel_chain() {
        let make_probe = |target_bit: usize, cancels: Vec<u32>| BitProbeResult {
            probe: SameBankProbe {
                target_bit,
                anchor_bank: 0,
                foreign_bank: 1,
                cancel_bits: cancels,
                delta_mask: 1u64 << target_bit,
                probed_bank: 0,
            },
            role: BitRole::Column,
        };

        // b14 is a Row bit; b16 cancels b14; b19 cancels b16
        let results = vec![
            BitProbeResult {
                probe: SameBankProbe {
                    target_bit: 14,
                    anchor_bank: 0,
                    foreign_bank: 1,
                    cancel_bits: vec![],
                    delta_mask: 1u64 << 14,
                    probed_bank: 0,
                },
                role: BitRole::Row,
            },
            make_probe(16, vec![14]),
            make_probe(19, vec![16]),
        ];

        let promoted = RasCasLayout::promote_canceling_columns(1u64 << 14, &results);
        assert_eq!(promoted, (1u64 << 14) | (1u64 << 16) | (1u64 << 19));
    }

    #[test]
    fn decode_extracts_row_col_and_offset() {
        let fns = sample_bank_fns();
        let layout = RasCasLayout {
            row_mask: 0x0000_0000_0FF0_0000, // bits 20..27
            row_shift: 20,
            column_mask: 0x0000_0000_000F_FFC0, // bits 6..19
        };

        let addr = (1u64 << 21) | (5u64 << 6) | 0x1a;
        let coords = layout.decode(addr, &fns);
        assert_eq!(coords.bank, fns.bank_signature(addr));
        assert_eq!(coords.row, 2);
        assert_eq!(coords.column, 5);
        assert_eq!(coords.byte_offset, 0x1a);
    }

    #[test]
    fn evaluate_detects_non_contiguous_row_mask() {
        let layout = RasCasLayout {
            row_mask: (1u64 << 12) | (1u64 << 16), // gap at bit 15
            row_shift: 12,
            column_mask: 0x0000_0000_0000_3FC0,
        };

        let results = vec![BitProbeResult {
            probe: SameBankProbe {
                target_bit: 12,
                anchor_bank: 0,
                foreign_bank: 1,
                cancel_bits: vec![],
                delta_mask: 1u64 << 12,
                probed_bank: 0,
            },
            role: BitRole::Row,
        }];

        let score = layout.evaluate(&results);
        assert!(!score.is_contiguous);
        assert!(!score.passed);
        assert_eq!(score.ras_start_bit, 12);
        assert_eq!(score.ras_end_bit, 16);
    }
}
