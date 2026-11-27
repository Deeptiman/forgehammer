use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::PageMapInspector;
use crate::mining::bank_discovery::BankAddress;
use crate::mining::bank_function::BankAddressFunctions;
use crate::timer::latency::measure_clean_pair;
use crate::ui::box_table::BoxTable;

const CACHE_LINE_BITS: u32 = 6;
const PAGE_SHIFT: u32 = 12;
const PAGE_MASK: usize = (1 << PAGE_SHIFT) - 1;

// Hardware RAS (Row) and CAS (Column) bit layout for physical-to-DRAM decoding.
#[derive(Debug, Clone, Copy)]
pub struct RasCasLayout {
    pub row_mask: u64,
    pub row_shift: u32,
    pub column_mask: u64,
}

// Decode hardware coordinates for a physical address.
#[derive(Debug, Clone, Copy)]
pub struct DramCoordinates {
    pub bank: usize,
    pub row: u64,
    pub column: u64,
    pub byte_offset: u64,
}

// Classification of a physical address bit after same-bank latency probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BitRole {
    // Fast latency (< tau): stays within the currently open row (CAS)
    Column,
    // Slow latency (> tau): forces a row-buffer conflict in the same bank (RAS).
    Row,
    // Target physical address fell outside the contiguos hugepage buffer.
    OutOfSlab,
}

// Same Bank delta descriptor used to test `target_bit` without changing DRAM banks.
struct SameBankProbe {
    target_bit: usize,
    anchor_bank: usize,
    foreign_bank: usize,
    cancel_bits: Vec<u32>,
    delta_mask: u64,
    probed_bank: usize,
}

struct BitProbeResult {
    probe: SameBankProbe,
    role: BitRole,
}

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
    /// Isolates RAS (Row) and CAS (Column) bitmasks by probing each physical address against
    /// `anchor` while compensating for bank XOR hashing.
    ///
    /// # Safety
    ///
    /// `anchor.virt_addr` and the entire `buffer` range must point to valid, resident memory for
    /// the duration of the latency probes.
    pub unsafe fn isolate(
        buffer: &HugePageBuffer,
        anchor: &BankAddress,
        bank_fns: &BankAddressFunctions,
        tau: u64,
        rounds: u64,
        max_address_bit: usize,
        verbose: bool,
    ) -> Result<(Self, LayoutScore), String> {
        let mut row_mask = 0u64;
        let mut results = Vec::new();

        let mut trace_table = if verbose {
            Some(BoxTable::new(
                &format!(
                    "UNIFIED SAME-BANK PROBE BUILDER TRACE (Anchor Bank B{:02})",
                    bank_fns.bank_signature(anchor.phys_addr)
                ),
                [
                    "Target",
                    "Step",
                    "Bank Mask",
                    "Overlap",
                    "Parity",
                    "Action",
                    "Delta Hex",
                    "Active Bits",
                    "Bank",
                ],
            ))
        } else {
            None
        };

        for test_bit in (CACHE_LINE_BITS as usize)..=max_address_bit {
            let probe = SameBankProbe::build(anchor.phys_addr, test_bit, bank_fns, trace_table.as_mut());
            let target_phys = anchor.phys_addr ^ probe.delta_mask;

            let bit_role = match Self::resolve_buffer_ptr(buffer, anchor, target_phys)? {
                Some(target_ptr) => {
                    let is_conflict = unsafe { Self::is_row_conflict(anchor.virt_addr, target_ptr, tau, rounds) };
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

                if test_bit < max_address_bit {
                    table.add_divider();
                }
            }

            results.push(BitProbeResult { probe, role: bit_role });
        }

        if row_mask == 0 {
            return Err("Failed to isolate any orthogonal RAS (row) bits.".to_string());
        }

        if let Some(table) = trace_table {
            table.render();
        }

        let row_shift = row_mask.trailing_zeros();
        let column_mask = ((1u64 << row_shift) - 1) & !((1u64 << CACHE_LINE_BITS) - 1);

        let layout = Self {
            row_mask,
            row_shift,
            column_mask,
        };
        let score = layout.evaluate(&results);

        Self::render_summary_table(&results, max_address_bit);

        Ok((layout, score))
    }

    // Translates any physical address into its exact `(Bank, Row, Column, Byte)` coordinates.
    pub fn decode(&self, phys_addr: u64, bank_fns: &BankAddressFunctions) -> DramCoordinates {
        DramCoordinates {
            bank: bank_fns.bank_signature(phys_addr),
            row: (phys_addr & self.row_mask) >> self.row_shift,
            column: (phys_addr & self.column_mask) >> CACHE_LINE_BITS,
            byte_offset: phys_addr & ((1 << CACHE_LINE_BITS) - 1),
        }
    }

    unsafe fn is_row_conflict(anchor_ptr: *const u8, target_ptr: *const u8, tau: u64, rounds: u64) -> bool {
        let min_latency = (0..3)
            .map(|_| unsafe { measure_clean_pair(anchor_ptr, target_ptr, rounds) })
            .min()
            .unwrap_or(0);

        min_latency > tau
    }

    fn resolve_buffer_ptr(
        buffer: &HugePageBuffer,
        anchor: &BankAddress,
        target_phys: u64,
    ) -> Result<Option<*const u8>, String> {
        let base_vaddr = buffer.virtual_addr();
        let target_pfn = target_phys >> PAGE_SHIFT;
        let page_offset = (target_phys as usize) & PAGE_MASK;

        let (_, anchor_pfn) = PageMapInspector::virtual_to_physical(base_vaddr + anchor.offset as u64)?;

        let pfn_diff = target_pfn as isize - anchor_pfn as isize;
        let anchor_page_base = anchor.offset & !PAGE_MASK;
        let Some(candidate_page_base) = anchor_page_base.checked_add_signed(pfn_diff << PAGE_SHIFT) else {
            return Ok(None);
        };

        let candidate_offset = candidate_page_base | page_offset;
        if candidate_offset >= buffer.size() {
            return Ok(None);
        }

        let (_, actual_pfn) = PageMapInspector::virtual_to_physical(base_vaddr + candidate_offset as u64)?;

        if actual_pfn != target_pfn {
            return Ok(None);
        }

        let ptr = unsafe { (base_vaddr as *const u8).add(candidate_offset) };
        Ok(Some(ptr))
    }

    fn render_summary_table(results: &[BitProbeResult], max_address_bit: usize) {
        let mut table = BoxTable::new(
            "RAS / CAS BIT ISOLATION TABLE",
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

    fn evaluate(&self, results: &[BitProbeResult]) -> LayoutScore {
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
        let row_buffer_kb = (1usize << (cas_bits + CACHE_LINE_BITS)) / 1024;
        let ras_bits = self.row_mask.count_ones();
        let ras_start_bit = self.row_shift;
        let ras_end_bit = 63 - self.row_mask.leading_zeros();

        let expected_mask = ((1u64 << (ras_end_bit + 1)) - 1) & !((1u64 << ras_start_bit) - 1);
        let is_contiguous = self.row_mask == expected_mask;

        let passed = same_bank_lock_pct == 100.0 && is_contiguous && ras_bits > 0 && cas_bits > 0;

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
    /// Builds a bitmask `delta_mask` that toggles `target_bit` while adding the lowest
    /// available partner bit from any bank XOR mask whose parity becomes odd.
    fn build(
        anchor_phys: u64,
        target_bit: usize,
        bank_fns: &BankAddressFunctions,
        mut trace_table: Option<&mut BoxTable>,
    ) -> Self {
        let anchor_bank = bank_fns.bank_signature(anchor_phys);
        let target_flag = 1u64 << target_bit;
        let uncompensated_bank = bank_fns.bank_signature(anchor_phys ^ target_flag);

        let mut delta_mask = target_flag;
        let mut cancel_bits = Vec::new();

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
                format!("B{:02}", uncompensated_bank),
            ]);
        }

        let last_mask_idx = bank_fns.xor_masks.len().saturating_sub(1);

        for (mask_idx, &xor_mask) in bank_fns.xor_masks.iter().enumerate() {
            let overlap = delta_mask & xor_mask;
            let overlap_ones = overlap.count_ones();
            let flips_bank = overlap_ones % 2 != 0;

            let action = if flips_bank {
                let candidates = xor_mask & !target_flag;
                if candidates != 0 {
                    let partner_bit = candidates.trailing_zeros();
                    delta_mask ^= 1u64 << partner_bit;
                    cancel_bits.push(partner_bit);
                    format!("Toggle b{:02}", partner_bit)
                } else {
                    "No partner bit".to_string()
                }
            } else {
                "Keep".to_string()
            };

            if let Some(ref mut t) = trace_table {
                let current_bank = bank_fns.bank_signature(anchor_phys ^ delta_mask);
                let branch = if mask_idx == last_mask_idx { "└─" } else { "├─" };
                let parity_str = if flips_bank {
                    format!("ODD ({})", overlap_ones)
                } else {
                    format!("EVEN ({})", overlap_ones)
                };

                t.add_row([
                    String::new(),
                    format!("{} Mask {}", branch, mask_idx),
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

        let probed_bank = bank_fns.bank_signature(anchor_phys ^ delta_mask);

        Self {
            target_bit,
            anchor_bank,
            foreign_bank: uncompensated_bank,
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
