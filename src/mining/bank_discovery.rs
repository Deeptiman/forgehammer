use crate::core::kde::{KdeConfig, KdeElector};
use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::{PageMapConfig, PageMapFrameInfo, PageMapInspector};
use crate::mining::bank_function::BankAddressFunctions;
use crate::timer::measure_clean_pair;
use crate::ui::box_printer::BoxPrinter;
use crate::ui::box_table::BoxTable;
use rand::RngExt;

#[derive(Clone, Copy, Debug)]
pub struct BankAddress {
    pub virt_addr: *const u8,
    pub phys_addr: u64,
    pub offset: usize,
}

pub struct BankPool {
    pub members: Vec<BankAddress>,
}

pub struct BankDiscoveryConfig {
    pub calibration_samples: usize,
    pub drama_rounds: u64,
    pub targets_per_bank: usize,
    pub max_address_bit: usize,
    pub use_bs_masks: bool,
    pub kde_config: KdeConfig,
}

impl Default for BankDiscoveryConfig {
    fn default() -> Self {
        Self {
            calibration_samples: 512,
            drama_rounds: 100,
            targets_per_bank: 32,
            max_address_bit: 29,
            use_bs_masks: false,
            kde_config: KdeConfig::default(),
        }
    }
}

pub struct BankDiscoveryResult {
    pub raw_latencies: Vec<u64>,
    pub conflict_threshold: u64,
    pub peak_hit: f64,
    pub peak_conflict: f64,
    pub bank_pools: Vec<BankPool>,
    pub bank_xor_masks: Vec<u64>,
}

pub struct BankDiscoveryEngine;

impl BankDiscoveryEngine {
    pub fn discover(buffer: &HugePageBuffer, config: BankDiscoveryConfig) -> Result<BankDiscoveryResult, String> {
        let base_vaddr = buffer.virtual_addr();
        let size_bytes = buffer.size();
        Self::verify_residency(base_vaddr)?;

        let base_ptr = base_vaddr as *const u8;
        Self::print_header(base_vaddr, size_bytes, &config);

        let raw_latencies =
            Self::sweep_latency_distribution(base_ptr, size_bytes, config.calibration_samples, config.drama_rounds);

        let elector = KdeElector::new(config.kde_config);
        let (conflict_threshold, peak_hit, peak_conflict, bandwidth) = elector.find_conflict_threshold(&raw_latencies);

        let above_tau = raw_latencies.iter().filter(|&&l| l >= conflict_threshold).count();
        KdeElector::print_kde_telemetry(
            conflict_threshold,
            peak_hit,
            peak_conflict,
            bandwidth,
            raw_latencies.len(),
            above_tau,
        );

        let mut bank_pools =
            unsafe { Self::seed_bank_anchors(base_ptr, size_bytes, conflict_threshold, config.drama_rounds)? };

        unsafe {
            Self::populate_bank_pools(
                base_ptr,
                size_bytes,
                &mut bank_pools,
                conflict_threshold,
                config.drama_rounds,
                config.targets_per_bank,
            )?;
        }

        bank_pools.retain(|p| p.members.len() == config.targets_per_bank);
        let address_functions = BankAddressFunctions::decode_from_pools(&bank_pools, config.max_address_bit, config.use_bs_masks)?;

        Self::print_summary(&bank_pools, config.targets_per_bank, &address_functions.xor_masks);

        Ok(BankDiscoveryResult {
            raw_latencies,
            conflict_threshold,
            peak_hit,
            peak_conflict,
            bank_pools,
            bank_xor_masks: address_functions.xor_masks,
        })
    }

    fn verify_residency(base_vaddr: u64) -> Result<(), String> {
        let cfg = PageMapConfig::default();
        let raw = PageMapInspector::read_raw_entry(base_vaddr, &cfg)?;
        let info = PageMapFrameInfo::decode(base_vaddr, raw, &cfg);
        if !info.resident {
            return Err(format!(
                "Fatal: Base virtual address {:#x} is non-resident in physical RAM.",
                base_vaddr
            ));
        }
        Ok(())
    }

    fn sweep_latency_distribution(base_ptr: *const u8, slab_bytes: usize, samples: usize, rounds: u64) -> Vec<u64> {
        let mut rng = rand::rng();
        let total_lines = slab_bytes / 64;
        let mut latencies = Vec::with_capacity(samples);

        for _ in 0..samples {
            let off_a = rng.random_range(0..total_lines) * 64;
            let off_b = rng.random_range(0..total_lines) * 64;
            if off_a == off_b {
                continue;
            }
            let latency = unsafe { measure_clean_pair(base_ptr.add(off_a), base_ptr.add(off_b), rounds) };
            latencies.push(latency);
        }
        latencies
    }

    unsafe fn seed_bank_anchors(
        base_ptr: *const u8,
        slab_bytes: usize,
        tau: u64,
        rounds: u64,
    ) -> Result<Vec<BankPool>, String> {
        let mut rng = rand::rng();
        let total_lines = slab_bytes / 64;
        let mut pools: Vec<BankPool> = Vec::new();
        let mut consecutive_misses = 0usize;

        while consecutive_misses < 512 && pools.len() < 64 {
            let off_a = rng.random_range(0..total_lines) * 64;
            let off_b = rng.random_range(0..total_lines) * 64;
            if off_a == off_b {
                continue;
            }

            let ptr_a = unsafe { base_ptr.add(off_a) };
            let ptr_b = unsafe { base_ptr.add(off_b) };

            if unsafe { measure_clean_pair(ptr_a, ptr_b, rounds) } <= tau
                || unsafe { measure_clean_pair(ptr_a, ptr_b, rounds) } <= tau
            {
                consecutive_misses += 1;
                continue;
            }

            let already_known = pools.iter().any(|p| {
                let m0 = p.members[0].virt_addr;
                let m1 = p.members[1].virt_addr;
                unsafe {
                    (measure_clean_pair(ptr_a, m0, rounds) > tau && measure_clean_pair(ptr_a, m1, rounds) > tau)
                        || (measure_clean_pair(ptr_b, m0, rounds) > tau && measure_clean_pair(ptr_b, m1, rounds) > tau)
                }
            });

            if already_known {
                consecutive_misses += 1;
                continue;
            }

            pools.push(BankPool {
                members: vec![
                    Self::build_bank_address(base_ptr, off_a)?,
                    Self::build_bank_address(base_ptr, off_b)?,
                ],
            });
            consecutive_misses = 0;
        }

        Self::print_seeded_anchors(base_ptr, &pools);
        Ok(pools)
    }

    unsafe fn populate_bank_pools(
        base_ptr: *const u8,
        slab_bytes: usize,
        pools: &mut [BankPool],
        tau: u64,
        rounds: u64,
        targets_per_bank: usize,
    ) -> Result<(), String> {
        let mut rng = rand::rng();
        let total_lines = slab_bytes / 64;
        let max_misses = targets_per_bank * 32;

        for pool in pools.iter_mut() {
            let mut consecutive_misses = 0usize;
            while pool.members.len() < targets_per_bank && consecutive_misses < max_misses {
                let probe_offset = rng.random_range(0..total_lines) * 64;
                if pool.members.iter().any(|m| m.offset == probe_offset) {
                    continue;
                }

                let probe_ptr = unsafe { base_ptr.add(probe_offset) };
                let unanimous_conflict = pool
                    .members
                    .iter()
                    .all(|m| unsafe { measure_clean_pair(probe_ptr, m.virt_addr, rounds) } > tau);

                if unanimous_conflict {
                    pool.members.push(Self::build_bank_address(base_ptr, probe_offset)?);
                    consecutive_misses = 0;
                } else {
                    consecutive_misses += 1;
                }
            }
        }

        Self::print_populated_pools(pools, slab_bytes, targets_per_bank);
        Ok(())
    }

    #[inline]
    fn build_bank_address(base_ptr: *const u8, byte_offset: usize) -> Result<BankAddress, String> {
        let virt_addr = unsafe { base_ptr.add(byte_offset) };
        let (_phys_page, pfn) = PageMapInspector::virtual_to_physical(virt_addr as u64)?;
        let phys_addr = (pfn << 12) | ((byte_offset as u64) & 0xFFF);
        Ok(BankAddress {
            virt_addr,
            phys_addr,
            offset: byte_offset,
        })
    }

    fn print_seeded_anchors(base_ptr: *const u8, pools: &[BankPool]) {
        let cols = [
            ("#", 5),
            ("Pool", 6),
            ("Anchor", 6),
            ("Base Ptr", 16),
            ("Offset", 12),
            ("Virtual Address", 18),
            ("Physical Address", 18),
        ];

        let ui = BoxPrinter::new(99);
        ui.table_header("SEEDED BANK ANCHOR PAIRS", &cols);

        let base_str = format!("{:#014x}", base_ptr as usize);
        let mut row_num = 1usize;

        for (pool_idx, pool) in pools.iter().enumerate() {
            let pool_str = format!("B{:02}", pool_idx);
            for (anchor_idx, addr) in pool.members.iter().enumerate() {
                let num_str = format!("{}", row_num);
                let anchor_str = format!("A{}", anchor_idx);
                let offset_str = format!("0x{:08x}", addr.offset);
                let virt_str = format!("0x{:014x}", addr.virt_addr as usize);
                let phys_str = format!("0x{:016x}", addr.phys_addr);

                ui.table_row(&[
                    (&num_str, 5),
                    (&pool_str, 6),
                    (&anchor_str, 6),
                    (&base_str, 16),
                    (&offset_str, 12),
                    (&virt_str, 18),
                    (&phys_str, 18),
                ]);

                row_num += 1;
            }
        }

        ui.table_footer(&cols);
    }

    fn print_populated_pools(pools: &[BankPool], slab_bytes: usize, max_addrs_per_bank: usize) {
        let mut table = BoxTable::new(
            "DERIVED BANK POOLS",
            [
                "#",
                "Bank",
                "Target Addrs",
                "Collected Addrs",
                "Added Addrs",
                "Anchor Virtual Address",
                "Anchor Physical Address",
                "Bank Address Space",
            ],
        );

        for (pool_idx, pool) in pools.iter().enumerate() {
            let count = pool.members.len();
            let anchor_virt = pool.members.first().map(|m| m.virt_addr as usize).unwrap_or(0);
            let anchor_phys = pool.members.first().map(|m| m.phys_addr).unwrap_or(0);

            let min_phys = pool.members.iter().map(|m| m.phys_addr).min().unwrap_or(0);
            let max_phys = pool.members.iter().map(|m| m.phys_addr).max().unwrap_or(0);
            let span_bytes = max_phys.saturating_sub(min_phys);
            let span_mb = span_bytes as f64 / (1024.0 * 1024.0);
            let coverage_pct = (span_bytes as f64 / slab_bytes as f64) * 100.0;

            table.add_row([
                format!("{}", pool_idx + 1),
                format!("B{:02}", pool_idx),
                format!("{}", max_addrs_per_bank),
                format!("{}", count),
                format!("+{}", count.saturating_sub(2)),
                format!("{:#016x}", anchor_virt),
                format!("{:#018x}", anchor_phys),
                format!("{:.1} MB ({:.1}%)", span_mb, coverage_pct),
            ]);
        }

        table.render();
    }

    fn print_header(base_vaddr: u64, size_bytes: usize, config: &BankDiscoveryConfig) {
        let ui = BoxPrinter::new(83);
        ui.header("BANK DISCOVERY ENGINE: 64B LATENCY SWEEP & CLUSTERING");
        ui.row("Base Virtual Address", &format!("{:#x}", base_vaddr));
        ui.row("Slab Size", &format!("{} MB", size_bytes / (1024 * 1024)));
        ui.row("Calibration Samples", &format!("{} pairs", config.calibration_samples));
        ui.row("Alternating Rounds", &format!("{} rounds/pair", config.drama_rounds));
        ui.footer();
    }

    fn print_summary(pools: &[BankPool], targets_per_bank: usize, xor_masks: &[u64]) {
        let ui = BoxPrinter::new(123);
        ui.header("RECOVERED BANK XOR HASH FUNCTIONS");
        ui.row("Initial Clustered Pools", &format!("{} banks", pools.len()));
        ui.row("Targets / Bank Pool", &format!("{} addresses", targets_per_bank));
        ui.row("Recovered XOR Masks", &format!("{}", xor_masks.len()));
        let mask_count = xor_masks.len();
        let formula = format!(
            "sig = Σ_XOR_MASKS{{i=0..{}}} [ ((phys_addr & mask[i]).count_ones() & 1) << i ]  (0..{} banks)",
            mask_count.saturating_sub(1),
            (1usize << mask_count).saturating_sub(1)
        );
        ui.row("Signature", &formula.to_string());

        for (i, mask) in xor_masks.iter().enumerate() {
            let bits: Vec<u32> = (0..64).filter(|&b| (mask >> b) & 1 == 1).collect();
            ui.row(&format!(" Bank/Rank Mask [{i}]"), &format!("{:#010x} (bits {:?})", mask, bits));
        }
        ui.footer();
    }
}

