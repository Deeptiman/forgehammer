use std::arch::asm;
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{_mm_clflushopt, _mm_mfence};
use std::time::{Duration, Instant};
#[cfg(target_arch = "riscv32")]
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(target_arch = "riscv32")]
static RV32_CLFLUSH_CALLS: AtomicUsize = AtomicUsize::new(0);
#[cfg(target_arch = "riscv32")]
static RV32_MFENCE_CALLS: AtomicUsize = AtomicUsize::new(0);

/// Fence scheduling policy, following ZenHammer (USENIX Security 2024).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FencePolicy {
    /// No fences inside the pattern (SPnone). Highest rate on Zen 3.
    None,
    /// Fence only between different aggressor pairs (SPpair).
    #[default]
    Pair,
    /// Fence after every access (SPfull). Strictest order, lowest rate.
    Full,
}

#[cfg(target_arch = "x86_64")]
#[inline]
/// Flushes the cache line containing `ptr` using the active target architecture's flush instruction.
///
/// # Safety
///
/// - `ptr` must be non-null and point to mapped, readable memory within the target allocation.
pub unsafe fn arch_flush_line(ptr: *const u8) {
    unsafe {
        _mm_clflushopt(ptr);
    }
}

#[cfg(target_arch = "riscv32")]
#[inline]
pub unsafe fn arch_flush_line(_ptr: *const u8) {
    RV32_CLFLUSH_CALLS.fetch_add(1, Ordering::Relaxed);
    unsafe {
        // Raw custom/Zicbom encoding, confirmed with VexRiscv-SMP support before relying on it.
        // Refs:
        //  - https://github.com/tongchen126/LiteNPU/blob/main/demo/riscv_linux/README.md#architecture-overview
        //  - https://github.com/tongchen126/LiteNPU/blob/main/demo/riscv_linux/README.md#litenpu-risc-v-soft-core-linux-demo-mode-4
        asm!(".word 0x0000500f", options(nostack, preserves_flags));
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
/// Issues a target-architecture memory ordering fence for hammering sequences.
///
/// # Safety
///
/// - Must only be called in execution contexts where the emitted fence instruction is valid
pub unsafe fn arch_fence() {
    unsafe {
        _mm_mfence();
    }
}

#[cfg(target_arch = "riscv32")]
#[inline]
pub unsafe fn arch_fence() {
    RV32_MFENCE_CALLS.fetch_add(1, Ordering::Relaxed);
    unsafe {
        asm!("fence iorw, iorw", options(nostack, preserves_flags));
    }
}

pub struct Hammer;

impl Hammer {
    /// Reads each address and evicts its cache line before a measured hammer.
    ///
    /// # Safety
    /// - Every pointer in `addrs` must be non-null, readable, and point to resident mapped memory.
    /// - The host CPU must support cache-line flush/fence for the target arch.
    pub unsafe fn warm_up_flush(addrs: &[*const u8]) {
        for &ptr in addrs {
            unsafe {
                let _ = std::ptr::read_volatile(ptr);
                arch_flush_line(ptr);
            }
        }
    }

    #[inline]
    fn maybe_log_progress(start: Instant, last_log: Instant, done: u64, interval: Duration, label: &str) -> Instant {
        let now = Instant::now();
        if now.duration_since(last_log) >= interval {
            let elapsed_secs = now.duration_since(start).as_secs_f64();
            let rate = if elapsed_secs > 0.0 {
                (done as f64 / elapsed_secs) / 1e6
            } else {
                0.0
            };
            println!("[HAMMER] {label} | elapsed={elapsed_secs:.1}s | rounds={done} | rate={rate:.2}M/s");
            now
        } else {
            last_log
        }
    }

    fn log_final(label: &str, start: Instant, done: u64) {
        let elapsed_secs = start.elapsed().as_secs_f64();
        let rate = (done as f64 / elapsed_secs.max(1e-9)) / 1e6;
        println!("[HAMMER] {label} | done | elapsed={elapsed_secs:.1}s | rounds={done} | rate={rate:.2}M/s");

        #[cfg(target_arch = "riscv32")]
        println!(
            "[RV32-FLUSH] {label} | clflushopt={} mfence={}",
            RV32_CLFLUSH_CALLS.swap(0, Ordering::Relaxed),
            RV32_MFENCE_CALLS.swap(0, Ordering::Relaxed),
        );
    }

    /// Double-sided hammer with explicit fence policy.
    ///
    /// # Safety
    /// Both pointers must be non-null, readable, and point to resident memory.
    pub unsafe fn hammer_double_sided_with_policy(
        a: *const u8,
        b: *const u8,
        rounds: u64,
        time_limit: Option<Duration>,
        policy: FencePolicy,
    ) -> u64 {
        let start = Instant::now();
        let mut last_log = start;
        let mut done = 0u64;
        let log_every = 2_000_000u64;
        let log_interval = Duration::from_secs(5);

        unsafe {
            Self::warm_up_flush(&[a, b]);

            loop {
                if let Some(limit) = time_limit {
                    if start.elapsed() >= limit {
                        break;
                    }
                } else if done >= rounds {
                    break;
                }

                let _ = std::ptr::read_volatile(a);
                arch_flush_line(a);
                if policy == FencePolicy::Full {
                    arch_fence();
                }

                let _ = std::ptr::read_volatile(b);
                arch_flush_line(b);
                if policy == FencePolicy::Full || policy == FencePolicy::Pair {
                    arch_fence();
                }

                done += 1;

                if done.is_multiple_of(log_every) {
                    last_log = Self::maybe_log_progress(start, last_log, done, log_interval, "double");
                }
            }
        }
        Self::log_final("double", start, done);
        done
    }

    /// Double-sided hammer using inline assembly (`mov` + `clflushopt` on x86_64;
    /// volatile read + flush/fence helpers on riscv32).
    ///
    /// # Safety
    /// Both pointers must be non-null, readable, and point to resident memory.
    pub unsafe fn hammer_double_sided_asm(
        a: *const u8,
        b: *const u8,
        rounds: u64,
        time_limit: Option<Duration>,
    ) -> u64 {
        let start = Instant::now();
        let mut last_log = start;
        let mut done = 0u64;
        let log_every = 5_000_000u64;
        let log_interval = Duration::from_secs(5);

        unsafe {
            Self::warm_up_flush(&[a, b]);

            loop {
                if let Some(limit) = time_limit {
                    if start.elapsed() >= limit {
                        break;
                    }
                } else if done >= rounds {
                    break;
                }

                #[cfg(target_arch = "x86_64")]
                asm!(
                "mov {tmp}, [{a}]",
                "clflushopt [{a}]",
                "mov {tmp}, [{b}]",
                "clflushopt [{b}]",
                a = in(reg) a,
                b = in(reg) b,
                tmp = out(reg) _,
                options(nostack, preserves_flags)
                );

                #[cfg(target_arch = "riscv32")]
                {
                    let _ = std::ptr::read_volatile(a);
                    arch_flush_line(a);
                    let _ = std::ptr::read_volatile(b);
                    arch_flush_line(b);
                }

                done += 1;

                if done.is_multiple_of(log_every) {
                    last_log = Self::maybe_log_progress(start, last_log, done, log_interval, "double-asm");
                }
            }
            #[cfg(target_arch = "x86_64")]
            asm!("mfence", options(nostack));
            #[cfg(target_arch = "riscv32")]
            arch_fence();
        }
        Self::log_final("double-asm", start, done);
        done
    }

    /// Uniform N-aggressor hammer (one activation of each per round).
    ///
    /// # Safety
    /// All pointers must be valid and mapped.
    pub unsafe fn hammer_uniform(
        addrs: &[*const u8],
        rounds: u64,
        time_limit: Option<Duration>,
        policy: FencePolicy,
    ) -> u64 {
        if addrs.is_empty() {
            return 0;
        }
        let start = Instant::now();
        let mut last_log = start;
        let mut done = 0u64;
        let log_every = 200_000u64;
        let log_interval = Duration::from_secs(5);
        let label = format!("uniform-{}", addrs.len());

        unsafe {
            Self::warm_up_flush(addrs);

            loop {
                if let Some(limit) = time_limit {
                    if start.elapsed() >= limit {
                        break;
                    }
                } else if done >= rounds {
                    break;
                }

                for (i, &ptr) in addrs.iter().enumerate() {
                    let _ = std::ptr::read_volatile(ptr);
                    arch_flush_line(ptr);
                    if policy == FencePolicy::Full || (policy == FencePolicy::Pair && i % 2 == 1) {
                        arch_fence();
                    }
                }
                done += 1;

                if done.is_multiple_of(log_every) {
                    last_log = Self::maybe_log_progress(start, last_log, done, log_interval, &label);
                }
            }
        }
        Self::log_final(&label, start, done);
        done
    }

    /// Frequency-biased hammer. `pattern` is indices into `addrs`.
    ///
    /// # Safety
    /// All pointers must be valid.
    pub unsafe fn hammer_frequency(
        addrs: &[*const u8],
        pattern: &[usize],
        repeats: u64,
        time_limit: Option<Duration>,
        policy: FencePolicy,
    ) -> u64 {
        if addrs.is_empty() || pattern.is_empty() {
            return 0;
        }
        let start = Instant::now();
        let mut last_log = start;
        let mut done = 0u64;
        let log_every = 100_000u64;
        let log_interval = Duration::from_secs(5);
        let label = format!("freq-{}", addrs.len());

        unsafe {
            Self::warm_up_flush(addrs);

            loop {
                if let Some(limit) = time_limit {
                    if start.elapsed() >= limit {
                        break;
                    }
                } else if done >= repeats {
                    break;
                }

                for (i, &idx) in pattern.iter().enumerate() {
                    if idx < addrs.len() {
                        let ptr = addrs[idx];
                        let _ = std::ptr::read_volatile(ptr);
                        arch_flush_line(ptr);
                        if policy == FencePolicy::Full || (policy == FencePolicy::Pair && i % 2 == 1) {
                            arch_fence();
                        }
                    }
                }
                done += 1;

                if done.is_multiple_of(log_every) {
                    last_log = Self::maybe_log_progress(start, last_log, done, log_interval, &label);
                }
            }
        }
        Self::log_final(&label, start, done);
        done
    }

    /// Frequency-biased pattern: first half of the period hits aggressor 0,
    /// the rest cycle through the remaining aggressors.
    pub fn build_biased_pattern(num_aggressors: usize, base_period: usize) -> Vec<usize> {
        if num_aggressors == 0 || base_period == 0 {
            return Vec::new();
        }
        let mut pattern = Vec::with_capacity(base_period);
        for slot in 0..base_period {
            let idx = if slot < base_period / 2 {
                0
            } else {
                1 + (slot % num_aggressors.saturating_sub(1).max(1))
            };
            pattern.push(idx.min(num_aggressors - 1));
        }
        pattern
    }
}
