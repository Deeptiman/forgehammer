use std::arch::asm;
use std::arch::x86_64::{_mm_clflushopt, _mm_mfence};
use std::time::{Duration, Instant};

/// Fence scheduling policy, following ZenHammer (USENIX Security 2024).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FencePolicy {
    /// No fences inside the pattern (SPnone). Highest rate on Zen 3.
    None,
    /// Fence only between different aggressor pairs (SPpair).
    Pair,
    /// Fence after every access (SPfull). Strictest order, lowest rate.
    Full,
}

impl Default for FencePolicy {
    fn default() -> Self {
        Self::Pair
    }
}

pub struct Hammer;

impl Hammer {
    /// Force aggressor lines out of cache before a measured hammer.
    ///
    /// # Safety
    /// Pointers must be valid and mapped.
    pub unsafe fn warm_up_flush(addrs: &[*const u8]) {
        for &ptr in addrs {
            unsafe {
                let _ = std::ptr::read_volatile(ptr);
                _mm_clflushopt(ptr);
            }
        }
    }

    #[inline]
    fn maybe_log_progress(
        start: Instant,
        last_log: Instant,
        done: u64,
        interval: Duration,
        label: &str,
    ) -> Instant {
        let now = Instant::now();
        if now.duration_since(last_log) >= interval {
            let elapsed_secs = now.duration_since(start).as_secs_f64();
            let rate = if elapsed_secs > 0.0 {
                (done as f64 / elapsed_secs) / 1e6
            } else {
                0.0
            };
            println!(
                "[HAMMER] {label} | elapsed={elapsed_secs:.1}s | rounds={done} | rate={rate:.2}M/s"
            );
            now
        } else {
            last_log
        }
    }

    fn log_final(label: &str, start: Instant, done: u64) {
        let elapsed_secs = start.elapsed().as_secs_f64();
        let rate = (done as f64 / elapsed_secs.max(1e-9)) / 1e6;
        println!(
            "[HAMMER] {label} | done | elapsed={elapsed_secs:.1}s | rounds={done} | rate={rate:.2}M/s"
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
                _mm_clflushopt(a);
                if policy == FencePolicy::Full {
                    _mm_mfence();
                }

                let _ = std::ptr::read_volatile(b);
                _mm_clflushopt(b);
                if policy == FencePolicy::Full || policy == FencePolicy::Pair {
                    _mm_mfence();
                }

                done += 1;

                if done % log_every == 0 {
                    last_log = Self::maybe_log_progress(start, last_log, done, log_interval, "double");
                }
            }
        }
        Self::log_final("double", start, done);
        done
    }

    /// Double-sided hammer using inline assembly (`mov` + `clflushopt`).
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
                done += 1;

                if done % log_every == 0 {
                    last_log =
                        Self::maybe_log_progress(start, last_log, done, log_interval, "double-asm");
                }
            }
            asm!("mfence", options(nostack));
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
                    _mm_clflushopt(ptr);
                    if policy == FencePolicy::Full || (policy == FencePolicy::Pair && i % 2 == 1) {
                        _mm_mfence();
                    }
                }
                done += 1;

                if done % log_every == 0 {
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
                        _mm_clflushopt(ptr);
                        if policy == FencePolicy::Full || (policy == FencePolicy::Pair && i % 2 == 1)
                        {
                            _mm_mfence();
                        }
                    }
                }
                done += 1;

                if done % log_every == 0 {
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