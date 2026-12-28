#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{_mm_lfence, _rdtsc};
#[cfg(target_arch = "riscv32")]
use std::sync::OnceLock;
#[cfg(target_arch = "riscv32")]
use std::time::Instant;
use crate::mining::hammer::{arch_fence, arch_flush_line};

#[cfg(target_arch = "riscv32")]
#[inline(always)]
pub fn read_ns() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

/// Computes the median of a non-empty `u64` slice without modifying the input slice.
fn median_latency(samples: &[u64]) -> u64 {
    debug_assert!(!samples.is_empty());
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        sorted[mid - 1].midpoint(sorted[mid])
    }
}

/// Measures average elapsed time per alternating `(ptr_a, ptr_b)` read+flush iteration over `rounds`.
///
/// Returns `0` if `rounds == 0`.
/// Units are CPU cycles on `x86_64` (`rdtsc`) and elapsed nanoseconds on `riscv32` (`Instant::elapsed()`).
///
/// # Safety
/// - `ptr_a` and `ptr_b` must be non-null, readable, and point to resident mapped memory.
#[inline]
pub unsafe fn measure_alternating_latency(ptr_a: *const u8, ptr_b: *const u8, rounds: u64) -> u64 {
    if rounds == 0 {
        return 0;
    }

    #[cfg(target_arch = "riscv32")]
    unsafe {
        let start = read_ns();
        for _ in 0..rounds {
            let _a = core::ptr::read_volatile(ptr_a);
            let _b = core::ptr::read_volatile(ptr_b);
            arch_flush_line(ptr_a);
            arch_flush_line(ptr_b);
            arch_fence();
        }
        let end = read_ns();
        end.saturating_sub(start) / rounds
    }

    #[cfg(target_arch = "x86_64")]
    unsafe {
        _mm_lfence();
        let start = _rdtsc();
        _mm_lfence();

        for _ in 0..rounds {
            let _a = core::ptr::read_volatile(ptr_a);
            let _b = core::ptr::read_volatile(ptr_b);
            arch_flush_line(ptr_a);
            arch_flush_line(ptr_b);
            arch_fence();
        }

        _mm_lfence();
        let end = _rdtsc();
        _mm_lfence();

        end.saturating_sub(start) / rounds
    }
}

/// Collects `N` raw latency samples from [`measure_alternating_latency`] for `(ptr_a, ptr_b)`.
///
/// # Safety
/// Same pointer and residency requirements as [`measure_alternating_latency`].
#[inline]
pub unsafe fn measure_clean_pair_samples<const N: usize>(ptr_a: *const u8, ptr_b: *const u8, rounds: u64) -> [u64; N] {
    let mut samples = [0u64; N];
    for slot in &mut samples {
        *slot = unsafe { measure_alternating_latency(ptr_a, ptr_b, rounds) };
    }
    samples
}

/// Measures `(ptr_a, ptr_b)` 3 times via [`measure_clean_pair_samples`] and returns the median
/// latency per iteration.
///
/// # Safety
/// Same pointer and residency requirements as [`measure_alternating_latency`].
#[inline]
pub unsafe fn measure_clean_pair(ptr_a: *const u8, ptr_b: *const u8, rounds: u64) -> u64 {
    let samples = unsafe { measure_clean_pair_samples::<3>(ptr_a, ptr_b, rounds) };
    median_latency(&samples)
}

/// Returns `(is_conflict, median_latency)` for `(anchor_ptr, target_ptr)`.
///
/// # Safety
/// Same pointer and residency requirements as [`measure_alternating_latency`].
pub unsafe fn measure_row_conflict(
    anchor_ptr: *const u8,
    target_ptr: *const u8,
    tau: u64,
    rounds: u64,
) -> (bool, u64) {
    let samples = unsafe { measure_clean_pair_samples::<5>(anchor_ptr, target_ptr, rounds) };
    let latency = median_latency(&samples);
    (latency > tau, latency)
}