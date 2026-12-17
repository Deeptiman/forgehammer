use std::arch::x86_64::{_mm_clflushopt, _mm_lfence, _mm_sfence, _rdtsc};

/// Computes the median of a non-empty `u64` slice without modifying the input slice.
fn median_u64(samples: &[u64]) -> u64 {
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

/// Measures average CPU cycles per alternating `(ptr_a, ptr_b)` read+flush iteration over `rounds`.
///
/// Returns `0` if `rounds == 0`.
///
/// # Safety
/// - `ptr_a` and `ptr_b` must be non-null, readable, and point to resident mapped memory so `read_volatile` and cache-line flushes do not fault.
/// - The host CPU must support the `clflushopt`, `sfence`, `lfence`, and `rdtsc` instructions.
#[inline]
pub unsafe fn measure_alternating_latency(ptr_a: *const u8, ptr_b: *const u8, rounds: u64) -> u64 {
    if rounds == 0 {
        return 0;
    }

    unsafe {
        _mm_lfence();
        let start = _rdtsc();
        _mm_lfence();

        for _ in 0..rounds {
            let _a = core::ptr::read_volatile(ptr_a);
            let _b = core::ptr::read_volatile(ptr_b);
            _mm_clflushopt(ptr_a);
            _mm_clflushopt(ptr_b);
            _mm_sfence();
        }

        _mm_lfence();
        let end = _rdtsc();
        _mm_lfence();

        end.saturating_sub(start) / rounds
    }
}

/// Collects `N` raw latency samples from [`measure_alternating_latency`] for `(ptr_a, ptr_b)`.
///
/// Callers typically pass the returned array to [`median_u64`] to filter out cache/TLB hits
/// (low spikes) and interrupt delays (high spikes).
///
/// # Safety
/// Same pointer, residency, and CPU feature requirements as [`measure_alternating_latency`].
#[inline]
pub unsafe fn measure_clean_pair_samples<const N: usize>(ptr_a: *const u8, ptr_b: *const u8, rounds: u64) -> [u64; N] {
    let mut samples = [0u64; N];
    for slot in &mut samples {
        *slot = unsafe { measure_alternating_latency(ptr_a, ptr_b, rounds) };
    }
    samples
}

/// Measures `(ptr_a, ptr_b)` 3 times via [`measure_clean_pair_samples`] and returns the median
/// cycles per iteration.
///
/// # Safety
/// Same pointer, residency, and CPU feature requirements as [`measure_alternating_latency`].
#[inline]
pub unsafe fn measure_clean_pair(ptr_a: *const u8, ptr_b: *const u8, rounds: u64) -> u64 {
    let samples = unsafe { measure_clean_pair_samples::<3>(ptr_a, ptr_b, rounds) };
    median_u64(&samples)
}

/// Returns `true` if `(anchor_ptr, target_ptr)` behaves as a same-bank row conflict.
///
/// Collects 5 samples via [`measure_clean_pair_samples`] and compares their median against the
/// cycle latency threshold `tau`.
///
/// # Safety
/// Same pointer, residency, and CPU feature requirements as [`measure_alternating_latency`].
pub unsafe fn is_row_conflict(anchor_ptr: *const u8, target_ptr: *const u8, tau: u64, rounds: u64) -> bool {
    let samples = unsafe { measure_clean_pair_samples::<5>(anchor_ptr, target_ptr, rounds) };
    median_u64(&samples) > tau
}
