use std::arch::x86_64::{_mm_clflushopt, _mm_lfence, _mm_sfence, _rdtsc};

/// Computes the median of a non-empty `u64` slice without mutating the caller's order.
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

/// Measures average cycles per alternating pair access/flush over `rounds`.
///
/// # Safety
/// Both `ptr_a` and `ptr_b` must be non-null, readable, aligned to cache lines as intended,
/// and point to resident mapped memory supporting `read_volatile`, `_mm_clflushopt`,
/// `_mm_sfence`, and `_mm_lfence` without faulting.
#[inline]
pub unsafe fn measure_alternating_latency(
    ptr_a: *const u8,
    ptr_b: *const u8,
    rounds: u64,
) -> u64 {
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

/// Collects `N` latency samples and returns their median to suppress both
/// downward cache/TLB shortcutting and upward interrupt jitter.
///
/// # Safety
/// Same pointer and memory residency requirements as [`measure_alternating_latency`].
#[inline]
pub unsafe fn measure_clean_pair_samples<const N: usize>(
    ptr_a: *const u8,
    ptr_b: *const u8,
    rounds: u64,
) -> [u64; N] {
    let mut samples = [0u64; N];
    for slot in &mut samples {
        *slot = unsafe { measure_alternating_latency(ptr_a, ptr_b, rounds) };
    }
    samples
}

/// Returns the median latency across 3 alternating measurements for `(ptr_a, ptr_b)`.
///
/// # Safety
/// Same pointer and memory residency requirements as [`measure_alternating_latency`].
#[inline]
pub unsafe fn measure_clean_pair(ptr_a: *const u8, ptr_b: *const u8, rounds: u64) -> u64 {
    let samples = unsafe { measure_clean_pair_samples::<3>(ptr_a, ptr_b, rounds) };
    median_u64(&samples)
}

/// Classifies `(anchor_ptr, target_ptr)` as a row conflict if the median of 5 clean
/// measurements exceeds `tau`.
///
/// # Safety
/// Same pointer and memory residency requirements as [`measure_alternating_latency`].
pub unsafe fn is_row_conflict(
    anchor_ptr: *const u8,
    target_ptr: *const u8,
    tau: u64,
    rounds: u64,
) -> bool {
    let samples = unsafe { measure_clean_pair_samples::<5>(anchor_ptr, target_ptr, rounds) };
    median_u64(&samples) > tau
}