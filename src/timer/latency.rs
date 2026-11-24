use std::arch::x86_64::{_mm_clflushopt, _mm_lfence, _mm_mfence, _rdtsc};

/// # Safety
/// Both `ptr_a` and `ptr_b` must be non-null, readable, and point to resident mapped memory
/// supporting `read_volatile` and `_mm_clflushopt` without faulting.
#[inline]
pub unsafe fn measure_alternating_latency(ptr_a: *const u8, ptr_b: *const u8, rounds: u64) -> u64 {
    unsafe {
        _mm_lfence();
        let start = _rdtsc();
        _mm_lfence();

        for _ in 0..rounds {
            let _a = core::ptr::read_volatile(ptr_a);
            let _b = core::ptr::read_volatile(ptr_b);
            _mm_clflushopt(ptr_a);
            _mm_clflushopt(ptr_b);
            _mm_mfence();
        }

        _mm_lfence();
        let end = _rdtsc();
        _mm_lfence();

        end.saturating_sub(start) / rounds
    }
}

/// # Safety
/// Both `ptr_a` and `ptr_b` must be non-null, readable, and point to resident mapped memory
/// supporting `read_volatile` and `_mm_clflushopt` without faulting.
#[inline]
pub unsafe fn measure_clean_pair(ptr_a: *const u8, ptr_b: *const u8, rounds: u64) -> u64 {
    let m1 = unsafe { measure_alternating_latency(ptr_a, ptr_b, rounds) };
    let m2 = unsafe { measure_alternating_latency(ptr_a, ptr_b, rounds) };
    m1.min(m2)
}
