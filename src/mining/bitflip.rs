use crate::mining::hammer::{arch_fence, arch_flush_line};

#[derive(Debug)]
pub struct BitFlip {
    pub offset: usize,
    pub expected: u8,
    pub found: u8,
}

pub struct BitFlipScanner;

impl BitFlipScanner {
    /// Fills victim regions with `fill_byte` and flushes them from CPU caches.
    ///
    /// When `verbose` is true, prints a short before/after hex dump of the first 64 bytes of
    /// each victim pointer.
    /// # Safety
    ///
    /// - Every pointer in `victims` must be non-null, properly aligned, and valid for writes
    ///   of at least `bytes` bytes for the duration of the call.
    pub unsafe fn fill_and_flush(victims: &[*mut u8], fill_byte: u8, bytes: usize, verbose: bool) {
        for (idx, &ptr) in victims.iter().enumerate() {
            if verbose {
                println!("[FILL] victim[{}] before write:", idx);
                unsafe { Self::dump_prefix(ptr, bytes.min(64)) };
            }

            // 1. Cold flush
            let mut off = 0;
            while off < bytes {
                unsafe { arch_flush_line(ptr.add(off).cast_const()) };
                off += 64;
            }
            unsafe { arch_fence() };

            // 2. Write the pattern
            for i in 0..bytes {
                unsafe { std::ptr::write_volatile(ptr.add(i), fill_byte) };
            }

            // 3. Flush the written lines and order globally
            off = 0;
            while off < bytes {
                unsafe { arch_flush_line(ptr.add(off).cast_const()) };
                off += 64;
            }
            unsafe { arch_fence() };

            if verbose {
                println!("[FILL] victim[{}] after write+flush:", idx);
                unsafe { Self::dump_prefix(ptr, bytes.min(64)) };
            }
        }
    }

    /// Scans victim regions and records any bytes that differ from `fill_byte`.
    ///
    /// # Safety
    ///
    /// - Every pointer in `victims` must be non-null, properly aligned, and valid for reads
    ///   of at least `bytes` bytes for the duration of the call.
    pub unsafe fn scan(victims: &[*mut u8], fill_byte: u8, bytes: usize, verbose: bool) -> Vec<BitFlip> {
        let mut flips = Vec::new();
        for (idx, &ptr) in victims.iter().enumerate() {
            // Evict cached victim lines so reads reflect DRAM rather than a warm cache.
            let mut off = 0;
            while off < bytes {
                unsafe { arch_flush_line(ptr.add(off).cast_const()) };
                off += 64;
            }
            unsafe { arch_fence() };

            if verbose {
                println!("[SCAN] victim[{}] current contents:", idx);
                unsafe { Self::dump_prefix(ptr, bytes.min(64)) };
            }

            for i in 0..bytes {
                let found = unsafe { std::ptr::read_volatile(ptr.add(i)) };
                if found != fill_byte {
                    flips.push(BitFlip {
                        offset: i,
                        expected: fill_byte,
                        found,
                    });
                }
            }
        }
        flips
    }

    /// Print a short hex dump of the first `n` bytes at `ptr`.
    unsafe fn dump_prefix(ptr: *mut u8, n: usize) {
        print!("    ");
        for i in 0..n {
            let b = unsafe { std::ptr::read_volatile(ptr.add(i)) };
            print!("{:02x} ", b);
            if (i + 1) % 16 == 0 {
                println!();
                if i + 1 < n {
                    print!("    ");
                }
            }
        }
        if n % 16 != 0 {
            println!();
        }
    }
}
