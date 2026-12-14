use std::arch::x86_64::{_mm_clflushopt, _mm_mfence};

#[derive(Debug)]
pub struct BitFlip {
    pub offset: usize,
    pub expected: u8,
    pub found: u8,
}

pub struct BitFlipScanner;

impl BitFlipScanner {
    /// # Safety
    /// Fill victim rows and ensure the data is in DRAM, not cache.
    ///
    /// When `verbose` is true, prints a short before/after hex dump of the first 64 bytes of
    /// each victim pointer.
    pub unsafe fn fill_and_flush(victims: &[*mut u8], fill_byte: u8, bytes: usize, verbose: bool) {
        for (idx, &ptr) in victims.iter().enumerate() {
            if verbose {
                println!("[FILL] victim[{}] before write:", idx);
                unsafe { Self::dump_prefix(ptr, bytes.min(64)) };
            }

            // 1. Cold flush
            let mut off = 0;
            while off < bytes {
                unsafe { _mm_clflushopt(ptr.add(off)) };
                off += 64;
            }
            unsafe { _mm_mfence() };

            // 2. Write the pattern
            for i in 0..bytes {
                unsafe { std::ptr::write_volatile(ptr.add(i), fill_byte) };
            }

            // 3. Flush the written lines and order globally
            off = 0;
            while off < bytes {
                unsafe { _mm_clflushopt(ptr.add(off)) };
                off += 64;
            }
            unsafe { _mm_mfence() };

            if verbose {
                println!("[FILL] victim[{}] after write+flush:", idx);
                unsafe { Self::dump_prefix(ptr, bytes.min(64)) };
            }
        }
    }

    /// # Safety
    /// Scan for differences after a hammer.
    ///
    /// When `verbose` is true, prints a short dump of the first 64 bytes of each victim.
    pub unsafe fn scan(victims: &[*mut u8], fill_byte: u8, bytes: usize, verbose: bool) -> Vec<BitFlip> {
        unsafe { _mm_mfence() };
        let mut flips = Vec::new();
        for (idx, &ptr) in victims.iter().enumerate() {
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
