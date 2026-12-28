use std::fs::OpenOptions;
use std::io;
use std::os::unix::io::AsRawFd;
use std::ptr::{read_volatile, write_volatile};
use std::time::{Duration, Instant};

pub const CSR_BASE: usize = 0xf000_2000;
pub const CSR_MAP_SIZE: usize = 0x1000; // 4 KiB page

pub const SDRAM_BASE: u32 = 0x4000_0000;
pub const SANDBOX_BASE_PHYS: u32 = 0x46e0_0000;
pub const SANDBOX_SIZE_BYTES: u32 = 0x0100_0000; // 16 MiB
pub const WORD_BYTES: u32 = 8; // 64-bit native LiteDRAM port

pub const SANDBOX_BASE_WORD: u32 = (SANDBOX_BASE_PHYS - SDRAM_BASE) / WORD_BYTES; // 0x00dc_0000
pub const SANDBOX_LEN_WORDS: u32 = SANDBOX_SIZE_BYTES / WORD_BYTES; // 0x0020_0000
pub const MAX_SWEEP_WORDS: u32 = 0x0001_0000; // 512 KiB per call at 8B/word

/// System clock (`sys_clk`) used to convert `CycleCount` ticks into microseconds.
/// Defaults to 100 MHz for the Arty S7-25 (`tREFI` 781 * 10 ns = 7.81 us) and
/// enable for `nexys4ddr` to set 75 MHz.
#[cfg(feature = "nexys4ddr")]
pub const SYS_CLK_HZ: f64 = 75_000_000.0;
#[cfg(not(feature = "nexys4ddr"))]
pub const SYS_CLK_HZ: f64 = 100_000_000.0;

#[cfg(feature = "nexys4ddr")]
pub const SYS_CLK_SOURCE: &str = "cfg(feature = \"nexys4ddr\")";
#[cfg(not(feature = "nexys4ddr"))]
pub const SYS_CLK_SOURCE: &str = "cfg(not(feature = \"nexys4ddr\"))";

/// Byte offsets relative to `CSR_BASE`.
#[repr(usize)]
#[derive(Debug, Clone, Copy)]
enum CsrReg {
    BaseWord = 0x00,       // rw
    LenWords = 0x04,       // rw
    Pattern = 0x08,        // rw
    Start = 0x0c,          // rw (pulse)
    Done = 0x10,           // ro
    ErrorWordCount = 0x14, // ro
    FirstErrWord = 0x18,   // ro (word offset from SDRAM_BASE)
    FirstErrData = 0x1c,   // ro (lower 32 bits read back)
    CycleCount = 0x20,     // ro
    Mode = 0x24,           // rw (0 = sweep, 1 = hammer)
    AggressorA = 0x28,     // rw
    AggressorB = 0x2c,     // rw
    HammerCount = 0x30,    // rw
}

#[repr(u32)]
#[derive(Debug, Clone, Copy)]
enum SandboxMode {
    Sweep = 0,
    Hammer = 1,
}

#[derive(Debug, Clone, Copy)]
pub struct SandboxResult {
    pub error_word_count: u32,
    pub first_err_word: u32,
    pub first_err_phys: u32,
    pub first_err_data: u32,
    pub cycles: u32,
    pub elapsed_us: f64,
}

pub struct FpgaSandbox {
    ptr: *mut u8,
}

impl FpgaSandbox {
    pub fn open() -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open("/dev/mem")?;
        let fd = file.as_raw_fd();

        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                CSR_MAP_SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                CSR_BASE as libc::off_t,
            )
        };

        if addr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            ptr: addr as *mut u8,
        })
    }

    #[inline(always)]
    fn read_reg(&self, reg: CsrReg) -> u32 {
        debug_assert!((reg as usize) + size_of::<u32>() <= CSR_MAP_SIZE);
        unsafe { read_volatile(self.ptr.add(reg as usize) as *const u32) }
    }

    #[inline(always)]
    fn write_reg(&self, reg: CsrReg, val: u32) {
        debug_assert!((reg as usize) + size_of::<u32>() <= CSR_MAP_SIZE);
        unsafe { write_volatile(self.ptr.add(reg as usize) as *mut u32, val) }
    }

    #[inline]
    pub fn try_phys_to_word(phys: u32) -> Result<u32, &'static str> {
        let end = SANDBOX_BASE_PHYS
            .checked_add(SANDBOX_SIZE_BYTES)
            .ok_or("sandbox end overflow")?;
        if phys < SANDBOX_BASE_PHYS || phys >= end {
            return Err("physical address outside 16 MiB sandbox window");
        }
        let delta = phys
            .checked_sub(SDRAM_BASE)
            .ok_or("physical address below SDRAM_BASE")?;
        Ok(delta / WORD_BYTES)
    }

    #[inline(always)]
    pub fn phys_to_word(phys: u32) -> u32 {
        Self::try_phys_to_word(phys).unwrap_or_else(|msg| {
            panic!("{msg}: 0x{phys:08x}");
        })
    }

    #[inline(always)]
    pub fn word_to_phys(word: u32) -> u32 {
        SDRAM_BASE.saturating_add(word.saturating_mul(WORD_BYTES))
    }

    fn wait_done(&self, timeout: Duration) -> io::Result<()> {
        let start = Instant::now();
        while self.read_reg(CsrReg::Done) == 0 {
            if start.elapsed() > timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "DramSandboxTester timed out waiting for done CSR",
                ));
            }
            std::hint::spin_loop();
        }
        Ok(())
    }

    fn read_result(&self) -> SandboxResult {
        let error_word_count = self.read_reg(CsrReg::ErrorWordCount);
        let first_err_word = self.read_reg(CsrReg::FirstErrWord);
        let first_err_data = self.read_reg(CsrReg::FirstErrData);
        let cycles = self.read_reg(CsrReg::CycleCount);
        let elapsed_us = (cycles as f64 / SYS_CLK_HZ) * 1_000_000.0;

        SandboxResult {
            error_word_count,
            first_err_word,
            first_err_phys: Self::word_to_phys(first_err_word),
            first_err_data,
            cycles,
            elapsed_us,
        }
    }

    /// Mode 0: Write `pattern` across `[base_word .. base_word + len_words)` and verify readback.
    pub fn sweep_verify(
        &self,
        base_word: u32,
        len_words: u32,
        pattern: u32,
    ) -> io::Result<SandboxResult> {
        if len_words == 0 || len_words > MAX_SWEEP_WORDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("len_words={len_words} must be in 1..={MAX_SWEEP_WORDS}"),
            ));
        }

        self.write_reg(CsrReg::Mode, SandboxMode::Sweep as u32);
        self.write_reg(CsrReg::BaseWord, base_word);
        self.write_reg(CsrReg::LenWords, len_words);
        self.write_reg(CsrReg::Pattern, pattern);
        self.write_reg(CsrReg::Start, 1);

        self.wait_done(Duration::from_secs(5))?;
        Ok(self.read_result())
    }

    /// Mode 1: Run dual-aggressor read hammering on the 64-bit native LiteDRAM port.
    /// `hammer_count` is the number of alternating (A, B) pairs (2 * hammer_count total reads).
    pub fn hammer_pair(
        &self,
        agg_a_word: u32,
        agg_b_word: u32,
        hammer_count: u32,
    ) -> io::Result<SandboxResult> {
        if hammer_count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hammer_count must be greater than 0",
            ));
        }

        self.write_reg(CsrReg::Mode, SandboxMode::Hammer as u32);
        self.write_reg(CsrReg::AggressorA, agg_a_word);
        self.write_reg(CsrReg::AggressorB, agg_b_word);
        self.write_reg(CsrReg::HammerCount, hammer_count);
        self.write_reg(CsrReg::Start, 1);

        self.wait_done(Duration::from_secs(10))?;
        Ok(self.read_result())
    }
}

impl Drop for FpgaSandbox {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, CSR_MAP_SIZE);
            }
        }
    }
}