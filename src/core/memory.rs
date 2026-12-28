use crate::core::pagemap::PageMapInspector;
use clap::ValueEnum;
use std::ffi::{CString, c_void};
use std::io::Error;
use std::ptr::NonNull;

/// Default physical base address for the reserved DRAM window on Arty S7-25.
/// Override via `allocate_at(...)` if the DTB reserves a different region.
pub const DEFAULT_RESERVED_PHYS_BASE: u64 = 0x4400_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AllocationMode {
    /// ConservativeTHP: mmap + madvise(MADV_HUGEPAGE). No sysctl setup required.
    #[value(name = "thp", alias = "opportunistic")]
    ConservativeTHP,
    /// Explicit2MB: 2 MB Hugetlbfs pages. Requires kernel sysctl vm.nr_hugepages reservation.
    #[value(name = "2mb", alias = "huge2mb")]
    Explicit2MB,
    /// Explicit1GB: 1 GB Hugetlbfs pages. Requires 1 GB pages reserved at boot.
    #[value(name = "1gb", alias = "huge1gb")]
    Explicit1GB,
    /// ReservedMem: Contiguous physical slab mapped via /dev/mem (for rv32/embedded targets).
    #[value(name = "reserved", alias = "devmem")]
    ReservedMem,
}

pub struct HugePageBuffer {
    ptr: NonNull<u8>,
    size: usize,
    mode: AllocationMode,
    /// Set when backed by a direct physical `/dev/mem` reservation.
    phys_base: Option<u64>,
}

impl HugePageBuffer {
    pub fn virtual_addr(&self) -> u64 {
        self.ptr.as_ptr() as u64
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    /// Allocates memory buffer according to the chosen AllocationMode
    pub fn mode(&self) -> AllocationMode {
        self.mode
    }

    /// Returns the known physical base address if allocated in `ReservedMem` mode.
    pub fn phys_base(&self) -> Option<u64> {
        self.phys_base
    }

    /// Allocates memory buffer according to the chosen `AllocationMode`.
    /// For `ReservedMem`, uses `DEFAULT_RESERVED_PHYS_BASE`.
    pub fn allocate(size_bytes: usize, mode: AllocationMode) -> Result<Self, String> {
        Self::allocate_at(size_bytes, mode, DEFAULT_RESERVED_PHYS_BASE)
    }

    /// Allocates memory buffer, using `reserved_phys_base` when `mode == AllocationMode::ReservedMem`.
    pub fn allocate_at(size_bytes: usize, mode: AllocationMode, reserved_phys_base: u64) -> Result<Self, String> {
        if size_bytes == 0 {
            return Err("Allocation size must be greater than 0".into());
        }

        let (ptr, phys_base) = match mode {
            AllocationMode::ConservativeTHP => (Self::alloc_thp(size_bytes)?, None),
            AllocationMode::Explicit2MB => (Self::alloc_explicit_hugetlb(size_bytes, 21)?, None),
            AllocationMode::Explicit1GB => (Self::alloc_explicit_hugetlb(size_bytes, 30)?, None),
            AllocationMode::ReservedMem => (
                Self::alloc_reserved_devmem(size_bytes, reserved_phys_base)?,
                Some(reserved_phys_base),
            ),
        };

        // 1. Fault-in physical memory pages by writing 0x2A pattern to every 4KB page frame.
        // For anonymous/hugetlb slabs, this forces Linux to instantiate physical RAM frames (PFNs).
        // For /dev/mem slabs, this initializes the region with a deterministic pattern.
        let page_size = 4096;
        let pages = size_bytes / page_size;
        unsafe {
            let base_ptr = ptr.as_ptr();
            for i in 0..pages {
                let page_ptr = base_ptr.byte_add(i * page_size);
                std::ptr::write_volatile(page_ptr, 0x2A);
            }
        }

        // 2. Lock and verify kernel-managed pages (skip for ReservedMem).
        if mode != AllocationMode::ReservedMem {
            unsafe {
                if libc::mlock(ptr.as_ptr() as *const c_void, size_bytes) != 0 {
                    let err = Error::last_os_error();
                    libc::munmap(ptr.as_ptr() as *mut c_void, size_bytes);
                    return Err(format!(
                        "CRITICAL: mlock() failed: {}. Run with EUID=0 / CAP_IPC_LOCK or increase ulimit -l.",
                        err
                    ));
                }
            }
            let (_phys_addr, _pfn) = PageMapInspector::virtual_to_physical(ptr.as_ptr() as u64)?;
        }

        Ok(Self {
            ptr,
            size: size_bytes,
            mode,
            phys_base,
        })
    }

    /// Conservative THP allocation using mmap + madvise.
    fn alloc_thp(size: usize) -> Result<NonNull<u8>, String> {
        unsafe {
            let raw_ptr = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );

            if raw_ptr == libc::MAP_FAILED {
                return Err(format!("THP mmap failed: {}", Error::last_os_error()));
            }

            // Advise Linux VM to attempt 2 MB THP backing (optional on embedded/riscv32).
            #[cfg(not(target_arch = "riscv32"))]
            if libc::madvise(raw_ptr, size, libc::MADV_HUGEPAGE) != 0 {
                libc::munmap(raw_ptr, size);
                return Err("madvise(MADV_HUGEPAGE) failed".into());
            }

            NonNull::new(raw_ptr as *mut u8).ok_or_else(|| "Null mmap pointer".into())
        }
    }

    /// Explicit Hugetlbfs allocation using MAP_HUGETLB with bit shift
    fn alloc_explicit_hugetlb(size: usize, huge_shift: i32) -> Result<NonNull<u8>, String> {
        let map_huge_flags = huge_shift << libc::MAP_HUGE_SHIFT;
        unsafe {
            let raw_ptr = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_HUGETLB | map_huge_flags,
                -1,
                0,
            );

            if raw_ptr == libc::MAP_FAILED {
                let err_msg = match huge_shift {
                    21 => "Explicit 2MB Hugetlbfs allocation failed. Ensure 'sysctl vm.nr_hugepages' is configured.",
                    30 => {
                        "Explicit 1GB Hugetlbfs allocation failed. Ensure 1GB hugepages are allocated in kernel boot params."
                    }
                    _ => "Explicit Hugetlbfs allocation failed.",
                };
                return Err(format!("{} (OS Error: {})", err_msg, Error::last_os_error()));
            }
            NonNull::new(raw_ptr as *mut u8).ok_or_else(|| "Null mmap pointer".into())
        }
    }

    /// Maps a contiguous reserved physical memory region via `/dev/mem` and registers the range
    /// directly with `PageMapInspector`.
    fn alloc_reserved_devmem(size: usize, phys_base: u64) -> Result<NonNull<u8>, String> {
        if phys_base % 4096 != 0 {
            return Err(format!("Reserved physical base {:#x} must be 4KB page-aligned", phys_base));
        }

        let path = CString::new("/dev/mem").map_err(|e| format!("Invalid path: {}", e))?;
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_SYNC) };
        if fd < 0 {
            return Err(format!(
                "open(/dev/mem) failed: {}. Ensure CONFIG_DEVMEM=y and EUID=0.",
                Error::last_os_error()
            ));
        }

        let raw_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                phys_base as libc::off_t,
            )
        };

        unsafe { libc::close(fd) };

        if raw_ptr == libc::MAP_FAILED {
            return Err(format!(
                "mmap(/dev/mem @ {:#x}, size={:#x}) failed: {}",
                phys_base,
                size,
                Error::last_os_error()
            ));
        }

        let ptr = NonNull::new(raw_ptr as *mut u8).ok_or_else(|| "Null /dev/mem mmap pointer".to_string())?;
        PageMapInspector::register_reserved_memory_range(ptr.as_ptr() as u64, phys_base, size);

        Ok(ptr)
    }
}

impl Drop for HugePageBuffer {
    fn drop(&mut self) {
        unsafe {
            if self.mode == AllocationMode::ReservedMem {
                PageMapInspector::clear_reserved_memory_range();
            } else {
                libc::munlock(self.ptr.as_ptr() as *const c_void, self.size);
            }
            libc::munmap(self.ptr.as_ptr() as *mut c_void, self.size);
        }
    }
}
