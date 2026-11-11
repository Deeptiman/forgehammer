use crate::core::pagemap::PageMapInspector;
use clap::ValueEnum;
use std::ffi::c_void;
use std::io::Error;
use std::ptr::NonNull;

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
}

pub struct HugePageBuffer {
    ptr: NonNull<u8>,
    size: usize,
    phys_addr: u64,
    mode: AllocationMode,
}

impl HugePageBuffer {
    pub fn virtual_addr(&self) -> u64 {
        self.ptr.as_ptr() as u64
    }

    pub fn physical_addr(&self) -> u64 {
        self.phys_addr
    }

    pub fn size_mb(&self) -> usize {
        self.size / (1024 * 1024)
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    pub fn mode(&self) -> AllocationMode {
        self.mode
    }

    /// Allocates memory buffer according to the chosen AllocationMode
    pub fn allocate(size_bytes: usize, mode: AllocationMode) -> Result<Self, String> {
        if size_bytes == 0 {
            return Err("Allocation size must be greater than 0".into());
        }

        let ptr = match mode {
            AllocationMode::ConservativeTHP => Self::alloc_thp(size_bytes)?,
            AllocationMode::Explicit2MB => Self::alloc_explicit_hugetlb(size_bytes, 21)?,
            AllocationMode::Explicit1GB => Self::alloc_explicit_hugetlb(size_bytes, 30)?,
        };

        // 1. FIRST: Fault-in physical memory pages by writing 0x2A pattern to every 4KB page frame.
        // This forces the Linux page-allocator to instantiate physical RAM frames (PFNs).
        let page_size = 4096;
        let pages = size_bytes / page_size;
        unsafe {
            let base_ptr = ptr.as_ptr();
            for i in 0..pages {
                let page_ptr = base_ptr.byte_add(i * page_size);
                std::ptr::write_volatile(page_ptr, 0x2A);
            }
        }

        // 2. SECOND: Lock pages into physical RAM via mlock() now that PFNs exist.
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

        // 3. Decode actual physical RAM base address silently (Not raw entry)
        let (phys_addr, _pfn) = PageMapInspector::virtual_to_physical_silently(ptr.as_ptr() as u64)?;

        Ok(Self {
            ptr,
            size: size_bytes,
            phys_addr,
            mode,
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

            // Advise Linux VM to attempt 2 MB THP backing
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
}

impl Drop for HugePageBuffer {
    fn drop(&mut self) {
        unsafe {
            libc::munlock(self.ptr.as_ptr() as *const c_void, self.size);
            libc::munmap(self.ptr.as_ptr() as *mut c_void, self.size);
        }
    }
}
