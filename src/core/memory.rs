use std::ffi::c_void;
use std::io::Error;
use std::ptr::NonNull;
use clap::ValueEnum;
use crate::core::pagemap::PageMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AllocationMode {
    // ConservativeTHP: mmap + madvise(MADV_HUGEPAGE). No sysctl setup required.
    #[value(name = "thp", alias = "opportunistic")]
    ConservativeTHP,
    // Explicit2MB: 2 MB Hugetlbfs pages. Requires kernel sysctl vm.nr_hugepages reservation.
    #[value(name = "2mb", alias = "huge2mb")]
    Explicit2MB,
    // Explicit1GB: 1 GB Hugetlbfs pages. Requires 1 GB pages reserved at boot.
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

    // Allocates memory buffer according to the chosen AllocationMode
    pub fn allocate(size_bytes: usize, mode: AllocationMode) -> Result<Self, String> {
        println!("Allocating {} MB buffer using {:?}...", size_bytes, mode);
        if size_bytes == 0 {
            return Err("Allocation size must be greater than 0".into());
        }
        let ptr = match mode {
            AllocationMode::ConservativeTHP => Self::alloc_thp(size_bytes)?,
            AllocationMode::Explicit2MB => Self::alloc_explicit_hugetlb(size_bytes, 21)?,
            AllocationMode::Explicit1GB => Self::alloc_explicit_hugetlb(size_bytes, 30)?,
        };

        // Fault-in physical memory pages by writing to every 4KB page frame.
        let page_size = 4096;
        let pages = size_bytes / page_size;
        unsafe {
            let base_ptr = ptr.as_ptr();
            // Lock pages in physical RAM to prevent swapping or memory migration
            if libc::mlock(ptr.as_ptr() as *const c_void, size_bytes) != 0 {
                eprintln!("Warning: mlock failed. Run with EUID=0 / CAP_IPC_LOCK to prevent swapping.");
            }
            for i in 0..pages {
                let page_ptr = base_ptr.byte_add(i * page_size);
                std::ptr::write_volatile(page_ptr, 0x2A);
            }
        }

        // Resolve base physical frame address via /proc/self/pagemap
        let phys_addr = PageMap::virt_to_phys(ptr.as_ptr() as u64).unwrap_or_else(|_| {
            eprintln!("Warning: Failed to read /proc/self/pagemap. Falling back to virtual base address.");
            ptr.as_ptr() as u64
        });

        Ok(Self{
            ptr,
            size: size_bytes,
            phys_addr,
            mode,
        })
    }

    // Conservative THP allocation using mmap + madvise
    fn alloc_thp(size: usize) -> Result<NonNull<u8>, String> {
        println!(" Allocating {} MB physical memory...", size);
        unsafe {
            let raw_ptr = libc::mmap(
                0 as *mut c_void,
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

    // Explicit Hugetlbs allocation using MAP_HUGETLB with bit shift
    fn alloc_explicit_hugetlb(size: usize, huge_shift: i32) -> Result<NonNull<u8>, String> {
        println!(" Allocating {} MB physical memory...", size);
        let map_huge_flags = huge_shift << libc::MAP_HUGE_SHIFT;

        unsafe {
            let raw_ptr = libc::mmap(
                0 as *mut c_void,
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_HUGETLB | map_huge_flags,
                -1,
                0,
            );

            if raw_ptr == libc::MAP_FAILED {
                let err_msg = match huge_shift {
                    21 => "Explicit 2MB Hugetlbfs allocation failed. Ensure 'sysctl vm.nr_hugepages' is configured.",
                    30 => "Explicit 1GB Hugetlbfs allocation failed. Ensure 1GB hugepages are allocated in kernel boot params.",
                    _ => "Explicit Hugetlbfs allocation failed.",
                };
                return Err(format!("{} (OS Error: {})", err_msg, Error::last_os_error()));
            }

            NonNull::new(raw_ptr as *mut u8).ok_or_else(|| "Null mmap pointer".into())
        }
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    pub fn phys_addr(&self) -> u64 {
        self.phys_addr
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn mode(&self) -> AllocationMode {
        self.mode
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





