use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::PageMapInspector;
use crate::mining::bank_discovery::BankAddress;
use crate::mining::bank_function::BankAddressFunctions;

pub struct BankSignatureBucket {
    pub signature: usize,
    pub addresses: Vec<BankAddress>,
}

pub struct BankMapper;

impl BankMapper {
    pub fn partition_slab(
        buffer: &HugePageBuffer,
        functions: &BankAddressFunctions,
        stride_bytes: usize,
        max_per_bucket: usize,
    ) -> Result<Vec<BankSignatureBucket>, String> {
        let num_banks = 1usize << functions.xor_masks.len();
        let mut buckets: Vec<BankSignatureBucket> = (0..num_banks)
            .map(|sig| BankSignatureBucket {
                signature: sig,
                addresses: Vec::with_capacity(max_per_bucket),
            })
            .collect();

        let base_vaddr = buffer.virtual_addr();
        let base_ptr = base_vaddr as *const u8;
        let size_bytes = buffer.size();

        let mut offset = 0usize;
        while offset < size_bytes {
            if buckets.iter().all(|b| b.addresses.len() >= max_per_bucket) {
                break;
            }
            let vaddr = base_vaddr + offset as u64;
            let (_phys_page, pfn) = PageMapInspector::virtual_to_physical_silently(vaddr)?;
            let phys_addr = (pfn << 12) | ((offset as u64) & 0xFFF);
            let sig = functions.bank_signature(phys_addr);

            if buckets[sig].addresses.len() < max_per_bucket {
                buckets[sig].addresses.push(BankAddress {
                    virt_addr: unsafe { base_ptr.add(offset) },
                    phys_addr,
                    offset,
                });
            }
            offset += stride_bytes;
        }
        Ok(buckets)
    }
}
