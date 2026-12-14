use crate::core::memory::HugePageBuffer;
use crate::core::pagemap::PageMapInspector;
use crate::mining::address_pair_sampling::Address;
use crate::mining::bank_function::BankAddressFunctions;
use crate::ui::box_table::BoxTable;

pub struct BankSignatureBucket {
    pub signature: usize,
    pub addresses: Vec<Address>,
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
            let (_phys_page, pfn) = PageMapInspector::virtual_to_physical(vaddr)?;
            let phys_addr = (pfn << 12) | ((offset as u64) & 0xFFF);
            let sig = functions.bank_signature(phys_addr);

            if buckets[sig].addresses.len() < max_per_bucket {
                buckets[sig].addresses.push(Address {
                    virtual_addr: unsafe { base_ptr.add(offset) },
                    physical_addr: phys_addr,
                    page_offset: offset,
                });
            }
            offset += stride_bytes;
        }
        Ok(buckets)
    }

    pub fn print_buckets(buckets: &[BankSignatureBucket], functions: &BankAddressFunctions, max_per_bucket: usize) {
        let sig_bits = functions.xor_masks.len().max(1);
        let mut table = BoxTable::new(
            "BANK POOL PARTITIONED BY UNIQUE SIGNATURE",
            [
                "#",
                "Signature (Dec)",
                "Signature (Bin)",
                "Count",
                "Target",
                "First Virtual Addr",
                "First Physical Addr",
                "Offset Range",
            ],
        );

        for (idx, bucket) in buckets.iter().enumerate() {
            let count = bucket.addresses.len();
            let sig_bin = format!("0b{:0width$b}", bucket.signature, width = sig_bits);

            let (first_virt, first_phys, offset_span) = match (bucket.addresses.first(), bucket.addresses.last()) {
                (Some(first), Some(last)) => (
                    format!("{:#016x}", first.virtual_addr as usize),
                    format!("{:#018x}", first.physical_addr),
                    format!("{:#x} .. {:#x}", first.page_offset, last.page_offset),
                ),
                _ => (String::from("-"), String::from("-"), String::from("empty")),
            };

            table.add_row([
                format!("{}", idx + 1),
                format!("B{:02} -> ({})", bucket.signature, bucket.signature),
                sig_bin,
                format!("{}", count),
                format!("{}", max_per_bucket),
                first_virt,
                first_phys,
                offset_span,
            ]);
        }

        table.render();
    }
}
