use crate::address_mining::crossplane::Crossplane;
use crate::address_mining::gf2_matrix::Gf2Matrix;

pub struct AddressSampler;

impl AddressSampler {
    // Orchestrates the sampling phase by consuming bank crossings from the Crossplane phase,
    // constructing the GF(2) equation matrix, and solving for the kernel basis masks.
    pub fn execute(crossplane: &Crossplane, verbosity: u8) -> Result<Vec<u64>, String> {
        if verbosity >= 2 {
            println!("[SAMPLER] Initializing GF(2) Kernel Gaussian Matrix Solver...");
            println!("  |- Processing {} bank crossings from Crossplane phase...", crossplane.address_collision_pair.len());
        }

        // Initialize a 64-bit wide binary matrix
        let mut matrix = Gf2Matrix::new(64);

        // For every mapped bank collision edge, calculate the bitwise XOR difference
        // between the two contending address lanes.
        for &(i, j) in &crossplane.address_collision_pair {
            let addr_a = crossplane.address_lanes[i];
            let addr_b = crossplane.address_lanes[j];
            let xor_diff = addr_a ^ addr_b;

            matrix.push_row(xor_diff);
        }

        if verbosity >= 2 {
            println!("  |- Constructed GF(2) matrix with {} equation rows.", matrix.rows.len());
        }

        // Execute null-space kernel resolution to extract independent hardware masks
        let basis_masks = matrix.solve_kernel();

        if verbosity >= 1 {
            println!("[SAMPLER] Address Sampling Complete Successfully!");
            println!("  |- Isolated {} independent hardware address decoding masks:", basis_masks.len());
            for (idx, mask) in basis_masks.iter().enumerate() {
                println!("     [{}] Mask: {:#018x} (Bits active: {:?})",
                         idx, mask, Self::active_bit_indices(*mask)
                );
            }
        }

        Ok(basis_masks)
    }

    /// Helper utility to translate a raw 64-bit mask into human-readable active bit positions.
    fn active_bit_indices(mask: u64) -> Vec<u32> {
        let mut bits = Vec::new();
        for bit in 0..64 {
            if (mask & (1 << bit)) != 0 {
                bits.push(bit);
            }
        }
        bits
    }
}