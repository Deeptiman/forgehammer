/// Computes the GF(2) matrix rank and extracts canonical basis vectors using Gaussian Elimination.
pub fn compute_gf2_rank_and_basis(masks: &[u64]) -> (usize, Vec<u64>) {
    let mut basis = masks.to_vec();
    let mut rank = 0;

    // Iterate through bits 63 down to 0
    for bit in (0..64).rev() {
        let bit_mask = 1u64 << bit;

        // Find a row with a 1 at the target bit position starting from current rank index
        if let Some(pivot_idx) = (rank..basis.len())
            .find(|&i| (basis[i] & bit_mask) != 0) {
            // Swap pivot row into current rank position
            basis.swap(rank, pivot_idx);

            // Eliminate bit from all other rows below the pivot
            for i in (rank + 1)..basis.len() {
                if (basis[i] & bit_mask) != 0 {
                    basis[i] ^= basis[rank];
                }
            }
            rank += 1;
        }
    }

    // Retain non-zero reduced basis vectors and sort them
    basis.retain(|&x| x != 0);
    basis.sort();

    (rank, basis)
}

#[test]
fn test_verify_dram_mask_subspace_rank() {
    // Extracted 11 physical masks from your timing sweep run
    let extracted_masks: Vec<u64> = vec![
        0x0000000000001000, // Bit 12
        0x0000000000002000, // Bit 13
        0x0000000000004000, // Bit 14
        0x0000000000008000, // Bit 15
        0x0000000000010000, // Bit 16
        0x0000000000020000, // Bit 17
        0x0000000000040000, // Bit 18
        0x0000000000100000, // Bit 20
        0x0000000000200000, // Bit 21
        0x0000000000400000, // Bit 22
        0x0000000000800000, // Bit 23
    ];

    let (rank, canonical_basis) = compute_gf2_rank_and_basis(&extracted_masks);

    println!("[GF(2) Gaussian Elimination Check]");
    println!("  |- Input Mask Count : {}", extracted_masks.len());
    println!("  |- Subspace Rank   : {}", rank);
    println!("  |- Canonical Basis :");
    for (idx, mask) in canonical_basis.iter().enumerate() {
        println!("      [{}] 0x{:016x}", idx, mask);
    }

    // Assert that all 11 masks are strictly linearly independent over GF(2)
    assert_eq!(
        rank,
        extracted_masks.len(),
        "Linear dependence detected! Rank ({}) does not match input mask count ({}).",
        rank,
        extracted_masks.len()
    );
}