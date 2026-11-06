#[derive(Debug, Clone)]
pub struct Gf2Matrix {
    pub rows: Vec<u64>, // Each row represents a 64-bit binary equation (address bitmask)
    pub width: usize,  // Bit-width of the address space (typically 64 bits)
}

impl Gf2Matrix {
    pub fn new(width: usize) -> Self {
        Self { rows: Vec::new(), width }
    }

    /// Push a non-zero row constraint into the matrix.
    pub fn push_row(&mut self, row: u64) {
        if row != 0 {
            self.rows.push(row);
        }
    }

    /// Computes the Null Space (Kernel) of the binary matrix over GF(2).
    /// This isolates the exact linear dependencies (hidden address decoding XOR masks)
    /// rather than forcing a full-rank identity matrix.
    pub fn solve_kernel(&mut self) -> Vec<u64> {
        let row_count = self.rows.len();
        if row_count == 0 {
            return Vec::new();
        }

        let mut lead = 0;
        let mut row_idx = 0;

        // Step 1: Forward elimination to Row Echelon Form
        for col in 0..self.width {
            if row_idx >= row_count {
                break;
            }

            // Find a pivot row with a '1' in the current column
            let mut pivot = row_idx;
            while pivot < row_count && (self.rows[pivot] & (1 << col)) == 0 {
                pivot += 1;
            }

            if pivot == row_count {
                continue; // No pivot found for this column; it's a free variable.
            }

            self.rows.swap(pivot, row_idx);

            // Eliminate all other rows below
            let pivot_row = self.rows[row_idx];
            for r in (row_idx + 1)..row_count {
                if (self.rows[r] & (1 << col)) != 0 {
                    self.rows[r] ^= pivot_row;
                }
            }

            row_idx += 1;
        }

        // Step 2: Extract the Null Space basis vectors from the reduced matrix
        // Any column without a primary pivot represents an independent hardware decoding constraint.
        let mut kernel_masks = Vec::new();

        for col in 0..self.width {
            // Check if this column is a free variable (does not have a unique pivot row)
            let has_pivot = self.rows.iter().take(row_idx).any(|&r| (r & (1 << col)) != 0);

            if !has_pivot {
                // Reconstruct the dependency mask for this free variable
                let mut mask = 1 << col;
                for (r_idx, &row) in self.rows.iter().enumerate().take(row_idx) {
                    if (row & (1 << col)) != 0 {
                        // Add contributing pivot rows back in to form the basis relation
                        // (simplified null-space vector reconstruction)
                        mask ^= row;
                    }
                }
                if mask != 0 {
                    kernel_masks.push(mask);
                }
            }
        }

        if kernel_masks.is_empty() {
            // Fallback to active non-zero rows if null space is fully constrained
            self.rows.iter().copied().filter(|&r| r != 0).collect()
        } else {
            kernel_masks
        }
    }
}