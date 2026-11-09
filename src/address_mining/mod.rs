use crate::address_mining::address_sampler::AddressSampler;
use crate::address_mining::crossplane::Crossplane;
use crate::address_mining::inspect::InspectTelemetry;
use crate::address_mining::recon::ReconPhase;
use crate::core::memory::HugePageBuffer;

pub mod recon;
pub mod inspect;
pub mod crossplane;
pub mod address_sampler;
pub mod gf2_matrix;
pub mod kde;
mod eval_engine;

pub fn run_address_mining(buffer: &HugePageBuffer, lanes: usize, verbosity: u8) -> Result<Vec<u64>, String> {
    if verbosity >= 1 {
        println!("Initializing DRAM address mining operations...");
    }

    // Phase 1: Recon
    let recon_data = ReconPhase::execute(buffer, lanes, verbosity)?;

    // Phase 2: Inspect
    let inspect_data = InspectTelemetry::execute(&recon_data, verbosity)?;

    // Phase 3: Crossplane (p95 threshold & Bank Crossing Topology)
    let crossplane_data = Crossplane::execute(recon_data, inspect_data, verbosity)?;

    // Phase 4: Sample GF(2) Gaussian Elimination & Hardware Bit Extraction
    let decoder_masks = AddressSampler::execute(&crossplane_data, verbosity)?;

    if verbosity >= 1 {
        println!("DRAM address mining operations complete...");
    }

    Ok(decoder_masks)
}