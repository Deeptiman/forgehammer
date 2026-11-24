use std::env;

pub struct CliConfig {
    pub verbose: bool,
    pub mode_str: String,
    pub buffer_size_mb: usize,
    pub target_lanes: usize,
    pub calibration_samples: usize,
    pub drama_rounds: u64,
    pub targets_per_bank: usize,
    pub max_address_bit: usize,
}

impl CliConfig {
    pub fn parse() -> Result<Self, String> {
        let args: Vec<String> = env::args().collect();

        let mut verbose = false;
        let mut mode_str = String::from("1gb");
        let mut buffer_size_mb: usize = 512;
        let mut target_lanes: usize = 512;
        let mut calibration_samples: usize = 512;
        let mut drama_rounds: u64 = 100;
        let mut targets_per_bank: usize = 32;
        let mut max_address_bit: usize = 29;

        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--verbosity" | "-v" => {
                    verbose = true;
                }
                "--mode" if i + 1 < args.len() => {
                    mode_str = args[i + 1].clone();
                    i += 1;
                }
                "--buffer-size-mb" if i + 1 < args.len() => {
                    buffer_size_mb = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --buffer-size-mb value: {}", args[i + 1]))?;
                    i += 1;
                }
                "--lanes" if i + 1 < args.len() => {
                    target_lanes = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --lanes value: {}", args[i + 1]))?;
                    i += 1;
                }
                "--samples" if i + 1 < args.len() => {
                    calibration_samples = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --samples value: {}", args[i + 1]))?;
                    i += 1;
                }
                "--rounds" if i + 1 < args.len() => {
                    drama_rounds = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --rounds value: {}", args[i + 1]))?;
                    i += 1;
                }
                "--targets-per-bank" if i + 1 < args.len() => {
                    targets_per_bank = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --targets-per-bank value: {}", args[i + 1]))?;
                    i += 1;
                }
                "--max-bit" if i + 1 < args.len() => {
                    max_address_bit = args[i + 1]
                        .parse()
                        .map_err(|_| format!("Invalid --max-bit value: {}", args[i + 1]))?;
                    i += 1;
                }
                unknown => {
                    return Err(format!("Unknown or incomplete CLI argument: {}", unknown));
                }
            }
            i += 1;
        }

        if buffer_size_mb == 0 {
            return Err("--buffer-size-mb must be greater than 0.".into());
        }
        if !(6..=63).contains(&max_address_bit) {
            return Err("--max-bit must be between 6 and 63.".into());
        }

        Ok(Self {
            verbose,
            mode_str,
            buffer_size_mb,
            target_lanes,
            calibration_samples,
            drama_rounds,
            targets_per_bank,
            max_address_bit,
        })
    }
}
