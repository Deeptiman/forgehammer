use std::env;

pub struct Config {
    pub verbose: bool,
    pub mode_str: String,
    pub buffer_size_mb: usize,
    pub target_lanes: usize,
}

impl Config {
    pub fn parse() -> Self {
        let args: Vec<String> = env::args().collect();

        let mut verbose = false;
        let mut mode_str = String::from("1gb");
        let mut buffer_size_mb: usize = 512;
        let mut target_lanes: usize = 512;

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
                    buffer_size_mb = args[i + 1].parse().unwrap_or(512);
                    i += 1;
                }
                "--lanes" if i + 1 < args.len() => {
                    target_lanes = args[i + 1].parse().unwrap_or(512);
                    i += 1;
                }
                _ => {}
            }
            i += 1;
        }

        Self {
            verbose,
            mode_str,
            buffer_size_mb,
            target_lanes,
        }
    }
}
