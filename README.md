# forgehammer
[![Crates.io](https://img.shields.io/crates/v/forgehammer)](https://crates.io/crates/forgehammer)
[![Rust](https://img.shields.io/badge/language-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/platform-Linux%20x86__64-informational.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

DRAM address reverse-engineering, bank XOR mask discovery, RAS/CAS layout isolation, and TRR/hammering research tool in Rust.

`forgehammer` allocates memory slabs on Linux, checks physical pages via `/proc/self/pagemap`, infers bank address 
functions and RAS/CAS bit layouts from access timing, maps rows in a bank, and runs configurable Target Row Refresh (TRR) 
and does Rowhammer tests.

## Research References

- **Blacksmith** (`https://github.com/comsec-group/blacksmith`) — Non-uniform frequency-domain Rowhammer pattern fuzzing and TRR experimentation.
- **DARE / FlippyRAM** (`https://github.com/iisys-sns/FlippyRAM/tree/main/ARHE/Tools/dare#dare-zenhammer`) — DRAM reverse engineering and hammering research tooling.
- **Linux Kernel Documentation — Transparent Hugepage Support** (`https://docs.kernel.org/admin-guide/mm/transhuge.html`) — Kernel behavior, `khugepaged`, and hugepage allocation/splitting details.
- **Linux Kernel Documentation — HugeTLB (`hugetlbpage.rst`)** (`https://www.kernel.org/doc/Documentation/vm/hugetlbpage.txt` / `https://docs.kernel.org/admin-guide/mm/hugetlbpage.html`) — Reserving and managing 2 MB / 1 GB hugepages.
- **Linux Kernel Documentation — `pagemap`** (`https://docs.kernel.org/admin-guide/mm/pagemap.html`) — `/proc/self/pagemap` PFN layout and privilege requirements.

## Responsible Use & Disclaimer

**⚠️ CAUTION: This tool is intended strictly for authorized hardware research, memory architecture study**

`forgehammer` is developed for educational, academic, and authorized hardware security research on systems and memory modules 
you own or have explicit permission to test. Do not run memory hammering on production, shared, or unauthorized systems, 
as heavy memory stress can cause instability, crashes, or data corruption.


## Architecture: The 4-Phase Pipeline

`forgehammer` executes a fail-fast 4-phase pipeline with uniform `PASS` / `WARN` / `FAIL` status reporting. If a phase fails (`Status::Fail`), downstream phases halt immediately and shows status of the pipeline.

1. `Phase-1: AddressSampling`
   - Allocates memory using `--mode` (`1gb`, `2mb`, or `thp`) and `--buffer-size-mb`, relying on hugepages for large, contiguous physical memory slab rather than scattered small pages. 
   - Checks physical contiguity via `/proc/self/pagemap`. 
   - Measures access latencies across address pairs (`--samples`).

2. `Phase-2: KDE election` 
   - Uses Kernel Density Estimation (KDE) on the latency samples to find a threshold (tau) between faster accesses (like row hits or different-bank accesses) and slower accesses (like row conflicts in the same bank).
   - Safely handles tricky data—such as empty or zero samples, a single timing group with no clear gap, or shifted latencies from system load or frequency changes without crashing or forcing a bad threshold.

3. `Phase-3: Bank Pool Discovery and Preview RAS/CAS Layout`
    - Builds bank pools (`--addresses-per-bank`) and derives bank XOR address functions (`BankAddressFunctions`) from observed timing behavior.
    - Isolates the RAS/CAS bit layout (`RasCasLayout::isolate`) up to `--max-bit`, checks bank leakage (`verify_bank_leakage`), and maps same-bank rows via `RowMapper::collect_bank_rows`.

4. `Phase-4: TRR, Hammering`
    - Selects `--target-bank` to the discovered bank count and builds `TrrConfig` (scaling hammer rounds by `--memory-type`: `1x` for `ddr3`/`ddr4`, `2x` for `ddr5` via `saturating_mul`, while keeping bank XOR and RAS/CAS discovery dynamic).
    - Runs hammering across `--hammer-mode`, `--sides`, `--row-spacing`, `--fence-policy`, and `--hammer-rounds` or `--time-limit`, reporting throughput and observed bit flips.

## Prerequisites (Linux, Privileges & Hugepages)

- OS: Linux (x86_64 hardware research test bench).
- Privileges: Reading physical frame numbers from `/proc/self/pagemap` requires `CAP_SYS_ADMIN` or `root` (`sudo`). Unprivileged runs will fail pagemap/PFN resolution.
- Hugepages / Memory Setup:
    - `--mode 1gb`: reserve 1 GB hugepages in the kernel before running (via `/sys/kernel/mm/hugepages/.../nr_hugepages` or kernel hugepage parameters).
    - `--mode 2mb` or `--mode thp`: ensure 2 MB hugepages or Transparent Huge Pages are available on your test bench.
- Environment: Reduce background memory/CPU contention during timing and hammering runs.

## CLI Options & Defaults

Flags are parsed in `CliConfig` (`src/cli.rs`). Run `--help` on your binary to confirm exact flag names and current defaults.

- `--mode <1gb|2mb|thp>`: Memory slab allocation mode (defaults to `1gb` tracks explicit vs. default mode and checks physical contiguity).
- `--memory-type <ddr3|ddr4|ddr5>`: DRAM generation label and round scaling (defaults to `ddr4` scales Phase-4 hammer rounds without overriding dynamic XOR/ RAS-CAS layout discovery).
- `--buffer-size-mb <MB>`: Memory slab size in megabytes.
- `--samples <N>`: Phase-1 latency sample count passing as input to Phase-2 KDE election.
- `--addresses-per-bank <N>`: Target address count per bank pool in Phase-3.
- `--max-bit <N>`: Upper physical address bit scanned during RAS/CAS isolation.
- `--target-bank <N>`: Target bank index for Phase-4 (defaults to `0` / `B00` as discovered banks).
- `--hammer-mode <...>`: Hammering access pattern (e.g. `uniform`, `frequency`, `sweep`, `all`).
- `--sides <N>`: Aggressor side count (minimum `2`).
- `--row-spacing <N>`: Row index spacing between aggressors in a bank.
- `--fence-policy <none|pair|full>`: Memory fence placement policy.
- `--hammer-rounds <N>`: Base hammer round count (scaled by `--memory-type` when not bounded by `--time-limit`).
- `--time-limit <DURATION>`: Wall-clock time cap for Phase-4 (e.g. `15s`).
- `--verbosity` / verbose flag: Enables additional diagnostic output.

## How to Build and Test

Build, lint, and run unit tests:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

Run a timed bare-metal experiment (`sudo`):

```bash
sudo ./target/release/forgehammer \
  --mode 1gb \
  --memory-type ddr4 \
  --buffer-size-mb 512 \
  --addresses-per-bank 64 \
  --target-bank 1 \
  --hammer-mode all \
  --fence-policy full \
  --row-spacing 2 \
  --time-limit 15s
```

Run the ignored bare-metal integration test:

```bash
sudo cargo test --release -- --ignored
```
