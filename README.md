# forgehammer
[![Crates.io](https://img.shields.io/crates/v/forgehammer)](https://crates.io/crates/forgehammer)
[![Rust](https://img.shields.io/badge/language-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/platform-Linux%20x86__64%20%7C%20riscv32-informational.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

DRAM address reverse-engineering, bank XOR mask discovery, RAS/CAS layout isolation, and TRR/hammering research tool in Rust.

`forgehammer` allocates memory slabs on Linux, checks physical pages through `/proc/self/pagemap` (or direct `/dev/mem` reserved-slab mapping), infers bank address functions and RAS/CAS bit layouts from access timing, maps rows in a bank, and runs configurable Target Row Refresh (TRR) and Rowhammer tests—with an optional FPGA CSR sandbox backend on 32-bit RISC-V targets.

## Research References

- [Blacksmith](https://github.com/comsec-group/blacksmith) — Non-uniform frequency-domain Rowhammer pattern fuzzing and TRR experimentation.
- [DARE / FlippyRAM](https://github.com/iisys-sns/FlippyRAM/tree/main/ARHE/Tools/dare#dare-zenhammer) — DRAM reverse engineering and hammering research tooling.
- [Linux Kernel Documentation — Transparent Hugepage Support](https://docs.kernel.org/admin-guide/mm/transhuge.html) — Kernel behavior, `khugepaged`, and hugepage allocation/splitting details.
- [Linux Kernel Documentation — HugeTLB](https://www.kernel.org/doc/Documentation/vm/hugetlbpage.txt) — Reserving and managing 2 MB / 1 GB hugepages.
- [Linux Kernel Documentation — `pagemap`](https://docs.kernel.org/admin-guide/mm/pagemap.html) — `/proc/self/pagemap` PFN layout and privilege requirements.

## Responsible Use & Disclaimer

**⚠️ CAUTION: This tool is intended strictly for authorized hardware research and memory architecture study**

`forgehammer` is developed for educational, academic, and authorized hardware security research on systems and memory modules
you own or have explicit permission to test. Do not run memory hammering on production, shared, or unauthorized systems,
as heavy memory stress can cause instability, crashes, or data corruption.

## Test Bench Setup

`forgehammer` is developed and validated on a dedicated bare-metal Linux test bench hardware as well as a 32-bit RISC-V FPGA SoC target.

### 1. Normal Room Temperature

![Test Bench Setup at Normal Room Temperature](docs/row-hammer-setup%20(normal-room-temperature).jpeg)

- **Processor:** AMD Ryzen 5 5600
- **Motherboard:** MSI PRO B550M-P (AMD m-ATX)
- **Power Supply:** Gigabyte GP-P550B 550W ATX
- **Target Memory Module:** [SK Hynix 8GB DDR4-2666MHz (288-Pin) UDIMM (`HMA81GU6CJR8N-VK`, 1.2V)](https://gzhls.at/blob/ldb/c/b/9/6/5a90100157a57181b766fe27b04f6412ff11.pdf)
- **Airflow / ESD Note:** ESD foam is placed in front of the CPU cooler fan to block the airflow for controlled idle thermal testing.

### 2. Elevated Temperature Testing (~60°C – ~85°C)

![Test Bench Setup at Elevated Temperature](docs/row-hammer-setup%20(temperature-controller).jpeg)

- **Thermal Load & Instrumentation:** Target [SK Hynix 8GB DDR4-2666MHz (288-Pin) UDIMM (`HMA81GU6CJR8N-VK`, 1.2V)](https://gzhls.at/blob/ldb/c/b/9/6/5a90100157a57181b766fe27b04f6412ff11.pdf) DDR4 DIMM wrapped with a heating pad and Kapton tape, paired with a digital probe (`82.2°C` shown within a `~60°C ... ~85°C` calibration window) and an **[XH-W1219 12V Digital Temperature Controller](https://robu.in/product/redgreen-12v-digital-temperature-controller-module-w-ntc-waterproof-temperature-sensor/)**.
- **Purpose:** Evaluates how elevated temperatures affect charge retention, Target Row Refresh (TRR) behavior, and hammering outcomes relative to room-temperature runs.
- **Safety & Responsible Use:** Perform high-temperature and Rowhammer/TRR experiments only on dedicated research hardware you own or are authorized to test, monitor temperatures closely, keep probes clear of exposed conductive paths, and never leave heated or stressed test setups unattended.

### 3. RISC-V 32-Bit & FPGA Sandbox (`riscv32ima-unknown-linux-musl`)

- **Target / SoC:** 32-bit RISC-V Linux (`riscv32ima-unknown-linux-musl` custom target spec) on LiteX / VexRiscv-SMP over Digilent FPGA boards.
- **Hardware CSR Sandbox (`src/fpga/`):** Use `--fpga-sandbox` (`src/fpga/fpga_sandbox.rs`) for hardware-driven DRAM burst verification.
- **Shared FPGA Tooling (`fpga-common/`):** Included as a Git submodule from [`Deeptiman/fpga-common`](https://github.com/Deeptiman/fpga-common).

### 4. Boot-Time Kernel Parameters & Pre-Run Bench Script
For persistent 1 GB hugepage reservation at boot and reduced timing jitter on a dedicated Linux test bench, configure `/etc/default/grub` and run [`prep_bench.sh`](scripts/prep_bench.sh) before starting `forgehammer`.

#### GRUB Configuration (`/etc/default/grub`)

Update `GRUB_CMDLINE_LINUX_DEFAULT` in `/etc/default/grub`:

```ini
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash default_hugepagesz=1G hugepagesz=1G hugepages=2 mitigations=off transparent_hugepage=never processor.max_cstate=1 intel_idle.max_cstate=0"
```

Regenerate the GRUB configuration and reboot to apply the kernel parameters:

```bash
sudo update-grub
sudo reboot
```

Expected `update-grub` output:

```text
Sourcing file `/etc/default/grub'
Generating grub configuration file ...
Found linux image: /boot/vmlinuz-7.0.0-44-generic
Found initrd image: /boot/initrd.img-7.0.0-44-generic
Found linux image: /boot/vmlinuz-7.0.0-43-generic
Found initrd image: /boot/initrd.img-7.0.0-43-generic
Found memtest86+ 64bit EFI image: /boot/memtest86+x64.efi
Warning: os-prober will not be executed to detect other bootable partitions.
Systems on them will not be added to the GRUB boot configuration.
Check GRUB_DISABLE_OS_PROBER documentation entry.
Adding boot menu entry for UEFI Firmware Settings ...
done
```

## Architecture: The 4-Phase Pipeline

`forgehammer` executes a fail-fast 4-phase pipeline with uniform `PASS` / `WARN` / `FAIL` status reporting. If a phase fails (`Status::Fail`), downstream phases halt immediately and shows status of the pipeline.

1. `Phase-1: AddressSampling`
- Allocates memory using `--mode` (`1gb`, `2mb`, `thp`, or `reserved`) and `--buffer-size-mb`, relying on hugepages or contiguous reserved `/dev/mem` slabs.
- Checks physical contiguity using `/proc/self/pagemap` (or direct `Reserved Memory` metadata when bypassing pagemap PFN masking).
- Measures access latencies across address pairs (`--samples`).

2. `Phase-2: KDE election`
- Uses Kernel Density Estimation (KDE) on the latency samples to find a threshold (tau) between faster accesses (like row hits or different-bank accesses) and slower accesses (like row conflicts in the same bank).
- Safely handles tricky data—such as empty or zero samples, a single timing group with no clear gap, or shifted latencies from system load or frequency changes without crashing or forcing a bad threshold.
- On `riscv32`, lowers the hard-fail elected candidates (`min_hard_elected = 4` vs `8` on `x86_64`).

3. `Phase-3: Bank Pool Discovery and Preview RAS/CAS Layout`
- Builds bank pools (`--addresses-per-bank`) and derives bank XOR address functions (`BankAddressFunctions`) from observed timing behavior.
- Isolates the RAS/CAS bit layout (`RasCasLayout::isolate`) up to `--max-bit`, checks bank leakage (`verify_bank_leakage`), and maps same-bank rows with `RowMapper::collect_bank_rows`.

4. `Phase-4: TRR, Hammering`
- Selects `--target-bank` to the discovered bank count and builds `TrrConfig` (scaling hammer rounds by `--memory-type`: `1x` for `ddr2/ddr3/ddr4`, `2x` for `ddr5` using `saturating_mul`, while keeping bank XOR and RAS/CAS discovery dynamic).
- Runs hammering across `--hammer-mode`, `--sides`, `--row-spacing`, `--fence-policy`, and `--hammer-rounds` or `--time-limit`, reporting throughput and observed bit flips.

## Prerequisites (Linux, Privileges & Hugepages)

- OS: Linux (`x86_64` bare-metal test bench or `riscv32` FPGA Linux).
- Privileges: Reading physical frame numbers from `/proc/self/pagemap` or mapping `/dev/mem` in `reserved` mode requires `CAP_SYS_ADMIN` or `root` (`sudo`). Unprivileged runs will fail pagemap/PFN resolution.
- Hugepages / Memory Setup:
   - `--mode 1gb`: reserve 1 GB hugepages in the kernel before running (using `/sys/kernel/mm/hugepages/.../nr_hugepages` or kernel hugepage parameters).
   - `--mode 2mb` or `--mode thp`: ensure 2 MB hugepages or Transparent Huge Pages are available on your test bench.
   - `--mode reserved`: ensure the reserved physical memory region (e.g. `forgehammer@44000000`) is exposed and mapped through `/dev/mem`.
- Environment: Reduce background memory/CPU contention during timing and hammering runs.

## CLI Options & Defaults

Flags are parsed in `CliConfig` (`src/cli.rs`). Run `--help` on your binary to confirm exact flag names and current defaults.

- `--mode <1gb|2mb|thp|reserved>`: Memory slab allocation mode (default: `1gb` which uses hugepages or a contiguous `/dev/mem` reserved region).
- `--memory-type <ddr2|ddr3|ddr4|ddr5>`: Target DRAM generation (default: `ddr4`, scales Phase-4 hammer rounds without overriding dynamic layout discovery).
- `--fpga-sandbox`: Runs DRAM hammering directly through the LiteDRAM FPGA CSR backend (`src/fpga/fpga_sandbox.rs`) instead of the software pipeline.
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
Clone with submodules (required for `fpga-common/`):

```bash
git clone --recurse-submodules [https://github.com/Deeptiman/forgehammer.git](https://github.com/Deeptiman/forgehammer.git)
```