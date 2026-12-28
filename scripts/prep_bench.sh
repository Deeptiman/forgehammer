#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
   echo "⚠️ This script must be run as root (sudo ./prep_bench.sh)"
   exit 1
fi

echo "=================================================="
echo "    Pre-Test Environment & System Preparation     "
echo "=================================================="

# 1. Disable CPU Boost
echo "1. Disabling CPU Performance Boost & locking governor to performance..."
if [[ -f /sys/devices/system/cpu/cpufreq/boost ]]; then
    echo 0 > /sys/devices/system/cpu/cpufreq/boost
elif [[ -f /sys/devices/system/cpu/amd_pstate/status ]]; then
    echo 0 > /sys/devices/system/cpu/amd_pstate/cpb_boost 2>/dev/null || true
fi

for gov in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
    if [[ -f "$gov" ]]; then
        echo "performance" > "$gov"
    fi
done

# 2. Disable Address Space Layout Randomization (ASLR)
echo "2. Disabling ASLR..."
echo 0 > /proc/sys/kernel/randomize_va_space

# 3. Clean Caches & Compact Physical Memory
echo "3. Syncing filesystems, dropping caches, and compacting memory..."
sync
echo 3 > /proc/sys/vm/drop_caches
echo 1 > /proc/sys/vm/compact_memory
sleep 1

# 4. Allocate 1 GB Hugepages
echo "4. Configuring 1 GB Hugepages..."
if [[ -d /sys/kernel/mm/hugepages/hugepages-1048576kB ]]; then
    echo 2 > /sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages
    echo advise | sudo tee /sys/kernel/mm/transparent_hugepage/shmem_enabled
else
    echo "⚠️ Warning: 1 GB hugepages not supported by kernel."
fi

# 5. Ensure Hugetlbfs Mount Point Exists and Is Mounted
echo "5. Mounting hugetlbfs (1 GB pagesize)..."
mkdir -p /mnt/huge
if ! mountpoint -q /mnt/huge; then
    mount -t hugetlbfs -o pagesize=1G nodev /mnt/huge
fi

# 6. Verification Summary
echo "=================================================="
echo "               System Status Check                "
echo "=================================================="
echo "ASLR State:             $(cat /proc/sys/kernel/randomize_va_space) (0 = Disabled)"
if [[ -f /sys/devices/system/cpu/cpufreq/boost ]]; then
    echo "CPU Boost State:        $(cat /sys/devices/system/cpu/cpufreq/boost) (0 = Disabled)"
fi
echo "CPU Governor (CPU0):    $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
echo "Reserved 1 GB Pages:    $(cat /sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages 2>/dev/null || echo 'N/A')"
echo "Hugetlbfs Mount:        $(mountpoint /mnt/huge)"
echo "=================================================="
echo "System setup complete. Ready for testing."
