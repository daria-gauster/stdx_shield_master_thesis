# Evaluation Results - Chapter 5

These are the benchmark results from the thesis evaluation, corresponding to Tables 5.1-5.9 in Chapter 5 "Evaluation" of the thesis.

## Hardware Configuration
- Intel Xeon E-2186G CPU @ 3.80GHz (6 cores, 12 threads)
- 32 GB RAM
- SGX1 enabled with 256 MiB EPC

## Software Configuration  
- Ubuntu 24.04 LTS
- Linux kernel 6.8.0
- Intel SGX SDK 2.19
- GCC 13.3.0

## Files

| File | Thesis Reference | Description |
|------|-----------------|-------------|
| `01_system_config.txt` | Table 5.1, 5.2 | Hardware and software configuration |
| `02_table_5_3_encryption_throughput.txt` | Table 5.3 | AES-256-GCM throughput benchmarks |
| `03_table_5_4_key_derivation.txt` | Table 5.4 | Key derivation performance |
| `04_table_5_5_ecall_overhead.txt` | Table 5.5 | ECALL boundary overhead |
| `05_table_5_6_write_throughput.txt` | Table 5.6 | Protected write throughput |
| `06_table_5_9_latency_breakdown.txt` | Table 5.9 | Latency component analysis |
| `07_functional_validation.txt` | Section 5.2 | Security property validation |

## Key Results

- **Peak throughput**: 10.8 GB/s (AES-256-GCM in SGX)
- **SGX efficiency**: 94% of native performance
- **Typical overhead**: 10-13% for 1-4 KiB messages
- **Write latency**: 7.5 µs (protected) vs 2.4 µs (unprotected)

## Reproducing Results

To reproduce these benchmarks on your own SGX hardware:

```bash
# Build in hardware mode
make clean && make SGX_MODE=HW SGX_DEBUG=0

# Run Chapter 5 benchmarks
./scripts/run_chapter5_benchmarks.sh

# Results will be saved to chapter5_evaluation_<timestamp>/
```

Note: Results may vary based on hardware configuration, CPU frequency scaling,
and system load. Disable frequency scaling for consistent results:

```bash
# Set performance governor (requires root)
echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor
```
