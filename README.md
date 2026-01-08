# StdX Shield

Transparent pipe encryption for Intel SGX enclaves. This project intercepts Unix pipe operations and encrypts data in-flight using AES-256-GCM inside SGX enclaves.

Part of my master's thesis on secure inter-process communication in SGX environments, specifically targeting SCONE framework integration.

## What it does

StdX Shield sits between the application and the kernel, intercepting pipe operations (`pipe_s`, `read`, `write`) and routing data through SGX enclaves where it gets encrypted. The other end decrypts it automatically. The application code doesn't change.

Think of it as TLS for Unix pipes, but with SGX-based key management.

## Building

### Prerequisites

- Intel SGX SDK (tested with 2.x)
- Linux kernel with SGX support or SGX driver
- libcurl (for SCONE CAS integration)
- Python 3.x (for testing with mock CAS)

### Quick build

```bash
make
```

That builds in simulation mode with debug symbols. For other modes:

```bash
# Hardware mode (needs real SGX hardware)
make SGX_MODE=HW

# Production mode (needs SCONE CAS)
make SGX_MODE=HW SGX_DEBUG=0 STDX_PRODUCTION_MODE=1

# Release build
make SGX_DEBUG=0
```

Clean up:

```bash
make clean          # removes build artifacts, keeps signing keys
make clean-keys     # removes signing keys only
make clean-all      # nuclear option - everything
```

## Running tests

Basic test suite:

```bash
./app
```

This runs all unit tests: basic functionality, crypto operations, pipe handling, and performance benchmarks. Test output uses clean ASCII formatting - no fancy Unicode symbols that might cause terminal issues.

For production readiness testing:

```bash
./scripts/test_production_final.sh
```

Performance evaluation:

```bash
./scripts/thesis_evaluation.sh
```

## Dependencies

**Required:**
- Intel SGX SDK (includes sgx_edger8r, sgx_sign, crypto libraries)
- GCC/G++ with C11/C++11 support
- GNU Make

**For production mode:**
- libcurl with SSL support
- SCONE CAS endpoint (or use `tests/mock_cas_server_https.py` for testing)

**For testing:**
- Python 3.x
- bash shell

## Architecture

The implementation has three main layers:

1. **Shim layer** (`shim/thesis_shield.c`) - intercepts pipe syscalls using LD_PRELOAD
2. **Enclave** (`Enclave/enclave_pipe_stdx.c`) - handles encryption/decryption with AES-256-GCM
3. **Buffer management** - shared memory regions for OCALL/ECALL data transfer

Keys are derived from SGX sealing keys and optionally backed by SCONE CAS for multi-enclave scenarios.

## Project structure

```
App/           - untrusted application code and test framework
Enclave/       - trusted SGX enclave code
shim/          - LD_PRELOAD shim for syscall interposition
Include/       - shared headers
scripts/       - build and test automation
tests/         - test utilities and mock CAS servers
docs/          - technical documentation
```

## Thesis context

This is the reference implementation for my master's thesis "Secure Pipe Communication for SGX Enclaves" (working title).

**The problem**: SCONE and similar SGX frameworks encrypt data at rest and in computation, but Unix pipes between processes stay in plaintext. An attacker with root access can read inter-process communication.

**The solution**: StdX Shield transparently encrypts pipe data inside SGX enclaves using SCONE's Key Derivation Service. Each pipe gets its own encryption key derived from the enclave's sealing key + session ID.

**Key contributions**:
- Transparent interposition (no app code changes)
- AES-256-GCM encryption with FIPS-validated SGX crypto
- Thread-safe file descriptor tracking
- SCONE CAS integration for key provisioning
- Production-ready error handling and retry logic

**Performance**: ~15-20% overhead vs plaintext pipes (benchmarks in thesis evaluation)

## Known limitations

- Single-machine only (no network pipes)
- Linux-specific (uses pipe2, splice, etc.)
- Requires SGX hardware for production use
- Designed for SCONE runtime (can work standalone in sim mode)

## License

MIT License - see LICENSE file for details.

## Questions?

This is research code from my thesis. It works, it's tested, but it's not production-hardened. Use at your own risk.

If you're working on similar SGX+SCONE stuff or have questions about the implementation, feel free to reach out through GitHub issues.
