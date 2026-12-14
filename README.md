# Crypto-agility for PQC: a proof of concept

This repo contains the code of a project developed for the Cybersecurity course offered by the Quantum Engineering MSc at Politecnico di Torino (A.Y. 2026/2027).

Inspired by Ryan Hurst’s talk at PQC Forum 2025: "Real-World Lessons for PQC Migration", it aims at implementing the crypto-agility framework proposed by the speaker. For this purpose, the design of the framework is based on [RFC 7696](https://www.rfc-editor.org/rfc/rfc7696).

## Quickstart

To execute the code simply run:
```
make run
```
By default, the program executes some scenarios implemented in the `src/main.cpp` file, namely:

1. An algorithm negotiation simulation 
2. Hot swap of the security policy (classic to hybrid to pure PQC)
3. Benchmarking of classical vs hybrid vs pure PQC crypto
4. Demo of an encryption/decryption process
5. Demo of a sign/verify process 

The results of the benchmarking operations will be saved into the `results/benchmark_results.csv` and `results/benchmark_results.json` files.

Or, if you want to edit and then test the code you can run
```
make test
```

## Quickly add and test an algorithm

The core idea of this project is to have an algorithm-agnostic cryptographic framework. You can introduce any OpenSSL-supported cryptographic primitive without modifying the backend implementation—simply authorize it in `config/policy.json` and invoke it from `src/main.cpp`.

### 1. Authorize the algorithm in `config/policy.json`
Add the algorithm name under its appropriate security tier (`Classic`, `Hybrid`, or `PurePQC`) and operation category (`kem_algorithms` for key encapsulation/encryption, or `sig_algorithms` for digital signatures).

*Example: Adding `ML-KEM-1024` under `PurePQC`:*
```json
"PurePQC": {
  "default_kem": "ML-KEM-768",
  "default_sig": "ML-DSA-65",
  "kem_algorithms": ["ML-KEM-768", "ML-KEM-1024"],
  "sig_algorithms": ["ML-DSA-65", "SLH-DSA-SHA2-128f"]
}
```

### 2. Invoke it from `src/main.cpp`
In `src/main.cpp`, call the helper demo methods inside `main()` passing the server instance, the algorithm name (make sure it is listed in `config/policy.json` under the matching tier), its corresponding security tier, and the test message:

```cpp
// Testing a Classic KEM (e.g., X25519)
runEncryptionDecryptionDemo(server, "X25519", pqc::SecurityTier::CLASSIC, "Confidential payload for X25519");

// Testing a Pure PQC KEM (e.g., ML-KEM-1024)
runEncryptionDecryptionDemo(server, "ML-KEM-1024", pqc::SecurityTier::PURE_PQC, "Quantum-safe message");

// Testing a Classic Signature (e.g., ED25519 or ECDSA-P256)
runSignatureVerificationDemo(server, "ED25519", pqc::SecurityTier::CLASSIC, "Authentic data to verify");

// Testing a Pure PQC Signature (e.g., ML-DSA-87 or SLH-DSA-SHAKE-128f)
runSignatureVerificationDemo(server, "ML-DSA-87", pqc::SecurityTier::PURE_PQC, "Quantum-signed transaction");
```

These helper methods automatically configure the active security tier on the policy engine, execute the cryptographic operations, print the resulting wire payloads in hexadecimal, verify the results, and validate tamper resistance.

### 3. Rebuild and Run
```bash
make run
```
OpenSSL 3.x/4.x dynamically manages key generation and execution on demand.

## Architecture
The project follows the architecture suggested in RFC 7696, specifically the guidelines specified in Sections 2 and 3 of the RFC.

## Folder structure
```
pqc-agility-poc/
    ├── CMakeLists.txt                # CMake build configuration
    ├── Makefile                      # Build automation, test, and run targets
    ├── README.md                     # Project overview and quickstart
    ├── PRESENTATION_GUIDE.md         # Project walkthrough and presentation script
    ├── ADDING_ALGORITHMS_GUIDE.md    # Instructions to add new algorithms dynamically
    ├── config/
    │   └── policy.json               # Centralized crypto policy (tiers, defaults, blacklist)
    ├── include/
    │   ├── Benchmarker.hpp           # Telemetry and empirical benchmark interface
    │   ├── CryptoInterface.hpp       # Algorithm-agnostic crypto interface & OpenSSL provider
    │   ├── CryptoTypes.hpp           # Status codes, security tiers, and metric structures
    │   └── PolicyEngine.hpp          # Policy engine & RFC 7696 negotiation fallback logic
    ├── src/
    │   ├── Benchmarker.cpp           # Benchmark timing & payload expansion measurement
    │   ├── CryptoInterface.cpp       # OpenSSL 3.x/4.x provider & composite hybrid implementation
    │   ├── PolicyEngine.cpp          # Policy parsing, atomic hot-reloading & negotiation logic
    │   └── main.cpp                  # CLI migration demo & simulation runner
    ├── tests/
    │   ├── test_crypto_interface.cpp # Unit tests for KEM, HPKE, hybrid signatures, and fallback
    │   └── test_policy_engine.cpp    # Unit tests for policy enforcement, negotiation & concurrency
    ├── img/
    │   ├── architecture.jpeg         # High-level RFC 7696 & OpenSSL 4.x architecture diagram
    │   └── execution_flow.jpeg       # Operational execution workflow flowchart
    └── results/
        ├── benchmark_results.csv     # Exported benchmark metrics in CSV format
        └── benchmark_results.json    # Exported benchmark metrics in JSON format
```
Of particular importance is the `policy.json` file, in which the blacklisted and permitted algorithms are defined. For this project, it has been chosen to support classical primitives (`X25519`, `ECDSA-P256`), NIST-standardized PQC algorithms (`ML-KEM`, `ML-DSA`, `SLH-DSA`), and hybrid composites (`X25519_MLKEM768`, `ECDSA_MLDSA65`) studied in the context of the Cybersecurity course. Of course, the list can be expanded.

> Be aware of the fact that, according to RFC 7696, "Too Many Choices Can Be Harmful"


## Architectural & System Workflow Analysis

A high-level representation of the framework architecture is illustrated below:

![architecture](img/architecture.jpeg "project architecture")

The system operates across three decoupled layers in strict compliance with **RFC 7696 (Sections 2 & 3)**:

### 1. Architectural Layers

1. **Application Layer (Algorithm-Agnostic):**
   - Initiates high-level cryptographic operations (`encrypt`, `decrypt`, `sign`, `verify`) through the Cryptographic Interface.
   - The requests can specify an explicit algorithm (e.g., `"ML-KEM-1024"`) or simply request the `"default"` algorithm for that operation.

2. **Cryptographic Agility Boundary (`ICryptoInterface` & `PolicyEngine`):**
   - **Centralized Policy Governance:** Evaluates all incoming calls against `config/policy.json` (active tier, allowed algorithm sets, and blacklists).
   - **Dynamic Resolution:** Resolves `"default"` to the currently enforced migration tier (`Classic` $\rightarrow$ `Hybrid` $\rightarrow$ `PurePQC`) on the fly.
   - **RFC 7696 Interactive Negotiation:** If a requested algorithm is prohibited or unsupported (e.g., a legacy client proposing classical algorithms to a PQC-enforcing server), `encrypt`, `decrypt`, and `sign` cleanly reject the call and return an ordered list of acceptable candidate algorithms (`supported_algs`), enabling interactive fallback negotiation until a mutually supported algorithm is agreed upon (`verify` returns `false` on policy rejection).
   - **Fail-Closed Enforcement:** Enforces the fundamental security rule of RFC 7696: policy takes precedence over backwards compatibility. If the caller insists on an invalid or blacklisted algorithm, the operation is cleanly aborted without executing any cryptographic primitives, preventing downgrade attacks.

3. **Cryptographic Backend (`OpenSSLCryptoProvider` & OpenSSL 3.x/4.x Providers):**
   - Manages algorithm lifecycles, RAII-wrapped contexts, and secure memory zeroization (`OPENSSL_cleanse`).
   - Leverages OpenSSL's dynamic provider architecture (`default` provider for classical and native PQC primitives, plus `oqsprovider` via `liboqs` when available, alongside explicit C++ dual-key composition for `ECDSA_MLDSA65`) to dispatch operations dynamically by name without requiring backend recompilation.

---

### 2. Operational Execution Workflow

When an actor invokes a cryptographic operation, execution follows the decision pipeline illustrated below:

![Operational execution workflow](img/execution_flow.jpeg "Operational execution workflow")

> **The Fail-Closed Principle (RFC 7696):** If negotiation fails to reach an agreed algorithm (e.g. the Application Layer insists on an invalid/unsupported algorithm), the operation aborts immediately.

## Benchmarking

During execution, the `Benchmarker` module evaluates every representative algorithm across all three tiers (`Classic`, `Hybrid`, and `PurePQC`). After an untimed warm-up run (excluding one-time OpenSSL provider setup), it records the public key size, payload size (ciphertext or signature), and average execution latency over 50 iterations in microseconds, exporting the results to `results/benchmark_results.csv` and `results/benchmark_results.json`.

For example, in `results/benchmark_results.json`:
```json
{
  "benchmark_results": [
    {
      "algorithm": "X25519",
      "tier": "Classic",
      "operation": "KEM",
      "public_key_size_bytes": 44,
      "ciphertext_size_bytes": 32,
      "encapsulate_latency_us": 54,
      "decapsulate_latency_us": 25
    },
    {
      "algorithm": "X25519_MLKEM768",
      "tier": "Hybrid",
      "operation": "KEM",
      "public_key_size_bytes": 1250,
      "ciphertext_size_bytes": 1120,
      "encapsulate_latency_us": 64,
      "decapsulate_latency_us": 52
    }
  ]
}
```
This highlights the (huge) byte-size expansion between classical primitives like `X25519` (Elliptic-Curve Diffie-Hellman) or `ECDSA-P256` and their post-quantum counterparts: KEM public keys and ciphertexts have ~27–28× larger public keys and ~34–35× larger ciphertexts, while signatures grow ~47× with `ML-DSA-65` (3,309 B) and ~241× with `SLH-DSA-SHA2-128f` (17,088 B), even though lattice operations like `ML-KEM-768` encapsulation (18 µs) are faster than `X25519` (54 µs).

This benchmark quantifies how constrained or legacy hardware cannot switch overnight and why phased crypto-agility is essential.

## Quick QnA

### Is this production ready?
No, it's a PoC and should be treated as such: a demonstration of the feasibility of a concept. If you really want to use it in production, do it at your own risk.

### This just looks like a crypto-agility demo, what does this have to do with pqc-migration?
The point is that the shift towards PQC is going to be slow and painful. Not all machines support post-quantum algorithms (think about legacy IoT devices!), so having the ability to switch cryptographic regimes in real time is directly related to quantum migration: it's arguably the best practical way to perform it without breaking everything.

### Why is there only one giant commit?
Because this project was in a subfolder of a private repo, so I created another repo and copy-pasted the whole project.