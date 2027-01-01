# Vyak (`v1.0.0-rc1`) Security Threat Model

## 1. Security Objectives & Trusted Computing Base (TCB)

Vyak's security guarantees rest on four architectural boundaries designed for verifiable compilation, deterministic sandboxing, and post-quantum software supply-chain integrity:

1. **Memory-Safety Boundary (`#![forbid(unsafe_code)]`)**:
   - All frontend, IR, borrow-checker, optimizer, VM, WebAssembly validator/interpreter, CLI, LSP, and cryptographic crates forbid `unsafe` Rust code at the crate root.
   - `unsafe` is isolated solely inside `crates/vyak-runtime/src/lib.rs` (35 production + 8 test `unsafe` blocks, 1 `unsafe impl Send`, and 13 `unsafe extern "C" fn` FFI exports) under `#![deny(clippy::undocumented_unsafe_blocks)]`, with explicit `// SAFETY:` proofs, overflow-checked arena math, and null-pointer guards.
2. **Information-Flow & Constant-Time Secret Boundary (`@secret`)**:
   - Compiler-enforced fixed-point taint propagation (`vyak-mir/src/secret.rs`) across local rebindings, struct fields, collections (`Vec`, `Map`, `Set`), loop back-edges (`chakra`), closures, channels, contracts/refinements, and `:karta` parameter write-backs.
   - Rejects secret-dependent branches/loops/assertions (`E_SEC01_SECRET_BRANCH`), array/slice indexing (`E_SEC02_SECRET_INDEX`), and flow into public sinks/returns/closured captures/spawn tasks (`E_SEC03_SECRET_LEAK`).
   - Compiles volatile/bulk-memory Wasm `memory.fill` and native/LLVM volatile stores that survive `-O3` Dead-Store Elimination (`Anti-DSE`).
3. **Post-Quantum Supply-Chain & Binary Integrity (`VYKB` v1)**:
   - Hybrid digital signatures binding classical **Ed25519** (RFC 8032 KAT-verified) + stateless PQ **SLH-DSA-SHAKE-128f** (FIPS 205 compliant, XMSS+WOTS++hypertree+FORS).
   - `--release --sealed` builds strip plaintext symbol offsets, WIT strings, and debug sections, apply control-flow flattening (CFF) + obfuscated hashed `ASTI` lookup, and append a constant-time verified SHA3-256 integrity trailer.
4. **Deterministic Sandbox & Time-Travel Replay (`wasm32-wasip1`, `.vktr`)**:
   - Capability-gated imports (`@cap(io, fs, net, clock, rng)`), bounded linear memory (`max_pages = 2048`), bounded execution fuel (`max_steps = 500_000_000`), and JSON parser recursion cap (`MAX_JSON_DEPTH = 64`).
   - Deterministic trace recording (`VKTR` v1) binds binary SHA3-256 digests (`E_REPLAY01_BINARY_MISMATCH`) and redacts `@secret` payloads (`***REDACTED_SECRET***`) before emission.

## 2. Adversary Capabilities in Scope

| Adversary | Vector | Defense |
| --- | --- | --- |
| Malicious Vyak source author | Covert timing, cache indexing, closure/loop/`:karta` exfiltration of `@secret` | `vyak-mir` static verifier + Anti-DSE scrubbing |
| Supply-chain MITM / key reuse attacker | Tampering `.vkb`, multi-message signature forgery, downgrade attacks | Hybrid Ed25519 + SLH-DSA-SHAKE-128f + SHA3-256 trailer |
| Untrusted guest `.vk` / `.wasm` module | Ambient FS/Net/Clock/RNG access, `memory.grow` OOM, infinite loops, stack DoS | WASI capability table, `max_pages`, `max_steps`, depth cap |
| Differential / compiler-bug finder | Divergence between bytecode VM, native Cranelift, and Wasm32 semantics | Fixed deterministic scheduler, `[RT-03]` traps, 3-way verifier |
| Trace tamper / secret-recovery attacker | Altering `.vktr` logs or extracting `@secret` bytes from trace artifacts | Constant-time SHA3-256 trailer + pre-emit redaction |
| Simulated TEE spoofing attacker | Crafting `"IntelTdx"` metadata under software simulator root | `strict_hardware_verifier` refuses non-hardware-rooted quotes |

## 3. Explicit Out-of-Scope Threats (Non-Goals)

- Physical hardware power/EM side channels (DPA/EMA) or microarchitectural transient execution (Spectre/Meltdown) outside compiler secret control-flow/index rules.
- Compromise of the host OS kernel, `ptrace`/debugger inspection of live host process RAM, or malicious C compiler (`cc`) binaries on the build machine.
- Hardware root-of-trust provisioning inside `SimAttestationProvider` (without physical SGX/TDX/SEV/Nitro drivers, software attestation is strictly non-production; `--strict-hardware` rejects all simulated/software quotes by design).
