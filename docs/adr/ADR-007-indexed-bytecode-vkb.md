# ADR-007: Ultra-Hyper Compressed & Indexed Bytecode Container (`VYKB`)

- **Status:** Accepted
- **Context:** Fast cold-start loading and compact distribution require a format smaller than raw `.vk` + unoptimized `.wasm` sections while offering O(1) indexed symbol lookup and tamper detection.
- **Decision:** Introduce `vyak_span::vkb` (`VYKB` v1 binary container) and `vyak_codegen_llvm::wasm_pack`:
  - Deduplicate repeated identifier/type strings into an indexed `"STRP"` pool using ULEB128 varints.
  - Store an ordered symbol directory `"ASTI"` referencing string IDs and byte offsets/lengths.
  - Strip redundant custom/debug sections and canonicalize LEB128 section headers into `"WASM"`, retaining optional `"WITM"` interface metadata.
  - Append a 32-byte raw SHA3-256 integrity trailer checked in constant time (`pqc::ct_eq`).
- **Consequences:** Zero external compression dependencies, `#![forbid(unsafe_code)]`, bit-for-bit deterministic output across hosts, and strict `E_VKB_CORRUPT` failure on bit flips.
