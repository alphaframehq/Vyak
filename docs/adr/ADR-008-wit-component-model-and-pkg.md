# ADR-008: WIT Component Model Alignment & Wasm-Native Package Manager (`vk pkg`)

- **Status:** Accepted
- **Context:** Vyak must interop cleanly with external Rust, C/C++, JS, and Python Wasm libraries via WebAssembly Interface Types (WIT) and ship a standalone Wasm-native package workflow decoupled from Cargo/npm.
- **Decision:**
  1. Add `vyak_codegen_llvm::wit` supporting strict `.wit` parsing (`E_WIT_PARSE`), `.wit` generation from `MirProgram`, and Vyak `.vk` Canonical ABI stub emission.
  2. Add `vk pkg` (`pack`, `add`, `fetch`, `list`, `verify`) in `vyak-cli` storing verified `.wasm` + `.wit` components inside content-addressed `.vyak/cache/<sha3_256>/`, declaring them in `vyak.toml` (`[wasm_components]`), and cryptographically pinning them in `vk.lock`.
- **Consequences:** Reproducible offline-capable Wasm builds with deterministic checksum verification and zero Cargo/npm lock-in.
