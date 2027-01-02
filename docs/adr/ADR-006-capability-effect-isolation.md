# ADR-006: Capability & `decl_idx` Effect Isolation (`@pure` / `@cap(...)`)

- **Status:** Accepted
- **Context:** Zero-test-to-production drift requires guaranteeing at compile time that pure helper sutras cannot invoke host I/O, filesystem writes, network access, or ambient mutable state across transitive call chains. Meanwhile, existing Vyak v0.1 conformance fixtures must remain source-compatible without mandatory annotations on every top-level `main`.
- **Decision:**
  1. Support explicit `@pure` and `@cap(io, fs, net, clock, rng, state)` annotations on `sutra` declarations in `vyak-parser` (`SutraDecl::effects: Option<Vec<String>>`).
  2. Validate capability names in `vyak-hir` (`E_EF02_UNKNOWN_CAPABILITY`).
  3. Enforce a transitive fixed-point effect barrier in `vyak_mir::effect` keyed by `SutraId` and statement `decl_idx`. Builtins and extern FFI map deterministically to capability sets (`Io`, `Fs`, `Net`, `Clock`, `Rng`, `State`). Violations fail loudly with `E_EF01_PURE_EFFECT_VIOLATION` or `E_EF03_CAPABILITY_MISSING`.
- **Consequences:** Annotated pure libraries and sandboxed modules receive mathematical compile-time capability isolation while preserving full backward compatibility for existing `.vk` fixtures.
