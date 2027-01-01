# Ultra-Hyper Compressed & Indexed Bytecode Container (`VYKB` v1)

Vyak defines `.vkb` (`VYKB`), a deterministic, compact, O(1)-indexed binary artifact container in `vyak_span::vkb` paired with lossless Wasm section packing in `vyak_codegen_llvm::wasm_pack`.

---

## 1. Binary Layout (`VYKB` v1)

All multi-byte fields use **little-endian fixed widths** for the 16-byte header and directory offsets, and **ULEB128 variable-length integers** inside payload streams.

```text
+---------------------------------------------------------------+
| Header (16 bytes)                                             |
|   magic[4]         = "VYKB"                                   |
|   version: u16     = 1                                        |
|   flags: u16       = bit0 (compressed_wasm), bit1 (pure_mod)  |
|   section_count:u16                                           |
|   reserved: u16    = 0                                        |
|   dir_offset: u32  = byte offset to Section Directory         |
+---------------------------------------------------------------+
| Section Payloads (tightly packed, zero padding)               |
|   "STRP" : ULEB128 count + deduplicated UTF-8 string table    |
|   "ASTI" : Indexed symbol directory (name_id, kind,           |
|            offset, len, arity, effect_mask) sorted by name_id |
|   "WASM" : Compacted & verified wasm32 binary module          |
|   "WITM" : Optional canonical UTF-8 WIT interface bytes       |
+---------------------------------------------------------------+
| Section Directory Index (at dir_offset)                       |
|   For each section: tag[4], offset: u32, length: u32          |
+---------------------------------------------------------------+
| Integrity Footer (32 bytes)                                   |
|   raw SHA3-256 digest of header[0..4]..dir_end                |
+---------------------------------------------------------------+
```

---

## 2. Compression & Indexing Properties

1. **String Pool Deduplication (`STRP`):** Every identifier, sutra name, param name, and type string is interned once and referenced by ULEB128 symbol index (`1-2` bytes), shrinking symbol-heavy AST metadata dramatically.
2. **Deterministic Wasm Section Packing (`wasm_pack::pack_wasm_module`):**
   - Validates every input WASM module strictly via `validate_wasm32_module`.
   - Strips non-essential debug/custom sections (`"name"`, `"producers"`, `"target_features"`, `"sourceMappingURL"`) while preserving functional WebAssembly sections (`Type`..`Data` and optional `"wit"` custom metadata).
   - Canonicalizes ULEB128 section length headers to minimal encodings.
3. **O(1) Indexed Lookup & Cold-Start Integrity:**
   - Readers inspect only the last 32 bytes (SHA3-256 constant-time check via `pqc::ct_eq`) and seek directly to `dir_offset` to map `"ASTI"` or `"WASM"` without scanning intermediate sections.
   - Any byte corruption raises `E_VKB_CORRUPT`.
