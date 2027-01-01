# Time-Travel Deterministic Replay (`VKTR` v1)

Every impure boundary (`io`, `fs`, `net`, `clock`, `rng`) and cooperative task switch can be captured to a compact, tamper-evident binary trace container (`.vktr`) and replayed offline bit-for-bit identically without invoking host OS I/O, clock, or RNG APIs.

## 1. `VKTR` v1 Binary Wire Layout

All multi-byte integers are little-endian unless noted:

1. **Header (48 bytes)**:
   - `magic[4]`: `b"VKTR"`
   - `version`: `u16` (`1`)
   - `flags`: `u16`
   - `backend_id`: `u8` (`0` = VM, `1` = Wasm, `2` = Native)
   - `reserved[3]`: `[0, 0, 0]`
   - `program_sha3_256[32]`: FIPS 202 SHA3-256 digest of the canonical `.vkb` bytecode payload (verified via constant-time `ct_eq` -> mismatch yields `E_REPLAY01_BINARY_MISMATCH`)
2. **Execution Summary**:
   - `exit_code`: `i32`
   - `trap`: length-prefixed UTF-8 trap code/message (if execution trapped)
   - `stdout`: length-prefixed UTF-8 standard output bytes
3. **Capability & Scheduler Event Stream**:
   - `event_count`: `u32`
   - Sequential length/tag-framed records (`TraceCapEvent`):
     - `SchedSwitch(0x01)`: `step: u64`, `from_task: u64`, `to_task: u64`, `reason: u8`
     - `CapIo(0x02)`: `step: u64`, `task_id: u64`, `op: u8`, `secret_redacted: u8`, `payload: bytes`
     - `CapFs(0x03)`: `step: u64`, `task_id: u64`, `op: u8`, `path: str`, `ok: u8`, `payload: bytes`
     - `CapNet(0x04)`: `step: u64`, `task_id: u64`, `op: u8`, `secret_redacted: u8`, `payload: bytes`
     - `CapClock(0x05)`: `step: u64`, `task_id: u64`, `nanos: u64`
     - `CapRng(0x06)`: `step: u64`, `task_id: u64`, `bytes: bytes`
     - `Trap(0x07)`: `step: u64`, `task_id: u64`, `code: str`, `message: str`
4. **Integrity Trailer (32 bytes)**:
   - Trailing FIPS 202 `SHA3-256` over all preceding bytes, checked in constant time (`E_REPLAY02_TRACE_CORRUPT` on any 1-bit tamper).

## 2. Secret Redaction Invariant (`E_SEC03`)

`.vktr` trace files are shareable debugging artifacts. Any `@secret`-derived value or private key material (`pqc_kem_sk`, `pqc_kem_ss`, `pqc_kem_decaps`, `pqc_sign_sk`) is never written verbatim into `.vktr` events; instead `secret_redacted = true` and `payload` stores `[REDACTED:SECRET]`.
