# ADR-012: Deterministic Structured Concurrency and Time-Travel Replay (`VKTR` v1)

## Status
Accepted (Phase D)

## Context
Standard OS threads introduce data races and schedule non-determinism across runs, while live I/O, `clock`, and `rng` calls prevent offline reproduction of production failures and contract traps (`E_CON01`, `E_REF01`, `E_CONC03`).

## Decision
1. **Scoped Linear Tasks & Bounded Value-Move Channels**:
   - Add `scope { ... }`, `spawn { ... }` / `spawn(closure)` yielding `Task<T>`, and bounded FIFO `Chan<T>` channels (`chan<T>(cap)`, `send`, `recv`, `join`, `yield_task`).
   - Enforce `E_CONC01_TASK_ESCAPE` (lexical scope lifetime) and `E_CONC02_DATA_RACE` (prohibit mutable/shared outer captures) statically in HIR & MIR borrow checking, plus `E_SEC03_SECRET_LEAK` on cross-task secret exposure.
2. **Semantic Cooperative Baton Scheduler**:
   - Use an ordered cooperative scheduler (`BTreeMap<TaskId, ...>`, deterministic FIFO queues, semantic yield cadence `QUANTA = 16` loop ticks + channel/join backpressure) across VM (`vyak-vm`), Wasm (`wasm_exec.rs`), and Native (`vyak-runtime` single-baton condvar coroutine scheduler with a zero-lock atomic guard when no concurrent tasks are active).
   - Detect blocked task sets synchronously with `E_CONC03_DEADLOCK`.
3. **Tamper-Evident Capability Replay (`VKTR` v1)**:
   - Record all capability boundary inputs (`io`, `fs`, `net`, `clock`, `rng`, `SchedSwitch`, `Trap`) into a SHA3-256-sealed binary `.vktr` trace bound to the program's `.vkb` SHA3-256 digest (`E_REPLAY01_BINARY_MISMATCH`, `E_REPLAY02_TRACE_CORRUPT`), with automatic `@secret` redaction.
   - Replay traces completely offline via `vk replay` with `--step <N>`, `--inspect`, and `--json`.

## Consequences
- Every concurrent program runs identically bit-for-bit across repeated executions and across VM, Wasm, and Cranelift Native backends.
- Any crash, contract violation, deadlock, or `@cap(clock, rng)` run can be replayed deterministically offline from a `.vktr` file safe to share (zero `@secret` leakage).
