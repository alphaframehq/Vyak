# Deterministic Structured Concurrency in Vyak

Vyak provides race-free, single-owner, 100% deterministic structured concurrency across the **Bytecode VM (`vyak-vm`)**, **WebAssembly (`wasm32-wasip1` / `wasm_exec.rs`)**, and **Cranelift Native (`vyak-codegen-cranelift` + `vyak-runtime`)**.

## 1. Language Primitives

- **`scope { ... }`**: Establishes a lexically structured concurrency lifetime scope. Every `spawn` inside `scope` is owned by that scope and joined deterministically in ascending `TaskId` order before control exits `scope`.
- **`spawn { ... }` / `spawn(closure)`**: Spawns a lightweight deterministic fiber returning a linear `Task<T>` handle tied to the enclosing `scope`.
- **`chan<T>(cap)` / `chan::<T>(cap)`**: Allocates a bounded FIFO `Chan<T>` channel (`cap >= 1`).
- **`send(ch:karana, val:karma)`**: Sends ownership of `val` (`:karma` move) into `ch`. Yields cooperatively if the channel is full.
- **`recv(ch:karana) -> T`**: Receives ownership of the next value from `ch`. Yields cooperatively if empty.
- **`join(task:karma) -> T`**: Waits deterministically for `task` within the same `scope` and yields its result `T`.
- **`yield_task()`**: Voluntarily yields the remaining quantum to the next runnable task.

## 2. Static Safety Guarantees (Compile-Time)

| Code | Stage | Rule Enforced |
|---|---|---|
| `E_CONC01_TASK_ESCAPE` | HIR / MIR | `spawn` requires an active `scope`; `Task<T>` handles cannot escape `scope` via `phala`, outer assignment, channel `send`, structs, arrays, vecs, or closures. |
| `E_CONC02_DATA_RACE` | HIR / MIR Borrow | Tasks communicate strictly via bounded `Chan<T>` value-moves. Mutable outer bindings (`:karta` or any mutated non-`Chan` variable) and unsynchronized non-`Copy` shared references cannot be captured by `spawn`. |
| `E_SEC03_SECRET_LEAK` | MIR Secrecy | `@secret` values cannot traverse `Chan<T>` (`send`/`recv`) or cross into effectful (`@cap != pure`) tasks. |

## 3. Deterministic Cooperative Scheduler

Rather than mapping Vyak tasks onto non-deterministic OS thread interleaving:

1. **Ordered Task Table**: All tasks are indexed by monotonically assigned `TaskId` (`0` = root `main`, `1, 2, ...` in deterministic spawn order) stored in `BTreeMap` and scheduled via a deterministic FIFO runnable queue.
2. **Semantic Yield Points**: Task switches occur only at deterministic Vyak boundaries: bounded channel backpressure (`send` full / `recv` empty), `join`, `scope` exit barrier, `yield_task()`, and loop quantum expiration (`QUANTA = 16` loop iterations per task).
3. **Synchronous Deadlock Detection (`E_CONC03_DEADLOCK`)**: Whenever no `Runnable` task remains and one or more tasks are blocked waiting on `send`, `recv`, `join`, or `scope` completion, the runtime traps immediately with exit code `101` (`E_CONC03_DEADLOCK`).
4. **Zero-Cost Single-Task Fast Path**: Native compiled executables gate loop quantum checks with a relaxed atomic check so single-task workloads suffer zero lock overhead.
