# Guide: Structured Concurrency & Time-Travel Replay Debugging

## 1. Writing Deterministic Concurrent Vyak Code

```vyak
sutra main() -> i64 {
    let ch: Chan<i64> = chan(2);
    scope {
        spawn {
            send(ch:karana, 10);
            send(ch:karana, 25);
        };
        let consumer: Task<i64> = spawn {
            let a: i64 = recv(ch:karana);
            let b: i64 = recv(ch:karana);
            phala a + b;
        };
        let total: i64 = join(consumer:karma);
        println(total:karana);
    }
    phala 0;
}
```

### Key Rules
- Always wrap `spawn` inside `scope { ... }` and never return/assign a `Task<T>` outside the `scope` (`E_CONC01_TASK_ESCAPE`).
- Never capture mutable (`:karta`) outer bindings or non-channel mutable structures in `spawn` (`E_CONC02_DATA_RACE`); pass ownership via `send(ch:karana, val:karma)`.
- Bounded channels with no runnable progress trap cleanly with `E_CONC03_DEADLOCK`.

## 2. Recording & Replaying Non-Deterministic Runs (`vk record` / `vk replay`)

Capture a live execution that reads host `@cap(clock, rng)` or encounters a crash/deadlock:

```bash
vk record app.vk -o run.vktr --backend vm
```

Replay completely offline without accessing host clock, RNG, filesystem, or network:

```bash
vk replay app.vk --trace run.vktr
```

Inspect step-by-step execution timeline up to step `N`:

```bash
vk replay app.vk --trace run.vktr --inspect --step 4 --json
```

Any trace byte corruption is rejected with `E_REPLAY02_TRACE_CORRUPT`, and replaying against a modified program/binary fails with `E_REPLAY01_BINARY_MISMATCH`.
