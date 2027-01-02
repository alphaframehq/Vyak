# Vyak Quickstart & Capability-Safe Syntax Guide

## 1. Hello Karaka & Effect Annotations

```vyak
@pure
sutra add_scaled(x:karma: i64, factor:karana: i64) -> i64 {
    phala x * factor;
}

@cap(io)
sutra main() -> unit {
    let ans: i64 = add_scaled(21:karma, 2:karana);
    println(ans:karana);
}
```

- `:karta` — exclusive mutable borrow (`in-place write barrier`).
- `:karma` — consuming move for non-`Copy` values (`str`, `bytes`, `Vec<T>`, `gana`, `pratyahara`, `[T; N]`).
- `:karana` — shared immutable borrow.
- `:sampradana` — ownership recipient transfer.
- `:apadana` — immutable sub-view borrow lock.
- `:adhikarana` — deterministic region arena storage.

## 2. Refinement Types (`where`) & Design-by-Contract (`@requires` / `@ensures`)

```vyak
type Port = i64 where self >= 1 && self <= 65535;
type NonEmptyStr = str where len(self) > 0;

@pure
@requires(offset >= 0 && offset <= 100)
@ensures(result >= 1 && result <= 65535)
sutra bind_port(base:karma: Port, host:karana: NonEmptyStr, offset:karma: i64) -> Port {
    let cand: i64 = base + offset;
    phala cand;
}

@cap(io)
sutra main() -> unit {
    let p: Port = 8000;
    let host: NonEmptyStr = "localhost";
    let active: Port = bind_port(p:karma, host:karana, 80:karma);
    println(active:karana);
}
```

## 3. Aggregates & Bitmask Pattern Matching

```vyak
gana Packet { id: i64, payload: str }
pratyahara Event { Msg(Packet), Close }

@pure
sutra extract_id(ev:karana: Event) -> i64 {
    phala match ev {
        Event::Msg(p) => p.id,
        Event::Close => 0,
    };
}
```

## 4. Running & Verifying Deterministically

```bash
vk fmt src/main.vk --check
vk check src/main.vk --dump-mir --json
vk verify src/main.vk --backend all --json
vk run src/main.vk --backend wasm
```
