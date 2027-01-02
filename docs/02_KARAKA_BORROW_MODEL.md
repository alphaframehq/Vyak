# 02. Six-Tag Karaka Ownership & DAG Model

## The Six Vibhakti Role Tags
1. `:karta` -- Exclusive mutable owner (exclusive read/write access; acts as a full barrier).
2. `:karma` -- Consuming move (transfers ownership for move-only types; copies scalar `Copy` primitives).
3. `:karana` -- Shared immutable borrow (multiple concurrent `:karana` borrows allowed when no `:karta` or `:karma` is active).
4. `:sampradana` -- Recipient transfer (moves ownership into a destination binding or `phala` return slot).
5. `:apadana` -- Sub-view extraction (immutable field/slice borrow `src:apadana -> view:karana`, locking `src` until `view`'s final DAG use).
6. `:adhikarana` -- Region/arena allocation locus.

## Copy vs Move-Only Boundary
- `Copy` types: `i32`, `i64`, `u32`, `u64`, `f64`, `bool`, `unit`.
- Move-only types: `str`, `bytes`, `Vec<T>`, `gana`, `pratyahara`, `[T; N]`, and closures.

## Order-Independent Basic-Block DAG
- Statements inside a single basic block receive monotonic `decl_idx` (`0, 1, 2...`) and never hoist across `yadi`/`anyatha` or `chakra` boundaries.
- Data edges connect writers (`:karta`), consumers (`:karma`/`:sampradana`), and readers (`:karana`/`:apadana`). Cycles fail with `E_DG01_CYCLE`.
- Effectful statements (`print`, `println`, `read_file`, `write_file`, `:karta` mutation) carry sequential barriers ordered by ascending `decl_idx`.
- Pure ties break by ascending `decl_idx`, guaranteeing deterministic panic order and exit code `101`.

## Flow-Sensitive Diagnostics
- `E_KR02_USE_AFTER_MOVE`: Reading, borrowing, or moving a moved binding.
- `E_KR05_BORROWED_MOVE`: Mutating or moving a binding locked by an active `:apadana` sub-view.
- `E_KR06_RETURN_BORROW`: Returning a `:karana` borrow, `:apadana` sub-view, or closure capturing a borrow.
- `E_KR07_MAYBE_MOVED`: Accessing a binding moved in only one arm of `yadi`/`anyatha` without re-initialization.
- `E_KR08_MOVE_IN_LOOP`: Moving an outer move-only binding inside `chakra` without re-initializing it.
