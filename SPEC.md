# Vyak (`.vk`) Language Specification -- v0.1

This specification defines the authoritative rules for **Vyak v0.1**. Each normative rule carries a `[RULE-ID|PHASE]` tag verified automatically by `scripts/check_coverage.py`.

---

## 1. Grammar, Call-Site Syntax & Data Structures (`GR-01` .. `GR-05`)

- **`[GR-01|P1]` Keywords & Primitives:**
  - Keywords: `sutra`, `gana`, `pratyahara`, `anuvritti`, `apavada`, `pratishedha`, `yadi`, `anyatha`, `chakra`, `phala`, `let`, `const`, `as`.
  - Primitives: `i32`, `i64`, `u32`, `u64`, `f64`, `bool`, `str`, `bytes`, `unit`.
- **`[GR-02|P1]` Aggregate Types & Closures:**
  - `gana` defines product structs (`gana Point { x: f64, y: f64 }`).
  - `pratyahara` defines tagged sum unions and trait sets (`pratyahara Shape { Circle(f64), Rect(f64, f64) }`).
  - `[T; N]` defines fixed-size arrays; `Vec<T>` defines region-allocated dynamic arrays.
  - Closures (`|x:karana| -> i64 { ... }`) capture outer bindings under the same Karaka ownership rules (`:karma` move or `:karana` borrow) and desugar in MIR (Phase 3a) to an anonymous `gana` capture environment plus `sutra` function pointer.
- **`[GR-03|P1]` Six Vibhakti Role Tags:**
  - `:karta`, `:karma`, `:karana`, `:sampradana`, `:apadana`, `:adhikarana`.
- **`[GR-04|P1]` Call-Site Tag Placement & Temporaries:**
  - Call arguments annotate their role explicitly at the call site: `transform(buf:karma, cfg:karana, out:sampradana)`.
  - Unbound rvalue temporaries (literals such as `42`, `"ok"`, and nested call results) receive an implicit `:karma` temporary slot scoped to the enclosing statement.
- **`[GR-05|P1]` UTF-8 Identifiers:**
  - Identifiers support Unicode XID start/continue characters (including Devanagari and Latin identifiers in `.vk` source fixtures), while keywords and Vibhakti tags remain ASCII.

---

## 2. Static Type System & Dispatch (`TY-01` .. `TY-04`)

- **`[TY-01|P2]` Strict Static Typing:** No implicit lossy numeric conversions; explicit `as` casts are required.
- **`[TY-02|P2]` Anuvritti Lexical Context (`@anuvritti`):**
  - Parent-scope bindings marked `@anuvritti` bind automatically to matching `@anuvritti` parameters in child `sutra` calls. Missing or duplicate context bindings fail compilation (`E_TY02_ANUVRITTI`).
- **`[TY-03|P2]` Pratyahara Bitmask Subtyping:**
  - Unions and trait sets up to 64 members encode as a single `u64` bitmask for `O(1)` subset checks; unions exceeding 64 members spill deterministically to a sorted `[u64; N]` bitset.
- **`[TY-04|P2]` Paribhasha Total-Order Dispatch:**
  - Overloaded `sutra` candidates resolve statically at compile time in strict order:
    1. Filter by `pratishedha` **compile-time `const`-evaluable boolean guards** (over constant literals, type bitmasks, and `@anuvritti` `const` flags).
    2. Rank by **Apavada** specificity (concrete type > bitmask union > wildcard).
    3. Break ties by **Paratva** (higher `@priority(N)` wins, else later lexical declaration wins; exact identical priority + specificity fails compilation with `E_TY04_AMBIGUOUS_DISPATCH`).

---

## 3. Order-Independent Karaka DAG & Strict Determinism (`DG-01` .. `DG-04`)

- **`[DG-01|P3a]` Canonical Basic-Block DAG Construction:**
  - Every statement in a basic block receives a monotonic `decl_idx` (`0, 1, 2...`).
  - Order-independent Karaka DAG reordering operates strictly **within a single basic block** and never hoists statements across `yadi`/`anyatha` or `chakra` control-flow boundaries.
  - Data edges derive from Vibhakti roles (`:karta` write, `:karma`/`:sampradana` consume, `:karana`/`:apadana` read). Cycles fail with `E_DG01_CYCLE`.
- **`[DG-02|P3a]` Order-Independent Borrow Checking:** Borrow checking runs on the canonical topological DAG rather than raw source line order, ensuring reordering pure statements never changes borrow acceptance or rejection.
- **`[DG-03|P3a]` Read-After-Write Ordering:** A `:karta` write acts as a full read/write barrier for that binding; any `:karana` or `:apadana` read on a mutable binding is strictly ordered after the `:karta` write that precedes it by `decl_idx`.
- **`[DG-04|P3a]` Effect Barrier & Deterministic Panic Priority:**
  - All `Effectful` statements (`print`, `println`, `read_file`, `write_file`, `:karta` mutation) carry sequential DAG edges ordered strictly by ascending `decl_idx`.
  - In v0.1, the DAG executes deterministically in topological order breaking all ties by ascending `decl_idx`. If multiple pure nodes would panic (e.g., integer overflow), the node with the **lowest `decl_idx`** always executes first and defines the program's panic message and exit code (`101`).

---

## 4. Six-Tag Karaka Ownership & Flow-Sensitive Borrow Rules (`KR-01` .. `KR-08`)

- **`[KR-01|P3b]` `:karta` (Exclusive Mutable Owner):** Grants exclusive read/write access; conflicts with any concurrent `:karta`, `:karma`, `:karana`, or `:apadana` on the same binding.
- **`[KR-02|P3b]` `:karma` (Consuming Move) & Explicit `Copy` Boundary:**
  - `Copy` types are strictly the scalar primitives: `i32`, `i64`, `u32`, `u64`, `f64`, `bool`, `unit`.
  - Move-only types are: `str`, `bytes`, `Vec<T>`, `gana`, `pratyahara`, `[T; N]`, and closures.
  - Passing a move-only binding as `:karma` transfers ownership; any subsequent read, borrow, or move fails with `E_KR02_USE_AFTER_MOVE`.
- **`[KR-03|P3b]` `:karana` (Shared Immutable Borrow):** Read-only borrow; multiple concurrent `:karana` borrows are allowed while no `:karta` or `:karma` is active.
- **`[KR-04|P3b]` `:sampradana` (Recipient Transfer):** Transfers ownership into a destination binding or `phala` return slot, invalidating the source binding (`E_KR02_USE_AFTER_MOVE` on reuse).
- **`[KR-05|P3b]` `:apadana` (Sub-View Extraction):** Extracts an immutable field/slice borrow (`src:apadana -> view:karana`), locking `src` against both `:karta` mutation and `:karma`/`:sampradana` move until `view`'s final DAG use (`E_KR05_BORROWED_MOVE`).
- **`[KR-06|P3b]` Lexical-NLL Liveness & Zero-Lifetime Return Rule:**
  - Borrows (`:karana`, `:apadana`) live from binding to their final use in the canonical topological DAG.
  - Returning a `:karta` binding via `phala` moves ownership to the caller frame and marks the local binding moved.
  - Returning a `:karana` borrow, an `:apadana` sub-view, or a closure that captures any `:karana`/`:apadana` borrow is forbidden (`E_KR06_RETURN_BORROW`), eliminating `'a` lifetime annotations.
- **`[KR-07|P3b]` Conditional Branch Moves (`MaybeMoved`):**
  - Moving (`:karma` / `:sampradana`) a move-only binding in one arm of `yadi`/`anyatha` transitions it to `MaybeMoved` at the control-flow join; any subsequent read, borrow, or move fails with `E_KR07_MAYBE_MOVED` unless re-initialized on all paths.
- **`[KR-08|P3b]` Loop Move Restriction:**
  - Moving a move-only outer binding inside a `chakra` loop without re-initializing it before the next iteration fails with `E_KR08_MOVE_IN_LOOP`.

---

## 5. Escape Analysis, Runtime & Arithmetic Semantics (`RT-01` .. `RT-03`)

- **`[RT-02|P3b]` Bounded & Observable Escape Analysis:** Non-escaping `gana` structs `<= 256 bytes`, fixed arrays `[T; N] <= 1024 bytes`, and `Vec<T>` with statically known capacity `<= 512 bytes` promote to CPU stack slots (`slot: stack`); larger or escaping allocations remain in the `:adhikarana` arena (`slot: arena`). Observable in Phase 3b via `vyak_mir::dump_mir(...)` and in Phase 7 via `vk check --dump-mir`.
- **`[RT-03|P4]` Shared Float Formatting & Checked Overflow:**
  - Both `vyak-vm` and `vyak-runtime` call the exact same pure-Rust helper module (`vyak_span::primitives`) using `ryu` shortest round-trip decimal formatting (normalizing `-0.0` to `0.0`, printing `NaN`, `inf`, `-inf`) and checked integer arithmetic (`+`, `-`, `*`, `/`, `%`) panicking with exit code `101` on overflow or division by zero.
- **`[RT-01|P5]` `:adhikarana` Arena Allocation & Core I/O:** Region-scoped heap allocations (`Vec<T>`, `str`, boxed `gana`) allocate from a bump-pointer arena freed in `O(1)` at region exit, exposed via `libvyak_rt.a` alongside `print`, `println`, `read_file`, and `write_file`.
