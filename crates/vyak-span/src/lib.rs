#![forbid(unsafe_code)]

pub mod attest;
pub mod json;
pub mod native;
pub mod net;
pub mod pqc;
pub mod primitives;
pub mod vkb;
pub mod vktr;

use std::fmt;

/// Identifier for a registered source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileId(pub u32);

/// Byte-offset span within a `FileId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    pub file: FileId,
    pub start: u32,
    pub end: u32,
}

impl Span {
    pub const DUMMY: Span = Span {
        file: FileId(0),
        start: 0,
        end: 0,
    };

    pub fn new(file: FileId, start: usize, end: usize) -> Self {
        Self {
            file,
            start: start as u32,
            end: end as u32,
        }
    }

    pub fn merge(self, other: Self) -> Self {
        if self.file != other.file {
            return self;
        }
        Self {
            file: self.file,
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }
}

/// Compiler diagnostic with stable error code and optional span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub message: String,
    pub span: Option<Span>,
}

impl Diagnostic {
    pub fn error(code: &'static str, message: impl Into<String>, span: Option<Span>) -> Self {
        Self {
            code,
            message: message.into(),
            span,
        }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.span {
            Some(sp) => write!(
                f,
                "error[{}]: {} (file#{}@{}..{})",
                self.code, self.message, sp.file.0, sp.start, sp.end
            ),
            None => write!(f, "error[{}]: {}", self.code, self.message),
        }
    }
}

impl std::error::Error for Diagnostic {}

/// Source file registry mapping byte offsets to `(line, column)` (1-based).
#[derive(Debug, Default, Clone)]
pub struct SourceMap {
    files: Vec<SourceFile>,
}

#[derive(Debug, Clone)]
pub struct SourceFile {
    pub id: FileId,
    pub name: String,
    pub source: String,
    line_starts: Vec<u32>,
}

impl SourceMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_file(&mut self, name: impl Into<String>, source: impl Into<String>) -> FileId {
        let id = FileId(self.files.len() as u32);
        let source = source.into();
        let mut line_starts = vec![0u32];
        for (idx, b) in source.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push((idx + 1) as u32);
            }
        }
        self.files.push(SourceFile {
            id,
            name: name.into(),
            source,
            line_starts,
        });
        id
    }

    pub fn get(&self, id: FileId) -> Option<&SourceFile> {
        self.files.get(id.0 as usize)
    }

    pub fn files(&self) -> &[SourceFile] {
        &self.files
    }

    pub fn line_col(&self, span: Span) -> Option<(String, usize, usize)> {
        let file = self.get(span.file)?;
        let line_idx = match file.line_starts.binary_search(&span.start) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line_start = file.line_starts[line_idx] as usize;
        let slice = file.source.get(line_start..span.start as usize)?;
        let col = slice.chars().count() + 1;
        Some((file.name.clone(), line_idx + 1, col))
    }

    pub fn format_diagnostic(&self, diag: &Diagnostic) -> String {
        match diag.span.and_then(|sp| self.line_col(sp)) {
            Some((name, line, col)) => {
                format!(
                    "error[{}]: {} ({}:{}:{})",
                    diag.code, diag.message, name, line, col
                )
            }
            None => diag.to_string(),
        }
    }
}

/// Returns an actionable remediation hint for AI coding agents and LSP diagnostics.
pub fn remediation_hint(code: &str, message: &str) -> &'static str {
    if code.starts_with("E_KR01") {
        "Replace simultaneous `:karta` / conflicting borrows with `:karana` read borrows or finish the mutable `:karta` use in an earlier statement."
    } else if code.starts_with("E_KR02") {
        "Change the consuming `:karma` argument or move to `:karana` (shared borrow) if the binding is still read afterward, or reinitialize the variable first."
    } else if code.starts_with("E_KR03") {
        "Avoid moving an outer `:karma` binding inside a `chakra` loop; pass `:karana` or construct the value inside the loop body."
    } else if code.starts_with("E_KR04") {
        "Pass distinct bindings for two `:karta` mutable parameters; the same binding cannot alias two mutable `:karta` parameters in one call."
    } else if code.starts_with("E_KR05") {
        "A `:sampradana` or `:apadana` value cannot outlive its backing source scope; clone fields, bind owned values locally, or return an owned value."
    } else if code.starts_with("E_TY01_NO_IMPLICIT_CAST") {
        "Insert an explicit cast with `as` (for example `(x as i64)` or `(x as f64)`)."
    } else if code.starts_with("E_TY02_ANUVRITTI") {
        "Bind the required `@anuvritti` context variable in an enclosing `let @anuvritti name = ...;` or pass it explicitly."
    } else if code.starts_with("E_TY04_AMBIGUOUS_DISPATCH") {
        "Add a `pratishedha` compile-time guard, mark a specialized overload with `apavada`, or disambiguate `@priority(N)`."
    } else if code.starts_with("E_DG01") {
        "Break cyclic data-flow dependencies inside the basic block into separate statements."
    } else if code.starts_with("E_LEX") || code.starts_with("E_PARSE") {
        "Check Vyak syntax: end statements with `;`, annotate call args with `:karma`/`:karana`/`:karta`, and use `phala` for returns."
    } else if code.starts_with("E_REF0") {
        "Ensure values constrained by a `where` predicate satisfy the invariant and that the predicate calls only `@pure` operations."
    } else if code.starts_with("E_CON0") {
        "Check `@requires` preconditions before calling and ensure all exit paths satisfy `@ensures(result ...)`; contracts must be strictly `@pure`."
    } else if code.starts_with("E_CONC01") {
        "Keep spawned `Task<T>` handles inside their enclosing `scope { ... }` block; never return (`phala`), send over channels, or assign a `Task` to outer bindings."
    } else if code.starts_with("E_CONC02") {
        "Communicate across `spawn` tasks strictly by value moves through bounded `Chan<T>` channels (`send`/`recv`) instead of capturing mutable `:karta` or shared mutable outer state."
    } else if code.starts_with("E_CONC03") {
        "Ensure every bounded `send`/`recv` and `join` inside `scope` has a matching runnable peer or sufficient channel capacity so tasks cannot mutually block."
    } else if code.starts_with("E_REPLAY01") {
        "Replay the `.vktr` trace against the exact `.vk` program or `.vkb` artifact whose SHA3-256 digest matches the trace header."
    } else if code.starts_with("E_REPLAY02") {
        "Regenerate the `.vktr` trace with `vk record` or obtain an uncorrupted trace matching its trailing SHA3-256 checksum."
    } else if code.starts_with("E_LOCKFILE") || code.starts_with("E_PQC_SIG") {
        "Run `vk lock [dir] [--sign-seed <seed>]` to regenerate the SHA3-256 / PQ attestation or verify the signer public key and signature."
    } else if code.starts_with("E_EF01") {
        "Remove I/O, filesystem, network, clock, rng, or mutable global calls from `@pure sutra`, or annotate it with `@cap(io)` / `@cap(fs)` etc."
    } else if code.starts_with("E_EF02") {
        "Use only canonical capability names inside `@cap(...)`: `io`, `fs`, `net`, `clock`, `rng`, `state`."
    } else if code.starts_with("E_EF03") {
        "Add the missing capability to the enclosing `@cap(...)` list or refactor side effects into an effectful caller."
    } else if code.starts_with("E_VKB_")
        || code.starts_with("E_WIT_")
        || code.starts_with("E_PKG_")
        || code.starts_with("E_LOCK_MERKLE")
    {
        "Inspect packed `.vkb` checksums/hybrid signatures, `.wit` interface syntax, or run `vk pkg fetch --locked` to reconcile Merkle lockfiles."
    } else if code.starts_with("E_SEC0") {
        "Values marked `@secret` cannot control branches (`yadi`/`chakra`/`match`), array indices (`E_SEC02`), or direct unencrypted I/O (`E_SEC03`)."
    } else if code.starts_with("E_ATTEST") {
        "Verify the TEE quote matches the VKB SHA3-256 measurement, expected nonce, and enclave signer key."
    } else if code.starts_with("E_WASM_") {
        "Run `vk build <file.vk> --target wasm32-wasip1` or `vk run <file.vk> --backend wasm` and verify bytecode/WASI I/O limits."
    } else if code.starts_with("E_VERIFY_DIFF") {
        "Compare VM, Cranelift native, and WASM execution via `vk verify <file.vk> --backend all --json` to locate the diverging backend."
    } else if message.contains("panicked") {
        "Inspect checked arithmetic bounds, `Vec` indices, or file/JSON/PQC inputs that triggered runtime panic (exit 101)."
    } else {
        "Run `vk verify <file.vk> --json` or `vk check <file.vk> --dump-mir` to inspect types and Karaka ownership state."
    }
}

/// Structured AI-agent and developer diagnostic explanation guide (`vk explain`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticGuide {
    pub code: &'static str,
    pub title: &'static str,
    pub phase: &'static str,
    pub cause: &'static str,
    pub remediation: &'static str,
    pub bad_example: &'static str,
    pub good_example: &'static str,
}

/// Returns all canonical diagnostic error codes documented by `vk explain`.
pub fn all_diagnostic_codes() -> &'static [&'static str] {
    &[
        "E_LEX_TOKEN",
        "E_PARSE_SYNTAX",
        "E_IMPORT_CYCLE",
        "E_IMPORT_IO",
        "E_TY01_TYPE_MISMATCH",
        "E_TY01_NO_IMPLICIT_CAST",
        "E_TY02_ANUVRITTI",
        "E_TY04_AMBIGUOUS_DISPATCH",
        "E_DG01_CYCLE",
        "E_KR01_CONFLICT",
        "E_KR02_USE_AFTER_MOVE",
        "E_KR05_BORROWED_MOVE",
        "E_KR06_RETURN_BORROW",
        "E_KR07_MAYBE_MOVED",
        "E_KR08_MOVE_IN_LOOP",
        "E_LOCKFILE_MISSING",
        "E_LOCKFILE_MISMATCH",
        "E_LOCKFILE_SIG_INVALID",
        "E_PQC_SIG_INVALID",
        "E_VERIFY_DIFF_MISMATCH",
        "E_WASM_UNSUPPORTED",
        "E_WASM_VERIFY",
        "E_WASM_EXEC",
        "E_EF01_PURE_EFFECT_VIOLATION",
        "E_EF02_UNKNOWN_CAPABILITY",
        "E_EF03_CAPABILITY_MISSING",
        "E_VKB_CORRUPT",
        "E_VKB_SIG_INVALID",
        "E_WIT_PARSE",
        "E_PKG_DIGEST_MISMATCH",
        "E_LOCK_MERKLE_MISMATCH",
        "E_SEC01_SECRET_BRANCH",
        "E_SEC02_SECRET_INDEX",
        "E_SEC03_SECRET_LEAK",
        "E_ATTEST_INVALID",
        "E_REF01_REFINEMENT_VIOLATION",
        "E_REF02_IMPURE_PREDICATE",
        "E_CON01_PRECONDITION_FAILED",
        "E_CON02_POSTCONDITION_FAILED",
        "E_CON03_IMPURE_CONTRACT",
        "E_CONC01_TASK_ESCAPE",
        "E_CONC02_DATA_RACE",
        "E_CONC03_DEADLOCK",
        "E_REPLAY01_BINARY_MISMATCH",
        "E_REPLAY02_TRACE_CORRUPT",
    ]
}

/// Looks up a structured explanation, cause, and fix example for a diagnostic code.
pub fn explain_diagnostic(code: &str) -> DiagnosticGuide {
    let norm = code.trim().to_ascii_uppercase();
    if norm.starts_with("E_KR01") || norm.starts_with("E_KR04") {
        DiagnosticGuide {
            code: "E_KR01_CONFLICT",
            title: "Simultaneous mutable :karta ownership or aliasing conflict",
            phase: "Karaka Borrow Checker (Phase 3b)",
            cause: "Two simultaneous `:karta` exclusive writes or a `:karta` mutation overlapping an active `:karana`/`:apadana` borrow on the same binding.",
            remediation: remediation_hint("E_KR01", ""),
            bad_example: "swap_two(v:karta, v:karta);",
            good_example: "let a: i64 = read_x(v:karana);\nmut_step(v:karta);",
        }
    } else if norm.starts_with("E_KR02") {
        DiagnosticGuide {
            code: "E_KR02_USE_AFTER_MOVE",
            title: "Use of move-only binding after :karma or :sampradana move",
            phase: "Karaka Borrow Checker (Phase 3b)",
            cause: "A non-Copy resource (`str`, `bytes`, `Vec<T>`, `gana`, `pratyahara`, closure) was consumed via `:karma`/`:sampradana` and read afterward.",
            remediation: remediation_hint("E_KR02", ""),
            bad_example: "consume(msg:karma);\nprintln(msg:karana);",
            good_example: "println(msg:karana);\nconsume(msg:karma);",
        }
    } else if norm.starts_with("E_KR03") || norm.starts_with("E_KR08") {
        DiagnosticGuide {
            code: "E_KR08_MOVE_IN_LOOP",
            title: "Moving an outer binding inside a chakra loop",
            phase: "Karaka Borrow Checker (Phase 3b)",
            cause: "A binding declared outside a `chakra` loop was moved via `:karma` inside the loop without re-initialization, risking use-after-move on iteration >= 2.",
            remediation: remediation_hint("E_KR03", ""),
            bad_example: "chakra cond { consume(cfg:karma); }",
            good_example: "chakra cond { read_cfg(cfg:karana); }",
        }
    } else if norm.starts_with("E_KR05") {
        DiagnosticGuide {
            code: "E_KR05_BORROWED_MOVE",
            title: "Cannot move or mutate binding locked by active :apadana/:karana view",
            phase: "Karaka Borrow Checker (Phase 3b)",
            cause: "A field/sub-view borrowed via `:apadana` or `:karana` is still used later in the same block while the parent binding is moved or mutated.",
            remediation: remediation_hint("E_KR05", ""),
            bad_example: "let view:karana = rec.name:apadana;\ndrop_rec(rec:karma);\nprintln(view:karana);",
            good_example: "let view:karana = rec.name:apadana;\nprintln(view:karana);\ndrop_rec(rec:karma);",
        }
    } else if norm.starts_with("E_KR06") {
        DiagnosticGuide {
            code: "E_KR06_RETURN_BORROW",
            title: "Returning a borrowed :karana/:apadana reference across frame boundary",
            phase: "Karaka Borrow Checker (Phase 3b)",
            cause: "A `sutra` attempted to return (`phala`) a `:karana` borrow, `:apadana` sub-view, or closure capturing a borrow.",
            remediation: remediation_hint("E_KR05", ""),
            bad_example: "sutra bad(x:karana: str) -> str { phala x; }",
            good_example: "sutra good(x:karma: str) -> str { phala x; }",
        }
    } else if norm.starts_with("E_KR07") {
        DiagnosticGuide {
            code: "E_KR07_MAYBE_MOVED",
            title: "Binding conditionally moved in one branch of yadi/anyatha",
            phase: "Karaka Borrow Checker (Phase 3b)",
            cause: "Only one branch of `yadi`/`anyatha` moved a linear binding, leaving it `MaybeMoved` at control-flow merge.",
            remediation: "Re-initialize the binding before using it after `yadi`, or move in both branches / pass `:karana` instead.",
            bad_example: "yadi flag { drop_s(s:karma); }\nprintln(s:karana);",
            good_example: "yadi flag { read_s(s:karana); }\nprintln(s:karana);",
        }
    } else if norm.starts_with("E_TY01") {
        DiagnosticGuide {
            code: "E_TY01_NO_IMPLICIT_CAST",
            title: "Strict static type mismatch or disallowed implicit numeric cast",
            phase: "HIR Type Checker (Phase 2)",
            cause: "Vyak forbids implicit lossy numeric conversions (`i32`/`i64`/`f64`) and requires exact Vibhakti/type matches.",
            remediation: remediation_hint("E_TY01_NO_IMPLICIT_CAST", ""),
            bad_example: "let x: i64 = 3.5;",
            good_example: "let x: i64 = (3.5 as i64);",
        }
    } else if norm.starts_with("E_TY02") {
        DiagnosticGuide {
            code: "E_TY02_ANUVRITTI",
            title: "Missing or duplicate @anuvritti implicit context binding",
            phase: "HIR Context Resolution (Phase 2)",
            cause: "Callee expects an `@anuvritti` parameter whose name was not uniquely bound with `let @anuvritti name = ...;` in the caller scope.",
            remediation: remediation_hint("E_TY02_ANUVRITTI", ""),
            bad_example: "sutra f(@anuvritti ctx: i64) -> i64 { phala ctx; }\nsutra main() -> i64 { phala f(); }",
            good_example: "sutra main() -> i64 { let @anuvritti ctx: i64 = 7; phala f(); }",
        }
    } else if norm.starts_with("E_TY04") {
        DiagnosticGuide {
            code: "E_TY04_AMBIGUOUS_DISPATCH",
            title: "Ambiguous Paribhasha overloaded sutra dispatch",
            phase: "HIR Dispatch Resolution (Phase 2)",
            cause: "Multiple overloaded `sutra` definitions matched with equal specificity and identical `@priority(N)`.",
            remediation: remediation_hint("E_TY04_AMBIGUOUS_DISPATCH", ""),
            bad_example: "sutra handle(x:karana: i64) -> i64 { phala 1; }\nsutra handle(x:karana: i64) -> i64 { phala 2; }",
            good_example: "@priority(10)\nsutra handle(x:karana: i64) -> i64 { phala 2; }",
        }
    } else if norm.starts_with("E_DG01") {
        DiagnosticGuide {
            code: "E_DG01_CYCLE",
            title: "Cyclic Karaka data-flow dependency within a basic block",
            phase: "MIR Karaka DAG Builder (Phase 3a)",
            cause: "A basic-block dependency cycle occurred between Karaka read/write edges.",
            remediation: remediation_hint("E_DG01", ""),
            bad_example: "Cyclic self-referential mutation in one block.",
            good_example: "Split dependent mutations into sequential statements.",
        }
    } else if norm.starts_with("E_LOCKFILE") {
        DiagnosticGuide {
            code: "E_LOCKFILE_MISMATCH",
            title: "vk.lock SHA3-256 or FORS supply-chain integrity mismatch",
            phase: "CLI Supply-Chain Verification",
            cause: "Source files, imported dependencies, `vyak.toml`, or FORS attestation in `vk.lock` do not match the computed graph digests.",
            remediation: remediation_hint("E_LOCKFILE", ""),
            bad_example: "Modifying src/main.vk or deps without updating vk.lock.",
            good_example: "vk lock <dir> --sign-seed <seed> && vk verify <dir> --locked",
        }
    } else if norm.starts_with("E_VERIFY_DIFF") {
        DiagnosticGuide {
            code: "E_VERIFY_DIFF_MISMATCH",
            title: "Differential backend execution output divergence",
            phase: "Differential Verifier (vk verify / vk test)",
            cause: "Exit code or stdout differed between VM, Cranelift native, and/or WASI wasm32-wasip1 backends.",
            remediation: remediation_hint("E_VERIFY_DIFF", ""),
            bad_example: "vk verify app.vk --backend all --json  # diverging exit or stdout",
            good_example: "vk verify app.vk --backend all --json  # diff_matched: true",
        }
    } else if norm.starts_with("E_WASM_VERIFY") || norm.starts_with("E_WASM_EXEC") {
        DiagnosticGuide {
            code: "E_WASM_EXEC",
            title: "WASM32 structural validation or WASI execution trap",
            phase: "WASM Backend / In-Process WASI VM",
            cause: "Generated wasm32-wasip1 binary failed structural validation or trapped during in-process WASI execution.",
            remediation: remediation_hint("E_WASM_", ""),
            bad_example: "vk run app.vk --backend wasm  # trap or memory limit exceeded",
            good_example: "vk verify app.vk --backend all --json",
        }
    } else if norm.starts_with("E_WASM") {
        DiagnosticGuide {
            code: "E_WASM_UNSUPPORTED",
            title: "Feature unavailable on selected wasm32-wasip1 target",
            phase: "WASM Codegen (vyak-codegen-llvm)",
            cause: "Selected module or host FFI construct cannot run on `wasm32-wasip1` (note: pure-WASM supports PQC ML-KEM-512, FORS signatures, AEAD-AD, HMAC, KDF, SHA3, JSON, strings, bytes, f64_to_str, Vec, closures, and WASI fs).",
            remediation: remediation_hint("E_WASM_", ""),
            bad_example: "extern \"C\" custom_host_symbol();  # unlinked custom host FFI on wasm32-wasip1",
            good_example: "vk build app.vk --target wasm32-wasip1 -o app.wasm",
        }
    } else if norm.starts_with("E_EF0") {
        DiagnosticGuide {
            code: "E_EF01_PURE_EFFECT_VIOLATION",
            title: "Compile-time capability or purity violation at decl_idx barrier",
            phase: "MIR Effect Isolation (vyak_mir::effect)",
            cause: "A `@pure` or `@cap(...)` sutra invoked a builtin or callee requiring an undeclared capability (`io`, `fs`, `net`, `clock`, `rng`, `state`).",
            remediation: remediation_hint("E_EF01", ""),
            bad_example: "@pure sutra f() -> unit { println(\"hi\":karana); }",
            good_example: "@cap(io) sutra f() -> unit { println(\"hi\":karana); }",
        }
    } else if norm.starts_with("E_VKB_")
        || norm.starts_with("E_WIT_")
        || norm.starts_with("E_PKG_")
        || norm.starts_with("E_LOCK_MERKLE")
    {
        DiagnosticGuide {
            code: "E_PKG_DIGEST_MISMATCH",
            title: "Indexed bytecode (.vkb), hybrid signature, WIT interface, or Merkle lockfile failure",
            phase: "Artifact Packing / Hybrid PQ / vk pkg",
            cause: "Either a `.vkb` SHA3-256/hybrid signature failed (`E_VKB_SIG_INVALID`), a `.wit` interface had malformed syntax, or `vk.wasm.lock` Merkle root verification failed (`E_LOCK_MERKLE_MISMATCH`).",
            remediation: remediation_hint("E_PKG_", ""),
            bad_example: "vk pkg verify app.signed.vkb --pubkey key.pub.json  # 1-bit tamper",
            good_example: "vk keygen --pq -o key && vk pkg sign app.vkb --key key.sec.json -o app.signed.vkb",
        }
    } else if norm.starts_with("E_SEC0") {
        DiagnosticGuide {
            code: "E_SEC01_SECRET_BRANCH",
            title: "Constant-time @secret isolation violation",
            phase: "MIR Constant-Time Secrecy Checker (vyak_mir::secret)",
            cause: "A `@secret` binding flowed into a branch condition (`E_SEC01`), memory index (`E_SEC02`), or direct I/O sink (`E_SEC03`).",
            remediation: remediation_hint("E_SEC0", ""),
            bad_example: "let @secret k: i64 = 7; yadi k == 7 { println(\"hit\":karana); }",
            good_example: "let @secret k: str = \"secret\"; let c: str = pqc_aead_seal(k:karana, \"n\":karana, \"pt\":karana);",
        }
    } else if norm.starts_with("E_ATTEST") {
        DiagnosticGuide {
            code: "E_ATTEST_INVALID",
            title: "Hardware enclave / simulated TEE attestation quote verification failed",
            phase: "TEE Remote Attestation (vyak_runtime::attest)",
            cause: "Attestation quote measurement, nonce challenge, or enclave signature did not match the expected `.vkb` artifact.",
            remediation: remediation_hint("E_ATTEST", ""),
            bad_example: "vk attest app.vkb --nonce wrong --verify-quote quote.json",
            good_example: "vk attest app.vkb --nonce expected --verify-quote quote.json",
        }
    } else if norm.starts_with("E_REF0") {
        DiagnosticGuide {
            code: "E_REF01_REFINEMENT_VIOLATION",
            title: "Refinement type `where` predicate violated or impure",
            phase: "Refinement Checker & Runtime Guard",
            cause: "A value assigned to a refined `type ... = ... where ...` failed its predicate check (`E_REF01`) or the `where` predicate performed impure effects (`E_REF02`).",
            remediation: remediation_hint("E_REF0", ""),
            bad_example: "type Port = i64 where self >= 1 && self <= 65535;\nlet p: Port = 0;",
            good_example: "type Port = i64 where self >= 1 && self <= 65535;\nlet p: Port = 8080;",
        }
    } else if norm.starts_with("E_CON0") {
        DiagnosticGuide {
            code: "E_CON01_PRECONDITION_FAILED",
            title: "Design-by-Contract `@requires` or `@ensures` violation or impure clause",
            phase: "Contract Verifier & Runtime Guard",
            cause: "A caller violated `@requires` (`E_CON01`), a return path violated `@ensures` (`E_CON02`), or a contract clause was impure (`E_CON03`).",
            remediation: remediation_hint("E_CON0", ""),
            bad_example: "@requires(b > 0) sutra div_pos(a:karma: i64, b:karma: i64) -> i64 { phala a / b; }\ndiv_pos(10:karma, 0:karma);",
            good_example: "div_pos(10:karma, 2:karma);",
        }
    } else if norm.starts_with("E_CONC01") {
        DiagnosticGuide {
            code: "E_CONC01_TASK_ESCAPE",
            title: "Spawned task outlived or escaped its enclosing `scope` block",
            phase: "Structured Concurrency Lifetime Checker (HIR/MIR)",
            cause: "`spawn` was invoked outside any `scope { ... }` or a `Task<T>` handle escaped via `phala`, outer assignment, `Chan<T>`, struct/array/vec, or closure capture.",
            remediation: remediation_hint("E_CONC01", ""),
            bad_example: "scope { let t: Task<i64> = spawn { phala 1; }; phala t; }",
            good_example: "scope { let t: Task<i64> = spawn { phala 1; }; let v: i64 = join(t:karma); }",
        }
    } else if norm.starts_with("E_CONC02") {
        DiagnosticGuide {
            code: "E_CONC02_DATA_RACE",
            title: "Unsynchronized shared mutable state captured across concurrent tasks",
            phase: "Karaka Concurrency Isolation Checker (HIR/MIR)",
            cause: "A `spawn` block captured an outer mutable `:karta` binding or unsynchronized non-channel heap aggregate across task boundaries.",
            remediation: remediation_hint("E_CONC02", ""),
            bad_example: "let mut_x:karta: i64 = 0;\nscope { spawn { mut_x = 1; }; }",
            good_example: "let ch: Chan<i64> = chan(1);\nscope { spawn { send(ch:karana, 1); }; let v: i64 = recv(ch:karana); }",
        }
    } else if norm.starts_with("E_CONC03") {
        DiagnosticGuide {
            code: "E_CONC03_DEADLOCK",
            title: "Deterministic deadlock detected by cooperative task scheduler",
            phase: "Deterministic Cooperative Scheduler (Runtime/VM/Wasm)",
            cause: "Every live task inside a `scope` became blocked on bounded `send`/`recv`/`join` with zero runnable tasks remaining.",
            remediation: remediation_hint("E_CONC03", ""),
            bad_example: "let ch: Chan<i64> = chan(1);\nscope { let x: i64 = recv(ch:karana); }",
            good_example: "let ch: Chan<i64> = chan(1);\nscope { spawn { send(ch:karana, 7); }; let x: i64 = recv(ch:karana); }",
        }
    } else if norm.starts_with("E_REPLAY01") {
        DiagnosticGuide {
            code: "E_REPLAY01_BINARY_MISMATCH",
            title: "Trace `.vktr` program SHA3-256 digest mismatch",
            phase: "Time-Travel Replay Verification (vk replay)",
            cause: "The `.vkb` / source digest recorded in the `.vktr` trace header does not match the program binary being replayed.",
            remediation: remediation_hint("E_REPLAY01", ""),
            bad_example: "vk replay modified_app.vk --trace old_app.vktr",
            good_example: "vk record app.vk -o app.vktr && vk replay app.vk --trace app.vktr",
        }
    } else if norm.starts_with("E_REPLAY02") {
        DiagnosticGuide {
            code: "E_REPLAY02_TRACE_CORRUPT",
            title: "Trace `.vktr` SHA3-256 integrity checksum or framing failure",
            phase: "Time-Travel Trace Container (vyak_span::vktr)",
            cause: "One or more bytes inside the `.vktr` trace file were corrupted, truncated, or tampered after recording.",
            remediation: remediation_hint("E_REPLAY02", ""),
            bad_example: "vk replay app.vk --trace corrupted.vktr",
            good_example: "vk record app.vk -o clean.vktr && vk replay app.vk --trace clean.vktr",
        }
    } else if norm.starts_with("E_IMPORT") {
        DiagnosticGuide {
            code: "E_IMPORT_IO",
            title: "Import cycle or unresolved module path",
            phase: "Parser Module Loader (Phase 1)",
            cause: "An `import \"...\";` file could not be read, a `@pkg` name is missing from `vyak.toml`, or imports form a cycle.",
            remediation: "Verify relative paths, `[dependencies]` entries in `vyak.toml`, or built-in `std/option`, `std/result`, `std/pqc`, `std/prelude`.",
            bad_example: "import \"missing.vk\";",
            good_example: "import \"std/prelude\";",
        }
    } else {
        DiagnosticGuide {
            code: "E_PARSE_SYNTAX",
            title: "Lexical, parse, or general compiler diagnostic",
            phase: "Frontend / Toolchain",
            cause: "Invalid syntax token, missing semicolon/Vibhakti tag, or unrecognized diagnostic code.",
            remediation: remediation_hint("E_PARSE", ""),
            bad_example: "sutra f(x: i64) -> i64 { return x }",
            good_example: "sutra f(x:karana: i64) -> i64 { phala x; }",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_map_resolves_unicode_columns() {
        let mut sm = SourceMap::new();
        let id = sm.add_file("test.vk", "let अ = 1;\nlet ब = 2;");
        let offset = "let अ = 1;\nlet ".len();
        let sp = Span::new(id, offset, offset + "ब".len());
        let (name, line, col) = sm.line_col(sp).expect("valid span");
        assert_eq!(name, "test.vk");
        assert_eq!(line, 2);
        assert_eq!(col, 5);
    }
}
