#![forbid(unsafe_code)]

pub mod mcp;
pub mod pkg;

use std::io::{BufRead, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use vyak_span::{Diagnostic, SourceMap};

static TMP_BIN_SEQ: AtomicU64 = AtomicU64::new(0);

fn next_tmp_bin(prefix: &str) -> PathBuf {
    let seq = TMP_BIN_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir()
        .join(format!("{prefix}_{}_{}", std::process::id(), seq))
        .with_extension(std::env::consts::EXE_EXTENSION)
}

/// Library entrypoint for the `vk` CLI (`run`, `build`, `check`, `repl`, `test`).
pub fn run_cli(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let Some(cmd) = args.get(1).map(|s| s.as_str()) else {
        print_help(out);
        return 2;
    };

    match cmd {
        "-h" | "--help" | "help" => {
            print_help(out);
            0
        }
        "-V" | "--version" | "version" => {
            let _ = writeln!(out, "vk 0.1.0");
            0
        }
        "check" => cmd_check(&args[2..], out, err),
        "verify" => cmd_verify(&args[2..], out, err),
        "doc" => cmd_doc(&args[2..], out, err),
        "explain" => cmd_explain(&args[2..], out, err),
        "lock" => cmd_lock(&args[2..], out, err),
        "pkg" => pkg::cmd_pkg(&args[2..], out, err),
        "wit" => pkg::cmd_wit(&args[2..], out, err),
        "keygen" => pkg::cmd_keygen(&args[2..], out, err),
        "attest" => pkg::cmd_attest(&args[2..], out, err),
        "schema" => cmd_schema(&args[2..], out, err),
        "run" => cmd_run(&args[2..], out, err),
        "record" => cmd_record(&args[2..], out, err),
        "replay" => cmd_replay(&args[2..], out, err),
        "build" => cmd_build(&args[2..], out, err),
        "test" => cmd_test(&args[2..], out, err),
        "fmt" => cmd_fmt(&args[2..], out, err),
        "bench" => cmd_bench(&args[2..], out, err),
        "new" => cmd_new(&args[2..], out, err),
        "init" => cmd_init(&args[2..], out, err),
        "lsp" => cmd_lsp(err),
        "mcp" => mcp::cmd_mcp(err),
        "repl" => cmd_repl(out, err),
        other => {
            let _ = writeln!(err, "error: unknown command `{other}`");
            print_help(err);
            2
        }
    }
}

fn print_help(w: &mut dyn Write) {
    let _ = writeln!(
        w,
        "vk 0.1.0 -- Vyak compiler and runtime toolchain\n\
         USAGE:\n\
         \tvk new <dir>\n\
         \tvk init [dir]\n\
         \tvk pkg <pack|sign|inspect|add|fetch|list|verify> ...\n\
         \tvk wit <emit|bind> ...\n\
         \tvk keygen --pq [-o <key.json>] [--pub-out <pub.json>] [--seed <seed>] [--json]\n\
         \tvk attest <file.vkb> [--nonce <str>] [--out <quote.json>] [--verify-quote <quote.json>] [--json]\n\
         \tvk lock [file.vk|dir] [--check] [--sign-seed <seed>] [--json]\n\
         \tvk verify [file.vk|dir] [--json] [--locked] [--backend vm|native|cranelift|wasm|llvm|both|all] [--opt-level 0|2|3] [--release] [--parallel] [--sign-seed <seed>] [--verify-sig <pk:sig>]\n\
         \tvk record <file.vk> [-o <trace.vktr>] [--backend vm|wasm] [--sealed] [--locked] [--json]\n\
         \tvk replay <file.vk> --trace <trace.vktr> [--step <N>] [--inspect] [--sealed] [--locked] [--json]\n\
         \tvk doc [file.vk|dir] [--json]\n\
         \tvk explain [<CODE>|--list] [--json]\n\
         \tvk schema [--json]\n\
         \tvk run [file.vk|dir] [--backend vm|native|cranelift|wasm|llvm] [--opt-level 0|2|3] [--release] [--parallel]\n\
         \tvk build [file.vk|dir] [--sealed] [--backend cranelift|llvm|wasm] [--opt-level 0|2|3] [--release] [--emit llvm-ir|wit|vkb] [--target native|wasm32-wasip1] [-o <out>]\n\
         \tvk check [file.vk|dir] [--dump-mir] [--opt-level 0|2|3] [--release] [--json]\n\
         \tvk fmt [path] [--check]\n\
         \tvk bench [file.vk|dir] [--iters N] [--warmup N] [--opt-level 0|2|3] [--release] [--json]\n\
         \tvk lsp\n\
         \tvk mcp\n\
         \tvk test [path] [--backend vm|native|cranelift|wasm|llvm|both|all] [--opt-level 0|2|3] [--release] [--parallel] [--json]\n\\
         \tvk repl"
    );
}

fn read_vk(path: &Path, err: &mut dyn Write) -> Option<(String, String)> {
    let name = path.display().to_string();
    match std::fs::read_to_string(path) {
        Ok(src) => Some((name, src)),
        Err(e) => {
            let _ = writeln!(err, "error: failed to read `{name}`: {e}");
            None
        }
    }
}

pub(crate) fn report_diag(name: &str, src: &str, diag: &Diagnostic, err: &mut dyn Write) {
    let mut sm = SourceMap::new();
    let _ = sm.add_file(name, src);
    let _ = writeln!(err, "{}", sm.format_diagnostic(diag));
}

pub(crate) fn parse_opt_level_arg(raw: &str) -> Option<vyak_mir::OptLevel> {
    match raw.trim() {
        "0" | "o0" | "O0" => Some(vyak_mir::OptLevel::O0),
        "2" | "o2" | "O2" => Some(vyak_mir::OptLevel::O2),
        "3" | "o3" | "O3" => Some(vyak_mir::OptLevel::O3),
        _ => None,
    }
}

pub(crate) fn parse_opt_flag(arg: &str) -> Option<vyak_mir::OptLevel> {
    match arg {
        "-O0" => Some(vyak_mir::OptLevel::O0),
        "-O2" => Some(vyak_mir::OptLevel::O2),
        "-O3" => Some(vyak_mir::OptLevel::O3),
        _ => None,
    }
}

fn opt_level_tag(opt: vyak_mir::OptLevel) -> &'static str {
    match opt {
        vyak_mir::OptLevel::O0 => "O0",
        vyak_mir::OptLevel::O2 => "O2",
        vyak_mir::OptLevel::O3 => "O3",
    }
}

fn host_llvm_triple() -> &'static str {
    env!("VYAK_TARGET_TRIPLE")
}

pub(crate) fn load_mir_with_imports(
    path: &Path,
    err: &mut dyn Write,
) -> Result<(String, vyak_mir::MirProgram), i32> {
    load_mir_with_imports_opt(path, vyak_mir::OptLevel::O0, err)
}

pub(crate) fn load_mir_with_imports_opt(
    path: &Path,
    opt: vyak_mir::OptLevel,
    err: &mut dyn Write,
) -> Result<(String, vyak_mir::MirProgram), i32> {
    let mut sm = SourceMap::new();
    let (src, ast) = match vyak_parser::load_program_with_imports(path, &mut sm) {
        Ok(res) => res,
        Err(d) => {
            let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
            return Err(1);
        }
    };
    match vyak_vm::compile_ast_to_mir_with_opt(&ast, opt) {
        Ok(mir) => Ok((src, mir)),
        Err(d) => {
            let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
            Err(1)
        }
    }
}

fn read_manifest_entry(dir: &Path) -> Option<PathBuf> {
    let manifest = dir.join("vyak.toml");
    let raw = std::fs::read_to_string(&manifest).ok()?;
    let mut entry = "src/main.vk".to_string();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("entry") {
            let rest = rest.trim();
            if let Some(rhs) = rest.strip_prefix('=') {
                let val = rhs.trim().trim_matches('"').trim_matches('\'');
                if !val.is_empty() {
                    entry = val.to_string();
                }
            }
        }
    }
    Some(dir.join(entry))
}

pub(crate) fn resolve_vk_input(
    explicit: Option<&str>,
    cmd: &str,
    err: &mut dyn Write,
) -> Option<PathBuf> {
    if let Some(arg) = explicit {
        let p = PathBuf::from(arg);
        if p.is_dir() {
            if let Some(entry) = read_manifest_entry(&p) {
                return Some(entry);
            }
            let default_main = p.join("src/main.vk");
            if default_main.exists() {
                return Some(default_main);
            }
            let _ = writeln!(
                err,
                "error: directory `{}` contains no `vyak.toml` or `src/main.vk`",
                p.display()
            );
            return None;
        }
        return Some(p);
    }
    if let Some(entry) = read_manifest_entry(Path::new(".")) {
        return Some(entry);
    }
    let _ = writeln!(
        err,
        "error: `vk {cmd}` requires <file.vk> (or `vyak.toml` in the current directory)"
    );
    None
}

fn scaffold_project(dir: &Path, pkg_name: &str, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let manifest_path = dir.join("vyak.toml");
    if manifest_path.exists() {
        let _ = writeln!(
            err,
            "error: `{}` already contains a `vyak.toml` manifest",
            dir.display()
        );
        return 1;
    }
    if let Err(e) = std::fs::create_dir_all(dir.join("src"))
        .and_then(|_| std::fs::create_dir_all(dir.join("tests")))
    {
        let _ = writeln!(
            err,
            "error: failed to create project directories in `{}`: {e}",
            dir.display()
        );
        return 1;
    }
    let manifest =
        format!("[package]\nname = \"{pkg_name}\"\nversion = \"0.1.0\"\nentry = \"src/main.vk\"\n");
    let main_vk = "gana Boxed<T> {\n    val: T,\n}\n\nsutra unbox<T>(b:karana: Boxed<T>) -> T {\n    phala b.val;\n}\n\nsutra main() -> i64 {\n    let b: Boxed<i64> = Boxed { val: 42 };\n    println(unbox(b:karana):karana);\n    phala 0;\n}\n";
    let test_vk = "// expect-exit: 0\nimport \"../src/main.vk\";\n";
    if let Err(e) = std::fs::write(&manifest_path, manifest)
        .and_then(|_| std::fs::write(dir.join("src/main.vk"), main_vk))
        .and_then(|_| std::fs::write(dir.join("tests/smoke.vk"), test_vk))
    {
        let _ = writeln!(err, "error: failed to write project files: {e}");
        return 1;
    }
    let _ = writeln!(
        out,
        "created Vyak project `{pkg_name}` at {}",
        dir.display()
    );
    0
}

fn cmd_new(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let Some(dir_str) = args.first() else {
        let _ = writeln!(err, "error: `vk new` requires <dir>");
        return 2;
    };
    let dir = Path::new(dir_str);
    let pkg_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("vyak_app");
    scaffold_project(dir, pkg_name, out, err)
}

fn cmd_init(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let dir = args
        .first()
        .map(Path::new)
        .unwrap_or_else(|| Path::new("."));
    let abs = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let pkg_name = abs
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("vyak_app");
    scaffold_project(dir, pkg_name, out, err)
}

fn cmd_schema(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    for a in args {
        if a != "--json" {
            let _ = writeln!(err, "error: unexpected argument `{a}`");
            return 2;
        }
    }
    let schema = r#"{"language":"vyak","extension":".vk","keywords":["sutra","gana","pratyahara","anuvritti","apavada","pratishedha","yadi","anyatha","chakra","phala","scope","spawn","let","const","as","where","import"],"primitives":["i32","i64","u32","u64","f64","bool","str","bytes","unit"],"vibhakti":[":karta",":karma",":karana",":sampradana",":apadana",":adhikarana"],"std_modules":["std/option","std/result","std/pqc","std/prelude","std/collections","std/json","std/log","std/http","std/crypto"],"generics":["gana<T>","sutra<T>","pratyahara<T>","Vec<T>","Map<K,V>","Set<T>","Chan<T>","Task<T>"],"concurrency_builtins":[{"name":"chan","sig":"<T>(i64)->Chan<T>"},{"name":"send","sig":"(Chan<T>,T)->unit"},{"name":"recv","sig":"(Chan<T>)->T"},{"name":"join","sig":"(Task<T>)->T"},{"name":"yield_task","sig":"()->unit"}],"cap_builtins":[{"name":"clock_now_ns","sig":"()->i64"},{"name":"rng_i64","sig":"()->i64"}],"vec_builtins":[{"name":"vec_new","sig":"()->Vec<T>"},{"name":"vec_with_capacity","sig":"(i64)->Vec<T>"},{"name":"vec_push","sig":"(Vec<T>,T)->unit"},{"name":"vec_pop","sig":"(Vec<T>)->T"},{"name":"vec_clear","sig":"(Vec<T>)->unit"},{"name":"vec_len","sig":"(Vec<T>)->i64"},{"name":"vec_get","sig":"(Vec<T>,i64)->T"}],"map_builtins":[{"name":"map_new","sig":"<K,V>()->Map<K,V>"},{"name":"map_insert","sig":"(Map<K,V>,K,V)->unit"},{"name":"map_get","sig":"(Map<K,V>,K)->V"},{"name":"map_get_or","sig":"(Map<K,V>,K,V)->V"},{"name":"map_remove","sig":"(Map<K,V>,K)->bool"},{"name":"map_contains","sig":"(Map<K,V>,K)->bool"},{"name":"map_len","sig":"(Map<K,V>)->i64"},{"name":"map_keys","sig":"(Map<K,V>)->Vec<K>"},{"name":"map_values","sig":"(Map<K,V>)->Vec<V>"}],"set_builtins":[{"name":"set_new","sig":"<T>()->Set<T>"},{"name":"set_insert","sig":"(Set<T>,T)->bool"},{"name":"set_remove","sig":"(Set<T>,T)->bool"},{"name":"set_contains","sig":"(Set<T>,T)->bool"},{"name":"set_len","sig":"(Set<T>)->i64"},{"name":"set_values","sig":"(Set<T>)->Vec<T>"}],"string_builtins":[{"name":"str_len","sig":"(str)->i64"},{"name":"str_concat","sig":"(str,str)->str"},{"name":"str_contains","sig":"(str,str)->bool"},{"name":"str_starts_with","sig":"(str,str)->bool"},{"name":"str_ends_with","sig":"(str,str)->bool"},{"name":"str_replace","sig":"(str,str,str)->str"},{"name":"str_trim","sig":"(str)->str"},{"name":"str_split","sig":"(str,str)->Vec<str>"},{"name":"str_slice","sig":"(str,i64,i64)->str"},{"name":"str_index_of","sig":"(str,str)->i64"},{"name":"parse_i64","sig":"(str)->i64"},{"name":"i64_to_str","sig":"(i64)->str"},{"name":"f64_to_str","sig":"(f64)->str"}],"json_builtins":[{"name":"json_validate","sig":"(str)->bool"},{"name":"json_has","sig":"(str,str)->bool"},{"name":"json_get","sig":"(str,str)->str"},{"name":"json_set","sig":"(str,str,str)->str"},{"name":"json_quote","sig":"(str)->str"},{"name":"json_parse_raw","sig":"(str)->str"},{"name":"json_field_raw","sig":"(str,str)->str"},{"name":"json_serialize_map","sig":"(Map<str,str>)->str"}],"http_builtins":[{"name":"http_request_raw","sig":"(str,str,str,str)->str"}],"bytes_builtins":[{"name":"bytes_from_str","sig":"(str)->bytes"},{"name":"bytes_to_str","sig":"(bytes)->str"},{"name":"bytes_to_hex","sig":"(bytes)->str"},{"name":"bytes_from_hex","sig":"(str)->bytes"},{"name":"bytes_len","sig":"(bytes)->i64"},{"name":"bytes_get","sig":"(bytes,i64)->i64"}],"pqc_builtins":[{"name":"pqc_sha3_256","sig":"(str)->str"},{"name":"pqc_sha3_512","sig":"(str)->str"},{"name":"pqc_hmac_sha3_256","sig":"(str,str)->str"},{"name":"pqc_ct_eq","sig":"(str,str)->bool"},{"name":"pqc_kdf","sig":"(str,str)->str"},{"name":"pqc_aead_seal","sig":"(str,str,str)->str"},{"name":"pqc_aead_verify","sig":"(str,str,str)->bool"},{"name":"pqc_aead_open","sig":"(str,str,str)->str"},{"name":"pqc_aead_seal_ad","sig":"(str,str,str,str)->str"},{"name":"pqc_aead_verify_ad","sig":"(str,str,str,str)->bool"},{"name":"pqc_aead_open_ad","sig":"(str,str,str,str)->str"},{"name":"pqc_kem_pk","sig":"(str)->str"},{"name":"pqc_kem_sk","sig":"(str)->str"},{"name":"pqc_kem_encaps","sig":"(str,str)->str"},{"name":"pqc_kem_ct","sig":"(str)->str"},{"name":"pqc_kem_ss","sig":"(str)->str"},{"name":"pqc_kem_decaps","sig":"(str,str)->str"},{"name":"pqc_sign_pk","sig":"(str)->str"},{"name":"pqc_sign_sk","sig":"(str)->str"},{"name":"pqc_sign","sig":"(str,str)->str"},{"name":"pqc_sign_verify","sig":"(str,str,str)->bool"},{"name":"pqc_hybrid_pk","sig":"(str)->str"},{"name":"pqc_hybrid_sk","sig":"(str)->str"},{"name":"pqc_hybrid_sign","sig":"(str,str)->str"},{"name":"pqc_hybrid_verify","sig":"(str,str,str)->bool"}],"explain_command":"vk explain [<CODE>|--list] [--json]","doc_command":"vk doc [file.vk|dir] [--json]","test_command":"vk test [path] [--backend vm|native|wasm|both|all] [--json]","lock_command":"vk lock [dir] [--check] [--sign-seed <seed>] [--json]","verify_command":"vk verify <file.vk> --json [--locked] [--backend vm|native|wasm|both|all] [--sign-seed <seed>] [--verify-sig <pk:sig>]","record_command":"vk record <file.vk> -o <trace.vktr> [--backend vm|wasm] [--sealed] [--locked] [--json]","replay_command":"vk replay <file.vk> --trace <trace.vktr> [--step <N>] [--inspect] [--locked] [--json]"}"#;
    let _ = writeln!(out, "{schema}");
    0
}

fn diag_to_json(sm: &SourceMap, diag: &Diagnostic) -> String {
    let q = vyak_span::json::json_quote;
    let hint = vyak_span::remediation_hint(diag.code, &diag.message);
    if let Some(sp) = diag.span {
        let (file, sl, sc) = sm
            .line_col(sp)
            .unwrap_or_else(|| ("<unknown>".into(), 1, 1));
        let end_sp = vyak_span::Span {
            file: sp.file,
            start: sp.end,
            end: sp.end,
        };
        let (_, el, ec) = sm
            .line_col(end_sp)
            .unwrap_or_else(|| (file.clone(), sl, sc));
        format!(
            "{{\"code\":{},\"message\":{},\"file\":{},\"line\":{sl},\"col\":{sc},\"end_line\":{el},\"end_col\":{ec},\"hint\":{}}}",
            q(diag.code),
            q(&diag.message),
            q(&file),
            q(hint)
        )
    } else {
        format!(
            "{{\"code\":{},\"message\":{},\"file\":null,\"line\":0,\"col\":0,\"end_line\":0,\"end_col\":0,\"hint\":{}}}",
            q(diag.code),
            q(&diag.message),
            q(hint)
        )
    }
}

fn mir_summary_counts(mir: &vyak_mir::MirProgram) -> (usize, usize, usize, usize) {
    let mut dag_nodes = 0usize;
    let mut stack_slots = 0usize;
    let mut arena_slots = 0usize;
    for s in &mir.sutras {
        dag_nodes += s.body.nodes.len();
        for local in &s.locals {
            if local.slot == vyak_mir::AllocSlot::Stack {
                stack_slots += 1;
            } else {
                arena_slots += 1;
            }
        }
    }
    (mir.sutras.len(), dag_nodes, stack_slots, arena_slots)
}

fn ast_items_json(ast: &vyak_parser::ast::Program) -> String {
    let q = vyak_span::json::json_quote;
    let mut items = Vec::new();
    for item in &ast.items {
        let (name, kind) = match item {
            vyak_parser::ast::Item::Import(i) => (i.path.as_str(), "import"),
            vyak_parser::ast::Item::Sutra(s) => (s.name.as_str(), "sutra"),
            vyak_parser::ast::Item::ExternSutra(e) => (e.name.as_str(), "extern_sutra"),
            vyak_parser::ast::Item::Gana(g) => (g.name.as_str(), "gana"),
            vyak_parser::ast::Item::Pratyahara(p) => (p.name.as_str(), "pratyahara"),
            vyak_parser::ast::Item::Const(c) => (c.name.as_str(), "const"),
            vyak_parser::ast::Item::TypeAlias(ta) => (ta.name.as_str(), "type_alias"),
        };
        items.push(format!("{{\"name\":{},\"kind\":{}}}", q(name), q(kind)));
    }
    format!("[{}]", items.join(","))
}

fn cmd_check(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut file: Option<&str> = None;
    let mut dump_mir = false;
    let mut json_out = false;
    let mut opt = vyak_mir::OptLevel::O0;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--dump-mir" {
            dump_mir = true;
            i += 1;
        } else if a == "--json" {
            json_out = true;
            i += 1;
        } else if a == "--opt-level" {
            let Some(lvl) = args.get(i + 1).and_then(|s| parse_opt_level_arg(s)) else {
                let _ = writeln!(err, "error: `--opt-level` requires `0`, `2`, or `3`");
                return 2;
            };
            opt = lvl;
            i += 2;
        } else if let Some(lvl) = parse_opt_flag(a) {
            opt = lvl;
            i += 1;
        } else if a == "--release" {
            opt = vyak_mir::OptLevel::O3;
            i += 1;
        } else if file.is_none() {
            file = Some(a.as_str());
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{a}`");
            return 2;
        }
    }
    let Some(path) = resolve_vk_input(file, "check", err) else {
        return 2;
    };
    if json_out {
        let q = vyak_span::json::json_quote;
        let mut sm = SourceMap::new();
        let (src, ast) = match vyak_parser::load_program_with_imports(&path, &mut sm) {
            Ok(v) => v,
            Err(d) => {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"file\":{},\"diagnostics\":[{}]}}",
                    q(&path.display().to_string()),
                    diag_to_json(&sm, &d)
                );
                return 1;
            }
        };
        let sha3 = vyak_span::pqc::sha3_256_hex(&src);
        let mir = match vyak_vm::compile_ast_to_mir_with_opt(&ast, opt) {
            Ok(m) => m,
            Err(d) => {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"file\":{},\"source_sha3_256\":{},\"diagnostics\":[{}]}}",
                    q(&path.display().to_string()),
                    q(&sha3),
                    diag_to_json(&sm, &d)
                );
                return 1;
            }
        };
        let (sutras, dag_nodes, stack_slots, arena_slots) = mir_summary_counts(&mir);
        let _ = writeln!(
            out,
            "{{\"ok\":true,\"file\":{},\"source_sha3_256\":{},\"items\":{},\"mir_summary\":{{\"sutras\":{sutras},\"dag_nodes\":{dag_nodes},\"stack_slots\":{stack_slots},\"arena_slots\":{arena_slots}}},\"diagnostics\":[]}}",
            q(&path.display().to_string()),
            q(&sha3),
            ast_items_json(&ast)
        );
        return 0;
    }
    let Ok((_, mir)) = load_mir_with_imports_opt(&path, opt, err) else {
        return 1;
    };
    if dump_mir {
        let _ = write!(out, "{}", vyak_mir::dump_mir(&mir));
    } else {
        let _ = writeln!(out, "check ok: {}", path.display());
    }
    0
}

fn run_mir_on_backend_with_opt(
    mir: &vyak_mir::MirProgram,
    backend: &str,
    parallel: bool,
    policy: &vyak_codegen_llvm::WasmExecPolicy,
    components: &[(String, Vec<u8>)],
    opt: vyak_mir::OptLevel,
) -> Result<(i32, String, String), Diagnostic> {
    match backend {
        "vm" => {
            if parallel {
                vyak_vm::run_mir_parallel(mir).map(|o| (o.exit_code, o.stdout, o.stderr))
            } else {
                let module = vyak_vm::compile_mir(mir)?;
                let o = vyak_vm::execute_module(&module);
                Ok((o.exit_code, o.stdout, o.stderr))
            }
        }
        "native" | "cranelift" => {
            let tmp_bin = next_tmp_bin("vk_verify");
            vyak_codegen_cranelift::build_native_executable_with_opt(mir, &tmp_bin, opt)?;
            let res = Command::new(&tmp_bin).output();
            let _ = std::fs::remove_file(&tmp_bin);
            match res {
                Ok(o) => Ok((
                    o.status.code().unwrap_or(1),
                    String::from_utf8_lossy(&o.stdout).into_owned(),
                    String::from_utf8_lossy(&o.stderr).into_owned(),
                )),
                Err(e) => Err(Diagnostic::error(
                    "E_NATIVE_EXEC",
                    format!("failed to execute native binary: {e}"),
                    None,
                )),
            }
        }
        "llvm" => {
            let tmp_bin = next_tmp_bin("vk_llvm_verify");
            let ir = vyak_codegen_llvm::emit_llvm_ir_with_opt(mir, host_llvm_triple(), opt);
            vyak_codegen_llvm::compile_llvm_ir_to_executable(&ir, &tmp_bin, opt)?;
            let res = Command::new(&tmp_bin).output();
            let _ = std::fs::remove_file(&tmp_bin);
            match res {
                Ok(o) => Ok((
                    o.status.code().unwrap_or(1),
                    String::from_utf8_lossy(&o.stdout).into_owned(),
                    String::from_utf8_lossy(&o.stderr).into_owned(),
                )),
                Err(e) => Err(Diagnostic::error(
                    "E_LLVM_EXEC",
                    format!("failed to execute llvm binary: {e}"),
                    None,
                )),
            }
        }
        "wasm" => {
            let wasm = vyak_codegen_llvm::emit_wasm32_wasip1(mir)?;
            vyak_codegen_llvm::validate_wasm32_module(&wasm).map_err(|m| {
                Diagnostic::error(
                    "E_WASM_VERIFY",
                    format!("emitted wasm32-wasip1 binary failed structural verification: {m}"),
                    None,
                )
            })?;
            let refs: Vec<(&str, &[u8])> = components
                .iter()
                .map(|(n, b)| (n.as_str(), b.as_slice()))
                .collect();
            let o = vyak_codegen_llvm::execute_wasm32_with_policy(&wasm, policy, &refs).map_err(
                |m| {
                    Diagnostic::error(
                        "E_WASM_EXEC",
                        format!("wasm32-wasip1 execution failed: {m}"),
                        None,
                    )
                },
            )?;
            Ok((o.exit_code, o.stdout, o.stderr))
        }
        other => Err(Diagnostic::error(
            "E_CLI_BACKEND",
            format!("unknown backend `{other}`"),
            None,
        )),
    }
}

fn backend_list(spec: &str) -> Option<&'static [&'static str]> {
    match spec {
        "vm" => Some(&["vm"]),
        "native" | "cranelift" => Some(&["native"]),
        "wasm" => Some(&["wasm"]),
        "llvm" => Some(&["llvm"]),
        "both" => Some(&["vm", "native"]),
        "all" => Some(&["vm", "native", "wasm"]),
        _ => None,
    }
}

fn run_mir_differential_with_opt(
    mir: &vyak_mir::MirProgram,
    backends: &[&str],
    parallel: bool,
    policy: &vyak_codegen_llvm::WasmExecPolicy,
    components: &[(String, Vec<u8>)],
    opt: vyak_mir::OptLevel,
) -> (bool, i32, String, String, Option<bool>, Option<Diagnostic>) {
    let mut first: Option<(&str, i32, String, String)> = None;
    for &b in backends {
        match run_mir_on_backend_with_opt(mir, b, parallel && b == "vm", policy, components, opt) {
            Ok((c, s, e)) => {
                if let Some((fb, fc, ref fs, _)) = first {
                    if c != fc || s != *fs {
                        return (
                            false,
                            fc,
                            fs.clone(),
                            e,
                            Some(false),
                            Some(Diagnostic::error(
                                "E_VERIFY_DIFF_MISMATCH",
                                format!(
                                    "{fb} (exit={fc}, stdout={fs:?}) and {b} (exit={c}, stdout={s:?}) outputs diverged"
                                ),
                                None,
                            )),
                        );
                    }
                } else {
                    first = Some((b, c, s, e));
                }
            }
            Err(d) => {
                return (false, 1, String::new(), String::new(), None, Some(d));
            }
        }
    }
    let Some((_, c, s, e)) = first else {
        unreachable!("non-empty backend list");
    };
    let diff = if backends.len() > 1 { Some(true) } else { None };
    (c == 0, c, s, e, diff, None)
}

fn cmd_explain(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut code: Option<&str> = None;
    let mut list_all = false;
    let mut json_out = false;
    for a in args {
        if a == "--json" {
            json_out = true;
        } else if a == "--list" || a == "all" {
            list_all = true;
        } else if code.is_none() {
            code = Some(a.as_str());
        } else {
            let _ = writeln!(err, "error: unexpected argument `{a}`");
            return 2;
        }
    }
    let q = vyak_span::json::json_quote;
    if list_all || code.is_none() {
        let codes = vyak_span::all_diagnostic_codes();
        if json_out {
            let items: Vec<String> = codes.iter().map(|c| q(c)).collect();
            let _ = writeln!(out, "{{\"ok\":true,\"codes\":[{}]}}", items.join(","));
        } else {
            for c in codes {
                let g = vyak_span::explain_diagnostic(c);
                let _ = writeln!(out, "{c} ({}) — {}", g.phase, g.title);
            }
        }
        return 0;
    }
    let guide = vyak_span::explain_diagnostic(code.expect("some"));
    if json_out {
        let _ = writeln!(
            out,
            "{{\"ok\":true,\"code\":{},\"title\":{},\"phase\":{},\"cause\":{},\"remediation\":{},\"bad_example\":{},\"good_example\":{}}}",
            q(guide.code),
            q(guide.title),
            q(guide.phase),
            q(guide.cause),
            q(guide.remediation),
            q(guide.bad_example),
            q(guide.good_example),
        );
    } else {
        let _ = writeln!(
            out,
            "{} [{}]\nTitle: {}\nCause: {}\nFix: {}\n\nBefore:\n{}\n\nAfter:\n{}",
            guide.code,
            guide.phase,
            guide.title,
            guide.cause,
            guide.remediation,
            guide.bad_example,
            guide.good_example
        );
    }
    0
}

fn cmd_doc(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut file: Option<&str> = None;
    let mut json_out = false;
    for a in args {
        if a == "--json" {
            json_out = true;
        } else if file.is_none() {
            file = Some(a.as_str());
        } else {
            let _ = writeln!(err, "error: unexpected argument `{a}`");
            return 2;
        }
    }
    let Some(path) = resolve_vk_input(file, "doc", err) else {
        return 2;
    };
    let mut sm = SourceMap::new();
    let (_, ast) = match vyak_parser::load_program_with_imports(&path, &mut sm) {
        Ok(v) => v,
        Err(d) => {
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"diagnostics\":[{}]}}",
                    diag_to_json(&sm, &d)
                );
            } else {
                let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
            }
            return 1;
        }
    };
    let q = vyak_span::json::json_quote;
    let fmt_params_json = |params: &[vyak_parser::ast::Param]| -> String {
        let items: Vec<String> = params
            .iter()
            .map(|p| {
                let role = p
                    .role
                    .map(|r| q(vyak_parser::fmt::fmt_vibhakti(r)))
                    .unwrap_or_else(|| "null".to_string());
                format!(
                    "{{\"name\":{},\"anuvritti\":{},\"role\":{role},\"type\":{}}}",
                    q(&p.name),
                    p.is_anuvritti,
                    q(&vyak_parser::fmt::fmt_type(&p.ty))
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    };
    let fmt_params_md = |params: &[vyak_parser::ast::Param]| -> String {
        params
            .iter()
            .map(|p| {
                let pre = if p.is_anuvritti { "@anuvritti " } else { "" };
                let role = p.role.map(vyak_parser::fmt::fmt_vibhakti).unwrap_or("");
                format!(
                    "{pre}{}{role}: {}",
                    p.name,
                    vyak_parser::fmt::fmt_type(&p.ty)
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    };

    let mut sutras_j = Vec::new();
    let mut ganas_j = Vec::new();
    let mut prats_j = Vec::new();
    let mut consts_j = Vec::new();
    let mut externs_j = Vec::new();
    let mut md = format!("# Vyak API Reference: `{}`\n", path.display());

    for item in &ast.items {
        match item {
            vyak_parser::ast::Item::Sutra(s) => {
                let tps = if s.type_params.is_empty() {
                    String::new()
                } else {
                    format!("<{}>", s.type_params.join(", "))
                };
                let tps_j: Vec<String> = s.type_params.iter().map(|t| q(t)).collect();
                let prio_j = s
                    .priority
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "null".to_string());
                let ret_s = vyak_parser::fmt::fmt_type(&s.ret_ty);
                sutras_j.push(format!(
                    "{{\"name\":{},\"type_params\":[{}],\"apavada\":{},\"priority\":{prio_j},\"params\":{},\"return\":{}}}",
                    q(&s.name),
                    tps_j.join(","),
                    s.is_apavada,
                    fmt_params_json(&s.params),
                    q(&ret_s)
                ));
                md.push_str(&format!(
                    "- `sutra {}{tps}({}) -> {ret_s}`{}\n",
                    s.name,
                    fmt_params_md(&s.params),
                    if s.is_apavada { " `@apavada`" } else { "" }
                ));
            }
            vyak_parser::ast::Item::ExternSutra(ex) => {
                let ret_s = vyak_parser::fmt::fmt_type(&ex.ret_ty);
                externs_j.push(format!(
                    "{{\"abi\":{},\"name\":{},\"params\":{},\"return\":{}}}",
                    q(&ex.abi),
                    q(&ex.name),
                    fmt_params_json(&ex.params),
                    q(&ret_s)
                ));
                md.push_str(&format!(
                    "- `extern \"{}\" sutra {}({}) -> {ret_s}`\n",
                    ex.abi,
                    ex.name,
                    fmt_params_md(&ex.params)
                ));
            }
            vyak_parser::ast::Item::Gana(g) => {
                let tps_j: Vec<String> = g.type_params.iter().map(|t| q(t)).collect();
                let fields_j: Vec<String> = g
                    .fields
                    .iter()
                    .map(|f| {
                        format!(
                            "{{\"name\":{},\"type\":{}}}",
                            q(&f.name),
                            q(&vyak_parser::fmt::fmt_type(&f.ty))
                        )
                    })
                    .collect();
                let fields_md: Vec<String> = g
                    .fields
                    .iter()
                    .map(|f| format!("{}: {}", f.name, vyak_parser::fmt::fmt_type(&f.ty)))
                    .collect();
                let tps = if g.type_params.is_empty() {
                    String::new()
                } else {
                    format!("<{}>", g.type_params.join(", "))
                };
                ganas_j.push(format!(
                    "{{\"name\":{},\"type_params\":[{}],\"fields\":[{}]}}",
                    q(&g.name),
                    tps_j.join(","),
                    fields_j.join(",")
                ));
                md.push_str(&format!(
                    "- `gana {}{tps} {{ {} }}`\n",
                    g.name,
                    fields_md.join(", ")
                ));
            }
            vyak_parser::ast::Item::Pratyahara(p) => {
                let tps_j: Vec<String> = p.type_params.iter().map(|t| q(t)).collect();
                let vars_j: Vec<String> = p
                    .variants
                    .iter()
                    .map(|v| {
                        let ts: Vec<String> = v
                            .fields
                            .iter()
                            .map(|t| q(&vyak_parser::fmt::fmt_type(t)))
                            .collect();
                        format!("{{\"name\":{},\"fields\":[{}]}}", q(&v.name), ts.join(","))
                    })
                    .collect();
                let vars_md: Vec<String> = p
                    .variants
                    .iter()
                    .map(|v| {
                        if v.fields.is_empty() {
                            v.name.clone()
                        } else {
                            let ts: Vec<String> =
                                v.fields.iter().map(vyak_parser::fmt::fmt_type).collect();
                            format!("{}({})", v.name, ts.join(", "))
                        }
                    })
                    .collect();
                let tps = if p.type_params.is_empty() {
                    String::new()
                } else {
                    format!("<{}>", p.type_params.join(", "))
                };
                prats_j.push(format!(
                    "{{\"name\":{},\"type_params\":[{}],\"variants\":[{}]}}",
                    q(&p.name),
                    tps_j.join(","),
                    vars_j.join(",")
                ));
                md.push_str(&format!(
                    "- `pratyahara {}{tps} {{ {} }}`\n",
                    p.name,
                    vars_md.join(", ")
                ));
            }
            vyak_parser::ast::Item::Const(c) => {
                let ts = vyak_parser::fmt::fmt_type(&c.ty);
                consts_j.push(format!("{{\"name\":{},\"type\":{}}}", q(&c.name), q(&ts)));
                md.push_str(&format!("- `const {}: {ts}`\n", c.name));
            }
            vyak_parser::ast::Item::TypeAlias(ta) => {
                let ts = vyak_parser::fmt::fmt_type(&ta.base_ty);
                let pred_s = vyak_parser::fmt::fmt_expr(&ta.predicate);
                consts_j.push(format!(
                    "{{\"name\":{},\"type\":{},\"where\":{}}}",
                    q(&ta.name),
                    q(&ts),
                    q(&pred_s)
                ));
                md.push_str(&format!("- `type {} = {ts} where {pred_s}`\n", ta.name));
            }
            vyak_parser::ast::Item::Import(_) => {}
        }
    }

    if json_out {
        let _ = writeln!(
            out,
            "{{\"ok\":true,\"file\":{},\"sutras\":[{}],\"extern_sutras\":[{}],\"ganas\":[{}],\"pratyaharas\":[{}],\"consts\":[{}]}}",
            q(&path.display().to_string()),
            sutras_j.join(","),
            externs_j.join(","),
            ganas_j.join(","),
            prats_j.join(","),
            consts_j.join(",")
        );
    } else {
        let _ = write!(out, "{md}");
    }
    0
}

pub(crate) fn find_pkg_root(entry_path: &Path) -> PathBuf {
    let parent = entry_path.parent().unwrap_or_else(|| Path::new("."));
    if parent.join("vyak.toml").is_file() {
        return parent.to_path_buf();
    }
    if let Some(grand) = parent.parent() {
        if grand.join("vyak.toml").is_file() {
            return grand.to_path_buf();
        }
    }
    parent.to_path_buf()
}

fn rel_unix_path(canon_root: &Path, target: &str) -> String {
    if target.starts_with("std/") {
        return target.to_string();
    }
    let target_canon = std::fs::canonicalize(target).unwrap_or_else(|_| PathBuf::from(target));
    let root_c: Vec<_> = canon_root.components().collect();
    let targ_c: Vec<_> = target_canon.components().collect();
    let mut common = 0usize;
    while common < root_c.len() && common < targ_c.len() && root_c[common] == targ_c[common] {
        common += 1;
    }
    let mut parts = Vec::new();
    for _ in common..root_c.len() {
        parts.push("..".to_string());
    }
    for c in &targ_c[common..] {
        parts.push(c.as_os_str().to_string_lossy().into_owned());
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn compute_lock_manifest(
    entry_path: &Path,
    sm: &SourceMap,
) -> (PathBuf, String, String, Vec<(String, String)>) {
    let pkg_root = find_pkg_root(entry_path);
    let canon_root = std::fs::canonicalize(&pkg_root).unwrap_or_else(|_| pkg_root.clone());
    let entry_rel = rel_unix_path(&canon_root, &entry_path.display().to_string());
    let mut map = std::collections::BTreeMap::new();
    for f in sm.files() {
        let rel = rel_unix_path(&canon_root, &f.name);
        map.insert(rel, vyak_span::pqc::sha3_256_hex(&f.source));
    }
    let manifest = pkg_root.join("vyak.toml");
    if let Ok(raw) = std::fs::read_to_string(&manifest) {
        map.insert("vyak.toml".to_string(), vyak_span::pqc::sha3_256_hex(&raw));
    }
    let entries: Vec<(String, String)> = map.into_iter().collect();
    let mut preimage = String::from("vyak-lock-v1\n");
    for (p, h) in &entries {
        preimage.push_str(p);
        preimage.push(':');
        preimage.push_str(h);
        preimage.push('\n');
    }
    let root_sha3 = vyak_span::pqc::sha3_256_hex(&preimage);
    (pkg_root.join("vk.lock"), entry_rel, root_sha3, entries)
}

fn render_lock_files_compact(entries: &[(String, String)]) -> String {
    let q = vyak_span::json::json_quote;
    let items: Vec<String> = entries
        .iter()
        .map(|(p, h)| format!("{{\"path\":{},\"sha3_256\":{}}}", q(p), q(h)))
        .collect();
    format!("[{}]", items.join(","))
}

fn render_lockfile_json(
    entry_rel: &str,
    root_sha3: &str,
    entries: &[(String, String)],
    sign_seed: Option<&str>,
) -> String {
    let q = vyak_span::json::json_quote;
    let files_lines: Vec<String> = entries
        .iter()
        .map(|(p, h)| format!("    {{\"path\": {}, \"sha3_256\": {}}}", q(p), q(h)))
        .collect();
    let att_json = if let Some(seed) = sign_seed {
        let pk = vyak_span::pqc::sign_pk(seed);
        let sk = vyak_span::pqc::sign_sk(seed);
        let sig = vyak_span::pqc::sign_msg(&sk, root_sha3).expect("valid FORS sk");
        format!(
            "{{\n    \"scheme\": \"FORS-SHA3-256\",\n    \"public_key\": {},\n    \"signature\": {}\n  }}",
            q(&pk),
            q(&sig)
        )
    } else {
        "null".to_string()
    };
    format!(
        "{{\n  \"version\": 1,\n  \"root_sha3_256\": {},\n  \"entry\": {},\n  \"files\": [\n{}\n  ],\n  \"attestation\": {}\n}}\n",
        q(root_sha3),
        q(entry_rel),
        files_lines.join(",\n"),
        att_json
    )
}

fn compact_json_ws(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_str = false;
    let mut esc = false;
    for ch in raw.chars() {
        if in_str {
            out.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '"' {
            in_str = true;
            out.push(ch);
        } else if !ch.is_whitespace() {
            out.push(ch);
        }
    }
    out
}

fn verify_lockfile(entry_path: &Path, sm: &SourceMap) -> Result<String, Diagnostic> {
    let (lock_path, _, expected_root, expected_entries) = compute_lock_manifest(entry_path, sm);
    let raw = std::fs::read_to_string(&lock_path).map_err(|_| {
        Diagnostic::error(
            "E_LOCKFILE_MISSING",
            format!("missing lockfile `{}`", lock_path.display()),
            None,
        )
    })?;
    let got_root = vyak_span::json::json_get(&raw, "root_sha3_256").map_err(|_| {
        Diagnostic::error(
            "E_LOCKFILE_MISMATCH",
            "invalid vk.lock: missing `root_sha3_256`",
            None,
        )
    })?;
    let got_files = vyak_span::json::json_get(&raw, "files").map_err(|_| {
        Diagnostic::error(
            "E_LOCKFILE_MISMATCH",
            "invalid vk.lock: missing `files`",
            None,
        )
    })?;
    let expected_files_compact = render_lock_files_compact(&expected_entries);
    if !vyak_span::pqc::ct_eq(got_root.as_bytes(), expected_root.as_bytes())
        || compact_json_ws(&got_files) != expected_files_compact
    {
        return Err(Diagnostic::error(
            "E_LOCKFILE_MISMATCH",
            format!(
                "supply-chain lockfile `{}` digest mismatch (expected root `{}`)",
                lock_path.display(),
                &expected_root[..16]
            ),
            None,
        ));
    }
    if let Ok(att) = vyak_span::json::json_get(&raw, "attestation") {
        if att != "null" && !att.is_empty() {
            let pk = vyak_span::json::json_get(&att, "public_key").unwrap_or_default();
            let sig = vyak_span::json::json_get(&att, "signature").unwrap_or_default();
            if !vyak_span::pqc::verify_msg(&pk, &expected_root, &sig) {
                return Err(Diagnostic::error(
                    "E_LOCKFILE_SIG_INVALID",
                    format!(
                        "FORS post-quantum signature invalid on lockfile `{}`",
                        lock_path.display()
                    ),
                    None,
                ));
            }
        }
    }
    Ok(expected_root)
}

fn cmd_lock(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut file: Option<&str> = None;
    let mut check = false;
    let mut json_out = false;
    let mut sign_seed: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--check" {
            check = true;
            i += 1;
        } else if args[i] == "--json" {
            json_out = true;
            i += 1;
        } else if args[i] == "--sign-seed" {
            let Some(s) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--sign-seed` requires a seed string");
                return 2;
            };
            sign_seed = Some(s.clone());
            i += 2;
        } else if file.is_none() {
            file = Some(args[i].as_str());
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    let Some(path) = resolve_vk_input(file, "lock", err) else {
        return 2;
    };
    let q = vyak_span::json::json_quote;
    let mut sm = SourceMap::new();
    let (_, ast) = match vyak_parser::load_program_with_imports(&path, &mut sm) {
        Ok(v) => v,
        Err(d) => {
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"stage\":\"parse\",\"diagnostics\":[{}]}}",
                    diag_to_json(&sm, &d)
                );
            } else {
                let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
            }
            return 1;
        }
    };
    if let Err(d) = vyak_vm::compile_ast_to_mir(&ast) {
        if json_out {
            let _ = writeln!(
                out,
                "{{\"ok\":false,\"stage\":\"static_verify\",\"diagnostics\":[{}]}}",
                diag_to_json(&sm, &d)
            );
        } else {
            let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
        }
        return 1;
    }

    let (lock_path, entry_rel, root_sha3, entries) = compute_lock_manifest(&path, &sm);
    if check {
        return match verify_lockfile(&path, &sm) {
            Ok(root) => {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":true,\"checked\":true,\"lockfile\":{},\"root_sha3_256\":{},\"files_count\":{}}}",
                        q(&lock_path.display().to_string()),
                        q(&root),
                        entries.len()
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "lockfile ok: {} ({} files, root={})",
                        lock_path.display(),
                        entries.len(),
                        &root[..16]
                    );
                }
                0
            }
            Err(d) => {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":false,\"checked\":true,\"lockfile\":{},\"diagnostics\":[{}]}}",
                        q(&lock_path.display().to_string()),
                        diag_to_json(&sm, &d)
                    );
                } else {
                    let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
                }
                1
            }
        };
    }

    let lock_body = render_lockfile_json(&entry_rel, &root_sha3, &entries, sign_seed.as_deref());
    if let Err(e) = std::fs::write(&lock_path, lock_body) {
        let _ = writeln!(err, "error: failed to write `{}`: {e}", lock_path.display());
        return 1;
    }
    if json_out {
        let _ = writeln!(
            out,
            "{{\"ok\":true,\"lockfile\":{},\"root_sha3_256\":{},\"files_count\":{},\"signed\":{}}}",
            q(&lock_path.display().to_string()),
            q(&root_sha3),
            entries.len(),
            sign_seed.is_some()
        );
    } else {
        let _ = writeln!(
            out,
            "wrote {} ({} files, root={})",
            lock_path.display(),
            entries.len(),
            &root_sha3[..16]
        );
    }
    0
}

fn cmd_verify(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut file: Option<&str> = None;
    let mut json_out = false;
    let mut locked = false;
    let mut backend = "both";
    let mut parallel = false;
    let mut opt = vyak_mir::OptLevel::O0;
    let mut sign_seed: Option<String> = None;
    let mut verify_sig: Option<String> = None;
    let mut cli_policy = CliExecPolicy::default();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--json" {
            json_out = true;
            i += 1;
        } else if args[i] == "--locked" {
            locked = true;
            i += 1;
        } else if args[i] == "--parallel" {
            parallel = true;
            i += 1;
        } else if args[i] == "--max-steps" {
            let Some(n) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) else {
                let _ = writeln!(err, "error: `--max-steps` requires a positive integer");
                return 2;
            };
            cli_policy.wasm.max_steps = n.max(1);
            i += 2;
        } else if args[i] == "--deny-cap" {
            let Some(c) = args.get(i + 1) else {
                let _ = writeln!(
                    err,
                    "error: `--deny-cap` requires `io`, `fs`, `net`, `clock`, or `rng`"
                );
                return 2;
            };
            if !cli_policy.apply_deny(c) {
                let _ = writeln!(err, "error: unknown capability `{c}`");
                return 2;
            }
            i += 2;
        } else if args[i] == "--backend" {
            let Some(b) = args.get(i + 1) else {
                let _ = writeln!(
                    err,
                    "error: `--backend` requires `vm`, `native`, `cranelift`, `wasm`, `llvm`, `both`, or `all`"
                );
                return 2;
            };
            backend = b.as_str();
            i += 2;
        } else if args[i] == "--opt-level" {
            let Some(lvl) = args.get(i + 1).and_then(|s| parse_opt_level_arg(s)) else {
                let _ = writeln!(err, "error: `--opt-level` requires `0`, `2`, or `3`");
                return 2;
            };
            opt = lvl;
            i += 2;
        } else if let Some(lvl) = parse_opt_flag(&args[i]) {
            opt = lvl;
            i += 1;
        } else if args[i] == "--release" {
            opt = vyak_mir::OptLevel::O3;
            i += 1;
        } else if args[i] == "--sign-seed" {
            let Some(s) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--sign-seed` requires a seed string");
                return 2;
            };
            sign_seed = Some(s.clone());
            i += 2;
        } else if args[i] == "--verify-sig" {
            let Some(vs) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--verify-sig` requires `<pk_hex>:<sig_hex>`");
                return 2;
            };
            verify_sig = Some(vs.clone());
            i += 2;
        } else if file.is_none() {
            file = Some(args[i].as_str());
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    let Some(backends) = backend_list(backend) else {
        let _ = writeln!(
            err,
            "error: unknown verify backend `{backend}` (use `vm`, `native`, `wasm`, `both`, or `all`)"
        );
        return 2;
    };
    let Some(path) = resolve_vk_input(file, "verify", err) else {
        return 2;
    };
    let q = vyak_span::json::json_quote;
    let file_str = path.display().to_string();
    let mut sm = SourceMap::new();
    let (src, ast) = match vyak_parser::load_program_with_imports(&path, &mut sm) {
        Ok(v) => v,
        Err(d) => {
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"stage\":\"parse\",\"file\":{},\"diagnostics\":[{}]}}",
                    q(&file_str),
                    diag_to_json(&sm, &d)
                );
            } else {
                let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
            }
            return 1;
        }
    };
    let sha3 = vyak_span::pqc::sha3_256_hex(&src);
    let lock_check = if locked {
        if let Err(d) = pkg::load_verified_components(&path, true) {
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"stage\":\"lockfile\",\"file\":{},\"source_sha3_256\":{},\"lockfile_verified\":false,\"diagnostics\":[{}]}}",
                    q(&file_str),
                    q(&sha3),
                    diag_to_json(&sm, &d)
                );
            } else {
                let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
            }
            return 1;
        }
        match verify_lockfile(&path, &sm) {
            Ok(root) => Some(root),
            Err(d) => {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":false,\"stage\":\"lockfile\",\"file\":{},\"source_sha3_256\":{},\"lockfile_verified\":false,\"diagnostics\":[{}]}}",
                        q(&file_str),
                        q(&sha3),
                        diag_to_json(&sm, &d)
                    );
                } else {
                    let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
                }
                return 1;
            }
        }
    } else {
        None
    };
    let components = match pkg::load_verified_components(&path, locked) {
        Ok(c) => c,
        Err(d) => {
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"stage\":\"components\",\"file\":{},\"source_sha3_256\":{},\"diagnostics\":[{}]}}",
                    q(&file_str),
                    q(&sha3),
                    diag_to_json(&sm, &d)
                );
            } else {
                let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
            }
            return 1;
        }
    };
    let mir = match vyak_vm::compile_ast_to_mir_with_opt(&ast, opt) {
        Ok(m) => m,
        Err(d) => {
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"stage\":\"static_verify\",\"file\":{},\"source_sha3_256\":{},\"items\":{},\"diagnostics\":[{}]}}",
                    q(&file_str),
                    q(&sha3),
                    ast_items_json(&ast),
                    diag_to_json(&sm, &d)
                );
            } else {
                let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
            }
            return 1;
        }
    };
    let (sutras, dag_nodes, stack_slots, arena_slots) = mir_summary_counts(&mir);
    let items_json = ast_items_json(&ast);

    let eff_policy = cli_policy.effective_for_mir(&mir);
    let (ok, exec_code, exec_stdout, exec_stderr, diff_matched, err_diag) =
        run_mir_differential_with_opt(&mir, backends, parallel, &eff_policy, &components, opt);

    let diff_str = match diff_matched {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    };
    let mut att_ok = true;
    let mut att_err: Option<Diagnostic> = None;
    let att_json = if let Some(ref pair) = verify_sig {
        match pair.split_once(':') {
            Some((pk, sig)) => {
                let verified = vyak_span::pqc::verify_msg(pk, &sha3, sig);
                if !verified {
                    att_ok = false;
                    att_err = Some(Diagnostic::error(
                        "E_PQC_SIG_INVALID",
                        "FORS post-quantum verification signature mismatch for source digest",
                        None,
                    ));
                }
                format!(
                    "{{\"scheme\":\"FORS-SHA3-256\",\"public_key\":{},\"verified\":{verified}}}",
                    q(pk)
                )
            }
            None => {
                att_ok = false;
                att_err = Some(Diagnostic::error(
                    "E_PQC_SIG_FORMAT",
                    "`--verify-sig` requires `<pk_hex>:<sig_hex>`",
                    None,
                ));
                "null".to_string()
            }
        }
    } else if let Some(ref seed) = sign_seed {
        let pk = vyak_span::pqc::sign_pk(seed);
        let sk = vyak_span::pqc::sign_sk(seed);
        let sig = vyak_span::pqc::sign_msg(&sk, &sha3).expect("valid FORS sk");
        format!(
            "{{\"scheme\":\"FORS-SHA3-256\",\"public_key\":{},\"signature\":{},\"verified\":true}}",
            q(&pk),
            q(&sig)
        )
    } else {
        "null".to_string()
    };

    let final_ok = ok && att_ok;
    let diags_str = match att_err.as_ref().or(err_diag.as_ref()) {
        Some(d) => format!("[{}]", diag_to_json(&sm, d)),
        None => "[]".to_string(),
    };

    if json_out {
        let lock_json = if lock_check.is_some() { "true" } else { "null" };
        let _ = writeln!(
            out,
            "{{\"ok\":{final_ok},\"stage\":\"verified\",\"file\":{},\"source_sha3_256\":{},\"lockfile_verified\":{lock_json},\"attestation\":{att_json},\"items\":{items_json},\"mir_summary\":{{\"sutras\":{sutras},\"dag_nodes\":{dag_nodes},\"stack_slots\":{stack_slots},\"arena_slots\":{arena_slots}}},\"execution\":{{\"backend\":{},\"exit_code\":{exec_code},\"stdout\":{},\"stderr\":{},\"diff_matched\":{diff_str}}},\"diagnostics\":{diags_str}}}",
            q(&file_str),
            q(&sha3),
            q(backend),
            q(&exec_stdout),
            q(&exec_stderr)
        );
    } else if final_ok {
        let _ = writeln!(
            out,
            "verified ok: {file_str} (sha3-256={}, sutras={sutras}, stack_slots={stack_slots}, arena_slots={arena_slots}, diff_matched={diff_str})",
            &sha3[..16]
        );
    } else if let Some(d) = att_err.or(err_diag) {
        let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
    } else {
        let _ = writeln!(
            err,
            "verify failed: {file_str} exited with {exec_code} ({})",
            exec_stderr.trim()
        );
    }
    if final_ok {
        0
    } else {
        1
    }
}

#[derive(Default)]
struct CliExecPolicy {
    wasm: vyak_codegen_llvm::WasmExecPolicy,
    deny_clock: bool,
    deny_rng: bool,
    deny_net: bool,
}

impl CliExecPolicy {
    fn apply_deny(&mut self, cap: &str) -> bool {
        match cap {
            "io" => self.wasm.allow_io = false,
            "fs" => self.wasm.allow_fs = false,
            "net" => {
                self.wasm.allow_net = false;
                self.deny_net = true;
            }
            "clock" => {
                self.wasm.allow_clock = false;
                self.deny_clock = true;
            }
            "rng" => {
                self.wasm.allow_rng = false;
                self.deny_rng = true;
            }
            _ => return false,
        }
        true
    }

    fn effective_for_mir(&self, mir: &vyak_mir::MirProgram) -> vyak_codegen_llvm::WasmExecPolicy {
        let mut out = self.wasm.clone();
        if let Ok(eff) = vyak_mir::verify_program_effects(mir) {
            if !self.deny_clock && (eff.world_mask & vyak_mir::effect::CAP_CLOCK != 0) {
                out.allow_clock = true;
            }
            if !self.deny_rng && (eff.world_mask & vyak_mir::effect::CAP_RNG != 0) {
                out.allow_rng = true;
            }
            if !self.deny_net && (eff.world_mask & vyak_mir::effect::CAP_NET != 0) {
                out.allow_net = true;
            }
        }
        out
    }
}

fn execute_vk_file_with_opt(
    path: &Path,
    backend: &str,
    parallel: bool,
    policy: &CliExecPolicy,
    require_lock: bool,
    opt: vyak_mir::OptLevel,
    err: &mut dyn Write,
) -> Result<(i32, String, String, String), i32> {
    if !matches!(backend, "vm" | "native" | "cranelift" | "wasm" | "llvm") {
        let _ = writeln!(
            err,
            "error: unknown backend `{backend}` (use `vm`, `native`, `cranelift`, `wasm`, or `llvm`)"
        );
        return Err(2);
    }
    let components = match pkg::load_verified_components(path, require_lock) {
        Ok(c) => c,
        Err(d) => {
            let _ = writeln!(err, "{d}");
            return Err(1);
        }
    };
    let (src, mir) = load_mir_with_imports_opt(path, opt, err)?;
    let eff_policy = policy.effective_for_mir(&mir);
    match run_mir_on_backend_with_opt(
        &mir,
        backend,
        parallel && backend == "vm",
        &eff_policy,
        &components,
        opt,
    ) {
        Ok((c, s, e)) => Ok((c, s, e, src)),
        Err(d) => {
            report_diag(&path.display().to_string(), &src, &d, err);
            Err(1)
        }
    }
}

fn cmd_run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut file: Option<&str> = None;
    let mut backend = "vm";
    let mut parallel = false;
    let mut locked = false;
    let mut opt = vyak_mir::OptLevel::O0;
    let mut cli_policy = CliExecPolicy::default();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--backend" {
            let Some(b) = args.get(i + 1) else {
                let _ = writeln!(
                    err,
                    "error: `--backend` requires `vm`, `native`, `cranelift`, `wasm`, or `llvm`"
                );
                return 2;
            };
            backend = b.as_str();
            i += 2;
        } else if args[i] == "--parallel" {
            parallel = true;
            i += 1;
        } else if args[i] == "--opt-level" {
            let Some(lvl) = args.get(i + 1).and_then(|s| parse_opt_level_arg(s)) else {
                let _ = writeln!(err, "error: `--opt-level` requires `0`, `2`, or `3`");
                return 2;
            };
            opt = lvl;
            i += 2;
        } else if let Some(lvl) = parse_opt_flag(&args[i]) {
            opt = lvl;
            i += 1;
        } else if args[i] == "--release" {
            opt = vyak_mir::OptLevel::O3;
            i += 1;
        } else if args[i] == "--locked" {
            locked = true;
            i += 1;
        } else if args[i] == "--max-steps" {
            let Some(n) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) else {
                let _ = writeln!(err, "error: `--max-steps` requires a positive integer");
                return 2;
            };
            cli_policy.wasm.max_steps = n.max(1);
            i += 2;
        } else if args[i] == "--deny-cap" {
            let Some(c) = args.get(i + 1) else {
                let _ = writeln!(
                    err,
                    "error: `--deny-cap` requires `io`, `fs`, `net`, `clock`, or `rng`"
                );
                return 2;
            };
            if !cli_policy.apply_deny(c) {
                let _ = writeln!(err, "error: unknown capability `{c}`");
                return 2;
            }
            i += 2;
        } else if file.is_none() {
            file = Some(args[i].as_str());
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    let Some(path) = resolve_vk_input(file, "run", err) else {
        return 2;
    };
    if locked {
        let mut sm = SourceMap::new();
        if let Ok((_, _)) = vyak_parser::load_program_with_imports(&path, &mut sm) {
            if let Err(d) = verify_lockfile(&path, &sm) {
                let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
                return 1;
            }
        }
    }

    match execute_vk_file_with_opt(&path, backend, parallel, &cli_policy, locked, opt, err) {
        Ok((code, stdout, stderr, _)) => {
            let _ = write!(out, "{stdout}");
            let _ = write!(err, "{stderr}");
            code
        }
        Err(rc) => rc,
    }
}

fn cmd_build(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut file: Option<&str> = None;
    let mut out_bin: Option<PathBuf> = None;
    let mut emit_kind: Option<String> = None;
    let mut backend: Option<String> = None;
    let mut target_triple = "native".to_string();
    let mut target_explicit = false;
    let mut sealed = false;
    let mut opt = vyak_mir::OptLevel::O0;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-o" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `-o` requires output path");
                return 2;
            };
            out_bin = Some(PathBuf::from(p));
            i += 2;
        } else if args[i] == "--emit" {
            let Some(kind) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--emit` requires `llvm-ir`, `wit`, or `vkb`");
                return 2;
            };
            if matches!(kind.as_str(), "llvm-ir" | "wit" | "vkb") {
                emit_kind = Some(kind.clone());
            } else {
                let _ = writeln!(err, "error: unknown emit kind `{kind}`");
                return 2;
            }
            i += 2;
        } else if args[i] == "--backend" {
            let Some(b) = args.get(i + 1) else {
                let _ = writeln!(
                    err,
                    "error: `--backend` requires `cranelift`, `native`, `llvm`, or `wasm`"
                );
                return 2;
            };
            if matches!(b.as_str(), "cranelift" | "native" | "llvm" | "wasm") {
                backend = Some(b.clone());
            } else {
                let _ = writeln!(
                    err,
                    "error: unknown build backend `{b}` (use `cranelift`, `native`, `llvm`, or `wasm`)"
                );
                return 2;
            }
            i += 2;
        } else if args[i] == "--opt-level" {
            let Some(lvl) = args.get(i + 1).and_then(|s| parse_opt_level_arg(s)) else {
                let _ = writeln!(err, "error: `--opt-level` requires `0`, `2`, or `3`");
                return 2;
            };
            opt = lvl;
            i += 2;
        } else if let Some(lvl) = parse_opt_flag(&args[i]) {
            opt = lvl;
            i += 1;
        } else if args[i] == "--release" {
            opt = vyak_mir::OptLevel::O3;
            i += 1;
        } else if args[i] == "--sealed" {
            sealed = true;
            i += 1;
        } else if args[i] == "--target" {
            let Some(t) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--target` requires target name");
                return 2;
            };
            target_triple = t.clone();
            target_explicit = true;
            i += 2;
        } else if file.is_none() {
            file = Some(args[i].as_str());
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    let Some(path) = resolve_vk_input(file, "build", err) else {
        return 2;
    };
    let Ok((src, mir)) = load_mir_with_imports_opt(&path, opt, err) else {
        return 1;
    };
    let name = path.display().to_string();
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("a.out");

    let wants_vkb = emit_kind.as_deref() == Some("vkb")
        || out_bin
            .as_ref()
            .and_then(|p| p.extension())
            .and_then(|s| s.to_str())
            == Some("vkb")
        || (sealed
            && emit_kind.is_none()
            && !target_explicit
            && backend.as_deref() != Some("wasm"));

    if wants_vkb {
        let target = out_bin.unwrap_or_else(|| {
            if sealed {
                PathBuf::from(format!("{stem}.sealed.vkb"))
            } else {
                PathBuf::from(format!("{stem}.vkb"))
            }
        });
        return match vyak_codegen_llvm::pack_mir_to_vkb_with_opts(stem, &mir, !sealed, sealed) {
            Ok(vkb_bytes) => {
                if let Err(e) = std::fs::write(&target, vkb_bytes) {
                    let _ = writeln!(err, "error: failed to write `{}`: {e}", target.display());
                    return 1;
                }
                let _ = writeln!(out, "built: {}", target.display());
                0
            }
            Err(d) => {
                report_diag(&name, &src, &d, err);
                1
            }
        };
    }

    if let Some(kind) = emit_kind.as_deref() {
        if sealed {
            let _ = writeln!(
                err,
                "error: `--sealed` cannot be combined with `--emit {kind}`"
            );
            return 2;
        }
        if kind == "wit" {
            let target = out_bin.unwrap_or_else(|| PathBuf::from(format!("{stem}.wit")));
            return match vyak_codegen_llvm::emit_wit_for_mir(stem, &mir) {
                Ok(wit_text) => {
                    if let Err(e) = std::fs::write(&target, wit_text) {
                        let _ = writeln!(err, "error: failed to write `{}`: {e}", target.display());
                        return 1;
                    }
                    let _ = writeln!(out, "built: {}", target.display());
                    0
                }
                Err(d) => {
                    report_diag(&name, &src, &d, err);
                    1
                }
            };
        }
        let triple = if target_triple == "native" {
            host_llvm_triple()
        } else {
            target_triple.as_str()
        };
        let target = out_bin.unwrap_or_else(|| PathBuf::from(format!("{stem}.ll")));
        let ir = vyak_codegen_llvm::emit_llvm_ir_with_opt(&mir, triple, opt);
        if let Err(e) = std::fs::write(&target, ir) {
            let _ = writeln!(err, "error: failed to write `{}`: {e}", target.display());
            return 1;
        }
        let _ = writeln!(out, "built: {}", target.display());
        return 0;
    }

    if target_triple == "wasm32-wasip1" || backend.as_deref() == Some("wasm") {
        let target = out_bin.unwrap_or_else(|| PathBuf::from(format!("{stem}.wasm")));
        return match vyak_codegen_llvm::emit_wasm32_with_opts(&mir, sealed) {
            Ok(wasm) => {
                if let Err(e) = std::fs::write(&target, wasm) {
                    let _ = writeln!(err, "error: failed to write `{}`: {e}", target.display());
                    return 1;
                }
                let _ = writeln!(out, "built: {}", target.display());
                0
            }
            Err(d) => {
                report_diag(&name, &src, &d, err);
                1
            }
        };
    }

    if sealed {
        let _ = writeln!(
            err,
            "error: `--sealed` requires `--target wasm32-wasip1` or `.vkb` output"
        );
        return 2;
    }

    let suffix = std::env::consts::EXE_SUFFIX;
    let target = out_bin.unwrap_or_else(|| PathBuf::from(format!("{stem}{suffix}")));
    if backend.as_deref() == Some("llvm") {
        let ir = vyak_codegen_llvm::emit_llvm_ir_with_opt(&mir, host_llvm_triple(), opt);
        return match vyak_codegen_llvm::compile_llvm_ir_to_executable(&ir, &target, opt) {
            Ok(()) => {
                let _ = writeln!(out, "built: {}", target.display());
                0
            }
            Err(d) => {
                report_diag(&name, &src, &d, err);
                1
            }
        };
    }
    match vyak_codegen_cranelift::build_native_executable_with_opt(&mir, &target, opt) {
        Ok(()) => {
            let _ = writeln!(out, "built: {}", target.display());
            0
        }
        Err(d) => {
            report_diag(&name, &src, &d, err);
            1
        }
    }
}

fn cmd_test(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut target: Option<PathBuf> = None;
    let mut backend = "vm";
    let mut parallel = false;
    let mut locked = false;
    let mut json_out = false;
    let mut opt = vyak_mir::OptLevel::O0;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--backend" {
            let Some(b) = args.get(i + 1) else {
                let _ = writeln!(
                    err,
                    "error: `--backend` requires `vm`, `native`, `cranelift`, `wasm`, `llvm`, `both`, or `all`"
                );
                return 2;
            };
            backend = b.as_str();
            i += 2;
        } else if args[i] == "--opt-level" {
            let Some(lvl) = args.get(i + 1).and_then(|s| parse_opt_level_arg(s)) else {
                let _ = writeln!(err, "error: `--opt-level` requires `0`, `2`, or `3`");
                return 2;
            };
            opt = lvl;
            i += 2;
        } else if let Some(lvl) = parse_opt_flag(&args[i]) {
            opt = lvl;
            i += 1;
        } else if args[i] == "--release" {
            opt = vyak_mir::OptLevel::O3;
            i += 1;
        } else if args[i] == "--parallel" {
            parallel = true;
            i += 1;
        } else if args[i] == "--locked" {
            locked = true;
            i += 1;
        } else if args[i] == "--json" {
            json_out = true;
            i += 1;
        } else if target.is_none() {
            target = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    let Some(test_backends) = backend_list(backend) else {
        let _ = writeln!(
            err,
            "error: unknown backend `{backend}` (use `vm`, `native`, `wasm`, `both`, or `all`)"
        );
        return 2;
    };
    let target = target.unwrap_or_else(|| {
        if Path::new("vyak.toml").exists() && Path::new("tests").is_dir() {
            PathBuf::from("tests")
        } else {
            PathBuf::from(".")
        }
    });
    let mut files = Vec::new();
    collect_vk_files(&target, &mut files);
    files.sort();
    if files.is_empty() {
        let _ = writeln!(
            err,
            "error: no `.vk` test files found in {}",
            target.display()
        );
        return 1;
    }

    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut json_results = Vec::new();
    for f in &files {
        let name = f.display().to_string();
        let Ok(raw_src) = std::fs::read_to_string(f) else {
            if !json_out {
                let _ = writeln!(err, "error: failed to read `{name}`");
            }
            failed += 1;
            continue;
        };
        let expected_exit = raw_src
            .lines()
            .find_map(|l| {
                l.strip_prefix("// expect-exit:")
                    .map(|v| v.trim().parse::<i32>().ok())
            })
            .flatten()
            .unwrap_or(0);
        let expect_stdout_lines: Vec<String> = raw_src
            .lines()
            .filter_map(|l| {
                l.strip_prefix("// expect-stdout:")
                    .map(|v| v.strip_prefix(' ').unwrap_or(v).to_string())
            })
            .collect();
        let expect_contains: Vec<String> = raw_src
            .lines()
            .filter_map(|l| {
                l.strip_prefix("// expect-stdout-contains:")
                    .map(|v| v.strip_prefix(' ').unwrap_or(v).to_string())
            })
            .collect();

        if locked {
            if let Err(d) = pkg::load_verified_components(f, true) {
                let _ = writeln!(err, "{d}");
                return 1;
            }
            if let Some(entry_path) =
                resolve_vk_input(Some(&find_pkg_root(f).display().to_string()), "test", err)
            {
                let mut sm = SourceMap::new();
                if vyak_parser::load_program_with_imports(&entry_path, &mut sm).is_ok() {
                    if let Err(d) = verify_lockfile(&entry_path, &sm) {
                        if json_out {
                            let _ = writeln!(
                                out,
                                "{{\"ok\":false,\"stage\":\"lockfile\",\"diagnostics\":[{}]}}",
                                diag_to_json(&sm, &d)
                            );
                        } else {
                            let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
                        }
                        return 1;
                    }
                }
            }
        }
        let exec_res = if test_backends.len() > 1 {
            let mut results = Vec::with_capacity(test_backends.len());
            let mut had_err = false;
            let default_policy = CliExecPolicy::default();
            for &b in test_backends {
                match execute_vk_file_with_opt(
                    f,
                    b,
                    parallel && b == "vm",
                    &default_policy,
                    locked,
                    opt,
                    err,
                ) {
                    Ok((c, s, e, src)) => results.push((b, c, s, e, src)),
                    Err(_) => {
                        had_err = true;
                        break;
                    }
                }
            }
            if had_err {
                Err(())
            } else {
                let (fb, fc, ref fs, ref fe, ref fsrc) = results[0];
                if let Some((db, dc, ref ds, ref de, _)) = results
                    .iter()
                    .skip(1)
                    .find(|(_, c, s, _, _)| *c != fc || s != fs)
                {
                    let msg = format!(
                        "{fb} (exit={fc}, stdout={fs:?}) diverged from {db} (exit={dc}, stdout={ds:?}, stderr={de:?})"
                    );
                    Ok((*dc, fs.clone(), msg, fsrc.clone(), false))
                } else {
                    Ok((fc, fs.clone(), fe.clone(), fsrc.clone(), true))
                }
            }
        } else {
            let default_policy = CliExecPolicy::default();
            execute_vk_file_with_opt(
                f,
                test_backends[0],
                parallel && test_backends[0] == "vm",
                &default_policy,
                locked,
                opt,
                err,
            )
            .map(|(c, s, e, src)| (c, s, e, src, true))
            .map_err(|_| ())
        };

        match exec_res {
            Ok((code, stdout, stderr, _, diff_ok)) => {
                let mut fail_reason: Option<String> = None;
                if !diff_ok {
                    fail_reason = Some(stderr.clone());
                } else if code != expected_exit {
                    fail_reason = Some(format!(
                        "expected exit {expected_exit}, got {code} ({})",
                        stderr.trim()
                    ));
                } else if !expect_stdout_lines.is_empty() {
                    let expected_stdout = format!("{}\n", expect_stdout_lines.join("\n"));
                    if stdout != expected_stdout {
                        fail_reason = Some(format!(
                            "stdout mismatch: expected {expected_stdout:?}, got {stdout:?}"
                        ));
                    }
                }
                if fail_reason.is_none() {
                    for sub in &expect_contains {
                        if !stdout.contains(sub.as_str()) {
                            fail_reason = Some(format!(
                                "stdout {stdout:?} missing expected substring {sub:?}"
                            ));
                            break;
                        }
                    }
                }
                if let Some(reason) = fail_reason {
                    if !json_out {
                        let _ = writeln!(err, "FAIL {name}: {reason}");
                    }
                    failed += 1;
                    json_results.push(format!(
                        "{{\"file\":{},\"ok\":false,\"exit_code\":{code},\"error\":{}}}",
                        vyak_span::json::json_quote(&name),
                        vyak_span::json::json_quote(&reason)
                    ));
                } else {
                    if !json_out {
                        let _ = writeln!(out, "PASS {name}");
                    }
                    passed += 1;
                    json_results.push(format!(
                        "{{\"file\":{},\"ok\":true,\"exit_code\":{code}}}",
                        vyak_span::json::json_quote(&name)
                    ));
                }
            }
            Err(()) => {
                failed += 1;
                json_results.push(format!(
                    "{{\"file\":{},\"ok\":false,\"exit_code\":1}}",
                    vyak_span::json::json_quote(&name)
                ));
            }
        }
    }
    if json_out {
        let _ = writeln!(
            out,
            "{{\"ok\":{},\"passed\":{passed},\"failed\":{failed},\"results\":[{}]}}",
            failed == 0,
            json_results.join(",")
        );
    } else {
        let _ = writeln!(out, "test summary: {passed} passed, {failed} failed");
    }
    if failed == 0 {
        0
    } else {
        1
    }
}

fn collect_vk_files(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_file() {
        if path.extension().and_then(|s| s.to_str()) == Some("vk") {
            out.push(path.to_path_buf());
        }
        return;
    }
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_vk_files(&p, out);
            } else if p.extension().and_then(|s| s.to_str()) == Some("vk") {
                out.push(p);
            }
        }
    }
}

fn cmd_fmt(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut check_only = false;
    let mut target: Option<PathBuf> = None;
    for a in args {
        if a == "--check" {
            check_only = true;
        } else if target.is_none() {
            target = Some(PathBuf::from(a));
        } else {
            let _ = writeln!(err, "error: unexpected argument `{a}`");
            return 2;
        }
    }
    let path = target.unwrap_or_else(|| PathBuf::from("."));
    let mut files = Vec::new();
    collect_vk_files(&path, &mut files);
    files.sort();
    if files.is_empty() {
        let _ = writeln!(err, "error: no `.vk` files found in {}", path.display());
        return 1;
    }

    let mut needs_fmt = false;
    for f in &files {
        let Some((name, src)) = read_vk(f, err) else {
            return 1;
        };
        let mut sm = SourceMap::new();
        let fid = sm.add_file(&name, &src);
        let ast = match vyak_parser::parse_source(fid, &src) {
            Ok(a) => a,
            Err(d) => {
                report_diag(&name, &src, &d, err);
                return 1;
            }
        };
        let formatted = vyak_parser::fmt::format_program(&ast);
        if formatted != src {
            if check_only {
                let _ = writeln!(out, "unformatted: {name}");
                needs_fmt = true;
            } else if let Err(e) = std::fs::write(f, &formatted) {
                let _ = writeln!(err, "error: failed to write `{name}`: {e}");
                return 1;
            } else {
                let _ = writeln!(out, "formatted: {name}");
            }
        }
    }
    if check_only && needs_fmt {
        1
    } else {
        0
    }
}

fn bench_percentiles(samples: &[f64]) -> (f64, f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let total: f64 = samples.iter().sum();
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let len = sorted.len();
    let med = sorted[(len - 1) / 2].midpoint(sorted[len / 2]);
    // Nearest rank ceil(0.95 * len), expressed without a potentially overflowing product.
    (total, med, sorted[len - len / 20 - 1])
}

fn bench_matches(expected: &(i32, String), code: Option<i32>, stdout: &[u8]) -> bool {
    code == Some(expected.0) && stdout == expected.1.as_bytes()
}

fn cmd_bench(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut target_arg: Option<&str> = None;
    let mut iters = 10usize;
    let mut warmup = 2usize;
    let mut opt = vyak_mir::OptLevel::O0;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--iters" {
            let Some(n) = args.get(i + 1).and_then(|s| s.parse::<NonZeroUsize>().ok()) else {
                let _ = writeln!(err, "error: `--iters` requires a positive integer");
                return 2;
            };
            iters = n.get();
            i += 2;
        } else if args[i] == "--warmup" {
            let Some(n) = args.get(i + 1).and_then(|s| s.parse::<usize>().ok()) else {
                let _ = writeln!(err, "error: `--warmup` requires a non-negative integer");
                return 2;
            };
            warmup = n;
            i += 2;
        } else if args[i] == "--opt-level" {
            let Some(lvl) = args.get(i + 1).and_then(|s| parse_opt_level_arg(s)) else {
                let _ = writeln!(err, "error: `--opt-level` requires `0`, `2`, or `3`");
                return 2;
            };
            opt = lvl;
            i += 2;
        } else if let Some(lvl) = parse_opt_flag(&args[i]) {
            opt = lvl;
            i += 1;
        } else if args[i] == "--release" {
            opt = vyak_mir::OptLevel::O3;
            i += 1;
        } else if args[i] == "--json" {
            json_out = true;
            i += 1;
        } else if target_arg.is_none() {
            target_arg = Some(args[i].as_str());
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    if std::alloc::Layout::array::<f64>(iters).is_err() {
        let _ = writeln!(err, "error: benchmark sample count is too large");
        return 2;
    }
    let Some(runs) = warmup.checked_add(iters) else {
        let _ = writeln!(err, "error: combined benchmark count is too large");
        return 2;
    };
    let mut files = Vec::new();
    if let Some(arg) = target_arg {
        let p = Path::new(arg);
        if p.is_dir() {
            if p.join("vyak.toml").exists() || p.join("src/main.vk").exists() {
                let Some(rp) = resolve_vk_input(Some(arg), "bench", err) else {
                    return 2;
                };
                files.push(rp);
            } else {
                collect_vk_files(p, &mut files);
                files.sort();
            }
        } else {
            let Some(rp) = resolve_vk_input(Some(arg), "bench", err) else {
                return 2;
            };
            files.push(rp);
        }
    } else {
        let Some(rp) = resolve_vk_input(None, "bench", err) else {
            return 2;
        };
        files.push(rp);
    }
    if files.is_empty() {
        let _ = writeln!(err, "error: no `.vk` benchmark files found");
        return 1;
    }

    let opt_tag = opt_level_tag(opt);
    let q = vyak_span::json::json_quote;
    let mut json_entries = Vec::new();
    let policy = vyak_codegen_llvm::WasmExecPolicy::default();

    for path in &files {
        let name = path.display().to_string();
        let t0 = std::time::Instant::now();
        for _ in 0..iters {
            if load_mir_with_imports_opt(path, opt, err).is_err() {
                return 1;
            }
        }
        let frontend_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let Ok((src, mir)) = load_mir_with_imports_opt(path, opt, err) else {
            return 1;
        };
        let module = match vyak_vm::compile_mir(&mir) {
            Ok(m) => m,
            Err(d) => {
                report_diag(&name, &src, &d, err);
                return 1;
            }
        };

        let mut vm_samples = Vec::with_capacity(iters);
        let mut vm_res = (0, String::new());
        for run_idx in 0..runs {
            let s0 = std::time::Instant::now();
            let o = vyak_vm::execute_module(&module);
            let elapsed = s0.elapsed().as_secs_f64() * 1000.0;
            if run_idx == 0 {
                vm_res = (o.exit_code, o.stdout);
            } else if !bench_matches(&vm_res, Some(o.exit_code), o.stdout.as_bytes()) {
                let _ = writeln!(err, "error: {name} vm run {run_idx} mismatch");
                return 1;
            }
            if run_idx >= warmup {
                vm_samples.push(elapsed);
            }
        }
        let (vm_ms, vm_med, vm_p95) = bench_percentiles(&vm_samples);

        let tw0 = std::time::Instant::now();
        let wasm = match vyak_codegen_llvm::emit_wasm32_wasip1(&mir) {
            Ok(w) => w,
            Err(d) => {
                report_diag(&name, &src, &d, err);
                return 1;
            }
        };
        let wasm_compile_ms = tw0.elapsed().as_secs_f64() * 1000.0;
        let vkb_bytes = vyak_codegen_llvm::pack_mir_to_vkb_with_opts("bench", &mir, true, false)
            .map(|b| b.len())
            .unwrap_or(0);
        let mut wasm_samples = Vec::with_capacity(iters);
        for run_idx in 0..runs {
            let s0 = std::time::Instant::now();
            let o = match vyak_codegen_llvm::execute_wasm32_with_policy(&wasm, &policy, &[]) {
                Ok(v) => v,
                Err(m) => {
                    let _ = writeln!(err, "error: wasm bench failed on `{name}`: {m}");
                    return 1;
                }
            };
            let elapsed = s0.elapsed().as_secs_f64() * 1000.0;
            if !bench_matches(&vm_res, Some(o.exit_code), o.stdout.as_bytes()) {
                let _ = writeln!(err, "error: {name} wasm run {run_idx} mismatch");
                return 1;
            }
            if run_idx >= warmup {
                wasm_samples.push(elapsed);
            }
        }
        let (wasm_ms, wasm_med, wasm_p95) = bench_percentiles(&wasm_samples);

        let tmp_bin = next_tmp_bin("vk_bench");
        let t_compile = std::time::Instant::now();
        if let Err(d) =
            vyak_codegen_cranelift::build_native_executable_with_opt(&mir, &tmp_bin, opt)
        {
            let _ = std::fs::remove_file(&tmp_bin);
            report_diag(&name, &src, &d, err);
            return 1;
        }
        let native_compile_ms = t_compile.elapsed().as_secs_f64() * 1000.0;
        let native_bytes = std::fs::metadata(&tmp_bin).map(|m| m.len()).unwrap_or(0);

        let mut nat_samples = Vec::with_capacity(iters);
        for run_idx in 0..runs {
            let s0 = std::time::Instant::now();
            let out_cmd = match Command::new(&tmp_bin).output() {
                Ok(v) => v,
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp_bin);
                    let _ = writeln!(err, "error: failed to run `{name}` native binary: {e}");
                    return 1;
                }
            };
            let elapsed = s0.elapsed().as_secs_f64() * 1000.0;
            if !bench_matches(&vm_res, out_cmd.status.code(), &out_cmd.stdout) {
                let _ = std::fs::remove_file(&tmp_bin);
                let _ = writeln!(err, "error: {name} native run {run_idx} mismatch");
                return 1;
            }
            if run_idx >= warmup {
                nat_samples.push(elapsed);
            }
        }
        let _ = std::fs::remove_file(&tmp_bin);
        let (native_run_ms, native_med, native_p95) = bench_percentiles(&nat_samples);

        let stdout_sha3 = vyak_span::pqc::sha3_256_hex(&vm_res.1);

        if json_out {
            json_entries.push(format!(
                "{{\"file\":{},\"opt_level\":{},\"exit_code\":{},\"stdout_sha3_256\":{},\"parity_ok\":true,\"frontend_ms\":{frontend_ms:.3},\"vm_ms\":{vm_ms:.3},\"vm_median_ms\":{vm_med:.3},\"vm_p95_ms\":{vm_p95:.3},\"wasm_compile_ms\":{wasm_compile_ms:.3},\"wasm_ms\":{wasm_ms:.3},\"wasm_median_ms\":{wasm_med:.3},\"wasm_p95_ms\":{wasm_p95:.3},\"wasm_bytes\":{},\"vkb_bytes\":{vkb_bytes},\"native_compile_ms\":{native_compile_ms:.3},\"native_run_ms\":{native_run_ms:.3},\"native_median_ms\":{native_med:.3},\"native_p95_ms\":{native_p95:.3},\"native_bytes\":{native_bytes}}}",
                q(&name),
                q(opt_tag),
                vm_res.0,
                q(&stdout_sha3),
                wasm.len()
            ));
        } else {
            let _ = writeln!(
                out,
                "bench {name} ({iters} iters, {opt_tag}): frontend={frontend_ms:.2}ms vm={vm_ms:.2}ms wasm={wasm_ms:.2}ms native_compile={native_compile_ms:.2}ms native_run={native_run_ms:.2}ms [med vm={vm_med:.3}ms wasm={wasm_med:.3}ms native={native_med:.3}ms p95_native={native_p95:.3}ms size={native_bytes}B/{vkb_bytes}B sha3={}]",
                &stdout_sha3[..12]
            );
        }
    }

    if json_out {
        let _ = writeln!(
            out,
            "{{\"opt_level\":{},\"iters\":{iters},\"warmup\":{warmup},\"benchmarks\":[{}]}}",
            q(opt_tag),
            json_entries.join(",")
        );
    }
    0
}

const VKTR_FLAG_CLI_SEALED: u16 = 1 << 1;

fn trace_event_to_json(ev: &vyak_span::vktr::TraceCapEvent) -> String {
    use vyak_span::vktr::TraceCapEvent;
    let q = vyak_span::json::json_quote;
    match ev {
        TraceCapEvent::SchedSwitch {
            step,
            from_task,
            to_task,
            reason,
        } => format!(
            "{{\"kind\":\"sched_switch\",\"step\":{step},\"from_task\":{from_task},\"to_task\":{to_task},\"reason\":{reason}}}"
        ),
        TraceCapEvent::CapIo {
            step,
            task_id,
            op,
            secret_redacted,
            payload,
        } => {
            let txt = String::from_utf8_lossy(payload);
            format!(
                "{{\"kind\":\"io\",\"step\":{step},\"task_id\":{task_id},\"op\":{op},\"secret_redacted\":{secret_redacted},\"payload\":{}}}",
                q(&txt)
            )
        }
        TraceCapEvent::CapFs {
            step,
            task_id,
            op,
            path,
            ok,
            payload,
        } => format!(
            "{{\"kind\":\"fs\",\"step\":{step},\"task_id\":{task_id},\"op\":{op},\"path\":{},\"ok\":{ok},\"bytes_len\":{}}}",
            q(path),
            payload.len()
        ),
        TraceCapEvent::CapNet {
            step,
            task_id,
            op,
            secret_redacted,
            payload,
        } => format!(
            "{{\"kind\":\"net\",\"step\":{step},\"task_id\":{task_id},\"op\":{op},\"secret_redacted\":{secret_redacted},\"bytes_len\":{}}}",
            payload.len()
        ),
        TraceCapEvent::CapClock {
            step,
            task_id,
            nanos,
        } => format!(
            "{{\"kind\":\"clock\",\"step\":{step},\"task_id\":{task_id},\"nanos\":{nanos}}}"
        ),
        TraceCapEvent::CapRng {
            step,
            task_id,
            bytes,
        } => {
            let mut hex = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            format!(
                "{{\"kind\":\"rng\",\"step\":{step},\"task_id\":{task_id},\"hex\":{}}}",
                q(&hex)
            )
        }
        TraceCapEvent::Trap {
            step,
            task_id,
            code,
            message,
        } => format!(
            "{{\"kind\":\"trap\",\"step\":{step},\"task_id\":{task_id},\"code\":{},\"message\":{}}}",
            q(code),
            q(message)
        ),
    }
}

struct ReplayProgramBundle {
    sm: SourceMap,
    mir: vyak_mir::MirProgram,
    components: Vec<(String, Vec<u8>)>,
}

fn compile_vk_for_replay(
    path: &Path,
    opt: vyak_mir::OptLevel,
    locked: bool,
    json_out: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Option<ReplayProgramBundle> {
    let q = vyak_span::json::json_quote;
    let file_str = path.display().to_string();
    let mut sm = SourceMap::new();
    let (_src, ast) = match vyak_parser::load_program_with_imports(path, &mut sm) {
        Ok(v) => v,
        Err(d) => {
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"stage\":\"parse\",\"file\":{},\"diagnostics\":[{}]}}",
                    q(&file_str),
                    diag_to_json(&sm, &d)
                );
            } else {
                let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
            }
            return None;
        }
    };
    let components = match pkg::load_verified_components(path, locked) {
        Ok(c) => c,
        Err(d) => {
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"stage\":\"components\",\"file\":{},\"diagnostics\":[{}]}}",
                    q(&file_str),
                    diag_to_json(&sm, &d)
                );
            } else {
                let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
            }
            return None;
        }
    };
    if locked {
        if let Err(d) = verify_lockfile(path, &sm) {
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"stage\":\"lockfile\",\"file\":{},\"diagnostics\":[{}]}}",
                    q(&file_str),
                    diag_to_json(&sm, &d)
                );
            } else {
                let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
            }
            return None;
        }
    }
    let mir = match vyak_vm::compile_ast_to_mir_with_opt(&ast, opt) {
        Ok(m) => m,
        Err(d) => {
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"stage\":\"static_verify\",\"file\":{},\"diagnostics\":[{}]}}",
                    q(&file_str),
                    diag_to_json(&sm, &d)
                );
            } else {
                let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
            }
            return None;
        }
    };
    Some(ReplayProgramBundle {
        sm,
        mir,
        components,
    })
}

fn cmd_record(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut file: Option<&str> = None;
    let mut out_trace: Option<PathBuf> = None;
    let mut backend = "vm";
    let mut opt = vyak_mir::OptLevel::O0;
    let mut sealed = false;
    let mut locked = false;
    let mut json_out = false;
    let mut cli_policy = CliExecPolicy::default();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-o" || args[i] == "--out" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `{}` requires a `.vktr` output path", args[i]);
                return 2;
            };
            out_trace = Some(PathBuf::from(p));
            i += 2;
        } else if args[i] == "--backend" {
            let Some(b) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--backend` requires `vm` or `wasm`");
                return 2;
            };
            if !matches!(b.as_str(), "vm" | "wasm") {
                let _ = writeln!(
                    err,
                    "error: `vk record` supports `--backend vm` or `wasm`, got `{b}`"
                );
                return 2;
            }
            backend = b.as_str();
            i += 2;
        } else if args[i] == "--opt-level" {
            let Some(lvl) = args.get(i + 1).and_then(|s| parse_opt_level_arg(s)) else {
                let _ = writeln!(err, "error: `--opt-level` requires `0`, `2`, or `3`");
                return 2;
            };
            opt = lvl;
            i += 2;
        } else if let Some(lvl) = parse_opt_flag(&args[i]) {
            opt = lvl;
            i += 1;
        } else if args[i] == "--release" {
            opt = vyak_mir::OptLevel::O3;
            i += 1;
        } else if args[i] == "--sealed" {
            sealed = true;
            i += 1;
        } else if args[i] == "--locked" {
            locked = true;
            i += 1;
        } else if args[i] == "--json" {
            json_out = true;
            i += 1;
        } else if args[i] == "--max-steps" {
            let Some(n) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) else {
                let _ = writeln!(err, "error: `--max-steps` requires a positive integer");
                return 2;
            };
            cli_policy.wasm.max_steps = n.max(1);
            i += 2;
        } else if args[i] == "--deny-cap" {
            let Some(c) = args.get(i + 1) else {
                let _ = writeln!(
                    err,
                    "error: `--deny-cap` requires `io`, `fs`, `net`, `clock`, or `rng`"
                );
                return 2;
            };
            if !cli_policy.apply_deny(c) {
                let _ = writeln!(err, "error: unknown capability `{c}`");
                return 2;
            }
            i += 2;
        } else if file.is_none() {
            file = Some(args[i].as_str());
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    let Some(path) = resolve_vk_input(file, "record", err) else {
        return 2;
    };
    let Some(ReplayProgramBundle {
        sm,
        mir,
        components,
    }) = compile_vk_for_replay(&path, opt, locked, json_out, out, err)
    else {
        return 1;
    };
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("program");
    let vkb_bytes = match vyak_codegen_llvm::pack_mir_to_vkb_with_opts(stem, &mir, !sealed, sealed)
    {
        Ok(b) => b,
        Err(d) => {
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"stage\":\"pack\",\"diagnostics\":[{}]}}",
                    diag_to_json(&sm, &d)
                );
            } else {
                let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
            }
            return 1;
        }
    };
    let prog_digest = vyak_span::pqc::sha3_256_bytes(&vkb_bytes);
    let q = vyak_span::json::json_quote;

    let (exit_code, prog_stdout, prog_stderr, mut trace, steps_executed) = if backend == "vm" {
        let bc = match vyak_vm::compile_mir(&mir) {
            Ok(b) => b,
            Err(d) => {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":false,\"stage\":\"vm_compile\",\"diagnostics\":[{}]}}",
                        diag_to_json(&sm, &d)
                    );
                } else {
                    let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
                }
                return 1;
            }
        };
        let outcome = vyak_vm::execute_module_with_mode(
            &bc,
            vyak_vm::VmExecMode::Record {
                backend_id: vyak_span::vktr::BACKEND_VM,
                program_sha3_256: prog_digest,
            },
        );
        (
            outcome.output.exit_code,
            outcome.output.stdout,
            outcome.output.stderr,
            outcome.trace.expect("record trace"),
            outcome.steps_executed,
        )
    } else {
        let eff_policy = cli_policy.effective_for_mir(&mir);
        let wasm = match vyak_codegen_llvm::emit_wasm32_with_opts(&mir, sealed) {
            Ok(w) => w,
            Err(d) => {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":false,\"stage\":\"wasm_codegen\",\"diagnostics\":[{}]}}",
                        diag_to_json(&sm, &d)
                    );
                } else {
                    let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
                }
                return 1;
            }
        };
        let comp_refs: Vec<(&str, &[u8])> = components
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        match vyak_codegen_llvm::execute_wasm32_with_mode(
            &wasm,
            &eff_policy,
            &comp_refs,
            vyak_codegen_llvm::WasmExecMode::Record {
                backend_id: vyak_span::vktr::BACKEND_WASM,
                program_sha3_256: prog_digest,
            },
        ) {
            Ok(outcome) => (
                outcome.output.exit_code,
                outcome.output.stdout,
                outcome.output.stderr,
                outcome.trace.expect("record trace"),
                outcome.steps_executed,
            ),
            Err(msg) => {
                let d = Diagnostic::error("E_WASM_EXEC", msg, None);
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":false,\"stage\":\"wasm_exec\",\"diagnostics\":[{}]}}",
                        diag_to_json(&sm, &d)
                    );
                } else {
                    let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
                }
                return 1;
            }
        }
    };

    if sealed {
        trace.flags |= VKTR_FLAG_CLI_SEALED;
    }
    let trace_path = out_trace.unwrap_or_else(|| PathBuf::from(format!("{stem}.vktr")));
    let encoded = vyak_span::vktr::encode_vktr(&trace);
    if let Err(e) = std::fs::write(&trace_path, &encoded) {
        let _ = writeln!(
            err,
            "error: failed to write trace `{}`: {e}",
            trace_path.display()
        );
        return 1;
    }

    if json_out {
        let mut digest_hex = String::with_capacity(64);
        for b in prog_digest {
            use std::fmt::Write as _;
            let _ = write!(&mut digest_hex, "{b:02x}");
        }
        let redacted = (trace.flags & vyak_span::vktr::VKTR_FLAG_SECRET_REDACTED) != 0;
        let _ = writeln!(
            out,
            "{{\"ok\":{},\"command\":\"record\",\"file\":{},\"trace\":{},\"backend\":{},\"program_sha3_256\":{},\"exit_code\":{exit_code},\"events_count\":{},\"steps_executed\":{steps_executed},\"secret_redacted\":{redacted},\"stdout\":{},\"stderr\":{}}}",
            exit_code == 0,
            q(&path.display().to_string()),
            q(&trace_path.display().to_string()),
            q(backend),
            q(&digest_hex),
            trace.events.len(),
            q(&prog_stdout),
            q(&prog_stderr),
        );
    } else {
        let _ = write!(out, "{prog_stdout}");
        let _ = write!(err, "{prog_stderr}");
        let _ = writeln!(
            err,
            "recorded trace `{}` ({} events, exit_code={exit_code})",
            trace_path.display(),
            trace.events.len()
        );
    }
    exit_code
}

fn cmd_replay(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut file: Option<&str> = None;
    let mut trace_path: Option<PathBuf> = None;
    let mut stop_at_step: Option<u64> = None;
    let mut inspect = false;
    let mut sealed = false;
    let mut locked = false;
    let mut json_out = false;
    let mut opt = vyak_mir::OptLevel::O0;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--trace" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--trace` requires a `.vktr` file path");
                return 2;
            };
            trace_path = Some(PathBuf::from(p));
            i += 2;
        } else if args[i] == "--step" {
            let Some(n) = args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) else {
                let _ = writeln!(err, "error: `--step` requires a non-negative integer step");
                return 2;
            };
            stop_at_step = Some(n);
            i += 2;
        } else if args[i] == "--inspect" {
            inspect = true;
            i += 1;
        } else if args[i] == "--sealed" {
            sealed = true;
            i += 1;
        } else if args[i] == "--locked" {
            locked = true;
            i += 1;
        } else if args[i] == "--json" {
            json_out = true;
            i += 1;
        } else if args[i] == "--opt-level" {
            let Some(lvl) = args.get(i + 1).and_then(|s| parse_opt_level_arg(s)) else {
                let _ = writeln!(err, "error: `--opt-level` requires `0`, `2`, or `3`");
                return 2;
            };
            opt = lvl;
            i += 2;
        } else if let Some(lvl) = parse_opt_flag(&args[i]) {
            opt = lvl;
            i += 1;
        } else if args[i] == "--release" {
            opt = vyak_mir::OptLevel::O3;
            i += 1;
        } else if file.is_none() {
            file = Some(args[i].as_str());
            i += 1;
        } else if trace_path.is_none() {
            trace_path = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    let Some(tpath) = trace_path else {
        let _ = writeln!(err, "error: `vk replay` requires `--trace <trace.vktr>`");
        return 2;
    };
    let Some(path) = resolve_vk_input(file, "replay", err) else {
        return 2;
    };
    let q = vyak_span::json::json_quote;
    let empty_sm = SourceMap::new();
    let raw_trace = match std::fs::read(&tpath) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(
                err,
                "error: failed to read trace `{}`: {e}",
                tpath.display()
            );
            return 1;
        }
    };
    let trace = match vyak_span::vktr::decode_vktr(&raw_trace) {
        Ok(t) => t,
        Err(d) => {
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":false,\"stage\":\"trace_decode\",\"trace\":{},\"diagnostics\":[{}]}}",
                    q(&tpath.display().to_string()),
                    diag_to_json(&empty_sm, &d)
                );
            } else {
                let _ = writeln!(err, "{}", empty_sm.format_diagnostic(&d));
            }
            return 1;
        }
    };
    let Some(ReplayProgramBundle {
        sm,
        mir,
        components,
    }) = compile_vk_for_replay(&path, opt, locked, json_out, out, err)
    else {
        return 1;
    };
    let use_sealed = sealed || (trace.flags & VKTR_FLAG_CLI_SEALED) != 0;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("program");
    let vkb_bytes =
        match vyak_codegen_llvm::pack_mir_to_vkb_with_opts(stem, &mir, !use_sealed, use_sealed) {
            Ok(b) => b,
            Err(d) => {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":false,\"stage\":\"pack\",\"diagnostics\":[{}]}}",
                        diag_to_json(&sm, &d)
                    );
                } else {
                    let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
                }
                return 1;
            }
        };
    let prog_digest = vyak_span::pqc::sha3_256_bytes(&vkb_bytes);
    if let Err(d) = vyak_span::vktr::verify_vktr_binary_digest(&trace, &prog_digest) {
        if json_out {
            let _ = writeln!(
                out,
                "{{\"ok\":false,\"stage\":\"binary_verify\",\"file\":{},\"trace\":{},\"diagnostics\":[{}]}}",
                q(&path.display().to_string()),
                q(&tpath.display().to_string()),
                diag_to_json(&sm, &d)
            );
        } else {
            let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
        }
        return 1;
    }

    let timeline_len = trace.events.len();
    let redacted = (trace.flags & vyak_span::vktr::VKTR_FLAG_SECRET_REDACTED) != 0;
    let backend_id = trace.backend_id;
    let timeline_items: Vec<String> = trace.events.iter().map(trace_event_to_json).collect();

    let (
        exit_code,
        prog_stdout,
        prog_stderr,
        stopped_step,
        current_task,
        active_tasks,
        blocked_tasks,
        last_event,
        steps_executed,
    ) = if backend_id == vyak_span::vktr::BACKEND_VM {
        let bc = match vyak_vm::compile_mir(&mir) {
            Ok(b) => b,
            Err(d) => {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":false,\"stage\":\"vm_compile\",\"diagnostics\":[{}]}}",
                        diag_to_json(&sm, &d)
                    );
                } else {
                    let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
                }
                return 1;
            }
        };
        let r = vyak_vm::execute_module_with_mode(
            &bc,
            vyak_vm::VmExecMode::Replay {
                trace,
                stop_at_step,
            },
        );
        (
            r.output.exit_code,
            r.output.stdout,
            r.output.stderr,
            r.stopped_at_step,
            r.current_task,
            r.active_tasks,
            r.blocked_tasks,
            r.last_event,
            r.steps_executed,
        )
    } else if backend_id == vyak_span::vktr::BACKEND_WASM {
        let wasm = match vyak_codegen_llvm::emit_wasm32_with_opts(&mir, use_sealed) {
            Ok(w) => w,
            Err(d) => {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":false,\"stage\":\"wasm_codegen\",\"diagnostics\":[{}]}}",
                        diag_to_json(&sm, &d)
                    );
                } else {
                    let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
                }
                return 1;
            }
        };
        let comp_refs: Vec<(&str, &[u8])> = components
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let offline_policy = vyak_codegen_llvm::WasmExecPolicy {
            allow_clock: false,
            allow_rng: false,
            allow_net: false,
            ..vyak_codegen_llvm::WasmExecPolicy::default()
        };
        match vyak_codegen_llvm::execute_wasm32_with_mode(
            &wasm,
            &offline_policy,
            &comp_refs,
            vyak_codegen_llvm::WasmExecMode::Replay {
                trace,
                stop_at_step,
            },
        ) {
            Ok(r) => (
                r.output.exit_code,
                r.output.stdout,
                r.output.stderr,
                r.stopped_at_step,
                r.current_task,
                r.active_tasks,
                r.blocked_tasks,
                r.last_event,
                r.steps_executed,
            ),
            Err(msg) => {
                let d = Diagnostic::error("E_REPLAY02_TRACE_CORRUPT", msg, None);
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":false,\"stage\":\"replay_exec\",\"diagnostics\":[{}]}}",
                        diag_to_json(&sm, &d)
                    );
                } else {
                    let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
                }
                return 1;
            }
        }
    } else {
        let d = Diagnostic::error(
            "E_REPLAY02_TRACE_CORRUPT",
            format!("unsupported trace backend_id={backend_id}"),
            None,
        );
        if json_out {
            let _ = writeln!(
                out,
                "{{\"ok\":false,\"stage\":\"replay_backend\",\"diagnostics\":[{}]}}",
                diag_to_json(&sm, &d)
            );
        } else {
            let _ = writeln!(err, "{}", sm.format_diagnostic(&d));
        }
        return 1;
    };

    if json_out {
        let stopped_json = match stopped_step {
            Some(s) => s.to_string(),
            None => "null".to_string(),
        };
        let last_ev_json = match last_event.as_deref() {
            Some(ev) => q(ev),
            None => "null".to_string(),
        };
        let active_s: Vec<String> = active_tasks.iter().map(ToString::to_string).collect();
        let blocked_s: Vec<String> = blocked_tasks.iter().map(ToString::to_string).collect();
        let _ = writeln!(
            out,
            "{{\"ok\":true,\"command\":\"replay\",\"file\":{},\"trace\":{},\"backend_id\":{backend_id},\"exit_code\":{exit_code},\"stopped_at_step\":{stopped_json},\"current_task\":{current_task},\"active_tasks\":[{}],\"blocked_tasks\":[{}],\"last_event\":{last_ev_json},\"steps_executed\":{steps_executed},\"events_count\":{timeline_len},\"secret_redacted\":{redacted},\"stdout\":{},\"stderr\":{},\"timeline\":[{}]}}",
            q(&path.display().to_string()),
            q(&tpath.display().to_string()),
            active_s.join(","),
            blocked_s.join(","),
            q(&prog_stdout),
            q(&prog_stderr),
            timeline_items.join(","),
        );
    } else if inspect {
        let _ = writeln!(
            out,
            "replay: backend_id={backend_id} current_task={current_task} stopped_at_step={stopped_step:?} active={active_tasks:?} blocked={blocked_tasks:?} steps_executed={steps_executed} events={timeline_len}"
        );
        for item in &timeline_items {
            let _ = writeln!(out, "  {item}");
        }
    } else {
        let _ = write!(out, "{prog_stdout}");
        let _ = write!(err, "{prog_stderr}");
    }

    if stop_at_step.is_some() {
        0
    } else {
        exit_code
    }
}

fn cmd_lsp(err: &mut dyn Write) -> i32 {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    if let Err(e) = vyak_lsp::serve_stdio(stdin.lock(), stdout.lock()) {
        let _ = writeln!(err, "error: lsp failed: {e}");
        return 1;
    }
    0
}

fn cmd_repl(out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut session = vyak_vm::ReplSession::new();
    let stdin = std::io::stdin();
    let _ = writeln!(out, "Vyak 0.1.0 REPL (:quit to exit)");
    let _ = write!(out, "vk> ");
    let _ = out.flush();
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if trimmed == ":quit" || trimmed == ":q" {
            break;
        }
        match session.eval(trimmed) {
            Ok(output) => {
                let _ = write!(out, "{output}");
            }
            Err(d) => {
                let _ = writeln!(err, "{d}");
            }
        }
        let _ = write!(out, "vk> ");
        let _ = out.flush();
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_tools_follow_the_build_target() {
        let tmp = next_tmp_bin("vk_test");
        assert!(tmp
            .to_string_lossy()
            .ends_with(std::env::consts::EXE_SUFFIX));
        if cfg!(target_os = "windows") {
            assert!(host_llvm_triple().contains("-windows-"));
        } else if cfg!(target_os = "macos") {
            assert!(host_llvm_triple().ends_with("-apple-darwin"));
        }
    }

    #[test]
    fn cli_check_dump_mir_and_run_vm() {
        let tmp_dir = std::env::temp_dir().join(format!("vyak_cli_test_{}", std::process::id()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let vk_file = tmp_dir.join("sample.vk");
        std::fs::write(
            &vk_file,
            "gana Pt { x: i64, y: i64 }\nsutra main() -> unit {\n  let p: Pt = Pt { x: 20, y: 22 };\n  println((p.x + p.y):karana);\n}\n",
        )
        .unwrap();

        let mut out = Vec::new();
        let mut err = Vec::new();
        let rc = run_cli(
            &[
                "vk".to_string(),
                "check".to_string(),
                vk_file.display().to_string(),
                "--dump-mir".to_string(),
            ],
            &mut out,
            &mut err,
        );
        assert_eq!(rc, 0);
        let mir_str = String::from_utf8(out).unwrap();
        assert!(mir_str.contains("[slot: stack]"));

        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let rc2 = run_cli(
            &[
                "vk".to_string(),
                "run".to_string(),
                vk_file.display().to_string(),
            ],
            &mut out2,
            &mut err2,
        );
        assert_eq!(rc2, 0);
        assert_eq!(String::from_utf8(out2).unwrap(), "42\n");

        let messy = tmp_dir.join("messy.vk");
        std::fs::write(
            &messy,
            "sutra   main(  )->unit{let x:i64=1+2;println(x:karana);}",
        )
        .unwrap();

        let mut chk1_out = Vec::new();
        let mut chk1_err = Vec::new();
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "fmt".to_string(),
                    messy.display().to_string(),
                    "--check".to_string(),
                ],
                &mut chk1_out,
                &mut chk1_err,
            ),
            1
        );

        let mut fmt_out = Vec::new();
        let mut fmt_err = Vec::new();
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "fmt".to_string(),
                    messy.display().to_string(),
                ],
                &mut fmt_out,
                &mut fmt_err,
            ),
            0
        );

        let mut chk2_out = Vec::new();
        let mut chk2_err = Vec::new();
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "fmt".to_string(),
                    messy.display().to_string(),
                    "--check".to_string(),
                ],
                &mut chk2_out,
                &mut chk2_err,
            ),
            0
        );

        let mut par_out = Vec::new();
        let mut par_err = Vec::new();
        let par_file = tmp_dir.join("par.vk");
        std::fs::write(
            &par_file,
            "sutra sq(n:karma: i64) -> i64 { phala n * n; }\nsutra main() -> unit {\n  let a: i64 = sq(3);\n  let b: i64 = sq(4);\n  println((a + b):karana);\n}\n",
        )
        .unwrap();
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "run".to_string(),
                    par_file.display().to_string(),
                    "--parallel".to_string(),
                ],
                &mut par_out,
                &mut par_err,
            ),
            0
        );
        assert_eq!(String::from_utf8(par_out).unwrap(), "25\n");

        let mut test_out = Vec::new();
        let mut test_err = Vec::new();
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "test".to_string(),
                    par_file.display().to_string(),
                    "--parallel".to_string(),
                ],
                &mut test_out,
                &mut test_err,
            ),
            0
        );
        assert!(String::from_utf8(test_out)
            .unwrap()
            .contains("1 passed, 0 failed"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_new_project_scaffold_and_manifest_run_test() {
        let tmp_dir =
            std::env::temp_dir().join(format!("vyak_scaffold_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let proj = tmp_dir.join("hello_app");

        let mut new_out = Vec::new();
        let mut new_err = Vec::new();
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "new".to_string(),
                    proj.display().to_string(),
                ],
                &mut new_out,
                &mut new_err,
            ),
            0,
            "vk new failed: {}",
            String::from_utf8_lossy(&new_err)
        );
        assert!(proj.join("vyak.toml").exists());
        assert!(proj.join("src/main.vk").exists());
        assert!(proj.join("tests/smoke.vk").exists());

        let mut run_out = Vec::new();
        let mut run_err = Vec::new();
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "run".to_string(),
                    proj.display().to_string(),
                ],
                &mut run_out,
                &mut run_err,
            ),
            0,
            "vk run dir failed: {}",
            String::from_utf8_lossy(&run_err)
        );
        assert_eq!(String::from_utf8(run_out).unwrap(), "42\n");

        let mut test_out = Vec::new();
        let mut test_err = Vec::new();
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "test".to_string(),
                    proj.join("tests").display().to_string(),
                ],
                &mut test_out,
                &mut test_err,
            ),
            0,
            "vk test scaffold failed: {}",
            String::from_utf8_lossy(&test_err)
        );
        assert!(String::from_utf8(test_out)
            .unwrap()
            .contains("1 passed, 0 failed"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_verify_json_and_ai_remediation_hints() {
        let tmp_dir = std::env::temp_dir().join(format!("vyak_verify_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let pqc_vk = tmp_dir.join("pqc_ok.vk");
        std::fs::write(
            &pqc_vk,
            "sutra main() -> i64 {\n  let h: str = pqc_sha3_256(\"abc\":karana);\n  let eq: bool = pqc_ct_eq(h:karana, \"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532\":karana);\n  println(eq:karana);\n  phala 0;\n}\n",
        )
        .unwrap();

        let mut v_out = Vec::new();
        let mut v_err = Vec::new();
        let rc = run_cli(
            &[
                "vk".to_string(),
                "verify".to_string(),
                pqc_vk.display().to_string(),
                "--json".to_string(),
            ],
            &mut v_out,
            &mut v_err,
        );
        assert_eq!(
            rc,
            0,
            "vk verify --json failed: out={} err={}",
            String::from_utf8_lossy(&v_out),
            String::from_utf8_lossy(&v_err)
        );
        let json_str = String::from_utf8(v_out).unwrap();
        assert!(vyak_span::json::validate_json(&json_str));
        assert!(json_str.contains("\"ok\":true"));
        assert!(json_str.contains("\"source_sha3_256\":"));
        assert!(json_str.contains("\"diff_matched\":true"));

        let bad_vk = tmp_dir.join("borrow_err.vk");
        std::fs::write(
            &bad_vk,
            "gana Boxed { v: i64 }\nsutra consume(b:karma: Boxed) -> unit {}\nsutra main() -> i64 {\n  let b: Boxed = Boxed { v: 1 };\n  consume(b:karma);\n  phala b.v;\n}\n",
        )
        .unwrap();
        let mut e_out = Vec::new();
        let mut e_err = Vec::new();
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "verify".to_string(),
                    bad_vk.display().to_string(),
                    "--json".to_string(),
                ],
                &mut e_out,
                &mut e_err,
            ),
            1
        );
        let err_json = String::from_utf8(e_out).unwrap();
        assert!(vyak_span::json::validate_json(&err_json));
        assert!(err_json.contains("\"ok\":false"));
        assert!(err_json.contains("E_KR02_USE_AFTER_MOVE"));
        assert!(err_json.contains("\"hint\":"));

        // Schema inspection & signed PQC attestation check
        let mut s_out = Vec::new();
        let mut s_err = Vec::new();
        assert_eq!(
            run_cli(
                &["vk".to_string(), "schema".to_string(), "--json".to_string()],
                &mut s_out,
                &mut s_err
            ),
            0
        );
        let schema_str = String::from_utf8(s_out).unwrap();
        assert!(vyak_span::json::validate_json(&schema_str));
        assert!(schema_str.contains("pqc_aead_seal"));

        let mut att_out = Vec::new();
        let mut att_err = Vec::new();
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "verify".to_string(),
                    pqc_vk.display().to_string(),
                    "--json".to_string(),
                    "--sign-seed".to_string(),
                    "ci-signing-seed".to_string(),
                ],
                &mut att_out,
                &mut att_err,
            ),
            0
        );
        let att_json = String::from_utf8(att_out).unwrap();
        assert!(vyak_span::json::validate_json(&att_json));
        let att_obj = vyak_span::json::json_get(&att_json, "attestation").unwrap();
        let pk = vyak_span::json::json_get(&att_obj, "public_key").unwrap();
        let sig = vyak_span::json::json_get(&att_obj, "signature").unwrap();

        let mut ver_out = Vec::new();
        let mut ver_err = Vec::new();
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "verify".to_string(),
                    pqc_vk.display().to_string(),
                    "--json".to_string(),
                    "--verify-sig".to_string(),
                    format!("{pk}:{sig}"),
                ],
                &mut ver_out,
                &mut ver_err,
            ),
            0
        );
        assert!(String::from_utf8(ver_out)
            .unwrap()
            .contains("\"verified\":true"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_vyak_toml_dependencies_package_import_test() {
        let tmp_dir = std::env::temp_dir().join(format!("vyak_deps_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let lib_pkg = tmp_dir.join("mathpkg");
        let app_pkg = tmp_dir.join("apppkg");
        std::fs::create_dir_all(lib_pkg.join("src")).unwrap();
        std::fs::create_dir_all(app_pkg.join("src")).unwrap();

        std::fs::write(
            lib_pkg.join("src/lib.vk"),
            "pratyahara Opt<T> { Some(T), None }\nsutra unwrap_num(o:karana: Opt<i64>) -> i64 {\n  let v: i64 = match o { Opt::Some(n) => n, Opt::None => 0 };\n  phala v;\n}\n",
        )
        .unwrap();
        std::fs::write(
            app_pkg.join("vyak.toml"),
            "[package]\nname = \"apppkg\"\nversion = \"0.1.0\"\nentry = \"src/main.vk\"\n\n[dependencies]\nmathpkg = { path = \"../mathpkg\" }\n",
        )
        .unwrap();
        std::fs::write(
            app_pkg.join("src/main.vk"),
            "import \"@mathpkg\";\nsutra main() -> i64 {\n  let x: Opt<i64> = Opt::Some(42);\n  println(unwrap_num(x:karana):karana);\n  phala 0;\n}\n",
        )
        .unwrap();

        let mut v_out = Vec::new();
        let mut v_err = Vec::new();
        let rc = run_cli(
            &[
                "vk".to_string(),
                "verify".to_string(),
                app_pkg.display().to_string(),
                "--json".to_string(),
            ],
            &mut v_out,
            &mut v_err,
        );
        let out_str = String::from_utf8(v_out).unwrap();
        assert_eq!(
            rc,
            0,
            "deps verify failed: out={out_str} err={}",
            String::from_utf8_lossy(&v_err)
        );
        assert!(out_str.contains("\"stdout\":\"42\\n\""));
        assert!(out_str.contains("\"diff_matched\":true"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_vk_lock_and_tamper_detection_test() {
        let tmp_dir = std::env::temp_dir().join(format!("vyak_lock_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let pkg = tmp_dir.join("lockedpkg");
        std::fs::create_dir_all(pkg.join("src")).unwrap();
        std::fs::write(
            pkg.join("vyak.toml"),
            "[package]\nname = \"lockedpkg\"\nversion = \"0.1.0\"\nentry = \"src/main.vk\"\n",
        )
        .unwrap();
        std::fs::write(
            pkg.join("src/main.vk"),
            "import \"std/pqc\";\nsutra main() -> i64 {\n  let kp: PqKeyPair = pq_kem_pair(\"lock-seed\":karana);\n  let ok: bool = pqc_aead_verify_ad(\"k\":karana, \"n\":karana, \"ad\":karana, pqc_aead_seal_ad(\"k\":karana, \"n\":karana, \"ad\":karana, \"ok\":karana):karana);\n  println(ok:karana);\n  phala 0;\n}\n",
        )
        .unwrap();

        let (mut l_out, mut l_err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "lock".to_string(),
                    pkg.display().to_string(),
                    "--sign-seed".to_string(),
                    "ci-lock-signer".to_string(),
                    "--json".to_string(),
                ],
                &mut l_out,
                &mut l_err,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&l_err)
        );
        let lock_out = String::from_utf8(l_out).unwrap();
        assert!(lock_out.contains("\"signed\":true"), "{lock_out}");
        assert!(pkg.join("vk.lock").is_file());

        let (mut v_out, mut v_err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "verify".to_string(),
                    pkg.display().to_string(),
                    "--locked".to_string(),
                    "--backend".to_string(),
                    "vm".to_string(),
                    "--json".to_string(),
                ],
                &mut v_out,
                &mut v_err,
            ),
            0
        );
        let ver_str = String::from_utf8(v_out).unwrap();
        assert!(ver_str.contains("\"lockfile_verified\":true"), "{ver_str}");

        // Tamper with source and verify `--locked` catches E_LOCKFILE_MISMATCH
        std::fs::write(
            pkg.join("src/main.vk"),
            "import \"std/pqc\";\nsutra main() -> i64 {\n  println(false:karana);\n  phala 0;\n}\n",
        )
        .unwrap();
        let (mut t_out, mut t_err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "verify".to_string(),
                    pkg.display().to_string(),
                    "--locked".to_string(),
                    "--backend".to_string(),
                    "vm".to_string(),
                    "--json".to_string(),
                ],
                &mut t_out,
                &mut t_err,
            ),
            1
        );
        assert!(String::from_utf8(t_out)
            .unwrap()
            .contains("E_LOCKFILE_MISMATCH"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_vk_doc_and_diff_test_runner_test() {
        let tmp_dir = std::env::temp_dir().join(format!("vyak_doc_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(tmp_dir.join("src")).unwrap();
        std::fs::create_dir_all(tmp_dir.join("tests")).unwrap();
        std::fs::write(
            tmp_dir.join("vyak.toml"),
            "[package]\nname = \"docpkg\"\nversion = \"0.1.0\"\nentry = \"src/main.vk\"\n",
        )
        .unwrap();
        std::fs::write(
            tmp_dir.join("src/main.vk"),
            "import \"std/pqc\";\nsutra greet(who:karana: str) -> str { phala str_replace(\"hi WHO\":karana, \"WHO\":karana, who:karana); }\nsutra main() -> i64 {\n  println(greet(\"vyak\":karana):karana);\n  phala 0;\n}\n",
        )
        .unwrap();
        std::fs::write(
            tmp_dir.join("tests/pass_out.vk"),
            "// expect-exit: 0\n// expect-stdout: hi vyak\nimport \"../src/main.vk\";\n",
        )
        .unwrap();

        let (mut d_out, mut d_err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "doc".to_string(),
                    tmp_dir.display().to_string(),
                    "--json".to_string(),
                ],
                &mut d_out,
                &mut d_err,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&d_err)
        );
        let doc_str = String::from_utf8(d_out).unwrap();
        assert!(doc_str.contains("\"name\":\"PqEnvelope\""), "{doc_str}");
        assert!(doc_str.contains("\"name\":\"greet\""), "{doc_str}");
        assert!(doc_str.contains("\"role\":\":karana\""), "{doc_str}");

        let (mut t_out, mut t_err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "test".to_string(),
                    tmp_dir.join("tests").display().to_string(),
                    "--backend".to_string(),
                    "both".to_string(),
                    "--json".to_string(),
                ],
                &mut t_out,
                &mut t_err,
            ),
            0
        );
        let test_str = String::from_utf8(t_out).unwrap();
        assert!(test_str.contains("\"passed\":1,\"failed\":0"), "{test_str}");

        let (mut e_out, mut e_err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".to_string(),
                    "explain".to_string(),
                    "E_KR02_USE_AFTER_MOVE".to_string(),
                    "--json".to_string(),
                ],
                &mut e_out,
                &mut e_err,
            ),
            0
        );
        let exp_str = String::from_utf8(e_out).unwrap();
        assert!(
            exp_str.contains("\"code\":\"E_KR02_USE_AFTER_MOVE\""),
            "{exp_str}"
        );
        assert!(exp_str.contains("good_example"), "{exp_str}");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn benchmark_statistics_use_midpoint_and_nearest_rank() {
        assert_eq!(bench_percentiles(&[4., 2., 3., 1.]), (10., 2.5, 4.));
        let samples: Vec<_> = (1..=20).map(f64::from).collect();
        assert_eq!(bench_percentiles(&samples), (210., 10.5, 19.));
        assert_eq!(bench_percentiles(&[2., 9., 4.]), (15., 4., 9.));
    }

    #[test]
    fn benchmark_checks_raw_bytes_and_abnormal_exits() {
        let expected = (1, "\u{fffd}".to_string());
        assert!(bench_matches(&expected, Some(1), "\u{fffd}".as_bytes()));
        assert!(!bench_matches(&expected, Some(1), &[0xff]));
        assert!(!bench_matches(&expected, Some(0), "\u{fffd}".as_bytes()));
        assert!(!bench_matches(&expected, None, "\u{fffd}".as_bytes()));
    }

    #[test]
    fn benchmark_rejects_invalid_iteration_counts_before_loading_input() {
        let max = usize::MAX.to_string();
        for (iters, warmup, message) in [
            ("0", "2", "positive integer"),
            (max.as_str(), "0", "sample count is too large"),
            ("1", max.as_str(), "combined benchmark count is too large"),
        ] {
            let mut err = Vec::new();
            let args = ["missing.vk", "--iters", iters, "--warmup", warmup].map(String::from);
            assert_eq!(cmd_bench(&args, &mut Vec::new(), &mut err), 2);
            assert!(String::from_utf8(err).unwrap().contains(message));
        }
    }

    #[test]
    fn cli_opt_levels_o0_vs_o3_parity_and_bench_json_test() {
        let tmp_dir =
            std::env::temp_dir().join(format!("vyak_o0_o3_parity_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let vk_path = tmp_dir.join("parity_bench.vk");
        std::fs::write(
            &vk_path,
            r#"
@pure sutra step_val(x:karana: i64) -> i64 { phala x * 2 + 1; }
@requires(n > 0)
@ensures(result >= 3)
sutra compute(n:karana: i64) -> i64 {
    let arr: [i64; 3] = [4, 7, 9];
    let s: i64 = step_val(n:karana);
    phala s + arr[1];
}
sutra main() -> i64 {
    let acc:karta: i64 = 0;
    let i:karta: i64 = 1;
    chakra i <= 5 {
        acc = acc + compute(i:karana);
        i = i + 1;
    }
    println(acc:karana);
    phala 0;
}
"#,
        )
        .unwrap();

        for opt_arg in ["0", "2", "3"] {
            let (mut out_b, mut err_b) = (Vec::new(), Vec::new());
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "verify".into(),
                        vk_path.display().to_string(),
                        "--backend".into(),
                        "all".into(),
                        "--opt-level".into(),
                        opt_arg.into(),
                        "--json".into(),
                    ],
                    &mut out_b,
                    &mut err_b,
                ),
                0,
                "verify O{opt_arg} failed: {}",
                String::from_utf8_lossy(&err_b)
            );
            let txt = String::from_utf8(out_b).unwrap();
            assert!(txt.contains("\"diff_matched\":true"), "{txt}");
            assert!(txt.contains("\"stdout\":\"70\\n\""), "{txt}");
        }

        let (mut b_out, mut b_err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "bench".into(),
                    vk_path.display().to_string(),
                    "--iters".into(),
                    "3".into(),
                    "--warmup".into(),
                    "1".into(),
                    "--release".into(),
                    "--json".into(),
                ],
                &mut b_out,
                &mut b_err,
            ),
            0,
            "bench --release --json failed: {}",
            String::from_utf8_lossy(&b_err)
        );
        let b_txt = String::from_utf8(b_out).unwrap();
        assert!(b_txt.contains("\"opt_level\":\"O3\""), "{b_txt}");
        assert!(b_txt.contains("\"parity_ok\":true"), "{b_txt}");
        assert!(b_txt.contains("\"native_median_ms\""), "{b_txt}");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_phase_d_concurrency_50x_parity_clock_rng_and_negative_errors() {
        // 1. Verify refreshed examples/pq_secure_chat lockfile cleanly
        let (mut l_out, mut l_err) = (Vec::new(), Vec::new());
        let root_chat = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("examples/pq_secure_chat");
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "verify".into(),
                    root_chat.display().to_string(),
                    "--locked".into(),
                    "--backend".into(),
                    "all".into(),
                    "--json".into(),
                ],
                &mut l_out,
                &mut l_err,
            ),
            0,
            "pq_secure_chat failed: {}",
            String::from_utf8_lossy(&l_err)
        );
        let l_txt = String::from_utf8(l_out).unwrap();
        assert!(l_txt.contains("\"lockfile_verified\":true"), "{l_txt}");
        assert!(l_txt.contains("\"diff_matched\":true"), "{l_txt}");

        let tmp_dir =
            std::env::temp_dir().join(format!("vyak_phase_d_conc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();

        // 2. Deterministic concurrency 3-backend differential check + 50x stress parity
        let conc_vk = tmp_dir.join("conc_parity.vk");
        std::fs::write(
            &conc_vk,
            r#"
            @pure sutra combine(a:karana: i64, b:karana: i64) -> i64 { phala a + b; }
            sutra main() -> i64 {
                let sum: i64 = 0;
                scope {
                    let ch1: Chan<i64> = chan::<i64>(2:karana);
                    let ch2: Chan<i64> = chan::<i64>(1:karana);
                    let t1: Task<i64> = spawn {
                        let i:karta: i64 = 0;
                        chakra i < 10 {
                            send(ch1:karana, 39:karana);
                            yield_task();
                            i = i + 1;
                        }
                        send(ch1:karana, 400:karana);
                        phala 1;
                    };
                    let t2: Task<i64> = spawn {
                        let acc:karta: i64 = 0;
                        let k:karta: i64 = 0;
                        chakra k < 10 {
                            acc = acc + recv(ch1:karana);
                            k = k + 1;
                        }
                        let last: i64 = recv(ch1:karana);
                        send(ch2:karana, combine(acc:karana, last:karana):karana);
                        phala 2;
                    };
                    let tf: Task<f64> = spawn {
                        yield_task();
                        phala 4.0;
                    };
                    sum = recv(ch2:karana);
                    let j1: i64 = join(t1:karana);
                    let j2: i64 = join(t2:karana);
                    let jf: f64 = join(tf:karana);
                    println(sum + j1 + j2 - 3:karana);
                    println(jf:karana);
                }
                phala 0;
            }
        "#,
        )
        .unwrap();

        let (mut v_out, mut v_err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "verify".into(),
                    conc_vk.display().to_string(),
                    "--backend".into(),
                    "all".into(),
                    "--json".into(),
                ],
                &mut v_out,
                &mut v_err,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&v_err)
        );
        let v_txt = String::from_utf8(v_out).unwrap();
        assert!(v_txt.contains("\"diff_matched\":true"), "{v_txt}");
        assert!(v_txt.contains("\"stdout\":\"790\\n4.0\\n\""), "{v_txt}");

        // Execute 50x stress parity: native binary 50x + VM 50x + Wasm 50x
        let native_bin = tmp_dir.join("conc_native_bin");
        let (mut b_out, mut b_err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "build".into(),
                    conc_vk.display().to_string(),
                    "-o".into(),
                    native_bin.display().to_string(),
                ],
                &mut b_out,
                &mut b_err,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&b_err)
        );
        let wasm_bin = tmp_dir.join("conc.wasm");
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "build".into(),
                    conc_vk.display().to_string(),
                    "--target".into(),
                    "wasm32-wasip1".into(),
                    "-o".into(),
                    wasm_bin.display().to_string(),
                ],
                &mut Vec::new(),
                &mut Vec::new(),
            ),
            0
        );
        let wasm_bytes = std::fs::read(&wasm_bin).unwrap();
        let src_text = std::fs::read_to_string(&conc_vk).unwrap();
        let mir = vyak_vm::compile_to_mir("conc_parity.vk", &src_text).unwrap();
        let bc = vyak_vm::compile_mir(&mir).unwrap();
        for run_idx in 0..50 {
            let nat = std::process::Command::new(&native_bin).output().unwrap();
            assert!(nat.status.success(), "native iter {run_idx}");
            assert_eq!(String::from_utf8_lossy(&nat.stdout), "790\n4.0\n");

            let vm_o = vyak_vm::execute_module_with_mode(&bc, vyak_vm::VmExecMode::Live);
            assert_eq!(vm_o.output.exit_code, 0);
            assert_eq!(vm_o.output.stdout, "790\n4.0\n");

            let w_o = vyak_codegen_llvm::execute_wasm32_wasip1(&wasm_bytes).unwrap();
            assert_eq!(w_o.exit_code, 0);
            assert_eq!(w_o.stdout, "790\n4.0\n");
        }

        // 3. Negative checks: E_CONC01, E_CONC02, E_SEC03, E_CONC03, and --deny-cap clock
        let neg_cases = [
            (
                "escape.vk",
                r#"
                sutra bad() -> Task<i64> {
                    let leaked: Task<i64> = spawn { phala 1; };
                    phala leaked;
                }
                sutra main() -> i64 { phala 0; }
                "#,
                "E_CONC01_TASK_ESCAPE",
            ),
            (
                "race.vk",
                r#"
                sutra main() -> i64 {
                    let x:karta: i64 = 1;
                    scope {
                        let t: Task<i64> = spawn {
                            x = x + 1;
                            phala x;
                        };
                        let _: i64 = join(t:karana);
                    }
                    phala 0;
                }
                "#,
                "E_CONC02_DATA_RACE",
            ),
            (
                "secret_chan.vk",
                r#"
                sutra main() -> i64 {
                    let @secret k: str = pqc_kdf("seed":karana, "ctx":karana);
                    scope {
                        let ch: Chan<str> = chan::<str>(1:karana);
                        send(ch:karana, k:karma);
                    }
                    phala 0;
                }
                "#,
                "E_SEC03_SECRET_LEAK",
            ),
        ];
        for (fname, fsrc, expected_code) in neg_cases {
            let p = tmp_dir.join(fname);
            std::fs::write(&p, fsrc).unwrap();
            let (mut n_out, mut n_err) = (Vec::new(), Vec::new());
            let rc = run_cli(
                &[
                    "vk".into(),
                    "verify".into(),
                    p.display().to_string(),
                    "--json".into(),
                ],
                &mut n_out,
                &mut n_err,
            );
            assert_eq!(rc, 1, "{fname} must fail");
            let txt = String::from_utf8(n_out).unwrap();
            assert!(txt.contains(expected_code), "{fname}: {txt}");
        }

        // E_CONC03_DEADLOCK + --deny-cap clock
        let clock_vk = tmp_dir.join("clock.vk");
        std::fs::write(
            &clock_vk,
            "@cap(io, clock)\nsutra main() -> i64 { println(clock_now_ns():karana); phala 0; }\n",
        )
        .unwrap();
        let (mut c_out, mut c_err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "run".into(),
                    "--backend".into(),
                    "wasm".into(),
                    "--deny-cap".into(),
                    "clock".into(),
                    clock_vk.display().to_string(),
                ],
                &mut c_out,
                &mut c_err,
            ),
            1
        );
        assert!(
            String::from_utf8_lossy(&c_err).contains("E_CAPABILITY_DENIED"),
            "{}",
            String::from_utf8_lossy(&c_err)
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_phase_d_vktr_record_replay_time_travel_and_secret_redaction() {
        let tmp_dir =
            std::env::temp_dir().join(format!("vyak_phase_d_replay_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let app_vk = tmp_dir.join("nondet_secret.vk");
        std::fs::write(
            &app_vk,
            r#"
            @cap(io, clock, rng)
            sutra main() -> i64 {
                let @secret k: str = pqc_kdf("CANARY_PHASE_D_SECRET_999":karana, "ctx":karana);
                let ok: bool = pqc_ct_eq(k:karana, k:karana);
                let t: i64 = clock_now_ns();
                let r: i64 = rng_i64();
                let sum: i64 = 0;
                scope {
                    let ch: Chan<i64> = chan::<i64>(2:karana);
                    let w1: Task<i64> = spawn {
                        send(ch:karana, 21:karana);
                        yield_task();
                        phala 21;
                    };
                    let w2: Task<i64> = spawn {
                        let a: i64 = recv(ch:karana);
                        phala a;
                    };
                    sum = join(w1:karana) + join(w2:karana);
                }
                println(ok:karana);
                println(t:karana);
                println(r:karana);
                println(sum:karana);
                phala 0;
            }
        "#,
        )
        .unwrap();

        for (backend, trace_name) in [("vm", "vm.vktr"), ("wasm", "wasm.vktr")] {
            let trace_path = tmp_dir.join(trace_name);
            let (mut r_out, mut r_err) = (Vec::new(), Vec::new());
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "record".into(),
                        app_vk.display().to_string(),
                        "--backend".into(),
                        backend.into(),
                        "-o".into(),
                        trace_path.display().to_string(),
                    ],
                    &mut r_out,
                    &mut r_err,
                ),
                0,
                "record {backend} failed: {}",
                String::from_utf8_lossy(&r_err)
            );
            let rec_stdout = String::from_utf8(r_out).unwrap();
            let rec_lines: Vec<&str> = rec_stdout.lines().collect();
            assert_eq!(rec_lines.len(), 4, "{rec_stdout}");
            assert_eq!(rec_lines[0], "true");
            assert_eq!(rec_lines[3], "42");

            // Canary secret verification: raw canary never appears in .vktr
            let raw_vktr = std::fs::read(&trace_path).unwrap();
            let canary = b"CANARY_PHASE_D_SECRET_999";
            assert!(
                !raw_vktr.windows(canary.len()).any(|w| w == canary),
                "raw @secret canary leaked into {trace_name}"
            );

            // Live run should diverge on clock/rng
            let (mut live_out, mut live_err) = (Vec::new(), Vec::new());
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "run".into(),
                        "--backend".into(),
                        backend.into(),
                        app_vk.display().to_string(),
                    ],
                    &mut live_out,
                    &mut live_err,
                ),
                0
            );
            let live_stdout = String::from_utf8(live_out).unwrap();
            assert_ne!(live_stdout, rec_stdout, "live clock/rng must advance");

            // Bit-for-bit offline replay must reproduce recorded clock/rng + concurrency
            let (mut p_out, mut p_err) = (Vec::new(), Vec::new());
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "replay".into(),
                        app_vk.display().to_string(),
                        "--trace".into(),
                        trace_path.display().to_string(),
                    ],
                    &mut p_out,
                    &mut p_err,
                ),
                0,
                "replay {backend} failed: {}",
                String::from_utf8_lossy(&p_err)
            );
            assert_eq!(String::from_utf8(p_out).unwrap(), rec_stdout);

            // Time-travel `--step 1 --inspect --json`
            let (mut s_out, mut s_err) = (Vec::new(), Vec::new());
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "replay".into(),
                        app_vk.display().to_string(),
                        "--trace".into(),
                        trace_path.display().to_string(),
                        "--step".into(),
                        "1".into(),
                        "--inspect".into(),
                        "--json".into(),
                    ],
                    &mut s_out,
                    &mut s_err,
                ),
                0
            );
            let s_txt = String::from_utf8(s_out).unwrap();
            assert!(s_txt.contains("\"stopped_at_step\":1"), "{s_txt}");
            assert!(s_txt.contains("\"timeline\":["), "{s_txt}");

            // E_REPLAY02_TRACE_CORRUPT on 1-bit flip
            let bad_vktr = tmp_dir.join(format!("corrupt_{trace_name}"));
            let mut tampered = raw_vktr.clone();
            let mid = tampered.len() / 2;
            tampered[mid] ^= 0x01;
            std::fs::write(&bad_vktr, &tampered).unwrap();
            let (mut c_out, mut c_err) = (Vec::new(), Vec::new());
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "replay".into(),
                        app_vk.display().to_string(),
                        "--trace".into(),
                        bad_vktr.display().to_string(),
                        "--json".into(),
                    ],
                    &mut c_out,
                    &mut c_err,
                ),
                1
            );
            let c_txt = String::from_utf8(c_out).unwrap();
            assert!(c_txt.contains("E_REPLAY02_TRACE_CORRUPT"), "{c_txt}");
        }

        // Record + Replay E_CONC03_DEADLOCK crash (exit 101)
        let dead_vk = tmp_dir.join("dead.vk");
        std::fs::write(
            &dead_vk,
            "sutra main() -> i64 { scope { let ch: Chan<i64> = chan::<i64>(1:karana); let x: i64 = recv(ch:karana); } phala 0; }\n",
        )
        .unwrap();
        let dead_trace = tmp_dir.join("dead.vktr");
        let (mut dr_out, mut dr_err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "record".into(),
                    dead_vk.display().to_string(),
                    "--backend".into(),
                    "vm".into(),
                    "-o".into(),
                    dead_trace.display().to_string(),
                ],
                &mut dr_out,
                &mut dr_err,
            ),
            101
        );
        assert!(dead_trace.exists());
        let (mut dp_out, mut dp_err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "replay".into(),
                    dead_vk.display().to_string(),
                    "--trace".into(),
                    dead_trace.display().to_string(),
                ],
                &mut dp_out,
                &mut dp_err,
            ),
            101
        );
        assert!(
            String::from_utf8_lossy(&dp_err).contains("E_CONC03_DEADLOCK"),
            "{}",
            String::from_utf8_lossy(&dp_err)
        );

        // E_REPLAY01_BINARY_MISMATCH after 1-byte source modification
        let vm_trace = tmp_dir.join("vm.vktr");
        let orig_src = std::fs::read_to_string(&app_vk).unwrap();
        std::fs::write(&app_vk, orig_src.replace("21:karana", "22:karana")).unwrap();
        let (mut m_out, mut m_err) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "replay".into(),
                    app_vk.display().to_string(),
                    "--trace".into(),
                    vm_trace.display().to_string(),
                    "--json".into(),
                ],
                &mut m_out,
                &mut m_err,
            ),
            1
        );
        let m_txt = String::from_utf8(m_out).unwrap();
        assert!(m_txt.contains("E_REPLAY01_BINARY_MISMATCH"), "{m_txt}");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_phase_e_stdlib_security_http_offline_replay_and_vscode() {
        let root_ws = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let tmp_dir = std::env::temp_dir().join(format!(
            "vyak_phase_e_e2e_{}_{}",
            std::process::id(),
            TMP_BIN_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        // 1. Differential parity across VM / Native / Wasm for std/collections, std/json, std/log, std/crypto
        let std_vk = tmp_dir.join("std_parity.vk");
        std::fs::write(
            &std_vk,
            r#"import "std/collections";
import "std/json";
import "std/log";
import "std/crypto";

@cap(io)
sutra main() -> i64 {
    let scores: Map<str, i64> = map_new::<str, i64>();
    map_insert(scores:karta, "z":karana, 9:karma);
    map_insert(scores:karta, "a":karana, 1:karma);
    map_insert(scores:karta, "m":karana, 5:karma);
    let ks: Vec<str> = map_keys(scores:karana);
    println(vec_get(ks:karana, 0:karma):karana);
    println(vec_get(ks:karana, 2:karma):karana);
    println(map_get(scores:karana, "m":karana):karana);
    println(map_get_or(scores:karana, "missing":karana, 42:karma):karana);

    let s: Set<str> = set_new::<str>();
    let _b1: bool = set_insert(s:karta, "beta":karma);
    let _b2: bool = set_insert(s:karta, "alpha":karma);
    let _b3: bool = set_insert(s:karta, "beta":karma);
    println(set_len(s:karana):karana);
    println(vec_get(set_values(s:karana):karana, 0:karma):karana);

    let raw: str = "{\"z\":2,\"b\":\"नमस्ते\",\"a\":\"🔐\"}";
    let canon: str = result_unwrap_or(json_canonical(raw:karana):karana, "bad":karma);
    println(canon:karana);
    let bad: Result<str, str> = json_parse("{broken":karana);
    println(result_is_ok(bad:karana):karana);

    let fields: Map<str, str> = map_new::<str, str>();
    map_insert(fields:karta, "z":karana, "2":karma);
    map_insert(fields:karta, "a":karana, "1":karma);
    log_event("info":karana, "ok":karana, fields:karana);

    let d512: str = crypto_sha3_512("vyak":karana);
    let @secret hsk: @secret str = crypto_hybrid_sk("phase-e-seed":karana);
    let hpk: str = crypto_hybrid_pk("phase-e-seed":karana);
    let hsig: str = crypto_hybrid_sign(hsk:karana, canon:karana);
    println(crypto_hybrid_verify(hpk:karana, canon:karana, hsig:karana):karana);
    println(str_len(d512:karana):karana);
    phala 0;
}
"#,
        )
        .unwrap();
        let (mut v_out, mut v_err) = (Vec::new(), Vec::new());
        let rc = run_cli(
            &[
                "vk".into(),
                "verify".into(),
                std_vk.display().to_string(),
                "--backend".into(),
                "all".into(),
                "--json".into(),
            ],
            &mut v_out,
            &mut v_err,
        );
        let v_txt = String::from_utf8(v_out).unwrap();
        assert_eq!(rc, 0, "std parity verify failed: {v_txt}");
        assert!(v_txt.contains("\"diff_matched\":true"), "{v_txt}");
        assert!(v_txt.contains("नमस्ते"), "{v_txt}");
        assert!(v_txt.contains("🔐"), "{v_txt}");
        assert!(v_txt.contains("128"), "{v_txt}");

        // 2. Reject @secret leaks (E_SEC03), secret branches (E_SEC01), secret indexing (E_SEC02), and missing @cap(net) (E_EF03)
        let neg_cases = [
            (
                "sec_json.vk",
                "import \"std/crypto\";\nimport \"std/json\";\n@cap(io)\nsutra main() -> i64 {\n  let @secret s: @secret str = crypto_hybrid_sk(\"k\":karana);\n  let _j: str = json_stringify(s:karana);\n  phala 0;\n}\n",
                "E_SEC03_SECRET_LEAK",
            ),
            (
                "sec_log.vk",
                "import \"std/crypto\";\nimport \"std/log\";\n@cap(io)\nsutra main() -> i64 {\n  let @secret s: @secret str = crypto_hybrid_sk(\"k\":karana);\n  log_info(s:karana);\n  phala 0;\n}\n",
                "E_SEC03_SECRET_LEAK",
            ),
            (
                "sec_http.vk",
                "import \"std/crypto\";\nimport \"std/http\";\n@cap(net, io)\nsutra main() -> i64 {\n  let @secret s: @secret str = crypto_hybrid_sk(\"k\":karana);\n  let _r: Result<HttpResponse, str> = http_post(\"http://127.0.0.1:1\":karana, \"\":karana, s:karana);\n  phala 0;\n}\n",
                "E_SEC03_SECRET_LEAK",
            ),
            (
                "sec_branch.vk",
                "import \"std/crypto\";\nsutra main() -> i64 {\n  let @secret s: @secret str = crypto_hybrid_sk(\"k\":karana);\n  yadi s == \"x\" { phala 1; }\n  phala 0;\n}\n",
                "E_SEC01_SECRET_BRANCH",
            ),
            (
                "sec_index.vk",
                "import \"std/crypto\";\nsutra main() -> i64 {\n  let arr: [i64; 2] = [1, 2];\n  let @secret sk: @secret str = crypto_hybrid_sk(\"k\":karana);\n  let @secret idx: @secret i64 = 0;\n  let _t: bool = crypto_ct_eq(sk:karana, sk:karana);\n  phala arr[idx];\n}\n",
                "E_SEC02_SECRET_INDEX",
            ),
            (
                "missing_net.vk",
                "import \"std/http\";\n@cap(io)\nsutra main() -> i64 {\n  let _r: Result<HttpResponse, str> = http_get(\"http://127.0.0.1:1\":karana, \"\":karana);\n  phala 0;\n}\n",
                "E_EF03_CAPABILITY_MISSING",
            ),
        ];
        for (fname, code, expected) in neg_cases {
            let p = tmp_dir.join(fname);
            std::fs::write(&p, code).unwrap();
            let (mut n_out, mut n_err) = (Vec::new(), Vec::new());
            let c = run_cli(
                &[
                    "vk".into(),
                    "check".into(),
                    p.display().to_string(),
                    "--json".into(),
                ],
                &mut n_out,
                &mut n_err,
            );
            let txt = String::from_utf8(n_out).unwrap();
            assert_eq!(c, 1, "{fname} must fail");
            assert!(txt.contains(expected), "{fname}: {txt}");
        }

        // 3. Real local TCP HTTP server -> deny-cap net + vk record (VM & Wasm) -> shutdown server -> offline vk replay
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req_buf = [0u8; 2048];
                    let _ = stream.read(&mut req_buf);
                    let body = "{\"zeta\":\"ok\",\"alpha\":\"नमस्ते 🔐\",\"count\":7}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
        });

        let http_vk = tmp_dir.join("http_client.vk");
        std::fs::write(
            &http_vk,
            format!(
                r#"import "std/http";
import "std/json";
import "std/log";

@cap(net, io)
sutra main() -> i64 {{
    let res: Result<HttpResponse, str> = http_get("http://{addr}/status":karana, "":karana);
    let ok: HttpResponse = result_unwrap_or(res:karana, HttpResponse {{ status: 500, body: "{{}}" }}:karma);
    let canon: str = result_unwrap_or(json_canonical(ok.body:karana):karana, "err":karma);
    println(i64_to_str(ok.status:karma):karana);
    println(canon:karana);
    phala 0;
}}
"#
            ),
        )
        .unwrap();

        // Runtime Wasm --deny-cap net denial
        let (mut d_out, mut d_err) = (Vec::new(), Vec::new());
        let deny_rc = run_cli(
            &[
                "vk".into(),
                "run".into(),
                "--backend".into(),
                "wasm".into(),
                "--deny-cap".into(),
                "net".into(),
                http_vk.display().to_string(),
            ],
            &mut d_out,
            &mut d_err,
        );
        assert_ne!(deny_rc, 0);
        assert!(
            String::from_utf8_lossy(&d_err).contains("E_CAPABILITY_DENIED"),
            "{}",
            String::from_utf8_lossy(&d_err)
        );

        let vm_trace = tmp_dir.join("http_vm.vktr");
        let wasm_trace = tmp_dir.join("http_wasm.vktr");
        let mut recorded_outputs = Vec::new();
        for (backend, tpath) in [("vm", &vm_trace), ("wasm", &wasm_trace)] {
            let (mut r_out, mut r_err) = (Vec::new(), Vec::new());
            let rc = run_cli(
                &[
                    "vk".into(),
                    "record".into(),
                    http_vk.display().to_string(),
                    "--backend".into(),
                    backend.into(),
                    "-o".into(),
                    tpath.display().to_string(),
                    "--json".into(),
                ],
                &mut r_out,
                &mut r_err,
            );
            let r_txt = String::from_utf8(r_out).unwrap();
            assert_eq!(
                rc,
                0,
                "record {backend} failed: {r_txt} {}",
                String::from_utf8_lossy(&r_err)
            );
            assert!(r_txt.contains("\"events_count\":"), "{r_txt}");
            recorded_outputs.push(r_txt);
        }

        // Completely shut down TCP server thread BEFORE offline replay!
        server_handle.join().unwrap();

        for (backend, tpath) in [("vm", &vm_trace), ("wasm", &wasm_trace)] {
            let (mut p_out, mut p_err) = (Vec::new(), Vec::new());
            let rc = run_cli(
                &[
                    "vk".into(),
                    "replay".into(),
                    http_vk.display().to_string(),
                    "--trace".into(),
                    tpath.display().to_string(),
                    "--json".into(),
                ],
                &mut p_out,
                &mut p_err,
            );
            let p_txt = String::from_utf8(p_out).unwrap();
            assert_eq!(
                rc,
                0,
                "offline replay {backend} failed: {p_txt} {}",
                String::from_utf8_lossy(&p_err)
            );
            assert!(p_txt.contains("200"), "{p_txt}");
            assert!(p_txt.contains("नमस्ते 🔐"), "{p_txt}");
        }

        // 4. Validate VS Code extension files exist and parse cleanly
        let vscode_dir = root_ws.join("editors/vscode");
        for fname in [
            "package.json",
            "language-configuration.json",
            "syntaxes/vyak.tmLanguage.json",
        ] {
            let raw = std::fs::read_to_string(vscode_dir.join(fname)).unwrap();
            assert!(
                vyak_span::json::validate_json(&raw),
                "invalid JSON in {fname}"
            );
        }
        assert!(vscode_dir.join("extension.js").exists());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn cli_phase_e_showcase_service_and_sealed_vkb_reproducibility() {
        let root_ws = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let svc_dir = root_ws.join("examples/deterministic_api_service");
        let pq_chat_dir = root_ws.join("examples/pq_secure_chat");

        let (mut v_out, mut v_err) = (Vec::new(), Vec::new());
        let v_rc = run_cli(
            &[
                "vk".into(),
                "verify".into(),
                svc_dir.display().to_string(),
                "--locked".into(),
                "--backend".into(),
                "all".into(),
                "--json".into(),
            ],
            &mut v_out,
            &mut v_err,
        );
        let v_txt = String::from_utf8(v_out).unwrap();
        assert_eq!(
            v_rc,
            0,
            "showcase verify failed: {v_txt} {}",
            String::from_utf8_lossy(&v_err)
        );
        assert!(v_txt.contains("\"lockfile_verified\":true"), "{v_txt}");
        assert!(v_txt.contains("\"diff_matched\":true"), "{v_txt}");

        let (mut t_out, mut t_err) = (Vec::new(), Vec::new());
        let t_rc = run_cli(
            &[
                "vk".into(),
                "test".into(),
                svc_dir.display().to_string(),
                "--backend".into(),
                "all".into(),
                "--json".into(),
            ],
            &mut t_out,
            &mut t_err,
        );
        let t_txt = String::from_utf8(t_out).unwrap();
        assert_eq!(
            t_rc,
            0,
            "showcase test failed: {t_txt} {}",
            String::from_utf8_lossy(&t_err)
        );

        // Guard pq_secure_chat remains locked and green
        let (mut pq_out, mut pq_err) = (Vec::new(), Vec::new());
        let pq_rc = run_cli(
            &[
                "vk".into(),
                "verify".into(),
                pq_chat_dir.display().to_string(),
                "--locked".into(),
                "--backend".into(),
                "all".into(),
                "--json".into(),
            ],
            &mut pq_out,
            &mut pq_err,
        );
        let pq_txt = String::from_utf8(pq_out).unwrap();
        assert_eq!(pq_rc, 0, "pq_secure_chat verify failed: {pq_txt}");
        assert!(pq_txt.contains("\"lockfile_verified\":true"), "{pq_txt}");

        // Cross-path / reproducible --release --sealed .vkb digest check
        let tmp_dir = std::env::temp_dir().join(format!(
            "vyak_phase_e_vkb_{}_{}",
            std::process::id(),
            TMP_BIN_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let dir_a = tmp_dir.join("alpha");
        let dir_b = tmp_dir.join("nested/beta");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        let src_bytes = std::fs::read_to_string(svc_dir.join("src/main.vk")).unwrap();
        let src_a = dir_a.join("main.vk");
        let src_b = dir_b.join("main.vk");
        std::fs::write(&src_a, &src_bytes).unwrap();
        std::fs::write(&src_b, &src_bytes).unwrap();
        let vkb_a = tmp_dir.join("a.vkb");
        let vkb_b = tmp_dir.join("b.vkb");
        for (inp, outp) in [(&src_a, &vkb_a), (&src_b, &vkb_b)] {
            let (mut bo, mut be) = (Vec::new(), Vec::new());
            let brc = run_cli(
                &[
                    "vk".into(),
                    "build".into(),
                    inp.display().to_string(),
                    "--release".into(),
                    "--sealed".into(),
                    "--emit".into(),
                    "vkb".into(),
                    "-o".into(),
                    outp.display().to_string(),
                ],
                &mut bo,
                &mut be,
            );
            assert_eq!(
                brc,
                0,
                "sealed vkb build failed: {}",
                String::from_utf8_lossy(&be)
            );
        }
        let ha = vyak_span::pqc::sha3_256_bytes(&std::fs::read(&vkb_a).unwrap());
        let hb = vyak_span::pqc::sha3_256_bytes(&std::fs::read(&vkb_b).unwrap());
        assert_eq!(ha, hb, "sealed .vkb digest mismatch across source trees");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
