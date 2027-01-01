#![forbid(unsafe_code)]

pub mod llvm_ir;
pub mod wasm32;
mod wasm32_kem;
mod wasm32_pqc;
pub mod wasm_exec;
pub mod wasm_pack;
pub mod wasm_verify;
pub mod wit;

use std::path::{Path, PathBuf};
use std::process::Command;
use vyak_mir::{MirProgram, OptLevel};
use vyak_span::Diagnostic;

pub use llvm_ir::{emit_llvm_ir, emit_llvm_ir_with_opt};
pub use wasm32::{emit_wasm32_sealed, emit_wasm32_wasip1, emit_wasm32_with_opts};
pub use wasm_exec::{
    execute_wasm32_wasip1, execute_wasm32_with_mode, execute_wasm32_with_policy, WasmExecMode,
    WasmExecOutput, WasmExecPolicy, WasmReplayOutcome,
};
pub use wasm_pack::{pack_mir_to_vkb, pack_mir_to_vkb_with_opts, pack_wasm_module};
pub use wasm_verify::validate_wasm32_module;
pub use wit::{emit_wit_for_mir, generate_vk_bindings_from_wit, parse_wit};

/// Compiles Vyak source code to textual LLVM IR (`.ll`) for `target_triple`.
pub fn compile_source_to_llvm_ir(
    file_name: &str,
    source: &str,
    target_triple: &str,
) -> Result<String, Diagnostic> {
    compile_source_to_llvm_ir_with_opt(file_name, source, target_triple, OptLevel::O0)
}

/// Compiles Vyak source code to textual LLVM IR (`.ll`) for `target_triple` at `opt`.
pub fn compile_source_to_llvm_ir_with_opt(
    file_name: &str,
    source: &str,
    target_triple: &str,
    opt: OptLevel,
) -> Result<String, Diagnostic> {
    let mir = compile_to_mir_with_opt(file_name, source, opt)?;
    Ok(emit_llvm_ir_with_opt(&mir, target_triple, opt))
}

/// Compiles Vyak source code to a `wasm32-wasip1` WebAssembly binary module (`.wasm`).
pub fn compile_source_to_wasm32(file_name: &str, source: &str) -> Result<Vec<u8>, Diagnostic> {
    compile_source_to_wasm32_with_opt(file_name, source, OptLevel::O0)
}

/// Compiles Vyak source code to a `wasm32-wasip1` WebAssembly binary module at `opt`.
pub fn compile_source_to_wasm32_with_opt(
    file_name: &str,
    source: &str,
    opt: OptLevel,
) -> Result<Vec<u8>, Diagnostic> {
    let mir = compile_to_mir_with_opt(file_name, source, opt)?;
    emit_wasm32_wasip1(&mir)
}

/// Compiles Vyak source code to an irreversible sealed `wasm32-wasip1` module with control-flow
/// flattening (`br_table`) and deterministic secret zeroization.
pub fn compile_source_to_wasm32_sealed(
    file_name: &str,
    source: &str,
) -> Result<Vec<u8>, Diagnostic> {
    compile_source_to_wasm32_sealed_with_opt(file_name, source, OptLevel::O0)
}

/// Compiles Vyak source code to an irreversible sealed `wasm32-wasip1` module at `opt`.
pub fn compile_source_to_wasm32_sealed_with_opt(
    file_name: &str,
    source: &str,
    opt: OptLevel,
) -> Result<Vec<u8>, Diagnostic> {
    let mir = compile_to_mir_with_opt(file_name, source, opt)?;
    emit_wasm32_sealed(&mir)
}

#[cfg(test)]
fn compile_to_mir(file_name: &str, source: &str) -> Result<MirProgram, Diagnostic> {
    compile_to_mir_with_opt(file_name, source, OptLevel::O0)
}

fn compile_to_mir_with_opt(
    file_name: &str,
    source: &str,
    opt: OptLevel,
) -> Result<MirProgram, Diagnostic> {
    let mut sm = vyak_span::SourceMap::new();
    let fid = sm.add_file(file_name, source);
    let ast = vyak_parser::resolve_std_imports(vyak_parser::parse_source(fid, source)?, &mut sm)?;
    let hir = vyak_hir::lower_program(&ast)?;
    vyak_mir::lower_hir_to_mir_with_opt(&hir, opt)
}

fn tool_available(cmd: &str) -> bool {
    Command::new(cmd)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn find_llvm_runtime_lib() -> Result<PathBuf, Diagnostic> {
    if let Ok(p) = std::env::var("VYAK_RT_LIB") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Ok(pb);
        }
    }
    let lib_name = if cfg!(windows) {
        "vyak_rt.lib"
    } else {
        "libvyak_rt.a"
    };
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(lib_name));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join(lib_name));
            }
        }
    }
    if let Ok(tdir) = std::env::var("CARGO_TARGET_DIR") {
        candidates.push(PathBuf::from(&tdir).join("debug").join(lib_name));
        candidates.push(PathBuf::from(&tdir).join("release").join(lib_name));
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("target").join("debug").join(lib_name));
        candidates.push(cwd.join("target").join("release").join(lib_name));
        candidates.push(cwd.join("../../target/debug").join(lib_name));
        candidates.push(cwd.join("../../target/release").join(lib_name));
    }
    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }
    Err(Diagnostic::error(
        "E_LINKER_NO_RUNTIME",
        format!("could not locate `{lib_name}` for LLVM backend linking"),
        None,
    ))
}

/// Lowers LLVM IR (`.ll`) into a native executable binary using `clang` or `llc` + `cc`.
/// Fails loudly with `E_LLVM_TOOLCHAIN_MISSING` if neither `clang` nor `llc` is installed.
pub fn compile_llvm_ir_to_executable(
    llvm_ir: &str,
    out_bin: &Path,
    opt: OptLevel,
) -> Result<(), Diagnostic> {
    let clang_cmd = std::env::var("LLVM_CLANG").unwrap_or_else(|_| "clang".to_string());
    let llc_cmd = std::env::var("LLVM_LLC").unwrap_or_else(|_| "llc".to_string());
    let has_clang = tool_available(&clang_cmd);
    let has_llc = !has_clang && tool_available(&llc_cmd);
    if !has_clang && !has_llc {
        return Err(Diagnostic::error(
            "E_LLVM_TOOLCHAIN_MISSING",
            format!(
                "LLVM native binary lowering requires `{clang_cmd}` or `{llc_cmd}` on PATH; use `--emit llvm-ir` or `--backend cranelift`/`wasm`"
            ),
            None,
        ));
    }
    if let Some(parent) = out_bin.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| Diagnostic::error("E_LLVM_IO", e.to_string(), None))?;
    }
    let rt_lib = find_llvm_runtime_lib()?;
    let opt_flag = match opt {
        OptLevel::O0 => "-O0",
        OptLevel::O2 => "-O2",
        OptLevel::O3 => "-O3",
    };
    let ll_path = out_bin.with_extension("ll");
    std::fs::write(&ll_path, llvm_ir)
        .map_err(|e| Diagnostic::error("E_LLVM_IO", e.to_string(), None))?;

    if has_clang {
        let out = Command::new(&clang_cmd)
            .arg(opt_flag)
            .arg(&ll_path)
            .arg(&rt_lib)
            .arg("-lpthread")
            .arg("-ldl")
            .arg("-lm")
            .arg("-o")
            .arg(out_bin)
            .output()
            .map_err(|e| {
                Diagnostic::error("E_LLVM_COMPILE_FAILED", format!("{clang_cmd}: {e}"), None)
            })?;
        let _ = std::fs::remove_file(&ll_path);
        if !out.status.success() {
            return Err(Diagnostic::error(
                "E_LLVM_COMPILE_FAILED",
                format!(
                    "{clang_cmd} failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                ),
                None,
            ));
        }
        return Ok(());
    }

    let obj_path = out_bin.with_extension("o");
    let llc_out = Command::new(&llc_cmd)
        .arg("-filetype=obj")
        .arg(opt_flag)
        .arg(&ll_path)
        .arg("-o")
        .arg(&obj_path)
        .output()
        .map_err(|e| Diagnostic::error("E_LLVM_COMPILE_FAILED", format!("{llc_cmd}: {e}"), None))?;
    let _ = std::fs::remove_file(&ll_path);
    if !llc_out.status.success() {
        let _ = std::fs::remove_file(&obj_path);
        return Err(Diagnostic::error(
            "E_LLVM_COMPILE_FAILED",
            format!(
                "{llc_cmd} failed: {}",
                String::from_utf8_lossy(&llc_out.stderr)
            ),
            None,
        ));
    }
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let link_out = Command::new(&cc)
        .arg(&obj_path)
        .arg(&rt_lib)
        .arg("-lpthread")
        .arg("-ldl")
        .arg("-lm")
        .arg("-o")
        .arg(out_bin)
        .output()
        .map_err(|e| Diagnostic::error("E_LINKER_EXEC", format!("{cc}: {e}"), None))?;
    let _ = std::fs::remove_file(&obj_path);
    if !link_out.status.success() {
        return Err(Diagnostic::error(
            "E_LINKER_FAILED",
            format!(
                "linker failed: {}",
                String::from_utf8_lossy(&link_out.stderr)
            ),
            None,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn llvm_ir_emits_valid_module_and_extern_c() {
        let src = r#"
            extern "C" sutra labs(x:karma: i64) -> i64;
            sutra main() -> i64 {
                let v: i64 = labs(-42);
                println(v:karana);
                phala 0;
            }
        "#;
        let ir = compile_source_to_llvm_ir("ffi.vk", src, "aarch64-unknown-linux-gnu").unwrap();
        assert!(ir.contains("target triple = \"aarch64-unknown-linux-gnu\""));
        assert!(ir.contains("declare i64 @labs(i64)"));
        assert!(ir.contains("call i64 @labs(i64"));
        assert!(ir.contains("define i32 @main()"));
    }

    #[test]
    fn llvm_ir_lowers_structs_arrays_closures_variants_and_builtins() {
        let src = r#"
            gana Pair { a: i64, b: i64 }
            pratyahara Val { Num(i64), Empty }
            sutra main() -> i64 {
                let offset: i64 = 10;
                let add_off = |x:karana: i64| -> i64 { phala x + offset; };
                let p: Pair = Pair { a: add_off(20), b: 12 };
                p.b = 14;
                let v: Val = Val::Num(9);
                let unpacked: i64 = match v {
                    Val::Num(n) => n,
                    Val::Empty => 0,
                };
                let arr: [i64; 2] = [1, 2];
                arr[0] = 5;
                let ok: bool = json_validate("{\"k\":1}");
                let digest: str = pqc_sha3_256("abc":karana);
                let ct_match: bool = pqc_ct_eq(digest:karana, digest:karana);
                let subkey: str = pqc_kdf(digest:karana, "llvm-ctx":karana);
                let sealed: str = pqc_aead_seal(subkey:karana, "n1":karana, "hi!":karana);
                let aead_ok: bool = pqc_aead_verify(subkey:karana, "n1":karana, sealed:karana);
                let hmac: str = pqc_hmac_sha3_256(subkey:karana, "hi!":karana);
                let ftxt: str = f64_to_str(2.5);
                let rawb: bytes = bytes_from_str(hmac:karana);
                let s: str = str_concat("hi", "!");
                let n: i64 = str_len(s:karana) + bytes_len(rawb:karana);
                yadi ok && ct_match && aead_ok {
                    println(ftxt:karana);
                    println((p.a + p.b + unpacked + arr[0] + n):karana);
                }
                phala 0;
            }
        "#;
        let ir = compile_source_to_llvm_ir("all.vk", src, "aarch64-unknown-linux-gnu").unwrap();
        assert!(ir.contains("call ptr @vyak_rt_alloc(i64 16, i64 8)"));
        assert!(ir.contains("call i8 @vyak_rt_json_validate(i64"));
        assert!(ir.contains("call i64 @vyak_rt_pqc_sha3_256(i64"));
        assert!(ir.contains("call i8 @vyak_rt_pqc_ct_eq(i64"));
        assert!(ir.contains("call i64 @vyak_rt_pqc_kdf(i64"));
        assert!(ir.contains("call i64 @vyak_rt_pqc_aead_seal(i64"));
        assert!(ir.contains("call i8 @vyak_rt_pqc_aead_verify(i64"));
        assert!(ir.contains("call i64 @vyak_rt_pqc_hmac_sha3_256(i64"));
        assert!(ir.contains("call i64 @vyak_rt_f64_to_str(double"));
        assert!(ir.contains("call i64 @vyak_rt_bytes_len(i64"));
        assert!(ir.contains("call i64 @vyak_rt_str_concat(i64"));
        assert!(ir.contains("call i64 @vyak_rt_str_len(i64"));
        assert!(ir.contains("call void @vyak_rt_bounds_check(i64"));
    }

    #[test]
    fn wasm32_wasip1_emits_valid_wasi_binary() {
        let src = r#"
            const LIMIT: i64 = 10;
            extern "C" sutra labs(x:karma: i64) -> i64;
            extern "C" sutra floor(x:karma: f64) -> f64;
            gana Pt { x: i64, y: i64 }
            gana Wrap<T> { inner: T }
            pratyahara Val { Num(i64), Empty }
            pratyahara Opt<T> { Some(T), None }
            sutra unbox<T>(w:karana: Wrap<T>) -> T { phala w.inner; }
            sutra main() -> i64 {
                let s: str = str_concat("hello ", "wasi");
                let flag: bool = true;
                let add_lim = |v:karana: i64| -> i64 { phala v + LIMIT; };
                let pt: Pt = Pt { x: add_lim(32), y: labs(-2) };
                pt.y = 4;
                let w: Wrap<i64> = Wrap { inner: 5 };
                let uw: i64 = unbox(w:karana);
                let opt: Opt<i64> = Opt::Some(3);
                let oval: i64 = match opt {
                    Opt::Some(x) => x,
                    Opt::None => 0,
                };
                let v: Val = Val::Num(7);
                let mval: i64 = match v {
                    Val::Num(n) => n,
                    _ => 0,
                };
                let mut_vec: Vec<i64> = vec_new();
                vec_push(mut_vec:karta, 99);
                mut_vec[0] = 100;
                vec_push(mut_vec:karta, 77);
                let popped: i64 = vec_pop(mut_vec:karta);
                let spk: str = pqc_sign_pk("wasi-fors":karana);
                let ssk: str = pqc_sign_sk("wasi-fors":karana);
                let sig: str = pqc_sign(ssk:karana, "wasi-sig":karana);
                let sig_ok: bool = pqc_sign_verify(spk:karana, "wasi-sig":karana, sig:karana);
                let kpk: str = pqc_kem_pk("wasi-kem":karana);
                let ksk: str = pqc_kem_sk("wasi-kem":karana);
                let kbundle: str = pqc_kem_encaps(kpk:karana, "wasi-ent":karana);
                let kct: str = pqc_kem_ct(kbundle:karana);
                let kss1: str = pqc_kem_ss(kbundle:karana);
                let kss2: str = pqc_kem_decaps(ksk:karana, kct:karana);
                let kmatch: bool = pqc_ct_eq(kss1:karana, kss2:karana);
                println(sig_ok:karana);
                println(kmatch:karana);
                println(popped:karana);
                write_file("out.txt", "ok");
                let ex: bool = file_exists("out.txt");
                let content: str = read_file("out.txt");
                let jq: str = json_quote("hi\"");
                let jv: bool = json_validate("{\"a\":1,\"b\":\"x\"}");
                let jh: bool = json_has("{\"a\":1}", "a");
                let jg: str = json_get("{\"a\":1,\"b\":\"x\"}", "b");
                let cte: bool = pqc_ct_eq(jg:karana, "x":karana);
                let pqh: str = pqc_sha3_256("abc":karana);
                let kdfk: str = pqc_kdf(pqh:karana, "wasi-ctx":karana);
                let sealed: str = pqc_aead_seal(kdfk:karana, "n1":karana, "wasi-pqc":karana);
                let aok: bool = pqc_aead_verify(kdfk:karana, "n1":karana, sealed:karana);
                let opened: str = pqc_aead_open(kdfk:karana, "n1":karana, sealed:karana);
                let trm: str = str_trim(" 42 ":karana);
                let parts: Vec<str> = str_split("a:b":karana, ":":karana);
                let has_a: bool = str_contains(parts[0]:karana, "a":karana);
                let pnum: i64 = parse_i64(trm:karana);
                let pstr: str = i64_to_str(pnum);
                let hmac: str = pqc_hmac_sha3_256(kdfk:karana, "wasi-hmac":karana);
                let hslc: str = str_slice(hmac:karana, 0, 4);
                let spos: i64 = str_index_of(opened:karana, "pqc":karana);
                let bbuf: bytes = bytes_from_str(hslc:karana);
                let bget: i64 = bytes_get(bbuf:karana, 0);
                let bhex: str = bytes_to_hex(bbuf:karana);
                let bref: bytes = bytes_from_hex(bhex:karana);
                let bstr: str = bytes_to_str(bref:karana);
                let s_ad: str = pqc_aead_seal_ad(kdfk:karana, "n2":karana, "hdr=1":karana, bstr:karana);
                let ok_ad: bool = pqc_aead_verify_ad(kdfk:karana, "n2":karana, "hdr=1":karana, s_ad:karana);
                let o_ad: str = pqc_aead_open_ad(kdfk:karana, "n2":karana, "hdr=1":karana, s_ad:karana);
                let sw: bool = str_starts_with(o_ad:karana, hslc:karana);
                let ew: bool = str_ends_with(o_ad:karana, hslc:karana);
                let rep: str = str_replace("v0.6-ok":karana, "6":karana, "7":karana);
                let js_upd: str = json_set("{\"ver\":\"0\"}":karana, "msg":karana, json_quote(rep:karana):karana);
                println(sw:karana);
                println(ew:karana);
                println(js_upd:karana);
                let f: f64 = floor(3.75);
                let ftxt: str = f64_to_str(f);
                let back: i64 = (f as i64);
                println(s:karana);
                println(flag:karana);
                println(ex:karana);
                println(content:karana);
                println(jq:karana);
                println(jv:karana);
                println(jh:karana);
                println(jg:karana);
                println(cte:karana);
                println(aok:karana);
                println(ok_ad:karana);
                println(o_ad:karana);
                println(opened:karana);
                println(has_a:karana);
                println(pstr:karana);
                println(ftxt:karana);
                println(f:karana);
                println((pt.x + pt.y + mval + vec_get(mut_vec:karana, 0) + back + uw + oval + pnum + spos + bytes_len(bbuf:karana) + bget):karana);
                phala 0;
            }
        "#;
        let wasm = compile_source_to_wasm32("wasi.vk", src).unwrap();
        validate_wasm32_module(&wasm).unwrap();
        assert_eq!(&wasm[0..8], b"\0asm\x01\x00\x00\x00");
        // Verify structural WASM section framing matches byte length exactly
        let mut pos = 8usize;
        let mut seen_sections = Vec::new();
        while pos < wasm.len() {
            let sec_id = wasm[pos];
            pos += 1;
            let mut len = 0usize;
            let mut shift = 0u32;
            loop {
                let b = wasm[pos];
                pos += 1;
                len |= usize::from(b & 0x7f) << shift;
                if (b & 0x80) == 0 {
                    break;
                }
                shift += 7;
            }
            seen_sections.push(sec_id);
            pos += len;
        }
        assert_eq!(pos, wasm.len());
        assert_eq!(seen_sections, vec![1, 2, 3, 4, 5, 6, 7, 9, 10, 11]);
        let hay = String::from_utf8_lossy(&wasm);
        assert!(hay.contains("wasi_snapshot_preview1"));
        assert!(hay.contains("fd_write"));
        assert!(hay.contains("path_open"));
        assert!(hay.contains("proc_exit"));
        assert!(hay.contains("_start"));
        assert!(hay.contains("hello "));
        assert!(hay.contains("wasi"));
        let out = execute_wasm32_wasip1(&wasm).unwrap();
        assert_eq!(
            out.exit_code, 0,
            "WASI exited {} with stdout:\n{}\nstderr:\n{}",
            out.exit_code, out.stdout, out.stderr
        );
        assert!(
            out.stdout.starts_with(
                "true\ntrue\n77\ntrue\ntrue\n{\"ver\":\"0\",\"msg\":\"v0.7-ok\"}\nhello wasi\ntrue\ntrue\nok\n"
            ),
            "unexpected WASI stdout:\n{}",
            out.stdout
        );
        assert!(out.stdout.contains("\n3.0\n3.0\n264\n"));
    }

    #[test]
    fn wasm32_exec_kem_json_and_f64_match_pqc() {
        let src = r#"
            sutra main() -> i64 {
                let kpk: str = pqc_kem_pk("wasi-kem":karana);
                let ksk: str = pqc_kem_sk("wasi-kem":karana);
                let kbundle: str = pqc_kem_encaps(kpk:karana, "wasi-ent":karana);
                let kct: str = pqc_kem_ct(kbundle:karana);
                let kss1: str = pqc_kem_ss(kbundle:karana);
                let kss2: str = pqc_kem_decaps(ksk:karana, kct:karana);
                let j: str = json_set("{\"ver\":\"0\"}":karana, "msg":karana, json_quote("v0.7":karana):karana);
                println(kpk:karana);
                println(kss1:karana);
                println(kss2:karana);
                println(j:karana);
                println(f64_to_str(-12.5):karana);
                phala 0;
            }
        "#;
        let wasm = compile_source_to_wasm32("kem_json.vk", src).unwrap();
        validate_wasm32_module(&wasm).unwrap();
        let out = execute_wasm32_wasip1(&wasm).unwrap();
        assert_eq!(
            out.exit_code, 0,
            "stdout={} stderr={}",
            out.stdout, out.stderr
        );
        let lines: Vec<&str> = out.stdout.lines().collect();
        assert_eq!(lines.len(), 5, "stdout={}", out.stdout);
        assert_eq!(lines[0], vyak_span::pqc::kem_pk("wasi-kem"));
        assert_eq!(lines[1], lines[2]);
        assert_eq!(
            lines[1],
            vyak_span::pqc::kem_decaps(
                &vyak_span::pqc::kem_sk("wasi-kem"),
                &vyak_span::pqc::kem_bundle_ct(
                    &vyak_span::pqc::kem_encaps(&vyak_span::pqc::kem_pk("wasi-kem"), "wasi-ent")
                        .unwrap()
                )
                .unwrap()
            )
            .unwrap()
        );
        assert_eq!(lines[3], "{\"ver\":\"0\",\"msg\":\"v0.7\"}");
        assert_eq!(lines[4], "-12.5");
    }

    #[test]
    fn wasm32_validator_rejects_malformed_bytecode() {
        assert!(validate_wasm32_module(b"notwasm").is_err());
        let src = r#"
            sutra main() -> i64 {
                println(f64_to_str(-12.5):karana);
                phala 0;
            }
        "#;
        let mut wasm = compile_source_to_wasm32("neg.vk", src).unwrap();
        validate_wasm32_module(&wasm).unwrap();
        let mut truncated = wasm.clone();
        truncated.pop();
        assert!(validate_wasm32_module(&truncated).is_err());
        // Corrupt first functype tag (0x60) in Type section.
        assert_eq!(wasm[8], 0x01);
        wasm[12] = 0x61;
        assert!(validate_wasm32_module(&wasm).is_err());
    }

    #[test]
    fn llvm_ir_o3_anti_dse_retains_volatile_zeroize_and_elides_const_bounds() {
        let src = r#"
            @pure sutra add_one(x:karana: i64) -> i64 { phala x + 1; }
            @requires(a > 0)
            @ensures(result >= 2)
            sutra compute_checked(a:karana: i64) -> i64 {
                let arr: [i64; 3] = [10, 20, 30];
                let @secret tok: str = pqc_kdf("seed-canary":karana, "ctx":karana);
                let @secret pair: [i64; 2] = [7, 9];
                let ok: bool = pqc_ct_eq(tok:karana, tok:karana);
                yadi ok {
                    phala add_one(a:karana) + arr[1];
                }
                let _unused_p0: @secret i64 = pair[0];
                phala arr[0];
            }
            sutra main() -> i64 {
                let @secret key: str = pqc_kdf("main-secret-canary":karana, "ctx":karana);
                let h: str = pqc_sha3_256("public":karana);
                println(h:karana);
                println(compute_checked(5:karana):karana);
                let _unused: bool = pqc_ct_eq(key:karana, key:karana);
                phala 0;
            }
        "#;
        let ir = compile_source_to_llvm_ir_with_opt(
            "llvm_anti_dse.vk",
            src,
            "aarch64-unknown-linux-gnu",
            OptLevel::O3,
        )
        .unwrap();
        assert!(ir.contains("; vyak-opt-level: O3"));
        assert!(ir.contains("attributes #0 = { nounwind }"));
        assert!(ir.contains("store volatile"));
        assert!(ir.contains("call void @vyak_rt_zeroize_str("));
        assert!(ir.contains("call void @vyak_rt_zeroize_words("));
        assert!(ir.contains("call void @vyak_rt_panic("));
        assert!(
            !ir.contains("call void @vyak_rt_bounds_check("),
            "constant in-bounds [i64; 3] indexing must elide runtime bounds check:\n{ir}"
        );

        let tmp_bin = std::env::temp_dir().join(format!("vyak_llvm_bin_{}", std::process::id()));
        let res = compile_llvm_ir_to_executable(&ir, &tmp_bin, OptLevel::O3);
        let clang_cmd = std::env::var("LLVM_CLANG").unwrap_or_else(|_| "clang".to_string());
        let llc_cmd = std::env::var("LLVM_LLC").unwrap_or_else(|_| "llc".to_string());
        if tool_available(&clang_cmd) || tool_available(&llc_cmd) {
            res.expect("LLVM toolchain executable build should succeed");
            let run_out = Command::new(&tmp_bin).output().unwrap();
            assert!(run_out.status.success());
            let _ = std::fs::remove_file(&tmp_bin);
        } else {
            let err = res.expect_err("must fail loudly when clang/llc are absent");
            assert_eq!(err.code, "E_LLVM_TOOLCHAIN_MISSING");
        }
    }

    #[test]
    fn wasm_o3_sealed_retains_memory_fill_and_elides_const_bounds_and_executes() {
        let src = r#"
            @pure sutra add_one(x:karana: i64) -> i64 { phala x + 1; }
            @requires(a > 0)
            @ensures(result >= 2)
            sutra compute_checked(a:karana: i64) -> i64 {
                let arr: [i64; 3] = [10, 20, 30];
                let @secret tok: str = pqc_kdf("seed-canary":karana, "ctx":karana);
                let ok: bool = pqc_ct_eq(tok:karana, tok:karana);
                yadi ok {
                    phala add_one(a:karana) + arr[1];
                }
                phala arr[0];
            }
            sutra main() -> i64 {
                let h: str = pqc_sha3_256("public":karana);
                println(h:karana);
                println(compute_checked(5:karana):karana);
                phala 0;
            }
        "#;
        let wasm = compile_source_to_wasm32_sealed_with_opt("wasm_o3_sealed.vk", src, OptLevel::O3)
            .unwrap();
        validate_wasm32_module(&wasm).unwrap();
        assert!(
            wasm.windows(2).any(|w| w == [0xfc, 0x0b]),
            "O3 sealed Wasm must preserve Anti-DSE memory.fill zeroization"
        );
        let out = execute_wasm32_wasip1(&wasm).unwrap();
        assert_eq!(out.exit_code, 0, "stderr={}", out.stderr);
        let lines: Vec<&str> = out.stdout.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1], "26");
    }

    #[test]
    fn wasm_and_llvm_ir_deterministic_concurrency_deadlock_and_replay() {
        let src = r#"
            @pure sutra add_bias(a:karana: i64, b:karana: i64) -> i64 {
                phala a + b;
            }
            @cap(io, clock, rng)
            sutra main() -> i64 {
                let ts: i64 = clock_now_ns();
                let rnd: i64 = rng_i64();
                println(ts:karana);
                println(rnd:karana);
                let out_sum: i64 = 0;
                scope {
                    let ch1: Chan<i64> = chan::<i64>(2:karana);
                    let ch2: Chan<i64> = chan::<i64>(1:karana);
                    let t1: Task<i64> = spawn {
                        send(ch1:karana, 400:karana);
                        yield_task();
                        send(ch1:karana, 390:karana);
                        phala 1;
                    };
                    let t2: Task<i64> = spawn {
                        let a: i64 = recv(ch1:karana);
                        let b: i64 = recv(ch1:karana);
                        send(ch2:karana, add_bias(a:karana, b:karana):karana);
                        phala 2;
                    };
                    let tf: Task<f64> = spawn {
                        yield_task();
                        phala 4.0;
                    };
                    out_sum = recv(ch2:karana);
                    let j1: i64 = join(t1:karana);
                    let j2: i64 = join(t2:karana);
                    let jf: f64 = join(tf:karana);
                    println(out_sum + j1 + j2 - 3:karana);
                    println(jf:karana);
                }
                phala 0;
            }
        "#;

        let ir = compile_source_to_llvm_ir_with_opt(
            "conc_llvm.vk",
            src,
            "x86_64-unknown-linux-gnu",
            OptLevel::O0,
        )
        .unwrap();
        assert!(ir.contains("@vyak_rt_scope_enter"), "{ir}");
        assert!(ir.contains("@vyak_rt_spawn"), "{ir}");
        assert!(ir.contains("@vyak_rt_clock_now_ns"), "{ir}");
        assert!(ir.contains("@vyak_rt_rng_i64"), "{ir}");

        let wasm = compile_source_to_wasm32("conc_wasm.vk", src).unwrap();
        validate_wasm32_module(&wasm).unwrap();
        let sealed_wasm =
            compile_source_to_wasm32_sealed_with_opt("conc_wasm.vk", src, OptLevel::O2).unwrap();
        validate_wasm32_module(&sealed_wasm).unwrap();

        let policy = WasmExecPolicy {
            allow_clock: true,
            allow_rng: true,
            ..WasmExecPolicy::default()
        };
        let prog_digest = vyak_span::pqc::sha3_256_bytes(&wasm);
        let rec = execute_wasm32_with_mode(
            &wasm,
            &policy,
            &[],
            WasmExecMode::Record {
                backend_id: vyak_span::vktr::BACKEND_WASM,
                program_sha3_256: prog_digest,
            },
        )
        .unwrap();
        assert_eq!(rec.output.exit_code, 0, "stderr={}", rec.output.stderr);
        let lines: Vec<&str> = rec.output.stdout.lines().collect();
        assert_eq!(lines.len(), 4, "stdout={}", rec.output.stdout);
        assert_eq!(lines[2], "790");
        assert_eq!(lines[3], "4.0");

        let vktr_bytes = vyak_span::vktr::encode_vktr(rec.trace.as_ref().expect("trace"));
        let decoded = vyak_span::vktr::decode_vktr(&vktr_bytes).unwrap();
        vyak_span::vktr::verify_vktr_binary_digest(&decoded, &prog_digest).unwrap();
        assert_eq!(
            vyak_span::vktr::verify_vktr_binary_digest(&decoded, &[0xff; 32])
                .unwrap_err()
                .code,
            "E_REPLAY01_BINARY_MISMATCH"
        );

        let deny_policy = WasmExecPolicy {
            allow_clock: false,
            allow_rng: false,
            ..WasmExecPolicy::default()
        };
        let rep = execute_wasm32_with_mode(
            &wasm,
            &deny_policy,
            &[],
            WasmExecMode::Replay {
                trace: decoded.clone(),
                stop_at_step: None,
            },
        )
        .unwrap();
        assert_eq!(rep.output.exit_code, 0);
        assert_eq!(rep.output.stdout, rec.output.stdout);

        let stepped = execute_wasm32_with_mode(
            &wasm,
            &deny_policy,
            &[],
            WasmExecMode::Replay {
                trace: decoded,
                stop_at_step: Some(1),
            },
        )
        .unwrap();
        assert_eq!(stepped.stopped_at_step, Some(1));

        let sealed_out =
            execute_wasm32_with_mode(&sealed_wasm, &policy, &[], WasmExecMode::Live).unwrap();
        assert_eq!(
            sealed_out.output.exit_code, 0,
            "stderr={}",
            sealed_out.output.stderr
        );
        let slines: Vec<&str> = sealed_out.output.stdout.lines().collect();
        assert_eq!(&slines[2..], &["790", "4.0"]);

        let dead_src = r#"
            sutra main() -> i64 {
                scope {
                    let ch: Chan<i64> = chan::<i64>(1:karana);
                    let x: i64 = recv(ch:karana);
                    println(x:karana);
                }
                phala 0;
            }
        "#;
        let dead_wasm = compile_source_to_wasm32("deadlock.vk", dead_src).unwrap();
        let dead_out = execute_wasm32_wasip1(&dead_wasm).unwrap();
        assert_eq!(dead_out.exit_code, 101);
        assert!(
            dead_out.stderr.contains("E_CONC03_DEADLOCK"),
            "{}",
            dead_out.stderr
        );
    }
}
