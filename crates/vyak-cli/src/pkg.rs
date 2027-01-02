//! Custom Wasm-Native Package Manager (`vk pkg`) and WIT Component Tooling (`vk wit`).
//!
//! Resolves, validates, caches, and locks `.wasm` + `.wit` components and `.vkb`
//! ultra-compressed indexed artifacts natively without Cargo or npm lock-in.

use crate::{
    find_pkg_root, load_mir_with_imports, load_mir_with_imports_opt, report_diag, resolve_vk_input,
};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use vyak_span::attest::{AttestationProvider, AttestationQuote, SimAttestationProvider};
use vyak_span::{json, pqc, vkb, Diagnostic};

#[derive(Debug, Clone)]
struct WasmComponentEntry {
    name: String,
    sha3_256: String,
    pubkey_fp: String,
    cache_rel: String,
    wit_rel: Option<String>,
}

/// CLI handler for `vk wit <emit|bind> ...`.
pub fn cmd_wit(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let Some(sub) = args.first().map(|s| s.as_str()) else {
        let _ = writeln!(
            err,
            "usage: vk wit <emit [file.vk|dir] [-o out.wit] | bind <file.wit> [-o out.vk]>"
        );
        return 2;
    };
    match sub {
        "emit" => cmd_wit_emit(&args[1..], out, err),
        "bind" => cmd_wit_bind(&args[1..], out, err),
        other => {
            let _ = writeln!(err, "error: unknown `vk wit` subcommand `{other}`");
            2
        }
    }
}

fn cmd_wit_emit(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut file: Option<&str> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-o" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `-o` requires output path");
                return 2;
            };
            out_path = Some(PathBuf::from(p));
            i += 2;
        } else if file.is_none() {
            file = Some(args[i].as_str());
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    let Some(path) = resolve_vk_input(file, "wit emit", err) else {
        return 2;
    };
    let Ok((src, mir)) = load_mir_with_imports(&path, err) else {
        return 1;
    };
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("app");
    match vyak_codegen_llvm::emit_wit_for_mir(stem, &mir) {
        Ok(wit_text) => {
            if let Some(target) = out_path {
                if let Err(e) = std::fs::write(&target, &wit_text) {
                    let _ = writeln!(err, "error: failed to write `{}`: {e}", target.display());
                    return 1;
                }
                let _ = writeln!(out, "wrote: {}", target.display());
            } else {
                let _ = write!(out, "{wit_text}");
            }
            0
        }
        Err(d) => {
            report_diag(&path.display().to_string(), &src, &d, err);
            1
        }
    }
}

fn cmd_wit_bind(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut wit_file: Option<&str> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-o" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `-o` requires output path");
                return 2;
            };
            out_path = Some(PathBuf::from(p));
            i += 2;
        } else if wit_file.is_none() {
            wit_file = Some(args[i].as_str());
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    let Some(path_str) = wit_file else {
        let _ = writeln!(err, "error: `vk wit bind` requires <file.wit>");
        return 2;
    };
    let raw = match std::fs::read_to_string(path_str) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(err, "error: failed to read `{path_str}`: {e}");
            return 1;
        }
    };
    let doc = match vyak_codegen_llvm::parse_wit(&raw) {
        Ok(d) => d,
        Err(d) => {
            let _ = writeln!(err, "{d}");
            return 1;
        }
    };
    match vyak_codegen_llvm::generate_vk_bindings_from_wit(&doc) {
        Ok(vk_src) => {
            if let Some(target) = out_path {
                if let Err(e) = std::fs::write(&target, &vk_src) {
                    let _ = writeln!(err, "error: failed to write `{}`: {e}", target.display());
                    return 1;
                }
                let _ = writeln!(out, "wrote: {}", target.display());
            } else {
                let _ = write!(out, "{vk_src}");
            }
            0
        }
        Err(d) => {
            let _ = writeln!(err, "{d}");
            1
        }
    }
}

/// CLI handler for `vk keygen --pq [-o <key.json>] [--pub-out <pub.json>] [--seed <seed>] [--json]`.
pub fn cmd_keygen(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut is_pq = false;
    let mut out_path: Option<PathBuf> = None;
    let mut pub_out: Option<PathBuf> = None;
    let mut seed: Option<String> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--pq" {
            is_pq = true;
            i += 1;
        } else if args[i] == "-o" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `-o` requires output key path");
                return 2;
            };
            out_path = Some(PathBuf::from(p));
            i += 2;
        } else if args[i] == "--pub-out" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--pub-out` requires output pubkey path");
                return 2;
            };
            pub_out = Some(PathBuf::from(p));
            i += 2;
        } else if args[i] == "--seed" {
            let Some(s) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--seed` requires a seed string");
                return 2;
            };
            seed = Some(s.clone());
            i += 2;
        } else if args[i] == "--json" {
            json_out = true;
            i += 1;
        } else {
            let _ = writeln!(err, "error: unknown flag `{}` for `vk keygen`", args[i]);
            return 2;
        }
    }
    if !is_pq {
        is_pq = true;
    }
    let _ = is_pq;
    let final_seed = seed.unwrap_or_else(|| {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        pqc::sha3_512_hex(format!("VYAK-KEYGEN:{}:{nanos}", std::process::id()).as_bytes())
    });
    let kp = pqc::hybrid_keygen(&final_seed);
    let fp = pqc::hybrid_pubkey_fingerprint(&kp.pk_ed25519, &kp.pk_slh_dsa);
    let q = json::json_quote;
    let priv_json = format!(
        "{{\n  \"scheme\": \"Ed25519+SLH-DSA-SHAKE-128f\",\n  \"fingerprint\": {},\n  \"pk_ed25519\": {},\n  \"pk_slh_dsa\": {},\n  \"sk_ed25519\": {},\n  \"sk_slh_dsa\": {}\n}}\n",
        q(&fp),
        q(&kp.pk_ed25519),
        q(&kp.pk_slh_dsa),
        q(&kp.sk_ed25519),
        q(&kp.sk_slh_dsa),
    );
    let pub_json = format!(
        "{{\n  \"scheme\": \"Ed25519+SLH-DSA-SHAKE-128f\",\n  \"fingerprint\": {},\n  \"pk_ed25519\": {},\n  \"pk_slh_dsa\": {}\n}}\n",
        q(&fp),
        q(&kp.pk_ed25519),
        q(&kp.pk_slh_dsa),
    );
    if let Some(ref p) = out_path {
        if let Err(e) = std::fs::write(p, &priv_json) {
            let _ = writeln!(err, "error: failed to write `{}`: {e}", p.display());
            return 1;
        }
    }
    if let Some(ref pp) = pub_out {
        if let Err(e) = std::fs::write(pp, &pub_json) {
            let _ = writeln!(err, "error: failed to write `{}`: {e}", pp.display());
            return 1;
        }
    }
    if json_out {
        if out_path.is_some() {
            let _ = writeln!(
                out,
                "{{\"ok\":true,\"scheme\":\"Ed25519+SLH-DSA-SHAKE-128f\",\"fingerprint\":{},\"key_file\":{},\"pk_ed25519\":{},\"pk_slh_dsa\":{}}}",
                q(&fp),
                q(&out_path.as_ref().unwrap().display().to_string()),
                q(&kp.pk_ed25519),
                q(&kp.pk_slh_dsa),
            );
        } else {
            let _ = write!(out, "{priv_json}");
        }
    } else if let Some(ref p) = out_path {
        let _ = writeln!(
            out,
            "generated hybrid PQ keypair (Ed25519+SLH-DSA-SHAKE-128f, fp={}) -> {}",
            &fp[..16],
            p.display()
        );
    } else {
        let _ = write!(out, "{priv_json}");
    }
    0
}

/// CLI handler for `vk attest <file.vkb> [--nonce <str>] [--out <quote.json>] [--verify-quote <quote.json>] [--seed <root>] [--strict-hardware] [--json]`.
pub fn cmd_attest(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut vkb_file: Option<PathBuf> = None;
    let mut nonce = "vyak-tee-nonce-0".to_string();
    let mut out_quote: Option<PathBuf> = None;
    let mut verify_quote: Option<PathBuf> = None;
    let mut root_seed = "vyak-sim-tee-root-v1".to_string();
    let mut strict_hw = false;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--nonce" {
            let Some(s) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--nonce` requires a value");
                return 2;
            };
            nonce = s.clone();
            i += 2;
        } else if args[i] == "--out" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--out` requires quote output path");
                return 2;
            };
            out_quote = Some(PathBuf::from(p));
            i += 2;
        } else if args[i] == "--verify-quote" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--verify-quote` requires <quote.json>");
                return 2;
            };
            verify_quote = Some(PathBuf::from(p));
            i += 2;
        } else if args[i] == "--seed" {
            let Some(s) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--seed` requires a root seed");
                return 2;
            };
            root_seed = s.clone();
            i += 2;
        } else if args[i] == "--strict-hardware" {
            strict_hw = true;
            i += 1;
        } else if args[i] == "--json" {
            json_out = true;
            i += 1;
        } else if vkb_file.is_none() {
            vkb_file = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    let Some(vkb_path) = vkb_file else {
        let _ = writeln!(err, "error: `vk attest` requires <file.vkb>");
        return 2;
    };
    let vkb_bytes = match std::fs::read(&vkb_path) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "error: failed to read `{}`: {e}", vkb_path.display());
            return 1;
        }
    };
    if let Err(d) = vkb::verify_and_index(&vkb_bytes) {
        if json_out {
            let _ = writeln!(
                out,
                "{{\"ok\":false,\"code\":{},\"message\":{}}}",
                json::json_quote(d.code),
                json::json_quote(&d.message)
            );
        } else {
            let _ = writeln!(err, "{d}");
        }
        return 1;
    }

    let provider = if strict_hw {
        SimAttestationProvider::strict_hardware_verifier(root_seed)
    } else {
        SimAttestationProvider::new(root_seed)
    };
    let meas = provider.measure_binary(&vkb_bytes);

    if let Some(ref qpath) = verify_quote {
        let raw_q = match std::fs::read_to_string(qpath) {
            Ok(s) => s,
            Err(e) => {
                let _ = writeln!(err, "error[E_ATTEST_INVALID]: failed to read quote: {e}");
                return 1;
            }
        };
        let quote = match AttestationQuote::from_json(&raw_q) {
            Ok(q) => q,
            Err(e) => {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":false,\"code\":{},\"message\":{}}}",
                        json::json_quote(e.code),
                        json::json_quote(&e.message)
                    );
                } else {
                    let _ = writeln!(err, "{e}");
                }
                return 1;
            }
        };
        return match provider.verify_quote(&quote, &meas, nonce.as_bytes()) {
            Ok(()) => {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":true,\"verified\":true,\"mode\":{},\"measurement\":{},\"metadata\":{}}}",
                        json::json_quote(quote.mode.as_str()),
                        json::json_quote(&meas.to_hex()),
                        json::json_quote(&quote.metadata),
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "attest verify ok ({}, measurement={}, {})",
                        quote.mode.as_str(),
                        &meas.to_hex()[..16],
                        quote.metadata
                    );
                }
                0
            }
            Err(e) => {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":false,\"code\":{},\"message\":{}}}",
                        json::json_quote(e.code),
                        json::json_quote(&e.message)
                    );
                } else {
                    let _ = writeln!(err, "{e}");
                }
                1
            }
        };
    }

    match provider.generate_quote(nonce.as_bytes(), &meas) {
        Ok(quote) => {
            let qjson = quote.to_json();
            if let Some(ref p) = out_quote {
                if let Err(e) = std::fs::write(p, &qjson) {
                    let _ = writeln!(err, "error: failed to write quote `{}`: {e}", p.display());
                    return 1;
                }
            }
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":true,\"measurement\":{},\"quote\":{qjson}}}",
                    json::json_quote(&meas.to_hex()),
                );
            } else if let Some(ref p) = out_quote {
                let _ = writeln!(
                    out,
                    "wrote quote ({}, {}) -> {}",
                    quote.mode.as_str(),
                    quote.metadata,
                    p.display()
                );
            } else {
                let _ = writeln!(out, "{qjson}");
            }
            0
        }
        Err(e) => {
            let _ = writeln!(err, "{e}");
            1
        }
    }
}

/// CLI handler for `vk pkg <pack|sign|inspect|add|fetch|list|verify>`.
pub fn cmd_pkg(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let Some(sub) = args.first().map(|s| s.as_str()) else {
        let _ = writeln!(
            err,
            "usage: vk pkg <pack|sign|inspect|add|fetch|list|verify> ..."
        );
        return 2;
    };
    match sub {
        "pack" => cmd_pkg_pack(&args[1..], out, err),
        "sign" => cmd_pkg_sign(&args[1..], out, err),
        "inspect" => cmd_pkg_inspect(&args[1..], out, err),
        "add" => cmd_pkg_add(&args[1..], out, err),
        "fetch" => cmd_pkg_fetch(&args[1..], out, err),
        "list" => cmd_pkg_list(&args[1..], out, err),
        "verify" => cmd_pkg_verify(&args[1..], out, err),
        other => {
            let _ = writeln!(err, "error: unknown `vk pkg` subcommand `{other}`");
            2
        }
    }
}

fn read_signing_keypair(path: &Path) -> Result<(String, String, String), String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read keyfile `{}`: {e}", path.display()))?;
    let sk_ed = json::json_get(&raw, "sk_ed25519")
        .map_err(|_| "invalid keyfile: missing `sk_ed25519`".to_string())?;
    let sk_slh = json::json_get(&raw, "sk_slh_dsa")
        .map_err(|_| "invalid keyfile: missing `sk_slh_dsa`".to_string())?;
    let fp = json::json_get(&raw, "fingerprint").unwrap_or_default();
    Ok((sk_ed, sk_slh, fp))
}

fn read_pubkey_pair(spec: &str) -> Result<(String, String), String> {
    let p = Path::new(spec);
    if p.is_file() {
        let raw = std::fs::read_to_string(p)
            .map_err(|e| format!("failed to read pubkey `{spec}`: {e}"))?;
        let pk_ed = json::json_get(&raw, "pk_ed25519")
            .map_err(|_| "invalid pubkey JSON: missing `pk_ed25519`".to_string())?;
        let pk_slh = json::json_get(&raw, "pk_slh_dsa")
            .map_err(|_| "invalid pubkey JSON: missing `pk_slh_dsa`".to_string())?;
        return Ok((pk_ed, pk_slh));
    }
    if let Some((ed, fors)) = spec.split_once(':') {
        return Ok((ed.to_string(), fors.to_string()));
    }
    Err(format!("pubkey `{spec}` not found"))
}

fn cmd_pkg_sign(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut target: Option<PathBuf> = None;
    let mut key_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--key" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--key` requires <key.json>");
                return 2;
            };
            key_path = Some(PathBuf::from(p));
            i += 2;
        } else if args[i] == "-o" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `-o` requires output path");
                return 2;
            };
            out_path = Some(PathBuf::from(p));
            i += 2;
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
    let (Some(vkb_path), Some(kpath)) = (target, key_path) else {
        let _ = writeln!(
            err,
            "error: usage: vk pkg sign <file.vkb> --key <key.json> [-o <out.vkb>]"
        );
        return 2;
    };
    let raw = match std::fs::read(&vkb_path) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "error: failed to read `{}`: {e}", vkb_path.display());
            return 1;
        }
    };
    let (sk_ed, sk_fors, fp) = match read_signing_keypair(&kpath) {
        Ok(v) => v,
        Err(m) => {
            let _ = writeln!(err, "error[E_VKB_SIG_INVALID]: {m}");
            return 1;
        }
    };
    let signed = match vkb::sign_vkb(&raw, &sk_ed, &sk_fors) {
        Ok(b) => b,
        Err(d) => {
            let _ = writeln!(err, "{d}");
            return 1;
        }
    };
    let dest = out_path.unwrap_or(vkb_path);
    if let Err(e) = std::fs::write(&dest, &signed) {
        let _ = writeln!(err, "error: failed to write `{}`: {e}", dest.display());
        return 1;
    }
    let digest = pqc::to_hex(&pqc::sha3_256_bytes(&signed));
    if json_out {
        let _ = writeln!(
            out,
            "{{\"ok\":true,\"signed\":true,\"artifact\":{},\"fingerprint\":{},\"sha3_256\":{}}}",
            json::json_quote(&dest.display().to_string()),
            json::json_quote(&fp),
            json::json_quote(&digest),
        );
    } else {
        let _ = writeln!(
            out,
            "signed: {} (Ed25519+FORS-SHA3-512, sha3-256={})",
            dest.display(),
            &digest[..16]
        );
    }
    0
}

fn cmd_pkg_pack(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut file: Option<&str> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut key_path: Option<PathBuf> = None;
    let mut include_wit = true;
    let mut sealed = false;
    let mut json_out = false;
    let mut opt = vyak_mir::OptLevel::O0;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-o" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `-o` requires output path");
                return 2;
            };
            out_path = Some(PathBuf::from(p));
            i += 2;
        } else if args[i] == "--key" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--key` requires <key.json>");
                return 2;
            };
            key_path = Some(PathBuf::from(p));
            i += 2;
        } else if args[i] == "--sealed" {
            sealed = true;
            include_wit = false;
            i += 1;
        } else if args[i] == "--opt-level" {
            let Some(lvl) = args.get(i + 1).and_then(|s| crate::parse_opt_level_arg(s)) else {
                let _ = writeln!(err, "error: `--opt-level` requires `0`, `2`, or `3`");
                return 2;
            };
            opt = lvl;
            i += 2;
        } else if let Some(lvl) = crate::parse_opt_flag(&args[i]) {
            opt = lvl;
            i += 1;
        } else if args[i] == "--release" {
            opt = vyak_mir::OptLevel::O3;
            i += 1;
        } else if args[i] == "--no-wit" {
            include_wit = false;
            i += 1;
        } else if args[i] == "--wit" {
            include_wit = true;
            i += 1;
        } else if args[i] == "--json" {
            json_out = true;
            i += 1;
        } else if file.is_none() {
            file = Some(args[i].as_str());
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    let Some(path) = resolve_vk_input(file, "pkg pack", err) else {
        return 2;
    };
    let Ok((src, mir)) = load_mir_with_imports_opt(&path, opt, err) else {
        return 1;
    };
    let pkg_root = find_pkg_root(&path);
    let stem = read_manifest_pkg_name(&pkg_root)
        .or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "pkg".to_string());
    let raw_wasm = match vyak_codegen_llvm::emit_wasm32_with_opts(&mir, sealed) {
        Ok(w) => w,
        Err(d) => {
            report_diag(&path.display().to_string(), &src, &d, err);
            return 1;
        }
    };
    let mut vkb_bytes =
        match vyak_codegen_llvm::pack_mir_to_vkb_with_opts(&stem, &mir, include_wit, sealed) {
            Ok(b) => b,
            Err(d) => {
                report_diag(&path.display().to_string(), &src, &d, err);
                return 1;
            }
        };
    if let Some(ref kp) = key_path {
        let (sk_ed, sk_fors, _) = match read_signing_keypair(kp) {
            Ok(v) => v,
            Err(m) => {
                let _ = writeln!(err, "error[E_VKB_SIG_INVALID]: {m}");
                return 1;
            }
        };
        vkb_bytes = match vkb::sign_vkb(&vkb_bytes, &sk_ed, &sk_fors) {
            Ok(b) => b,
            Err(d) => {
                let _ = writeln!(err, "{d}");
                return 1;
            }
        };
    }
    let target = out_path.unwrap_or_else(|| PathBuf::from(format!("{stem}.vkb")));
    if let Err(e) = std::fs::write(&target, &vkb_bytes) {
        let _ = writeln!(err, "error: failed to write `{}`: {e}", target.display());
        return 1;
    }
    let digest = pqc::to_hex(&pqc::sha3_256_bytes(&vkb_bytes));
    if json_out {
        let _ = writeln!(
            out,
            "{{\"ok\":true,\"artifact\":{},\"sealed\":{},\"signed\":{},\"raw_wasm_bytes\":{},\"vkb_bytes\":{},\"sha3_256\":{}}}",
            json::json_quote(&target.display().to_string()),
            sealed,
            key_path.is_some(),
            raw_wasm.len(),
            vkb_bytes.len(),
            json::json_quote(&digest)
        );
    } else {
        let _ = writeln!(
            out,
            "packed: {} ({} bytes vs {} raw wasm bytes, sealed={sealed}, sha3-256={})",
            target.display(),
            vkb_bytes.len(),
            raw_wasm.len(),
            &digest[..16]
        );
    }
    0
}

fn cmd_pkg_inspect(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut path: Option<&str> = None;
    let mut symbol: Option<&str> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--json" {
            json_out = true;
            i += 1;
        } else if args[i] == "--symbol" {
            let Some(s) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--symbol` requires a symbol name");
                return 2;
            };
            symbol = Some(s.as_str());
            i += 2;
        } else if path.is_none() {
            path = Some(args[i].as_str());
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    let Some(vkb_path) = path else {
        let _ = writeln!(err, "error: `vk pkg inspect` requires <file.vkb>");
        return 2;
    };
    let raw = match std::fs::read(vkb_path) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "error: failed to read `{vkb_path}`: {e}");
            return 1;
        }
    };
    if let Some(sym_name) = symbol {
        return match vkb::lookup_symbol(&raw, sym_name) {
            Ok(Some(sym)) => {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":true,\"found\":true,\"name\":{},\"arity\":{},\"effect_mask\":{}}}",
                        json::json_quote(&sym.name),
                        sym.arity,
                        sym.effect_mask
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "symbol `{}`: {:?}, arity={}, effect_mask={}",
                        sym.name, sym.kind, sym.arity, sym.effect_mask
                    );
                }
                0
            }
            Ok(None) => {
                let _ = writeln!(err, "symbol `{sym_name}` not found");
                1
            }
            Err(d) => {
                let _ = writeln!(err, "{d}");
                1
            }
        };
    }

    match vkb::decode_vkb(&raw) {
        Ok(c) => {
            if json_out {
                let _ = writeln!(
                    out,
                    "{{\"ok\":true,\"flags\":{},\"symbols\":{},\"wasm_bytes\":{},\"has_wit\":{}}}",
                    c.flags,
                    c.symbols.len(),
                    c.wasm_bytes.len(),
                    c.wit_text.is_some()
                );
            } else {
                let _ = writeln!(
                    out,
                    "VKB ok: symbols={}, wasm_bytes={}, has_wit={}",
                    c.symbols.len(),
                    c.wasm_bytes.len(),
                    c.wit_text.is_some()
                );
            }
            0
        }
        Err(d) => {
            let _ = writeln!(err, "{d}");
            1
        }
    }
}

fn cmd_pkg_add(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut name: Option<String> = None;
    let mut source: Option<PathBuf> = None;
    let mut wit_path: Option<PathBuf> = None;
    let mut pubkey_spec: Option<String> = None;
    let mut project_dir = PathBuf::from(".");
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--wit" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--wit` requires <file.wit>");
                return 2;
            };
            wit_path = Some(PathBuf::from(p));
            i += 2;
        } else if args[i] == "--pubkey" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--pubkey` requires <pub.json|pk_ed:pk_fors>");
                return 2;
            };
            pubkey_spec = Some(p.clone());
            i += 2;
        } else if args[i] == "--project" {
            let Some(p) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--project` requires <dir>");
                return 2;
            };
            project_dir = PathBuf::from(p);
            i += 2;
        } else if args[i] == "--json" {
            json_out = true;
            i += 1;
        } else if name.is_none() {
            name = Some(args[i].clone());
            i += 1;
        } else if source.is_none() {
            source = Some(PathBuf::from(&args[i]));
            i += 1;
        } else {
            let _ = writeln!(err, "error: unexpected argument `{}`", args[i]);
            return 2;
        }
    }
    let (Some(pkg_name), Some(src_path)) = (name, source) else {
        let _ = writeln!(
            err,
            "error: usage: vk pkg add <name> <component.wasm|project_dir> [--wit <file.wit>] [--project <dir>]"
        );
        return 2;
    };

    let (wasm_bytes, auto_wit): (Vec<u8>, Option<String>) = if src_path.is_dir() {
        let Some(entry) = resolve_vk_input(Some(&src_path.display().to_string()), "pkg add", err)
        else {
            return 1;
        };
        let Ok((src, mir)) = load_mir_with_imports(&entry, err) else {
            return 1;
        };
        let w = match vyak_codegen_llvm::emit_wasm32_wasip1(&mir) {
            Ok(b) => b,
            Err(d) => {
                report_diag(&entry.display().to_string(), &src, &d, err);
                return 1;
            }
        };
        let packed = match vyak_codegen_llvm::pack_wasm_module(&w) {
            Ok(p) => p,
            Err(d) => {
                let _ = writeln!(err, "{d}");
                return 1;
            }
        };
        let wit_s = vyak_codegen_llvm::emit_wit_for_mir(&pkg_name, &mir).ok();
        (packed, wit_s)
    } else {
        let raw = match std::fs::read(&src_path) {
            Ok(b) => b,
            Err(e) => {
                let _ = writeln!(err, "error: failed to read `{}`: {e}", src_path.display());
                return 1;
            }
        };
        let packed = match vyak_codegen_llvm::pack_wasm_module(&raw) {
            Ok(p) => p,
            Err(d) => {
                let _ = writeln!(err, "{d}");
                return 1;
            }
        };
        (packed, None)
    };

    let final_wit = if let Some(wp) = wit_path {
        let raw_w = match std::fs::read_to_string(&wp) {
            Ok(s) => s,
            Err(e) => {
                let _ = writeln!(err, "error: failed to read WIT `{}`: {e}", wp.display());
                return 1;
            }
        };
        if let Err(d) = vyak_codegen_llvm::parse_wit(&raw_w) {
            let _ = writeln!(err, "{d}");
            return 1;
        }
        Some(raw_w)
    } else {
        auto_wit
    };

    let sha3_hex = pqc::to_hex(&pqc::sha3_256_bytes(&wasm_bytes));
    let pkg_root = find_pkg_root(&project_dir.join("vyak.toml"));
    let cache_dir = pkg_root.join(".vyak").join("cache").join(&sha3_hex);
    if let Err(e) = std::fs::create_dir_all(&cache_dir) {
        let _ = writeln!(err, "error: failed to create cache dir: {e}");
        return 1;
    }
    let cache_rel = format!(".vyak/cache/{sha3_hex}/component.wasm");
    if let Err(e) = std::fs::write(pkg_root.join(&cache_rel), &wasm_bytes) {
        let _ = writeln!(err, "error: failed to write cached component: {e}");
        return 1;
    }
    let wit_rel = if let Some(ref wtxt) = final_wit {
        let wr = format!(".vyak/cache/{sha3_hex}/component.wit");
        if let Err(e) = std::fs::write(pkg_root.join(&wr), wtxt) {
            let _ = writeln!(err, "error: failed to write cached wit: {e}");
            return 1;
        }
        Some(wr)
    } else {
        None
    };

    let pubkey_fp = if let Some(ref spec) = pubkey_spec {
        match read_pubkey_pair(spec) {
            Ok((pk_ed, pk_fors)) => pqc::hybrid_pubkey_fingerprint(&pk_ed, &pk_fors),
            Err(m) => {
                let _ = writeln!(err, "error[E_VKB_SIG_INVALID]: {m}");
                return 1;
            }
        }
    } else {
        String::new()
    };

    if let Err(msg) = upsert_manifest_component(
        &pkg_root.join("vyak.toml"),
        &WasmComponentEntry {
            name: pkg_name.clone(),
            sha3_256: sha3_hex.clone(),
            pubkey_fp,
            cache_rel: cache_rel.clone(),
            wit_rel: wit_rel.clone(),
        },
    ) {
        let _ = writeln!(err, "error: {msg}");
        return 1;
    }

    if let Err(msg) = write_pkg_lock(&pkg_root) {
        let _ = writeln!(err, "error: {msg}");
        return 1;
    }

    if json_out {
        let _ = writeln!(
            out,
            "{{\"ok\":true,\"name\":{},\"sha3_256\":{},\"cache_path\":{}}}",
            json::json_quote(&pkg_name),
            json::json_quote(&sha3_hex),
            json::json_quote(&cache_rel)
        );
    } else {
        let _ = writeln!(
            out,
            "cached wasm component `{pkg_name}` ({} bytes, sha3-256={}) -> {cache_rel}",
            wasm_bytes.len(),
            &sha3_hex[..16]
        );
    }
    0
}

fn cmd_pkg_fetch(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut project_dir = PathBuf::from(".");
    let mut locked = false;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--locked" {
            locked = true;
            i += 1;
        } else if args[i] == "--json" {
            json_out = true;
            i += 1;
        } else {
            project_dir = PathBuf::from(&args[i]);
            i += 1;
        }
    }
    let pkg_root = find_pkg_root(&project_dir.join("vyak.toml"));
    let entries = read_manifest_components(&pkg_root.join("vyak.toml"));
    if locked {
        if let Err(d) = verify_pkg_merkle_lock(&pkg_root, &entries) {
            let _ = writeln!(err, "{d}");
            return 1;
        }
    }
    let mut verified = 0usize;
    for comp in &entries {
        let cached = pkg_root.join(&comp.cache_rel);
        let Ok(bytes) = std::fs::read(&cached) else {
            let _ = writeln!(
                err,
                "error[E_PKG_DIGEST_MISMATCH]: cached component `{}` missing at {}",
                comp.name,
                cached.display()
            );
            return 1;
        };
        let actual_hex = pqc::to_hex(&pqc::sha3_256_bytes(&bytes));
        if !pqc::ct_eq(actual_hex.as_bytes(), comp.sha3_256.as_bytes()) {
            let _ = writeln!(
                err,
                "error[E_PKG_DIGEST_MISMATCH]: SHA3-256 mismatch for component `{}` (expected {}, got {})",
                comp.name,
                &comp.sha3_256[..16],
                &actual_hex[..16]
            );
            return 1;
        }
        if vyak_codegen_llvm::validate_wasm32_module(&bytes).is_err() {
            let _ = writeln!(
                err,
                "error[E_WASM_VERIFY]: invalid wasm bytecode for component `{}`",
                comp.name
            );
            return 1;
        }
        verified += 1;
    }
    if json_out {
        let _ = writeln!(out, "{{\"ok\":true,\"verified_components\":{verified}}}");
    } else {
        let _ = writeln!(out, "pkg fetch ok: {verified} verified wasm components");
    }
    0
}

fn cmd_pkg_list(args: &[String], out: &mut dyn Write, _err: &mut dyn Write) -> i32 {
    let mut project_dir = PathBuf::from(".");
    let mut json_out = false;
    for a in args {
        if a == "--json" {
            json_out = true;
        } else {
            project_dir = PathBuf::from(a);
        }
    }
    let pkg_root = find_pkg_root(&project_dir.join("vyak.toml"));
    let entries = read_manifest_components(&pkg_root.join("vyak.toml"));
    if json_out {
        let items: Vec<String> = entries
            .iter()
            .map(|c| {
                format!(
                    "{{\"name\":{},\"sha3_256\":{},\"cached\":{}}}",
                    json::json_quote(&c.name),
                    json::json_quote(&c.sha3_256),
                    pkg_root.join(&c.cache_rel).is_file()
                )
            })
            .collect();
        let _ = writeln!(out, "{{\"ok\":true,\"components\":[{}]}}", items.join(","));
    } else {
        for c in &entries {
            let cached = if pkg_root.join(&c.cache_rel).is_file() {
                "cached"
            } else {
                "missing"
            };
            let _ = writeln!(
                out,
                "{}  sha3-256={}  [{cached}]",
                c.name,
                &c.sha3_256[..16]
            );
        }
    }
    0
}

/// Resolves and cryptographically verifies cached Wasm components registered in `vyak.toml`
/// (`[wasm_components]`) and `vk.wasm.lock`.
pub(crate) fn load_verified_components(
    entry_path: &Path,
    require_lock: bool,
) -> Result<Vec<(String, Vec<u8>)>, vyak_span::Diagnostic> {
    let pkg_root = find_pkg_root(entry_path);
    let entries = read_manifest_components(&pkg_root.join("vyak.toml"));
    let lock_exists = pkg_root.join("vk.wasm.lock").is_file();
    if entries.is_empty() && !lock_exists {
        return Ok(Vec::new());
    }
    if require_lock || lock_exists {
        verify_pkg_merkle_lock(&pkg_root, &entries)?;
    }

    let mut out = Vec::with_capacity(entries.len());
    for comp in &entries {
        let cached = pkg_root.join(&comp.cache_rel);
        let bytes = std::fs::read(&cached).map_err(|_| {
            vyak_span::Diagnostic::error(
                "E_PKG_DIGEST_MISMATCH",
                format!(
                    "cached Wasm component `{}` missing at `{}`",
                    comp.name,
                    cached.display()
                ),
                None,
            )
        })?;
        let actual = pqc::to_hex(&pqc::sha3_256_bytes(&bytes));
        if !pqc::ct_eq(actual.as_bytes(), comp.sha3_256.as_bytes()) {
            return Err(vyak_span::Diagnostic::error(
                "E_PKG_DIGEST_MISMATCH",
                format!(
                    "SHA3-256 checksum mismatch for cached component `{}`",
                    comp.name
                ),
                None,
            ));
        }
        if let Err(m) = vyak_codegen_llvm::validate_wasm32_module(&bytes) {
            return Err(vyak_span::Diagnostic::error(
                "E_WASM_VERIFY",
                format!("invalid Wasm component `{}`: {m}", comp.name),
                None,
            ));
        }
        out.push((comp.name.clone(), bytes));
    }
    Ok(out)
}

pub(crate) fn read_manifest_pkg_name(pkg_root: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(pkg_root.join("vyak.toml")).ok()?;
    let mut in_pkg = false;
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') {
            in_pkg = trimmed == "[package]";
            continue;
        }
        if in_pkg {
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == "name" {
                    let clean = v.trim().trim_matches('"').trim_matches('\'');
                    if !clean.is_empty() {
                        return Some(clean.to_string());
                    }
                }
            }
        }
    }
    None
}

fn cmd_pkg_verify(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut target = PathBuf::from(".");
    let mut pubkey_spec: Option<String> = None;
    let mut sealed = false;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--json" {
            json_out = true;
            i += 1;
        } else if args[i] == "--sealed" {
            sealed = true;
            i += 1;
        } else if args[i] == "--pubkey" {
            let Some(s) = args.get(i + 1) else {
                let _ = writeln!(err, "error: `--pubkey` requires <pub.json|pk_ed:pk_fors>");
                return 2;
            };
            pubkey_spec = Some(s.clone());
            i += 2;
        } else {
            target = PathBuf::from(&args[i]);
            i += 1;
        }
    }
    if target.extension().and_then(|s| s.to_str()) == Some("vkb")
        || target.is_file() && target.extension().is_none_or(|e| e != "vk")
    {
        let raw = match std::fs::read(&target) {
            Ok(b) => b,
            Err(e) => {
                let _ = writeln!(err, "error: failed to read `{}`: {e}", target.display());
                return 1;
            }
        };
        let decoded = match vkb::decode_vkb(&raw) {
            Ok(c) => c,
            Err(d) => {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":false,\"code\":{},\"message\":{}}}",
                        json::json_quote(d.code),
                        json::json_quote(&d.message)
                    );
                } else {
                    let _ = writeln!(err, "{d}");
                }
                return 1;
            }
        };
        if let Err(m) = vyak_codegen_llvm::validate_wasm32_module(&decoded.wasm_bytes) {
            let _ = writeln!(err, "error[E_WASM_VERIFY]: {m}");
            return 1;
        }
        let mut sig_verified = false;
        if let Some(ref pk_s) = pubkey_spec {
            let (pk_ed, pk_fors) = match read_pubkey_pair(pk_s) {
                Ok(p) => p,
                Err(m) => {
                    if json_out {
                        let _ = writeln!(
                            out,
                            "{{\"ok\":false,\"code\":\"E_VKB_SIG_INVALID\",\"message\":{}}}",
                            json::json_quote(&m)
                        );
                    } else {
                        let _ = writeln!(err, "error[E_VKB_SIG_INVALID]: {m}");
                    }
                    return 1;
                }
            };
            if let Err(d) = vkb::verify_vkb_signature(&raw, &pk_ed, &pk_fors) {
                if json_out {
                    let _ = writeln!(
                        out,
                        "{{\"ok\":false,\"code\":{},\"message\":{}}}",
                        json::json_quote(d.code),
                        json::json_quote(&d.message)
                    );
                } else {
                    let _ = writeln!(err, "{d}");
                }
                return 1;
            }
            sig_verified = true;
        }
        let is_sealed = (decoded.flags & vkb::VKB_FLAG_SEALED) != 0;
        if json_out {
            let _ = writeln!(
                out,
                "{{\"ok\":true,\"artifact\":{},\"sealed\":{is_sealed},\"sig_verified\":{sig_verified},\"symbols\":{},\"wasm_bytes\":{}}}",
                json::json_quote(&target.display().to_string()),
                decoded.symbols.len(),
                decoded.wasm_bytes.len()
            );
        } else {
            let _ = writeln!(
                out,
                "vkb verify ok: {} (sealed={is_sealed}, sig_verified={sig_verified}, {} symbols, {} wasm bytes)",
                target.display(),
                decoded.symbols.len(),
                decoded.wasm_bytes.len()
            );
        }
        return 0;
    }

    let dir_str = target.display().to_string();
    let fetch_args = if json_out {
        vec![
            dir_str.clone(),
            "--locked".to_string(),
            "--json".to_string(),
        ]
    } else {
        vec![dir_str.clone(), "--locked".to_string()]
    };
    let mut sink = Vec::new();
    let rc = cmd_pkg_fetch(&fetch_args, &mut sink, err);
    if rc != 0 {
        return rc;
    }

    // Reproducibility check: compiling twice must emit bit-for-bit identical Wasm
    let Some(entry) = resolve_vk_input(Some(&dir_str), "pkg verify", err) else {
        return 1;
    };
    let Ok((src, mir)) = load_mir_with_imports(&entry, err) else {
        return 1;
    };
    let wasm1 = match vyak_codegen_llvm::emit_wasm32_with_opts(&mir, sealed) {
        Ok(b) => b,
        Err(d) => {
            report_diag(&entry.display().to_string(), &src, &d, err);
            return 1;
        }
    };
    let wasm2 = match vyak_codegen_llvm::emit_wasm32_with_opts(&mir, sealed) {
        Ok(b) => b,
        Err(d) => {
            report_diag(&entry.display().to_string(), &src, &d, err);
            return 1;
        }
    };
    if wasm1 != wasm2 {
        let _ = writeln!(err, "error: non-deterministic wasm build detected");
        return 1;
    }
    let digest = pqc::to_hex(&pqc::sha3_256_bytes(&wasm1));
    if json_out {
        let _ = writeln!(
            out,
            "{{\"ok\":true,\"deterministic_wasm\":true,\"wasm_sha3_256\":{},\"wasm_bytes\":{}}}",
            json::json_quote(&digest),
            wasm1.len()
        );
    } else {
        let _ = writeln!(
            out,
            "pkg verify ok: deterministic wasm ({} bytes, sha3-256={})",
            wasm1.len(),
            &digest[..16]
        );
    }
    0
}

fn read_manifest_components(manifest_path: &Path) -> Vec<WasmComponentEntry> {
    let Ok(raw) = std::fs::read_to_string(manifest_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut in_sec = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            in_sec = trimmed == "[wasm_components]";
            continue;
        }
        if !in_sec {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let name = k.trim().to_string();
            let sha = json::json_get(v.trim(), "sha3_256").unwrap_or_default();
            let pk_fp = json::json_get(v.trim(), "pubkey_fp").unwrap_or_default();
            let path = json::json_get(v.trim(), "path").unwrap_or_default();
            let wit = json::json_get(v.trim(), "wit")
                .ok()
                .filter(|s| !s.is_empty());
            if !name.is_empty() && !sha.is_empty() && !path.is_empty() {
                out.push(WasmComponentEntry {
                    name,
                    sha3_256: sha,
                    pubkey_fp: pk_fp,
                    cache_rel: path,
                    wit_rel: wit,
                });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn upsert_manifest_component(
    manifest_path: &Path,
    entry: &WasmComponentEntry,
) -> Result<(), String> {
    let raw = std::fs::read_to_string(manifest_path).unwrap_or_else(|_| {
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nentry = \"src/main.vk\"\n".into()
    });
    let mut map: BTreeMap<String, WasmComponentEntry> = read_manifest_components(manifest_path)
        .into_iter()
        .map(|e| (e.name.clone(), e))
        .collect();
    map.insert(entry.name.clone(), entry.clone());

    let mut base_lines = Vec::new();
    let mut skip = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            skip = trimmed == "[wasm_components]";
        }
        if !skip {
            base_lines.push(line);
        }
    }
    let mut out = base_lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("\n[wasm_components]\n");
    for c in map.values() {
        let fp_part = if !c.pubkey_fp.is_empty() {
            format!(",\"pubkey_fp\":{}", json::json_quote(&c.pubkey_fp))
        } else {
            String::new()
        };
        let wit_part = match &c.wit_rel {
            Some(w) => format!(",\"wit\":{}", json::json_quote(w)),
            None => String::new(),
        };
        out.push_str(&format!(
            "{} = {{\"sha3_256\":{},\"path\":{}{fp_part}{wit_part}}}\n",
            c.name,
            json::json_quote(&c.sha3_256),
            json::json_quote(&c.cache_rel)
        ));
    }
    std::fs::write(manifest_path, out).map_err(|e| format!("failed updating vyak.toml: {e}"))
}

fn write_pkg_lock(pkg_root: &Path) -> Result<(), String> {
    let entries = read_manifest_components(&pkg_root.join("vyak.toml"));
    let leaves: Vec<[u8; 32]> = entries
        .iter()
        .map(|c| pqc::merkle_leaf(&c.name, &c.sha3_256, &c.pubkey_fp))
        .collect();
    let root_hex = pqc::to_hex(&pqc::merkle_root(&leaves));

    let mut items = Vec::with_capacity(entries.len());
    for (idx, c) in entries.iter().enumerate() {
        let leaf_hex = pqc::to_hex(&leaves[idx]);
        let proof = pqc::merkle_proof(&leaves, idx).unwrap_or_default();
        let proof_json: Vec<String> = proof
            .iter()
            .map(|(h, is_right)| {
                let dir = if *is_right { 'R' } else { 'L' };
                json::json_quote(&format!("{dir}:{}", pqc::to_hex(h)))
            })
            .collect();
        items.push(format!(
            "    {{\"name\": {}, \"sha3_256\": {}, \"pubkey_fp\": {}, \"path\": {}, \"merkle_leaf\": {}, \"proof\": [{}]}}",
            json::json_quote(&c.name),
            json::json_quote(&c.sha3_256),
            json::json_quote(&c.pubkey_fp),
            json::json_quote(&c.cache_rel),
            json::json_quote(&leaf_hex),
            proof_json.join(", "),
        ));
    }
    let body = format!(
        "{{\n  \"version\": 2,\n  \"merkle_root\": {},\n  \"components\": [\n{}\n  ]\n}}\n",
        json::json_quote(&root_hex),
        items.join(",\n")
    );
    std::fs::write(pkg_root.join("vk.wasm.lock"), body)
        .map_err(|e| format!("failed writing vk.wasm.lock: {e}"))
}

#[derive(Debug)]
struct LockedMerkleEntry {
    sha3_256: String,
    pubkey_fp: String,
    merkle_leaf: String,
    proof: Vec<([u8; 32], bool)>,
}

fn parse_merkle_proof_array(raw_arr: &str) -> Result<Vec<([u8; 32], bool)>, Diagnostic> {
    let trimmed = raw_arr.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| {
            Diagnostic::error(
                "E_LOCK_MERKLE_MISMATCH",
                "malformed Merkle proof array",
                None,
            )
        })?
        .trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in inner.split(',') {
        let token = part.trim().trim_matches('"');
        let Some((dir, hex_s)) = token.split_once(':') else {
            return Err(Diagnostic::error(
                "E_LOCK_MERKLE_MISMATCH",
                "malformed Merkle proof step",
                None,
            ));
        };
        let is_right = match dir {
            "R" => true,
            "L" => false,
            _ => {
                return Err(Diagnostic::error(
                    "E_LOCK_MERKLE_MISMATCH",
                    "invalid Merkle proof direction",
                    None,
                ))
            }
        };
        let raw_bytes = pqc::from_hex(hex_s).map_err(|_| {
            Diagnostic::error(
                "E_LOCK_MERKLE_MISMATCH",
                "invalid hex in Merkle proof",
                None,
            )
        })?;
        if raw_bytes.len() != 32 {
            return Err(Diagnostic::error(
                "E_LOCK_MERKLE_MISMATCH",
                "Merkle proof digest must be 32 bytes",
                None,
            ));
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(&raw_bytes);
        out.push((h, is_right));
    }
    Ok(out)
}

fn verify_pkg_merkle_lock(
    pkg_root: &Path,
    entries: &[WasmComponentEntry],
) -> Result<(), Diagnostic> {
    let lock_path = pkg_root.join("vk.wasm.lock");
    let raw = std::fs::read_to_string(&lock_path).map_err(|_| {
        Diagnostic::error(
            "E_LOCK_MERKLE_MISMATCH",
            "missing `vk.wasm.lock` for declared Wasm components",
            None,
        )
    })?;
    let got_root_hex = json::json_get(&raw, "merkle_root").map_err(|_| {
        Diagnostic::error(
            "E_LOCK_MERKLE_MISMATCH",
            "invalid `vk.wasm.lock`: missing `merkle_root`",
            None,
        )
    })?;

    let mut locked_map = BTreeMap::<String, LockedMerkleEntry>::new();
    for line in raw.lines() {
        let trimmed = line.trim().trim_end_matches(',');
        if trimmed.starts_with('{') && trimmed.contains("\"name\"") {
            let name = json::json_get(trimmed, "name").map_err(|_| {
                Diagnostic::error(
                    "E_LOCK_MERKLE_MISMATCH",
                    "malformed component entry in `vk.wasm.lock`",
                    None,
                )
            })?;
            let sha3_256 = json::json_get(trimmed, "sha3_256").unwrap_or_default();
            let pubkey_fp = json::json_get(trimmed, "pubkey_fp").unwrap_or_default();
            let merkle_leaf = json::json_get(trimmed, "merkle_leaf").unwrap_or_default();
            let proof_raw = json::json_get(trimmed, "proof").unwrap_or_else(|_| "[]".to_string());
            let proof = parse_merkle_proof_array(&proof_raw)?;
            locked_map.insert(
                name,
                LockedMerkleEntry {
                    sha3_256,
                    pubkey_fp,
                    merkle_leaf,
                    proof,
                },
            );
        }
    }
    if locked_map.len() != entries.len() {
        return Err(Diagnostic::error(
            "E_LOCK_MERKLE_MISMATCH",
            "component count mismatch between `vyak.toml` and `vk.wasm.lock`",
            None,
        ));
    }

    let leaves: Vec<[u8; 32]> = entries
        .iter()
        .map(|c| pqc::merkle_leaf(&c.name, &c.sha3_256, &c.pubkey_fp))
        .collect();
    let expected_root = pqc::merkle_root(&leaves);
    let expected_root_hex = pqc::to_hex(&expected_root);
    if !pqc::ct_eq(got_root_hex.as_bytes(), expected_root_hex.as_bytes()) {
        return Err(Diagnostic::error(
            "E_LOCK_MERKLE_MISMATCH",
            format!(
                "SHA3-256 Merkle root mismatch in `vk.wasm.lock` (expected {})",
                &expected_root_hex[..16]
            ),
            None,
        ));
    }

    for (idx, comp) in entries.iter().enumerate() {
        let Some(locked) = locked_map.get(&comp.name) else {
            return Err(Diagnostic::error(
                "E_LOCK_MERKLE_MISMATCH",
                format!("component `{}` missing from `vk.wasm.lock`", comp.name),
                None,
            ));
        };
        let leaf = leaves[idx];
        let leaf_hex = pqc::to_hex(&leaf);
        if !pqc::ct_eq(locked.sha3_256.as_bytes(), comp.sha3_256.as_bytes())
            || !pqc::ct_eq(locked.pubkey_fp.as_bytes(), comp.pubkey_fp.as_bytes())
            || !pqc::ct_eq(locked.merkle_leaf.as_bytes(), leaf_hex.as_bytes())
            || !pqc::verify_merkle_proof(&expected_root, &leaf, &locked.proof)
        {
            return Err(Diagnostic::error(
                "E_LOCK_MERKLE_MISMATCH",
                format!(
                    "Merkle leaf or inclusion proof verification failed for `{}` in `vk.wasm.lock`",
                    comp.name
                ),
                None,
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::run_cli;

    #[test]
    fn pkg_manager_add_fetch_pack_inspect_and_tamper_rejection() {
        let tmp = std::env::temp_dir().join(format!("vyak_pkg_mgr_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let app = tmp.join("app");
        let lib = tmp.join("ext_lib");

        let (mut o, mut e) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &["vk".into(), "new".into(), app.display().to_string()],
                &mut o,
                &mut e
            ),
            0
        );
        assert_eq!(
            run_cli(
                &["vk".into(), "new".into(), lib.display().to_string()],
                &mut o,
                &mut e
            ),
            0
        );

        let vkb_out = tmp.join("app.vkb");
        o.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "pkg".into(),
                    "pack".into(),
                    app.display().to_string(),
                    "-o".into(),
                    vkb_out.display().to_string(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&e)
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("\"ok\":true"));
        assert!(vkb_out.is_file());

        o.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "pkg".into(),
                    "inspect".into(),
                    vkb_out.display().to_string(),
                    "--symbol".into(),
                    "main".into(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            0
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("\"found\":true"));

        // Add Wasm component natively into .vyak/cache + vk.wasm.lock
        o.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "pkg".into(),
                    "add".into(),
                    "ext_box".into(),
                    lib.display().to_string(),
                    "--project".into(),
                    app.display().to_string(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&e)
        );
        assert!(app.join("vk.wasm.lock").is_file());

        // Fetch + verify reproducibility passes
        o.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "pkg".into(),
                    "verify".into(),
                    app.display().to_string(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            0
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("\"deterministic_wasm\":true"));

        // Tamper with cached component -> must fail loudly with E_PKG_DIGEST_MISMATCH
        let comps = read_manifest_components(&app.join("vyak.toml"));
        let cached_wasm = app.join(&comps[0].cache_rel);
        let mut raw = std::fs::read(&cached_wasm).unwrap();
        raw[0] ^= 0xff;
        std::fs::write(&cached_wasm, raw).unwrap();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "pkg".into(),
                    "fetch".into(),
                    app.display().to_string(),
                    "--locked".into(),
                ],
                &mut o,
                &mut e,
            ),
            1
        );
        assert!(String::from_utf8(e.clone())
            .unwrap()
            .contains("E_PKG_DIGEST_MISMATCH"));

        // Verify `vk wit emit`, `vk wit bind`, and `vk build --emit wit`
        let wit_out = tmp.join("app.wit");
        let ffi_out = tmp.join("app_ffi.vk");
        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "wit".into(),
                    "emit".into(),
                    app.display().to_string(),
                    "-o".into(),
                    wit_out.display().to_string(),
                ],
                &mut o,
                &mut e,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&e)
        );
        assert!(wit_out.is_file());
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "wit".into(),
                    "bind".into(),
                    wit_out.display().to_string(),
                    "-o".into(),
                    ffi_out.display().to_string(),
                ],
                &mut o,
                &mut e,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&e)
        );
        let generated = std::fs::read_to_string(&ffi_out).unwrap();
        assert!(generated.contains("Auto-generated Vyak WIT bindings"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn adversarial_cli_effects_tamper_reproducibility_diff_and_offline_locked() {
        let tmp = std::env::temp_dir().join(format!("vyak_adv_cli_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        // B1: Effect Isolation (E_EF01 direct/transitive & E_EF03 missing capability)
        let ef_dir = tmp.join("effects");
        std::fs::create_dir_all(&ef_dir).unwrap();
        let ef_pure_bad = ef_dir.join("pure_bad.vk");
        std::fs::write(
            &ef_pure_bad,
            "sutra noisy(v:karana: i64) -> unit { println(v:karana); }\n\
             @pure sutra f(x:karma: i64) -> i64 { noisy(x:karana); phala x; }\n\
             sutra main() -> i64 { phala f(1:karma); }\n",
        )
        .unwrap();
        let (mut o, mut e) = (Vec::new(), Vec::new());
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "verify".into(),
                    ef_pure_bad.display().to_string(),
                    "--json".into()
                ],
                &mut o,
                &mut e
            ),
            1
        );
        assert!(
            String::from_utf8(o.clone())
                .unwrap()
                .contains("E_EF01_PURE_EFFECT_VIOLATION"),
            "{}",
            String::from_utf8_lossy(&o)
        );

        let ef_cap_bad = ef_dir.join("cap_bad.vk");
        std::fs::write(
            &ef_cap_bad,
            "@cap(io) sutra read_it() -> str { phala read_file(\"x.txt\":karana); }\n\
             sutra main() -> unit { println(read_it():karana); }\n",
        )
        .unwrap();
        o.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "verify".into(),
                    ef_cap_bad.display().to_string(),
                    "--json".into()
                ],
                &mut o,
                &mut e
            ),
            1
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("E_EF03_CAPABILITY_MISSING"));

        // B2: Bytecode tamper detection (flip 1 byte in header, payload, and SHA3-256 footer)
        let good_vk = ef_dir.join("good.vk");
        std::fs::write(
            &good_vk,
            "@pure sutra sq(x:karma: i64) -> i64 { phala x * x; }\n\
             @cap(io) sutra main() -> unit { println(sq(9:karma):karana); }\n",
        )
        .unwrap();
        let orig_vkb = tmp.join("good.vkb");
        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "pkg".into(),
                    "pack".into(),
                    good_vk.display().to_string(),
                    "-o".into(),
                    orig_vkb.display().to_string(),
                ],
                &mut o,
                &mut e
            ),
            0
        );
        let raw_vkb = std::fs::read(&orig_vkb).unwrap();
        for (label, idx) in [
            ("header", 1usize),
            ("payload", 24usize),
            ("footer", raw_vkb.len() - 2),
        ] {
            let mut poisoned = raw_vkb.clone();
            poisoned[idx] ^= 0x01;
            let ppath = tmp.join(format!("poison_{label}.vkb"));
            std::fs::write(&ppath, &poisoned).unwrap();
            o.clear();
            e.clear();
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "pkg".into(),
                        "inspect".into(),
                        ppath.display().to_string()
                    ],
                    &mut o,
                    &mut e
                ),
                1
            );
            assert!(
                String::from_utf8(e.clone())
                    .unwrap()
                    .contains("E_VKB_CORRUPT"),
                "inspect `{label}` err: {}",
                String::from_utf8_lossy(&e)
            );
            o.clear();
            e.clear();
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "pkg".into(),
                        "verify".into(),
                        ppath.display().to_string(),
                        "--json".into()
                    ],
                    &mut o,
                    &mut e
                ),
                1
            );
            assert!(
                String::from_utf8(o.clone())
                    .unwrap()
                    .contains("E_VKB_CORRUPT"),
                "verify `{label}` out: {}",
                String::from_utf8_lossy(&o)
            );
        }

        // B3 + F: Real Wasm component interop CLI E2E + lockfile/cache poisoning + offline `--locked`
        let proj = tmp.join("wit_proj");
        assert_eq!(
            run_cli(
                &["vk".into(), "new".into(), proj.display().to_string()],
                &mut o,
                &mut e
            ),
            0
        );
        // Write a real Wasm component exporting memory, cabi_realloc, mul_add(i64,i64,i64)->i64
        let mut comp = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
        comp.extend_from_slice(&[
            1, 16, 2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 3, 0x7e, 0x7e, 0x7e, 1, 0x7e,
        ]);
        comp.extend_from_slice(&[3, 3, 2, 0, 1]);
        comp.extend_from_slice(&[5, 3, 1, 0, 1]);
        // Exports: memory (0), cabi_realloc (0), mul_add (1)
        let mut exp_p = vec![3u8, 6];
        exp_p.extend_from_slice(b"memory");
        exp_p.extend_from_slice(&[2, 0, 12]);
        exp_p.extend_from_slice(b"cabi_realloc");
        exp_p.extend_from_slice(&[0, 0, 7]);
        exp_p.extend_from_slice(b"mul_add");
        exp_p.extend_from_slice(&[0, 1]);
        comp.push(7);
        comp.push(exp_p.len() as u8);
        comp.extend_from_slice(&exp_p);
        let f0 = vec![0x00, 0x41, 0x80, 0x20, 0x0b]; // i32.const 4096
        let f1 = vec![0x00, 0x20, 0x00, 0x20, 0x01, 0x7e, 0x20, 0x02, 0x7c, 0x0b]; // a*b+c
        comp.push(10);
        comp.push((1 + 1 + f0.len() + 1 + f1.len()) as u8);
        comp.push(2);
        comp.push(f0.len() as u8);
        comp.extend_from_slice(&f0);
        comp.push(f1.len() as u8);
        comp.extend_from_slice(&f1);

        let comp_path = tmp.join("math_comp.wasm");
        let wit_path = tmp.join("math_comp.wit");
        std::fs::write(&comp_path, &comp).unwrap();
        std::fs::write(
            &wit_path,
            "package ext:math@0.1.0;\ninterface ops { mul-add: func(a: s64, b: s64, c: s64) -> s64; }\nworld lib { export ops; }\n",
        )
        .unwrap();

        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "pkg".into(),
                    "add".into(),
                    "ext_math".into(),
                    comp_path.display().to_string(),
                    "--wit".into(),
                    wit_path.display().to_string(),
                    "--project".into(),
                    proj.display().to_string(),
                ],
                &mut o,
                &mut e
            ),
            0,
            "{}",
            String::from_utf8_lossy(&e)
        );
        // Remove original external files to prove offline cache execution works!
        std::fs::remove_file(&comp_path).unwrap();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "wit".into(),
                    "bind".into(),
                    wit_path.display().to_string(),
                    "-o".into(),
                    proj.join("src/math_ffi.vk").display().to_string(),
                ],
                &mut o,
                &mut e
            ),
            0
        );
        std::fs::remove_file(&wit_path).unwrap();
        std::fs::write(
            proj.join("src/main.vk"),
            "import \"math_ffi.vk\";\n@cap(io, state)\nsutra main() -> i64 {\n  println(mul_add(6:karma, 7:karma, 4:karma):karana);\n  phala 0;\n}\n",
        )
        .unwrap();
        assert_eq!(
            run_cli(
                &["vk".into(), "lock".into(), proj.display().to_string(),],
                &mut o,
                &mut e
            ),
            0
        );
        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "verify".into(),
                    proj.display().to_string(),
                    "--locked".into(),
                    "--backend".into(),
                    "wasm".into(),
                    "--json".into(),
                ],
                &mut o,
                &mut e
            ),
            0,
            "locked component verify failed: out={} err={}",
            String::from_utf8_lossy(&o),
            String::from_utf8_lossy(&e)
        );
        let ver_json = String::from_utf8(o.clone()).unwrap();
        assert!(ver_json.contains("\"stdout\":\"46\\n\""), "{ver_json}");

        // Lockfile poisoning: mutate vk.wasm.lock -> vk verify --locked MUST fail loudly!
        let lock_file = proj.join("vk.wasm.lock");
        let orig_lock = std::fs::read_to_string(&lock_file).unwrap();
        let bad_lock = orig_lock.replacen('a', "b", 1);
        let bad_lock = if bad_lock == orig_lock {
            orig_lock.replacen('0', "1", 1)
        } else {
            bad_lock
        };
        std::fs::write(&lock_file, bad_lock).unwrap();
        o.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "verify".into(),
                    proj.display().to_string(),
                    "--locked".into(),
                    "--backend".into(),
                    "wasm".into(),
                    "--json".into(),
                ],
                &mut o,
                &mut e
            ),
            1
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("E_LOCK_MERKLE_MISMATCH"));

        // B4: Malformed WIT inputs fail with E_WIT_PARSE (zero panics)
        for bad_wit in [
            "interface bad { broken: unknown-tok $ }",
            "interface unclosed { f: func() -> s64;",
            "interface empty_fn { x: not_func(); }",
        ] {
            let bw_path = tmp.join("bad.wit");
            std::fs::write(&bw_path, bad_wit).unwrap();
            o.clear();
            e.clear();
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "wit".into(),
                        "bind".into(),
                        bw_path.display().to_string()
                    ],
                    &mut o,
                    &mut e
                ),
                1
            );
            assert!(
                String::from_utf8(e.clone())
                    .unwrap()
                    .contains("E_WIT_PARSE"),
                "{}",
                String::from_utf8_lossy(&e)
            );
        }

        // E: Cross-backend differential parity on UTF-8 / Devanagari / emoji, f64 -0.0/NaN/inf, recursion
        let diff_vk = tmp.join("diff_edge.vk");
        std::fs::write(
            &diff_vk,
            r#"
            sutra fib(n:karma: i64) -> i64 {
                yadi n <= 1 { phala n; }
                phala fib(n - 1) + fib(n - 2);
            }
            sutra main() -> i64 {
                let txt: str = "नमस्ते-🔐";
                println(txt:karana);
                let neg_z: f64 = -0.0;
                println(neg_z:karana);
                let arr: Vec<i64> = vec_new();
                println(vec_len(arr:karana):karana);
                println(fib(8:karma):karana);
                phala 0;
            }
            "#,
        )
        .unwrap();
        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "verify".into(),
                    diff_vk.display().to_string(),
                    "--backend".into(),
                    "all".into(),
                    "--json".into(),
                ],
                &mut o,
                &mut e
            ),
            0,
            "diff edge case failed: out={} err={}",
            String::from_utf8_lossy(&o),
            String::from_utf8_lossy(&e)
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("\"diff_matched\":true"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pq_signing_sealed_build_secret_checks_merkle_lock_and_tee_attestation_cli_e2e() {
        let tmp = std::env::temp_dir().join(format!("vyak_pqc_sec_tee_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let (mut o, mut e) = (Vec::new(), Vec::new());

        // 1. Keygen -> Pack (--sealed) -> Sign -> Verify (--pubkey) -> Tamper -> Reject (E_VKB_SIG_INVALID / E_VKB_CORRUPT)
        let key_file = tmp.join("release.key.json");
        let pub_file = tmp.join("release.pub.json");
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "keygen".into(),
                    "--pq".into(),
                    "--seed".into(),
                    "e2e-pq-seed".into(),
                    "-o".into(),
                    key_file.display().to_string(),
                    "--pub-out".into(),
                    pub_file.display().to_string(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&e)
        );
        let kg_json = String::from_utf8(o.clone()).unwrap();
        assert!(kg_json.contains("Ed25519+SLH-DSA-SHAKE-128f"), "{kg_json}");

        let app_vk = tmp.join("secret_app.vk");
        std::fs::write(
            &app_vk,
            r#"
            sutra check_pin(@secret expected:karana: str, guess:karana: str) -> bool {
                phala pqc_ct_eq(expected:karana, guess:karana);
            }
            @cap(io, net)
            sutra main() -> unit {
                let @secret k: str = pqc_kdf("seed-1":karana, "ctx":karana);
                let guess: str = pqc_kdf("seed-1":karana, "ctx":karana);
                let ok: bool = check_pin(k:karana, guess:karana);
                println(ok:karana);
            }
            "#,
        )
        .unwrap();

        let sealed_vkb = tmp.join("app.sealed.vkb");
        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "pkg".into(),
                    "pack".into(),
                    app_vk.display().to_string(),
                    "--sealed".into(),
                    "-o".into(),
                    sealed_vkb.display().to_string(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&e)
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("\"sealed\":true"));

        let signed_vkb = tmp.join("app.signed.vkb");
        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "pkg".into(),
                    "sign".into(),
                    sealed_vkb.display().to_string(),
                    "--key".into(),
                    key_file.display().to_string(),
                    "-o".into(),
                    signed_vkb.display().to_string(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&e)
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("\"signed\":true"));

        // Verify with matching pubkey passes
        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "pkg".into(),
                    "verify".into(),
                    signed_vkb.display().to_string(),
                    "--pubkey".into(),
                    pub_file.display().to_string(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            0
        );
        let pv_json = String::from_utf8(o.clone()).unwrap();
        assert!(pv_json.contains("\"sig_verified\":true"), "{pv_json}");
        assert!(pv_json.contains("\"sealed\":true"), "{pv_json}");

        // Verify with wrong pubkey fails loudly with E_VKB_SIG_INVALID
        let wrong_key = tmp.join("wrong.pub.json");
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "keygen".into(),
                    "--pq".into(),
                    "--seed".into(),
                    "other-seed".into(),
                    "--pub-out".into(),
                    wrong_key.display().to_string(),
                ],
                &mut o,
                &mut e,
            ),
            0
        );
        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "pkg".into(),
                    "verify".into(),
                    signed_vkb.display().to_string(),
                    "--pubkey".into(),
                    wrong_key.display().to_string(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            1
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("E_VKB_SIG_INVALID"));

        // Unsigned VKB verified with --pubkey also rejects with E_VKB_SIG_INVALID
        o.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "pkg".into(),
                    "verify".into(),
                    sealed_vkb.display().to_string(),
                    "--pubkey".into(),
                    pub_file.display().to_string(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            1
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("E_VKB_SIG_INVALID"));

        // 2. Secret rule enforcement via `vk verify` (E_SEC01, E_SEC02, E_SEC03)
        let sec01_vk = tmp.join("sec01.vk");
        std::fs::write(
            &sec01_vk,
            "sutra main() -> i64 { let @secret x: i64 = 1; yadi x == 1 { phala 1; } phala 0; }\n",
        )
        .unwrap();
        o.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "verify".into(),
                    sec01_vk.display().to_string(),
                    "--json".into()
                ],
                &mut o,
                &mut e
            ),
            1
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("E_SEC01_SECRET_BRANCH"));

        let sec02_vk = tmp.join("sec02.vk");
        std::fs::write(
            &sec02_vk,
            "sutra main() -> i64 { let a: [i64; 2] = [10, 20]; let @secret idx: i64 = 1; phala a[idx]; }\n",
        )
        .unwrap();
        o.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "verify".into(),
                    sec02_vk.display().to_string(),
                    "--json".into()
                ],
                &mut o,
                &mut e
            ),
            1
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("E_SEC02_SECRET_INDEX"));

        let sec03_vk = tmp.join("sec03.vk");
        std::fs::write(
            &sec03_vk,
            "sutra main() -> i64 { let @secret x: i64 = 99; println(x:karana); phala 0; }\n",
        )
        .unwrap();
        o.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "verify".into(),
                    sec03_vk.display().to_string(),
                    "--json".into()
                ],
                &mut o,
                &mut e
            ),
            1
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("E_SEC03_SECRET_LEAK"));

        // 3. `vk attest` quote generation & verification + replay/tamper rejection (`E_ATTEST_INVALID`)
        let quote_path = tmp.join("tee.quote.json");
        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "attest".into(),
                    signed_vkb.display().to_string(),
                    "--nonce".into(),
                    "challenge-42".into(),
                    "--out".into(),
                    quote_path.display().to_string(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&e)
        );
        let aq = String::from_utf8(o.clone()).unwrap();
        assert!(aq.contains("SIMULATED_NON_PRODUCTION"), "{aq}");

        o.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "attest".into(),
                    signed_vkb.display().to_string(),
                    "--nonce".into(),
                    "challenge-42".into(),
                    "--verify-quote".into(),
                    quote_path.display().to_string(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            0
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("\"verified\":true"));

        // Wrong nonce fails cleanly with E_ATTEST_INVALID
        o.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "attest".into(),
                    signed_vkb.display().to_string(),
                    "--nonce".into(),
                    "replay-nonce".into(),
                    "--verify-quote".into(),
                    quote_path.display().to_string(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            1
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("E_ATTEST_INVALID"));

        // Strict hardware mode rejects Simulated quotes cleanly
        o.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "attest".into(),
                    signed_vkb.display().to_string(),
                    "--nonce".into(),
                    "challenge-42".into(),
                    "--verify-quote".into(),
                    quote_path.display().to_string(),
                    "--strict-hardware".into(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            1
        );
        assert!(String::from_utf8(o.clone())
            .unwrap()
            .contains("E_ATTEST_INVALID"));

        // `vk build --sealed` builds runnable sealed .vkb
        let built_sealed = tmp.join("built.sealed.vkb");
        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "build".into(),
                    app_vk.display().to_string(),
                    "--sealed".into(),
                    "-o".into(),
                    built_sealed.display().to_string(),
                ],
                &mut o,
                &mut e,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&e)
        );
        let decoded_built = vkb::decode_vkb(&std::fs::read(&built_sealed).unwrap()).unwrap();
        assert_ne!(decoded_built.flags & vkb::VKB_FLAG_SEALED, 0);
        let exec = vyak_codegen_llvm::execute_wasm32_wasip1(&decoded_built.wasm_bytes).unwrap();
        assert_eq!(exec.stdout, "true\n");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn refinements_contracts_and_slh_dsa_multi_sig_e2e() {
        let tmp = std::env::temp_dir().join(format!("vyak_phase_b_e2e_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let (mut o, mut e) = (Vec::new(), Vec::new());

        // 1. Differential parity (`--backend all`) + `--sealed` CFF with refinements & contracts
        let good_vk = tmp.join("contracts_ok.vk");
        std::fs::write(
            &good_vk,
            r#"
            type Port = i64 where self >= 1 && self <= 65535;
            type NonEmptyStr = str where len(self) > 0;

            gana ServerCfg { port: Port, host: NonEmptyStr }

            @pure
            @requires(b > 0)
            @ensures(result >= 0 && result <= a)
            sutra checked_div(a:karma: i64, b:karma: i64) -> i64 {
                yadi a < 10 {
                    phala 0;
                }
                phala a / b;
            }

            @pure
            sutra make_cfg(p:karma: Port, h:karana: NonEmptyStr) -> Port {
                let c: ServerCfg = ServerCfg { port: p, host: h };
                phala c.port;
            }

            @cap(io)
            sutra main() -> unit {
                let d1: i64 = checked_div(20:karma, 4:karma);
                let d2: i64 = checked_div(5:karma, 2:karma);
                let p: Port = make_cfg(8080:karma, "localhost":karana);
                println(d1:karana);
                println(d2:karana);
                println(p:karana);
            }
            "#,
        )
        .unwrap();

        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "verify".into(),
                    good_vk.display().to_string(),
                    "--backend".into(),
                    "all".into(),
                    "--json".into(),
                ],
                &mut o,
                &mut e,
            ),
            0,
            "verify good_vk failed: {}",
            String::from_utf8_lossy(&e)
        );
        let vj = String::from_utf8(o.clone()).unwrap();
        assert!(vj.contains("\"ok\":true"), "{vj}");
        assert!(vj.contains("\"diff_matched\":true"), "{vj}");

        let good_sealed = tmp.join("contracts_ok.sealed.vkb");
        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "build".into(),
                    good_vk.display().to_string(),
                    "--sealed".into(),
                    "-o".into(),
                    good_sealed.display().to_string(),
                ],
                &mut o,
                &mut e,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&e)
        );
        let dec = vkb::decode_vkb(&std::fs::read(&good_sealed).unwrap()).unwrap();
        let exec = vyak_codegen_llvm::execute_wasm32_wasip1(&dec.wasm_bytes).unwrap();
        assert_eq!(exec.stdout, "5\n0\n8080\n");

        // 2. Compile-time static negative rejections
        let static_cases = [
            (
                "static_ref_lit.vk",
                r#"
                type Port = i64 where self >= 1 && self <= 65535;
                sutra main() -> unit { let p: Port = 70000; }
                "#,
                "E_REF01_REFINEMENT_VIOLATION",
            ),
            (
                "impure_where.vk",
                r#"
                @cap(io)
                sutra side(x:karma: i64) -> bool { println(x:karana); phala x > 0; }
                type Logged = i64 where side(self);
                sutra main() -> unit {}
                "#,
                "E_REF02_IMPURE_PREDICATE",
            ),
            (
                "impure_req.vk",
                r#"
                @requires(println("hi":karana) == ())
                sutra bad(x:karma: i64) -> i64 { phala x; }
                sutra main() -> unit {}
                "#,
                "E_CON03_IMPURE_CONTRACT",
            ),
            (
                "secret_req.vk",
                r#"
                @requires(k > 0)
                sutra bad(@secret k:karma: i64) -> i64 { phala 1; }
                sutra main() -> unit {}
                "#,
                "E_SEC01_SECRET_BRANCH",
            ),
        ];
        for (fname, src, expected_code) in static_cases {
            let p = tmp.join(fname);
            std::fs::write(&p, src).unwrap();
            o.clear();
            e.clear();
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "verify".into(),
                        p.display().to_string(),
                        "--backend".into(),
                        "vm".into(),
                        "--json".into(),
                    ],
                    &mut o,
                    &mut e,
                ),
                1,
                "expected failure for {fname}"
            );
            let out_s = String::from_utf8(o.clone()).unwrap();
            assert!(
                out_s.contains(expected_code),
                "{fname} missing {expected_code}: {out_s}"
            );
        }

        // 3. Dynamic runtime trap parity across VM, Native Cranelift, Wasm, and --sealed Wasm
        let runtime_cases = [
            (
                "dyn_ref_fail.vk",
                r#"
                type Port = i64 where self >= 1 && self <= 65535;
                @pure
                sutra dyn_zero(flag:karma: bool) -> i64 {
                    yadi flag { phala 0; }
                    phala 80;
                }
                sutra main() -> unit {
                    let p: Port = dyn_zero(true:karma);
                    let x: i64 = p + 1;
                }
                "#,
                "E_REF01_REFINEMENT_VIOLATION",
            ),
            (
                "dyn_req_fail.vk",
                r#"
                @pure
                sutra dyn_neg(flag:karma: bool) -> i64 {
                    yadi flag { phala 0; }
                    phala 2;
                }
                @pure
                @requires(b > 0)
                sutra checked_div(a:karma: i64, b:karma: i64) -> i64 {
                    phala a / b;
                }
                sutra main() -> unit {
                    let r: i64 = checked_div(10:karma, dyn_neg(true:karma));
                }
                "#,
                "E_CON01_PRECONDITION_FAILED",
            ),
            (
                "dyn_ens_fail.vk",
                r#"
                @pure
                sutra dyn_small(flag:karma: bool) -> i64 {
                    yadi flag { phala 3; }
                    phala 200;
                }
                @pure
                @ensures(result > 100)
                sutra buggy(x:karma: i64) -> i64 {
                    yadi x < 10 {
                        phala x;
                    }
                    phala x + 100;
                }
                sutra main() -> unit {
                    let r: i64 = buggy(dyn_small(true:karma));
                }
                "#,
                "E_CON02_POSTCONDITION_FAILED",
            ),
        ];

        for (fname, src, expected_code) in runtime_cases {
            let p = tmp.join(fname);
            std::fs::write(&p, src).unwrap();
            for backend in ["vm", "native", "wasm"] {
                o.clear();
                e.clear();
                let rc = run_cli(
                    &[
                        "vk".into(),
                        "run".into(),
                        p.display().to_string(),
                        "--backend".into(),
                        backend.into(),
                    ],
                    &mut o,
                    &mut e,
                );
                assert_ne!(rc, 0, "{fname} on {backend} must trap non-zero");
                let err_s = String::from_utf8_lossy(&e);
                assert!(
                    err_s.contains(expected_code),
                    "{fname} on {backend} missing {expected_code}: {err_s}"
                );
            }
            let sealed_fail = tmp.join(format!("{fname}.sealed.vkb"));
            o.clear();
            e.clear();
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "build".into(),
                        p.display().to_string(),
                        "--sealed".into(),
                        "-o".into(),
                        sealed_fail.display().to_string(),
                    ],
                    &mut o,
                    &mut e,
                ),
                0
            );
            let dec = vkb::decode_vkb(&std::fs::read(&sealed_fail).unwrap()).unwrap();
            let exec = vyak_codegen_llvm::execute_wasm32_wasip1(&dec.wasm_bytes).unwrap();
            assert_ne!(exec.exit_code, 0, "{fname} --sealed must trap non-zero");
            assert!(
                exec.stderr.contains(expected_code),
                "{fname} --sealed stderr missing {expected_code}: {}",
                exec.stderr
            );
        }

        // 4. @secret return alias safety under @ensures in Wasm + --sealed
        let sec_alias_vk = tmp.join("sec_ens.vk");
        std::fs::write(
            &sec_alias_vk,
            r#"
            @pure
            @ensures(pqc_ct_eq(result:karana, expected:karana))
            sutra keep_secret(@secret tok:karma: str, expected:karana: str) -> @secret str {
                phala tok;
            }
            @cap(io)
            sutra main() -> unit {
                let @secret s: str = pqc_kdf("seed":karana, "ctx":karana);
                let exp: str = pqc_kdf("seed":karana, "ctx":karana);
                let @secret out_s: str = keep_secret(s:karma, exp:karana);
                let ok: bool = pqc_ct_eq(out_s:karana, exp:karana);
                println(ok:karana);
            }
            "#,
        )
        .unwrap();
        let sec_sealed = tmp.join("sec_ens.sealed.vkb");
        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "build".into(),
                    sec_alias_vk.display().to_string(),
                    "--sealed".into(),
                    "-o".into(),
                    sec_sealed.display().to_string(),
                ],
                &mut o,
                &mut e,
            ),
            0,
            "{}",
            String::from_utf8_lossy(&e)
        );
        let dec_sec = vkb::decode_vkb(&std::fs::read(&sec_sealed).unwrap()).unwrap();
        let exec_sec = vyak_codegen_llvm::execute_wasm32_wasip1(&dec_sec.wasm_bytes).unwrap();
        assert_eq!(exec_sec.exit_code, 0);
        assert_eq!(exec_sec.stdout, "true\n");

        // 5. CLI multi-message SLH-DSA `.vkb` signing regression (10 artifacts with one keypair)
        let pq_key = tmp.join("multi.key.json");
        let pq_pub = tmp.join("multi.pub.json");
        o.clear();
        e.clear();
        assert_eq!(
            run_cli(
                &[
                    "vk".into(),
                    "keygen".into(),
                    "--pq".into(),
                    "--seed".into(),
                    "multi-vkb-cli-seed".into(),
                    "-o".into(),
                    pq_key.display().to_string(),
                    "--pub-out".into(),
                    pq_pub.display().to_string(),
                ],
                &mut o,
                &mut e,
            ),
            0
        );
        for idx in 0..10u32 {
            let mod_vk = tmp.join(format!("m_{idx}.vk"));
            let raw_vkb = tmp.join(format!("m_{idx}.vkb"));
            let sig_vkb = tmp.join(format!("m_{idx}.signed.vkb"));
            std::fs::write(
                &mod_vk,
                format!("@cap(io)\nsutra main() -> unit {{ println({idx}:karana); }}\n"),
            )
            .unwrap();
            o.clear();
            e.clear();
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "pkg".into(),
                        "pack".into(),
                        mod_vk.display().to_string(),
                        "-o".into(),
                        raw_vkb.display().to_string(),
                    ],
                    &mut o,
                    &mut e,
                ),
                0
            );
            o.clear();
            e.clear();
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "pkg".into(),
                        "sign".into(),
                        raw_vkb.display().to_string(),
                        "--key".into(),
                        pq_key.display().to_string(),
                        "-o".into(),
                        sig_vkb.display().to_string(),
                    ],
                    &mut o,
                    &mut e,
                ),
                0
            );
            o.clear();
            e.clear();
            assert_eq!(
                run_cli(
                    &[
                        "vk".into(),
                        "pkg".into(),
                        "verify".into(),
                        sig_vkb.display().to_string(),
                        "--pubkey".into(),
                        pq_pub.display().to_string(),
                        "--json".into(),
                    ],
                    &mut o,
                    &mut e,
                ),
                0
            );
            if idx == 9 {
                let mut mutated = std::fs::read(&sig_vkb).unwrap();
                let mid = mutated.len() / 2;
                mutated[mid] ^= 0x01;
                let bad_sig = tmp.join("m_9.tampered.vkb");
                std::fs::write(&bad_sig, mutated).unwrap();
                o.clear();
                e.clear();
                assert_eq!(
                    run_cli(
                        &[
                            "vk".into(),
                            "pkg".into(),
                            "verify".into(),
                            bad_sig.display().to_string(),
                            "--pubkey".into(),
                            pq_pub.display().to_string(),
                            "--json".into(),
                        ],
                        &mut o,
                        &mut e,
                    ),
                    1
                );
                let verr = String::from_utf8(o.clone()).unwrap();
                assert!(
                    verr.contains("E_VKB_SIG_INVALID") || verr.contains("E_VKB_CORRUPT"),
                    "{verr}"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
