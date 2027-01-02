#![forbid(unsafe_code)]

use std::io::Cursor;
use std::path::PathBuf;
use std::process::Command;

fn run_vk(args: &[&str]) -> (i32, String, String) {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push("vk".to_string());
    for &a in args {
        full.push(a.to_string());
    }
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = vyak_cli::run_cli(&full, &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

fn lsp_frame(msg: &str) -> Vec<u8> {
    format!("Content-Length: {}\r\n\r\n{}", msg.len(), msg).into_bytes()
}

#[test]
fn e2e_full_compiler_toolchain_and_backends() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target")
        .join(format!("vyak_e2e_suite_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let lib_dir = root.join("cryptoutil");
    let app_dir = root.join("secure_app");
    std::fs::create_dir_all(lib_dir.join("src")).unwrap();

    // 1. Dependency package with std/pqc + custom helper
    std::fs::write(
        lib_dir.join("vyak.toml"),
        "[package]\nname = \"cryptoutil\"\nversion = \"0.1.0\"\nentry = \"src/lib.vk\"\n",
    )
    .unwrap();
    std::fs::write(
        lib_dir.join("src/lib.vk"),
        r#"import "std/pqc";

sutra wrap_payload(who:karana: str, body:karana: str) -> str {
    let doc1: str = json_set("{\"v\":1}":karana, "from":karana, json_quote(who:karana):karana);
    let doc2: str = json_set(doc1:karana, "msg":karana, json_quote(body:karana):karana);
    phala doc2;
}
"#,
    )
    .unwrap();

    // 2. Scaffold app with `vk new` and wire `[dependencies]`
    let (rc, out, err) = run_vk(&["new", &app_dir.display().to_string()]);
    assert_eq!(rc, 0, "vk new failed: {err}");
    assert!(out.contains("created Vyak project"), "{out}");

    std::fs::write(
        app_dir.join("vyak.toml"),
        "[package]\nname = \"secure_app\"\nversion = \"0.1.0\"\nentry = \"src/main.vk\"\n\n[dependencies]\ncryptoutil = { path = \"../cryptoutil\" }\n",
    )
    .unwrap();

    let main_vk = r#"import "@cryptoutil";

sutra main() -> i64 {
    let kem_kp: PqKeyPair = pq_kem_pair("e2e-kem-seed":karana);
    let sign_kp: PqKeyPair = pq_sign_pair("e2e-sign-seed":karana);
    let bundle: str = pqc_kem_encaps(kem_kp.pk:karana, "e2e-nonce":karana);
    let ss: str = pqc_kem_decaps(kem_kp.sk:karana, pqc_kem_ct(bundle:karana):karana);
    yadi !pqc_ct_eq(ss:karana, pqc_kem_ss(bundle:karana):karana) {
        phala 1;
    }

    let key: str = pqc_kdf(ss:karana, "e2e-aead":karana);
    let payload: str = wrap_payload("alice":karana, "e2e-v08":karana);
    let env: PqEnvelope = pq_seal_envelope(
        key:karana,
        "n1":karana,
        "epoch=8":karma,
        payload:karana,
        sign_kp.sk:karana
    );
    let opened: Result<str, str> = pq_open_envelope(key:karana, "n1":karana, sign_kp.pk:karana, env:karana);
    let plain: str = result_unwrap_or(opened:karana, "err":karma);

    let stack: Vec<i64> = vec_new();
    vec_push(stack:karta, 10);
    vec_push(stack:karta, 42);
    let top: i64 = vec_pop(stack:karta);
    let b: bytes = bytes_from_str(str_replace(plain:karana, "v08":karana, "v0.8":karana):karana);
    let hex_len: i64 = str_len(bytes_to_hex(b:karana):karana);
    println(i64_to_str(top + hex_len):karana);
    phala 0;
}
"#;
    std::fs::write(app_dir.join("src/main.vk"), main_vk).unwrap();
    std::fs::write(
        app_dir.join("tests/e2e.vk"),
        "// expect-exit: 0\n// expect-stdout: 112\nimport \"../src/main.vk\";\n",
    )
    .unwrap();
    // 10 + (35 bytes * 2 hex chars = 70) -> Wait: `{"v":1,"from":"alice","msg":"e2e-v0.8"}` is 39 bytes!
    // Check dynamic expected stdout by formatting + running first, or check exact byte count:
    let expected_json = "{\"v\":1,\"from\":\"alice\",\"msg\":\"e2e-v0.8\"}";
    let expected_val = 42 + (expected_json.len() * 2);
    std::fs::write(
        app_dir.join("tests/e2e.vk"),
        format!(
            "// expect-exit: 0\n// expect-stdout: {expected_val}\nimport \"../src/main.vk\";\n"
        ),
    )
    .unwrap();

    // 3. `vk fmt` + `vk fmt --check`
    let (rc, _, err) = run_vk(&["fmt", &app_dir.join("src/main.vk").display().to_string()]);
    assert_eq!(rc, 0, "vk fmt failed: {err}");
    let (rc, _, err) = run_vk(&[
        "fmt",
        &app_dir.join("src/main.vk").display().to_string(),
        "--check",
    ]);
    assert_eq!(rc, 0, "vk fmt --check failed: {err}");

    // 4. `vk check --dump-mir --json` + `vk doc --json` + `vk explain --json` + `vk schema --json`
    let (rc, chk_out, err) = run_vk(&["check", &app_dir.display().to_string(), "--json"]);
    assert_eq!(rc, 0, "vk check failed: {err} {chk_out}");
    assert!(chk_out.contains("\"ok\":true"), "{chk_out}");

    let (rc, doc_out, err) = run_vk(&["doc", &app_dir.display().to_string(), "--json"]);
    assert_eq!(rc, 0, "vk doc failed: {err}");
    assert!(doc_out.contains("\"name\":\"wrap_payload\""), "{doc_out}");
    assert!(doc_out.contains("\"name\":\"PqEnvelope\""), "{doc_out}");

    let (rc, exp_out, _) = run_vk(&["explain", "E_KR05_BORROWED_MOVE", "--json"]);
    assert_eq!(rc, 0);
    assert!(exp_out.contains("good_example"), "{exp_out}");

    let (rc, sch_out, _) = run_vk(&["schema", "--json"]);
    assert_eq!(rc, 0);
    assert!(sch_out.contains("vec_pop"), "{sch_out}");
    assert!(sch_out.contains("json_set"), "{sch_out}");

    // 5. `vk lock --sign-seed` + `vk verify --locked --json` + tamper detection
    let (rc, lock_out, err) = run_vk(&[
        "lock",
        &app_dir.display().to_string(),
        "--sign-seed",
        "e2e-lock-signer",
        "--json",
    ]);
    assert_eq!(rc, 0, "vk lock failed: {err} {lock_out}");
    assert!(lock_out.contains("\"signed\":true"), "{lock_out}");

    let (rc, ver_out, err) = run_vk(&[
        "verify",
        &app_dir.display().to_string(),
        "--locked",
        "--json",
    ]);
    assert_eq!(rc, 0, "vk verify --locked failed: {err} {ver_out}");
    assert!(ver_out.contains("\"lockfile_verified\":true"), "{ver_out}");
    assert!(ver_out.contains("\"diff_matched\":true"), "{ver_out}");

    // Tamper dependency file and confirm `--locked` rejects with E_LOCKFILE_MISMATCH
    let orig_lib = std::fs::read_to_string(lib_dir.join("src/lib.vk")).unwrap();
    std::fs::write(
        lib_dir.join("src/lib.vk"),
        format!("{orig_lib}\n// tampered\n"),
    )
    .unwrap();
    let (rc, tamper_out, _) = run_vk(&[
        "verify",
        &app_dir.display().to_string(),
        "--locked",
        "--backend",
        "vm",
        "--json",
    ]);
    assert_eq!(
        rc, 1,
        "expected lockfile mismatch on tampered dep: {tamper_out}"
    );
    assert!(tamper_out.contains("E_LOCKFILE_MISMATCH"), "{tamper_out}");
    std::fs::write(lib_dir.join("src/lib.vk"), orig_lib).unwrap();

    // 6. Native binary build & execute + LLVM IR emit + pure-WASM PqEnvelope/FORS build
    let native_bin = root.join("secure_app_native");
    let (rc, _, err) = run_vk(&[
        "build",
        &app_dir.display().to_string(),
        "-o",
        &native_bin.display().to_string(),
    ]);
    assert_eq!(rc, 0, "native vk build failed: {err}");
    let run_native = Command::new(&native_bin).output().expect("exec native");
    assert!(run_native.status.success());
    assert_eq!(
        String::from_utf8_lossy(&run_native.stdout),
        format!("{expected_val}\n")
    );

    let ll_path = root.join("secure_app.ll");
    let (rc, _, err) = run_vk(&[
        "build",
        &app_dir.display().to_string(),
        "--emit",
        "llvm-ir",
        "-o",
        &ll_path.display().to_string(),
    ]);
    assert_eq!(rc, 0, "llvm-ir build failed: {err}");
    let ll = std::fs::read_to_string(&ll_path).unwrap();
    assert!(ll.contains("@vyak_rt_vec_pop"));
    assert!(ll.contains("@vyak_rt_pqc_aead_seal_ad"));

    // Pure-WASM build (FORS + PqEnvelope + json_set + vec_pop)
    let wasm_src = root.join("wasm_pqc.vk");
    let wasm_out = root.join("wasm_pqc.wasm");
    std::fs::write(
        &wasm_src,
        r#"import "std/pqc";
sutra main() -> i64 {
    let spk: str = pqc_sign_pk("wasm-e2e":karana);
    let ssk: str = pqc_sign_sk("wasm-e2e":karana);
    let key: str = pqc_kdf("wasm-e2e-k":karana, "hdr":karana);
    let env: PqEnvelope = pq_seal_envelope(key:karana, "n1":karana, "v=8":karma, "ok":karana, ssk:karana);
    let res: Result<str, str> = pq_open_envelope(key:karana, "n1":karana, spk:karana, env:karana);
    let kem: PqKeyPair = pq_kem_pair("wasm-kem-e2e":karana);
    let bdl: str = pqc_kem_encaps(kem.pk:karana, "ent":karana);
    let ss_a: str = pqc_kem_ss(bdl:karana);
    let ss_b: str = pqc_kem_decaps(kem.sk:karana, pqc_kem_ct(bdl:karana):karana);
    let kem_ok: bool = pqc_ct_eq(ss_a:karana, ss_b:karana);
    let s: Vec<i64> = vec_new();
    vec_push(s:karta, 7);
    let popped: i64 = vec_pop(s:karta);
    let ftxt: str = f64_to_str(3.25);
    yadi !kem_ok {
        println("kem mismatch");
    }
    println(str_concat(str_concat(result_unwrap_or(res:karana, "err":karma):karana, i64_to_str(popped):karana):karana, ftxt:karana):karana);
    phala 0;
}
"#,
    )
    .unwrap();
    let (rc, _, err) = run_vk(&[
        "build",
        &wasm_src.display().to_string(),
        "--target",
        "wasm32-wasip1",
        "-o",
        &wasm_out.display().to_string(),
    ]);
    assert_eq!(rc, 0, "wasm build failed: {err}");
    let wasm_bytes = std::fs::read(&wasm_out).unwrap();
    assert_eq!(&wasm_bytes[0..8], b"\0asm\x01\x00\x00\x00");
    vyak_codegen_llvm::validate_wasm32_module(&wasm_bytes).unwrap();

    // Vec<f64> VM vs native parity + negative vec_with_capacity panic check
    let fvec_src = root.join("fvec.vk");
    std::fs::write(
        &fvec_src,
        r#"sutra main() -> i64 {
    let vf: Vec<f64> = vec_with_capacity(4);
    vec_push(vf:karta, 1.5);
    vec_push(vf:karta, 2.25);
    let a: f64 = vec_get(vf:karana, 0);
    let b: f64 = vec_pop(vf:karta);
    println(f64_to_str(a + b):karana);
    phala 0;
}
"#,
    )
    .unwrap();
    for backend in ["vm", "native", "wasm"] {
        let (rc, out, err) =
            run_vk(&["run", &fvec_src.display().to_string(), "--backend", backend]);
        assert_eq!(rc, 0, "Vec<f64> failed on {backend}: {err}");
        assert_eq!(out, "3.75\n", "Vec<f64> stdout mismatch on {backend}");
    }
    let neg_cap_src = root.join("neg_cap.vk");
    std::fs::write(
        &neg_cap_src,
        "sutra main() -> i64 { let v: Vec<i64> = vec_with_capacity(-5); phala vec_len(v:karana); }\n",
    )
    .unwrap();
    for backend in ["vm", "native", "wasm"] {
        let (rc, _, err) = run_vk(&[
            "run",
            &neg_cap_src.display().to_string(),
            "--backend",
            backend,
        ]);
        assert_ne!(rc, 0, "negative capacity must panic on {backend}");
        assert!(
            err.contains("capacity") || rc == 101,
            "unexpected panic info on {backend}: rc={rc} err={err}"
        );
    }

    // 3-way VM + native + WASM live verification of wasm_pqc.vk
    let (rc, v_out, err) = run_vk(&[
        "verify",
        &wasm_src.display().to_string(),
        "--backend",
        "all",
        "--json",
    ]);
    assert_eq!(
        rc, 0,
        "vk verify --backend all failed: err={err} out={v_out}"
    );
    assert!(v_out.contains("\"diff_matched\":true"), "{v_out}");
    assert!(v_out.contains("ok73.25"), "{v_out}");

    // 7. `vk test --backend all --json` (VM + native + WASM)
    let _ = std::fs::remove_file(app_dir.join("tests/smoke.vk"));
    let (rc, t_out, err) = run_vk(&[
        "test",
        &app_dir.join("tests").display().to_string(),
        "--backend",
        "all",
        "--json",
    ]);
    assert_eq!(rc, 0, "vk test --backend all failed: {err} {t_out}");
    assert!(t_out.contains("\"passed\":1,\"failed\":0"), "{t_out}");

    // 8. MCP & LSP stdio protocol E2E
    let app_q = vyak_span::json::json_quote(&app_dir.display().to_string());
    let mcp_req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"vyak_doc\",\"arguments\":{{\"path\":{app_q}}}}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"vyak_explain\",\"arguments\":{{\"code\":\"E_TY01\"}}}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{{\"name\":\"vyak_verify\",\"arguments\":{{\"path\":{app_q},\"locked\":true,\"backend\":\"vm\"}}}}}}\n"
    );
    let mut mcp_out = Vec::new();
    vyak_cli::mcp::serve_stdio(Cursor::new(mcp_req.into_bytes()), &mut mcp_out).unwrap();
    let mcp_str = String::from_utf8(mcp_out).unwrap();
    assert!(mcp_str.contains("vyak-mcp"), "{mcp_str}");
    assert!(mcp_str.contains("wrap_payload"), "{mcp_str}");
    assert!(mcp_str.contains("E_TY01_NO_IMPLICIT_CAST"), "{mcp_str}");
    assert!(mcp_str.contains("lockfile_verified"), "{mcp_str}");

    let mut lsp_in = Vec::new();
    lsp_in.extend_from_slice(&lsp_frame(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    ));
    lsp_in.extend_from_slice(&lsp_frame(
        r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///e2e.vk","languageId":"vyak","version":1,"text":"sutra main() -> i64 {\n  let v: Vec<i64> = vec_new();\n  vec_push(v:karta, 1);\n  let x: i64 = vec_pop(v:karta);\n  phala x;\n}\n"}}}"#,
    ));
    lsp_in.extend_from_slice(&lsp_frame(
        r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///e2e.vk"},"position":{"line":3,"character":17}}}"#,
    ));
    lsp_in.extend_from_slice(&lsp_frame(
        r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/completion","params":{"textDocument":{"uri":"file:///e2e.vk"},"position":{"line":2,"character":2}}}"#,
    ));
    lsp_in.extend_from_slice(&lsp_frame(
        r#"{"jsonrpc":"2.0","id":4,"method":"shutdown","params":null}"#,
    ));
    let mut lsp_out = Vec::new();
    vyak_lsp::serve_stdio(Cursor::new(lsp_in), &mut lsp_out).unwrap();
    let lsp_str = String::from_utf8(lsp_out).unwrap();
    assert!(lsp_str.contains("vec_pop<T>"), "{lsp_str}");
    assert!(
        lsp_str.contains("Pops and returns the last element"),
        "{lsp_str}"
    );

    let _ = std::fs::remove_dir_all(&root);
}
