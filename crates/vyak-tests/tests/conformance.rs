#![forbid(unsafe_code)]

use vyak_lexer::{lex, Keyword, PrimType, TokenKind, Vibhakti};
use vyak_parser::ast::{ExprKind, Item, Stmt};
use vyak_parser::parse_source;
use vyak_span::FileId;

#[test]
fn conformance_gr01_keywords_and_primitives() {
    let src = "sutra gana pratyahara anuvritti apavada pratishedha yadi anyatha chakra phala let const as \
               i32 i64 u32 u64 f64 bool str bytes unit";
    let toks = lex(FileId(0), src).expect("GR-01 lex");
    assert_eq!(toks[0].kind, TokenKind::Keyword(Keyword::Sutra));
    assert_eq!(toks[12].kind, TokenKind::Keyword(Keyword::As));
    assert_eq!(toks[13].kind, TokenKind::Prim(PrimType::I32));
    assert_eq!(toks[21].kind, TokenKind::Prim(PrimType::Unit));
}

#[test]
fn conformance_gr02_aggregates_and_closures() {
    let src = r#"
        gana Point { x: f64, y: f64 }
        pratyahara Shape { Circle(f64), Rect(f64, f64) }
        sutra main() -> i64 {
            let a: [i64; 2] = [1, 2];
            let v: Vec<i64> = vec_new();
            let c = |x:karana| -> i64 { phala x; };
            phala c(a[0]:karana);
        }
    "#;
    let prog = parse_source(FileId(0), src).expect("GR-02 parse");
    assert_eq!(prog.items.len(), 3);
}

#[test]
fn conformance_gr03_gr04_vibhakti_tags_and_temporaries() {
    let src = r#"
        sutra main() -> unit {
            let a = 1;
            let b = 2;
            let c = 3;
            let d = 4;
            let e = 5;
            let f = 6;
            demo(a:karta, b:karma, c:karana, d:sampradana, e:apadana, f:adhikarana, 42);
        }
    "#;
    let prog = parse_source(FileId(0), src).expect("GR-03/GR-04 parse");
    if let Item::Sutra(s) = &prog.items[0] {
        if let Stmt::Expr { expr, .. } = &s.body.stmts[6] {
            if let ExprKind::Call { args, .. } = &expr.kind {
                assert_eq!(args[0].role, Some(Vibhakti::Karta));
                assert_eq!(args[1].role, Some(Vibhakti::Karma));
                assert_eq!(args[2].role, Some(Vibhakti::Karana));
                assert_eq!(args[3].role, Some(Vibhakti::Sampradana));
                assert_eq!(args[4].role, Some(Vibhakti::Apadana));
                assert_eq!(args[5].role, Some(Vibhakti::Adhikarana));
                assert_eq!(args[6].role, None);
                return;
            }
        }
    }
    panic!("unexpected AST shape");
}

#[test]
fn conformance_gr05_utf8_devanagari_identifiers() {
    let src = "sutra गणना(मानः:karana: i64) -> i64 { phala मानः; }";
    let prog = parse_source(FileId(0), src).expect("GR-05 parse");
    if let Item::Sutra(s) = &prog.items[0] {
        assert_eq!(s.name, "गणना");
        assert_eq!(s.params[0].name, "मानः");
    } else {
        panic!("expected sutra");
    }
}

#[test]
fn conformance_ty01_ty02_ty03_ty04() {
    // TY-01: explicit cast works, implicit conversion rejected
    let bad_ty01 = "sutra main() -> i64 { let a: i32 = 1; let b: i64 = 2; phala a + b; }";
    let p_bad = parse_source(FileId(0), bad_ty01).unwrap();
    assert_eq!(
        vyak_hir::lower_program(&p_bad).unwrap_err().code,
        "E_TY01_NO_IMPLICIT_CAST"
    );

    // TY-02: @anuvritti context binding
    let ok_ty02 = r#"
        sutra add_ctx(@anuvritti ctx:karana: i64, x:karma: i64) -> i64 { phala x + ctx; }
        sutra main() -> i64 {
            let @anuvritti ctx: i64 = 10;
            phala add_ctx(5);
        }
    "#;
    let p_ok2 = parse_source(FileId(0), ok_ty02).unwrap();
    vyak_hir::lower_program(&p_ok2).expect("TY-02 passes");

    // TY-03: bitmask inline + spilled (> 64)
    let m64 = vyak_hir::Bitmask::from_indices(10, &[2, 5]);
    let m64_sup = vyak_hir::Bitmask::from_indices(10, &[1, 2, 5, 9]);
    assert!(m64.is_subset_of(&m64_sup));
    let m100 = vyak_hir::Bitmask::from_indices(100, &[0, 70]);
    let m100_sup = vyak_hir::Bitmask::from_indices(100, &[0, 64, 70, 99]);
    assert!(m100.is_subset_of(&m100_sup));

    // TY-04: Paribhasha dispatch + pratishedha
    let ok_ty04 = r#"
        const FAST: bool = true;
        pratishedha(FAST)
        @priority(10)
        sutra pick(x:karma: i64) -> i64 { phala x + 10; }
        @priority(1)
        sutra pick(x:karma: i64) -> i64 { phala x + 1; }
        sutra main() -> i64 { phala pick(5); }
    "#;
    let p_ok4 = parse_source(FileId(0), ok_ty04).unwrap();
    vyak_hir::lower_program(&p_ok4).expect("TY-04 passes");
}

#[test]
fn conformance_dg01_dg03_dg04_karaka_dag() {
    use vyak_span::Span;
    // DG-01: cycle detection
    assert_eq!(
        vyak_mir::topological_order(2, &[(0, 1), (1, 0)], Span::DUMMY)
            .unwrap_err()
            .code,
        "E_DG01_CYCLE"
    );

    // DG-02, DG-03 + DG-04: canonical topological order & deterministic tie-breaking by ascending decl_idx
    let order = vyak_mir::topological_order(4, &[(0, 2)], Span::DUMMY).unwrap();
    assert_eq!(order, vec![0, 1, 2, 3]);

    let src = r#"
        sutra main() -> i64 {
            let x: i64 = 1;
            let r1: i64 = x:karana;
            x = 2;
            let r2: i64 = x:karana;
            phala r1 + r2;
        }
    "#;
    let ast = parse_source(FileId(0), src).unwrap();
    let hir = vyak_hir::lower_program(&ast).unwrap();
    let mir = vyak_mir::lower_hir_to_mir(&hir).unwrap();
    assert_eq!(mir.sutras[0].body.nodes.len(), 5);
    assert_eq!(
        mir.sutras[0]
            .body
            .nodes
            .iter()
            .map(|n| n.decl_idx)
            .collect::<Vec<_>>(),
        mir.sutras[0].body.dag.topo_order
    );
}

#[test]
fn conformance_kr01_to_kr08_and_rt02_valid_patterns() {
    // Rules covered: KR-01, KR-02, KR-03, KR-04, KR-05, KR-06, KR-07, KR-08, DG-02, RT-02
    // Copy primitives can be reused after :karma, multiple :karana allowed,
    // NLL releases :apadana sub-view before move, re-init after branch move works, loop local moves work.
    let src = r#"
        gana Data { x: i64, label: str }
        sutra use_copy(a:karma: i64) -> i64 { phala a + 1; }
        sutra read_pair(a:karana: Data, b:karana: Data) -> i64 { phala a.x + b.x; }
        sutra consume(d:karma: Data) -> unit { }

        sutra main() -> i64 {
            let n: i64 = 10;
            let n2: i64 = use_copy(n:karma) + n;
            let d: Data = Data { x: n2, label: "ok" };
            let sum: i64 = read_pair(d:karana, d:karana);
            let sub:karana = d.label:apadana;
            println(sub:karana);
            yadi true {
                consume(d:karma);
            } anyatha {
                consume(d:karma);
            }
            d = Data { x: sum, label: "reinit" };
            let transferred: Data = d:sampradana;
            let small_vec: Vec<i64> = vec_with_capacity(8);
            phala transferred.x + vec_len(small_vec:karana);
        }
    "#;
    let ast = parse_source(FileId(0), src).unwrap();
    let hir = vyak_hir::lower_program(&ast).unwrap();
    let mir = vyak_mir::lower_hir_to_mir(&hir).unwrap();
    let dumped = vyak_mir::dump_mir(&mir);
    assert!(dumped.contains("[slot: stack]"));
}

#[test]
fn conformance_vm_executes_all_fixtures_and_rt03() {
    // [RT-03|P4]
    let cases = [
        ("01_arith_and_loops.vk", 0, "30\n", ""),
        ("02_ryu_floats.vk", 0, "0.0\nNaN\ninf\n-inf\n2.5\n", ""),
        ("03_checked_overflow_panic.vk", 101, "", "overflow"),
        ("04_gana_and_closures.vk", 0, "50\n", ""),
        ("05_paribhasha_dispatch.vk", 0, "42\n", ""),
        ("06_anuvritti_context.vk", 0, "123\n", ""),
        ("07_devanagari_utf8.vk", 0, "42\n", ""),
        (
            "08_deterministic_panic_order.vk",
            101,
            "",
            "division by zero",
        ),
        ("09_vec_and_nll_apadana.vk", 0, "vyak-nll\n2\n22\n", ""),
        (
            "10_v02_json_and_fs.vk",
            0,
            "true\ntrue\nvyak\n\"hi \\\"vyak\\\"\"\ntrue\nhello v0.2\nfalse\n",
            "",
        ),
        ("11_v02_extern_c_ffi.vk", 0, "42\n3.0\n", ""),
        ("12_v03_match_and_fields.vk", 0, "42\n", ""),
        ("13_v03_generics.vk", 0, "42\n", ""),
        (
            "14_v03_post_quantum_security.vk",
            0,
            "true\ntrue\ntrue\nfalse\ntrue\nfalse\nzero-gc-pqc\n",
            "",
        ),
        (
            "15_v03_generic_union_and_strings.vk",
            0,
            "true\n40\n22\n",
            "",
        ),
        (
            "16_v04_stdlib_and_hmac.vk",
            0,
            "42\nfalse\ntrue\ntrue\nstd\n9\n2.5\n279\n",
            "",
        ),
        (
            "17_v06_aead_ad_and_bytes_hex.vk",
            0,
            "true\nfalse\n5679616b2d5051\nVyak-PQ\nheader=1|aad-ok\n",
            "",
        ),
        (
            "18_v07_strings_json_set_and_pq_envelope.vk",
            0,
            "true\nfalse\nenvelope-secret\n{\"ver\":7,\"algo\":\"ML-KEM-512\"}\ntrue\ntrue\nvyak-v0.7\n",
            "",
        ),
        (
            "19_v08_vec_pop_clear_and_fors.vk",
            0,
            "30\n20\n1\n0\n42\ntrue\nfalse\n",
            "",
        ),
    ];

    let fixtures_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("conformance");

    for (name, exp_exit, exp_stdout, exp_stderr_sub) in cases {
        let src = std::fs::read_to_string(fixtures_dir.join(name))
            .unwrap_or_else(|e| panic!("failed to read fixture {name}: {e}"));
        let out = vyak_vm::run_source(name, &src)
            .unwrap_or_else(|e| panic!("compile error in {name}: {e}"));
        assert_eq!(out.exit_code, exp_exit, "exit code mismatch for {name}");
        assert_eq!(out.stdout, exp_stdout, "stdout mismatch for {name}");
        if !exp_stderr_sub.is_empty() {
            assert!(
                out.stderr.contains(exp_stderr_sub),
                "stderr `{}` missing `{exp_stderr_sub}` for {name}",
                out.stderr
            );
        }
    }

    let mut repl = vyak_vm::ReplSession::new();
    assert_eq!(repl.eval("let a: i64 = 7;").unwrap(), "");
    assert_eq!(repl.eval("a * 6").unwrap(), "42\n");
}

#[test]
fn conformance_rt01_adhikarana_arena_region() {
    // [RT-01|P5]
    let mut arena = vyak_rt::BumpArena::new();
    let cp = arena.checkpoint();
    let ptr = arena.alloc_raw(128, 16);
    assert!(!ptr.is_null());
    arena.reset_to(cp);
    assert_eq!(arena.checkpoint(), cp);
    let mark = vyak_rt::vyak_rt_region_enter();
    let v = vyak_rt::vyak_rt_vec_new(4);
    assert!(!v.is_null());
    vyak_rt::vyak_rt_region_exit(mark);
}

#[test]
fn conformance_cli_end_to_end_run_check_and_build() {
    let fixtures_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("conformance");
    let dev_vk = fixtures_dir.join("07_devanagari_utf8.vk");

    let mut out = Vec::new();
    let mut err = Vec::new();
    let rc_check = vyak_cli::run_cli(
        &[
            "vk".to_string(),
            "check".to_string(),
            dev_vk.display().to_string(),
            "--dump-mir".to_string(),
        ],
        &mut out,
        &mut err,
    );
    assert_eq!(rc_check, 0);
    assert!(String::from_utf8(out).unwrap().contains("dag[decl_idx="));

    let mut run_out = Vec::new();
    let mut run_err = Vec::new();
    let rc_run = vyak_cli::run_cli(
        &[
            "vk".to_string(),
            "run".to_string(),
            dev_vk.display().to_string(),
        ],
        &mut run_out,
        &mut run_err,
    );
    assert_eq!(rc_run, 0);
    assert_eq!(String::from_utf8(run_out).unwrap(), "42\n");

    let tmp_bin = std::env::temp_dir()
        .join(format!("vyak_e2e_cli_{}", std::process::id()))
        .with_extension(std::env::consts::EXE_EXTENSION);
    let mut b_out = Vec::new();
    let mut b_err = Vec::new();
    let rc_build = vyak_cli::run_cli(
        &[
            "vk".to_string(),
            "build".to_string(),
            dev_vk.display().to_string(),
            "-o".to_string(),
            tmp_bin.display().to_string(),
        ],
        &mut b_out,
        &mut b_err,
    );
    assert_eq!(
        rc_build,
        0,
        "vk build failed: {}",
        String::from_utf8_lossy(&b_err)
    );
    let exec = std::process::Command::new(&tmp_bin).output().unwrap();
    let _ = std::fs::remove_file(&tmp_bin);
    assert_eq!(exec.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&exec.stdout), "42\n");

    let tmp_ll = std::env::temp_dir().join(format!("vyak_e2e_{}.ll", std::process::id()));
    let mut ll_out = Vec::new();
    let mut ll_err = Vec::new();
    assert_eq!(
        vyak_cli::run_cli(
            &[
                "vk".to_string(),
                "build".to_string(),
                dev_vk.display().to_string(),
                "--emit".to_string(),
                "llvm-ir".to_string(),
                "-o".to_string(),
                tmp_ll.display().to_string(),
            ],
            &mut ll_out,
            &mut ll_err,
        ),
        0
    );
    let ll_text = std::fs::read_to_string(&tmp_ll).unwrap();
    let _ = std::fs::remove_file(&tmp_ll);
    assert!(ll_text.contains("define i32 @main()"));

    let tmp_wasm = std::env::temp_dir().join(format!("vyak_e2e_{}.wasm", std::process::id()));
    let mut w_out = Vec::new();
    let mut w_err = Vec::new();
    assert_eq!(
        vyak_cli::run_cli(
            &[
                "vk".to_string(),
                "build".to_string(),
                dev_vk.display().to_string(),
                "--target".to_string(),
                "wasm32-wasip1".to_string(),
                "-o".to_string(),
                tmp_wasm.display().to_string(),
            ],
            &mut w_out,
            &mut w_err,
        ),
        0
    );
    let wasm_bytes = std::fs::read(&tmp_wasm).unwrap();
    let _ = std::fs::remove_file(&tmp_wasm);
    assert_eq!(&wasm_bytes[0..4], b"\0asm");

    // Multi-file import module resolution across VM & Cranelift native
    let mod_dir = std::env::temp_dir().join(format!("vyak_mod_test_{}", std::process::id()));
    std::fs::create_dir_all(mod_dir.join("sub")).unwrap();
    std::fs::write(
        mod_dir.join("sub/shapes.vk"),
        "pratyahara BoxVal { Num(i64), Empty }\nsutra unwrap_or(b:karana: BoxVal, d:karma: i64) -> i64 {\n  let out: i64 = match b {\n    BoxVal::Num(n) => n,\n    _ => d,\n  };\n  phala out;\n}\n",
    )
    .unwrap();
    let entry_vk = mod_dir.join("main.vk");
    std::fs::write(
        &entry_vk,
        "import \"sub/shapes.vk\";\nsutra main() -> unit {\n  let v: BoxVal = BoxVal::Num(42);\n  println(unwrap_or(v:karana, 0):karana);\n}\n",
    )
    .unwrap();

    for backend in ["vm", "native"] {
        let mut m_out = Vec::new();
        let mut m_err = Vec::new();
        let m_rc = vyak_cli::run_cli(
            &[
                "vk".to_string(),
                "run".to_string(),
                entry_vk.display().to_string(),
                "--backend".to_string(),
                backend.to_string(),
            ],
            &mut m_out,
            &mut m_err,
        );
        assert_eq!(
            m_rc,
            0,
            "import run failed on {backend}: {}",
            String::from_utf8_lossy(&m_err)
        );
        assert_eq!(String::from_utf8(m_out).unwrap(), "42\n");
    }
    let _ = std::fs::remove_dir_all(&mod_dir);
}
