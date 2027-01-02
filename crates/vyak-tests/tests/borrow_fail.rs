#![forbid(unsafe_code)]

use vyak_hir::lower_program;
use vyak_mir::lower_hir_to_mir;
use vyak_parser::parse_source;
use vyak_span::FileId;

fn compile_expect_err(src: &str) -> &'static str {
    let ast = parse_source(FileId(0), src).expect("parse ok");
    let hir = lower_program(&ast).expect("hir ok");
    lower_hir_to_mir(&hir)
        .expect_err("expected borrow checker error")
        .code
}

#[test]
fn borrow_fail_kr01_karta_conflict() {
    // [KR-01|P3b]
    let src = r#"
        sutra pair(a:karta: Vec<i64>, b:karana: Vec<i64>) -> unit { }
        sutra main() -> unit {
            let v: Vec<i64> = vec_new();
            pair(v:karta, v:karana);
        }
    "#;
    assert_eq!(compile_expect_err(src), "E_KR01_KARTA_CONFLICT");
}

#[test]
fn borrow_fail_kr02_use_after_move() {
    // [KR-02|P3b]
    let src = r#"
        gana Boxed { val: i64 }
        sutra take(b:karma: Boxed) -> unit { }
        sutra main() -> i64 {
            let b: Boxed = Boxed { val: 7 };
            take(b:karma);
            phala b.val;
        }
    "#;
    assert_eq!(compile_expect_err(src), "E_KR02_USE_AFTER_MOVE");
}

#[test]
fn borrow_fail_kr04_sampradana_transfer_invalidates_source() {
    // [KR-04|P3b]
    let src = r#"
        gana Boxed { val: i64 }
        sutra main() -> i64 {
            let a: Boxed = Boxed { val: 1 };
            let b: Boxed = a:sampradana;
            phala a.val + b.val;
        }
    "#;
    assert_eq!(compile_expect_err(src), "E_KR02_USE_AFTER_MOVE");
}

#[test]
fn borrow_fail_kr05_apadana_locks_source_against_move_and_karta() {
    // [KR-05|P3b]
    let src = r#"
        gana Buf { data: str }
        sutra take(b:karma: Buf) -> unit { }
        sutra main() -> unit {
            let b: Buf = Buf { data: "hello" };
            let view:karana = b.data:apadana;
            take(b:karma);
            println(view:karana);
        }
    "#;
    assert_eq!(compile_expect_err(src), "E_KR05_BORROWED_MOVE");
}

#[test]
fn borrow_fail_kr06_return_borrow_and_borrowed_closure() {
    let src_param = r#"
        sutra bad(s:karana: str) -> str {
            phala s;
        }
    "#;
    assert_eq!(compile_expect_err(src_param), "E_KR06_RETURN_BORROW");

    let src_closure = r#"
        sutra make_reader() -> sutra() -> i64 {
            let v: Vec<i64> = vec_new();
            let c = || -> i64 { phala vec_len(v:karana); };
            phala c;
        }
    "#;
    assert_eq!(compile_expect_err(src_closure), "E_KR06_RETURN_BORROW");
}

#[test]
fn borrow_fail_kr07_maybe_moved_in_branch() {
    let src = r#"
        gana Boxed { val: i64 }
        sutra take(b:karma: Boxed) -> unit { }
        sutra main() -> i64 {
            let b: Boxed = Boxed { val: 5 };
            yadi true {
                take(b:karma);
            }
            phala b.val;
        }
    "#;
    assert_eq!(compile_expect_err(src), "E_KR07_MAYBE_MOVED");
}

#[test]
fn borrow_fail_kr08_move_in_chakra_loop() {
    let src = r#"
        gana Boxed { val: i64 }
        sutra take(b:karma: Boxed) -> unit { }
        sutra main() -> unit {
            let b: Boxed = Boxed { val: 5 };
            chakra true {
                take(b:karma);
            }
        }
    "#;
    assert_eq!(compile_expect_err(src), "E_KR08_MOVE_IN_LOOP");
}
