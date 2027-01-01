#![forbid(unsafe_code)]

pub mod borrow;
pub mod contract;
pub mod dag;
pub mod effect;
pub mod escape;
pub mod ir;
pub mod lower;
pub mod opt;
pub mod secret;

use vyak_hir::HirProgram;
use vyak_span::Diagnostic;

pub use borrow::check_program_borrows;
pub use contract::verify_and_lower_contracts;
pub use dag::{build_block_dag, topological_order};
pub use effect::{verify_program_effects, EffectReport};
pub use escape::{analyze_escapes, dump_mir};
pub use ir::*;
pub use opt::{optimize_mir, OptLevel};
pub use secret::verify_program_secrets;

/// Lowers typed HIR into MIR, runs closure desugaring, constructs canonical basic-block Karaka DAGs,
/// enforces refinement predicates (`where`) and design-by-contract (`@requires` / `@ensures`),
/// verifies the 6-tag Karaka borrow checker (`[KR-01|P3b]`..`[KR-08|P3b]`, `[DG-02|P3a]`),
/// enforces compile-time `@pure` / `@cap(...)` `decl_idx` effect isolation,
/// verifies `@secret` constant-time non-branching/non-indexing/non-leak rules,
/// and runs bounded escape analysis (`[RT-02|P3b]`).
pub fn lower_hir_to_mir(hir: &HirProgram) -> Result<MirProgram, Diagnostic> {
    lower_hir_to_mir_with_opt(hir, OptLevel::O0)
}

/// Lowers typed HIR into MIR, enforces all static/contract invariants, and runs deterministic
/// MIR optimization at `opt` (`O0 | O2 | O3`).
pub fn lower_hir_to_mir_with_opt(
    hir: &HirProgram,
    opt: OptLevel,
) -> Result<MirProgram, Diagnostic> {
    let mut mir = lower::lower_hir(hir)?;
    verify_and_lower_contracts(&mut mir)?;
    check_program_borrows(&mir)?;
    verify_program_effects(&mir)?;
    verify_program_secrets(&mut mir)?;
    optimize_mir(&mut mir, opt)?;
    analyze_escapes(&mut mir);
    Ok(mir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use vyak_hir::lower_program;
    use vyak_parser::parse_source;
    use vyak_span::{FileId, Span};

    #[test]
    fn dg01_cycle_detection_fails_with_e_dg01_cycle() {
        let edges = vec![(0, 1), (1, 2), (2, 0)];
        let err = topological_order(3, &edges, Span::DUMMY).expect_err("must detect cycle");
        assert_eq!(err.code, "E_DG01_CYCLE");
    }

    #[test]
    fn dg03_read_after_write_barrier_enforced() {
        let src = r#"
            sutra main() -> i64 {
                let x: i64 = 1;
                let r1: i64 = x:karana;
                x = 10;
                let r2: i64 = x:karana;
                phala r1 + r2;
            }
        "#;
        let ast = parse_source(FileId(0), src).unwrap();
        let hir = lower_program(&ast).unwrap();
        let mir = lower_hir_to_mir(&hir).unwrap();
        let main = mir.sutras.iter().find(|s| s.name == "main").unwrap();
        let order = &main.body.dag.topo_order;
        let pos_r1 = order.iter().position(|&d| d == 1).unwrap();
        let pos_write = order.iter().position(|&d| d == 2).unwrap();
        let pos_r2 = order.iter().position(|&d| d == 3).unwrap();
        assert!(pos_r1 < pos_write);
        assert!(pos_write < pos_r2);
    }

    #[test]
    fn dg04_effect_barrier_and_lowest_decl_idx_tie_break() {
        let src = r#"
            sutra main() -> i64 {
                let a: i64 = 1 / 0;
                let b: i64 = 2 / 0;
                println("first");
                println("second");
                phala a + b;
            }
        "#;
        let ast = parse_source(FileId(0), src).unwrap();
        let hir = lower_program(&ast).unwrap();
        let mir = lower_hir_to_mir(&hir).unwrap();
        let main = mir.sutras.iter().find(|s| s.name == "main").unwrap();
        let order = &main.body.dag.topo_order;
        assert!(order.iter().position(|&d| d == 0) < order.iter().position(|&d| d == 1));
        assert!(order.iter().position(|&d| d == 2) < order.iter().position(|&d| d == 3));
        assert!(order.iter().position(|&d| d == 3) < order.iter().position(|&d| d == 4));
    }

    #[test]
    fn gr02_closure_desugars_to_gana_env_and_sutra() {
        let src = r#"
            sutra main() -> i64 {
                let factor: i64 = 3;
                let mul = |x:karana: i64| -> i64 { phala x * factor; };
                phala mul(7);
            }
        "#;
        let ast = parse_source(FileId(0), src).unwrap();
        let hir = lower_program(&ast).unwrap();
        let mir = lower_hir_to_mir(&hir).unwrap();
        assert!(mir.ganas.iter().any(|g| g.is_closure_env));
        assert!(mir.sutras.iter().any(|s| s.is_closure_fn));
    }

    #[test]
    fn kr_nll_apadana_subview_unlocks_after_final_use() {
        let src = r#"
            gana Buf { data: str }
            sutra consume(b:karma: Buf) -> unit { }
            sutra main() -> unit {
                let b: Buf = Buf { data: "hello" };
                let view:karana = b.data:apadana;
                println(view:karana);
                consume(b:karma);
            }
        "#;
        let ast = parse_source(FileId(0), src).unwrap();
        let hir = lower_program(&ast).unwrap();
        lower_hir_to_mir(&hir).expect("NLL releases borrow after view final use");
    }

    #[test]
    fn rt02_bounded_escape_analysis_and_dump_mir() {
        let src = r#"
            gana Small { x: i64, y: i64 }
            gana Med { a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, g: i64, h: i64 }
            gana Huge {
                m1: Med, m2: Med, m3: Med, m4: Med, m5: Med
            }
            sutra mk() -> Med {
                phala Med { a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7, h: 8 };
            }
            sutra mk_huge() -> Huge {
                phala Huge { m1: mk(), m2: mk(), m3: mk(), m4: mk(), m5: mk() };
            }
            sutra main() -> i64 {
                let s: Small = Small { x: 1, y: 2 };
                let small_arr: [i64; 4] = [1, 2, 3, 4];
                let small_vec: Vec<i64> = vec_with_capacity(16);
                let big_vec: Vec<i64> = vec_with_capacity(100);
                let dyn_vec: Vec<i64> = vec_new();
                let huge: Huge = mk_huge();
                let big_arr: [Huge; 4] = [mk_huge(), mk_huge(), mk_huge(), mk_huge()];
                phala s.x + small_arr[0] + vec_len(small_vec:karana) + vec_len(big_vec:karana) + vec_len(dyn_vec:karana) + huge.m1.a + big_arr[0].m1.a;
            }
        "#;
        let ast = parse_source(FileId(0), src).unwrap();
        let hir = lower_program(&ast).unwrap();
        let mir = lower_hir_to_mir(&hir).unwrap();
        let dumped = dump_mir(&mir);
        assert!(dumped.contains("local s: ") && dumped.contains("[slot: stack]"));
        assert!(dumped.contains("local small_arr: ") && dumped.contains("[slot: stack]"));
        assert!(dumped.contains("local small_vec: ") && dumped.contains("[slot: stack]"));
        assert!(dumped.contains("local big_vec: ") && dumped.contains("[slot: arena]"));
        assert!(dumped.contains("local dyn_vec: ") && dumped.contains("[slot: arena]"));
        assert!(dumped.contains("local huge: ") && dumped.contains("[slot: arena]"));
        assert!(dumped.contains("local big_arr: ") && dumped.contains("[slot: arena]"));
    }

    #[test]
    fn dg02_order_independent_borrow_checking() {
        let src_a = r#"
            gana Item { v: i64 }
            sutra read_item(it:karana: Item) -> i64 { phala it.v; }
            sutra main() -> i64 {
                let a: Item = Item { v: 1 };
                let b: Item = Item { v: 2 };
                let x: i64 = read_item(a:karana);
                let y: i64 = read_item(b:karana);
                phala x + y;
            }
        "#;
        let src_b = r#"
            gana Item { v: i64 }
            sutra read_item(it:karana: Item) -> i64 { phala it.v; }
            sutra main() -> i64 {
                let b: Item = Item { v: 2 };
                let a: Item = Item { v: 1 };
                let y: i64 = read_item(b:karana);
                let x: i64 = read_item(a:karana);
                phala x + y;
            }
        "#;
        let m1 =
            lower_hir_to_mir(&lower_program(&parse_source(FileId(0), src_a).unwrap()).unwrap());
        let m2 =
            lower_hir_to_mir(&lower_program(&parse_source(FileId(0), src_b).unwrap()).unwrap());
        assert!(m1.is_ok() && m2.is_ok());
    }

    proptest! {
        #[test]
        fn prop_dag_topological_order_valid_and_deterministic(
            edge_pairs in proptest::collection::vec((0usize..8, 0usize..8), 0..16)
        ) {
            let acyclic: Vec<(usize, usize)> = edge_pairs
                .into_iter()
                .filter(|(a, b)| a < b)
                .collect();
            let order = topological_order(8, &acyclic, Span::DUMMY).expect("acyclic DAG succeeds");
            prop_assert_eq!(order.len(), 8);
            for (u, v) in acyclic {
                let pu = order.iter().position(|&x| x == u).unwrap();
                let pv = order.iter().position(|&x| x == v).unwrap();
                prop_assert!(pu < pv);
            }
        }
    }

    #[test]
    fn golden_kr_dg_rt02_contract() {
        let src = r#"
            gana Boxed { val: i64 }
            sutra bump(b:karana: Boxed, delta:karma: i64) -> i64 {
                phala b.val + delta;
            }
            sutra main() -> i64 {
                let item: Boxed = Boxed { val: 40 };
                let ans: i64 = bump(item:karana, 2:karma);
                phala ans;
            }
        "#;
        let prog = parse_source(FileId(0), src).expect("parse MIR golden");
        let hir = lower_program(&prog).expect("HIR MIR golden");
        let mir1 = lower_hir_to_mir(&hir).expect("MIR golden 1");
        let mir2 = lower_hir_to_mir(&hir).expect("MIR golden 2");
        let dump1 = dump_mir(&mir1);
        let dump2 = dump_mir(&mir2);
        assert_eq!(dump1, dump2);
        assert!(dump1.contains("sutra main("));
        assert!(dump1.contains("local item:"));
        assert!(dump1.contains("[slot: stack]"));
        assert!(dump1.contains("dag[decl_idx=0]"));

        let move_err_src = r#"
            gana Token { id: i64 }
            sutra consume(t:karma: Token) -> i64 { phala t.id; }
            sutra main() -> i64 {
                let tok: Token = Token { id: 7 };
                let a: i64 = consume(tok:karma);
                let b: i64 = consume(tok:karma);
                phala a + b;
            }
        "#;
        let mir_err = lower_hir_to_mir(
            &lower_program(&parse_source(FileId(0), move_err_src).unwrap()).unwrap(),
        )
        .unwrap_err();
        assert_eq!(mir_err.code, "E_KR02_USE_AFTER_MOVE");
    }

    #[test]
    fn refinement_and_contract_mir_checks_and_lowering() {
        // Static constant folding rejects invalid refined let, const, call arg, struct field, and phala return
        let static_let_bad = r#"
            type Port = i64 where self >= 1 && self <= 65535;
            sutra main() -> i64 {
                let p: Port = 0;
                phala p;
            }
        "#;
        let err = lower_hir_to_mir(
            &lower_program(&parse_source(FileId(0), static_let_bad).unwrap()).unwrap(),
        )
        .unwrap_err();
        assert_eq!(err.code, "E_REF01_REFINEMENT_VIOLATION");

        let static_str_bad = r#"
            type NonEmptyStr = str where len(self) > 0;
            sutra main() -> i64 {
                let s: NonEmptyStr = "";
                phala len(s);
            }
        "#;
        let err_s = lower_hir_to_mir(
            &lower_program(&parse_source(FileId(0), static_str_bad).unwrap()).unwrap(),
        )
        .unwrap_err();
        assert_eq!(err_s.code, "E_REF01_REFINEMENT_VIOLATION");

        let impure_pred = r#"
            @cap(io)
            sutra log_ok(x:karma: i64) -> bool {
                println(x:karana);
                phala x > 0;
            }
            type LoggedPos = i64 where log_ok(self);
            sutra main() -> i64 {
                phala 0;
            }
        "#;
        let err_imp = lower_hir_to_mir(
            &lower_program(&parse_source(FileId(0), impure_pred).unwrap()).unwrap(),
        )
        .unwrap_err();
        assert_eq!(err_imp.code, "E_REF02_IMPURE_PREDICATE");

        let impure_contract = r#"
            @requires(write_file("a":karana, "b":karana) == ())
            sutra bad(x:karma: i64) -> i64 { phala x; }
            sutra main() -> i64 { phala bad(1); }
        "#;
        let err_con = lower_hir_to_mir(
            &lower_program(&parse_source(FileId(0), impure_contract).unwrap()).unwrap(),
        )
        .unwrap_err();
        assert_eq!(err_con.code, "E_CON03_IMPURE_CONTRACT");

        // Secret branching in contract is still rejected by constant-time verifier
        let sec_contract = r#"
            @requires(k > 0)
            sutra use_k(k:karma: @secret i64) -> i64 { phala 1; }
            sutra main() -> i64 { phala 0; }
        "#;
        let err_sec = lower_hir_to_mir(
            &lower_program(&parse_source(FileId(0), sec_contract).unwrap()).unwrap(),
        )
        .unwrap_err();
        assert_eq!(err_sec.code, "E_SEC01_SECRET_BRANCH");

        // Multi-exit @ensures lowers Assert before every Phala
        let valid = r#"
            type Port = i64 where self >= 1 && self <= 65535;
            @pure
            @requires(b > 0)
            @ensures(result >= 0 && result <= a)
            sutra safe_div(a:karma: i64, b:karma: i64) -> i64 {
                yadi a == 0 {
                    phala 0;
                }
                phala a / b;
            }
            sutra main() -> i64 {
                let p: Port = 8080;
                phala safe_div(p, 2);
            }
        "#;
        let mir =
            lower_hir_to_mir(&lower_program(&parse_source(FileId(0), valid).unwrap()).unwrap())
                .expect("valid contracts lower cleanly");
        let sd = mir.sutras.iter().find(|s| s.name == "safe_div").unwrap();
        assert!(sd.body.nodes.iter().any(|n| matches!(
            &n.stmt,
            MirStmt::Assert {
                kind: ContractKind::Requires,
                ..
            }
        )));
        let yadi_then_asserts = sd
            .body
            .nodes
            .iter()
            .filter_map(|n| match &n.stmt {
                MirStmt::Yadi { then_blk, .. } => Some(then_blk),
                _ => None,
            })
            .flat_map(|b| &b.nodes)
            .filter(|n| {
                matches!(
                    &n.stmt,
                    MirStmt::Assert {
                        kind: ContractKind::Ensures,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(yadi_then_asserts, 1);
    }

    #[test]
    fn mir_optimizer_inlines_elides_redundant_guards_and_preserves_unproven_and_secret() {
        let src = r#"
            type Port = i64 where self >= 1 && self <= 65535;

            @pure
            @requires(p >= 1 && delta >= 0 && delta <= 10)
            @ensures(result >= 2)
            sutra bump_port(p:karma: Port, delta:karma: i64) -> Port {
                phala p + delta;
            }

            @pure
            sutra dead_and_fold() -> i64 {
                let unused: i64 = 123 + 456;
                yadi false {
                    phala 999;
                }
                phala 40 + 2;
            }

            @pure
            sutra caller_proven(n:karma: Port, d:karma: i64) -> i64 {
                yadi d >= 1 && d <= 5 {
                    let next: i64 = bump_port(n:karma, d:karma);
                    phala next;
                }
                phala n;
            }

            @pure
            sutra caller_unproven(x:karma: i64) -> i64 {
                phala bump_port(x:karma, 1:karma);
            }

            sutra use_secret(@secret k:karma: str) -> @secret str {
                let @secret dead_copy: str = k;
                phala k;
            }
        "#;
        let prog = parse_source(FileId(0), src).unwrap();
        let hir = lower_program(&prog).unwrap();
        let mir_o0 = lower_hir_to_mir_with_opt(&hir, OptLevel::O0).unwrap();
        let mir_o3_a = lower_hir_to_mir_with_opt(&hir, OptLevel::O3).unwrap();
        let mir_o3_b = lower_hir_to_mir_with_opt(&hir, OptLevel::O3).unwrap();
        assert_eq!(dump_mir(&mir_o3_a), dump_mir(&mir_o3_b));

        // 1. Dead pure let & `yadi false` eliminated and `40 + 2` folded to `42`
        let df = mir_o3_a
            .sutras
            .iter()
            .find(|s| s.name == "dead_and_fold")
            .unwrap();
        assert_eq!(df.body.nodes.len(), 1);
        assert!(matches!(
            &df.body.nodes[0].stmt,
            MirStmt::Phala {
                value: Some(MirExpr {
                    kind: MirExprKind::Int(42),
                    ..
                }),
                ..
            }
        ));

        // 2. Proven caller inlines `bump_port` and elides redundant guards on proven `n` and `d in [1,5]`
        let cp_o0 = mir_o0
            .sutras
            .iter()
            .find(|s| s.name == "caller_proven")
            .unwrap();
        let cp_o3 = mir_o3_a
            .sutras
            .iter()
            .find(|s| s.name == "caller_proven")
            .unwrap();
        assert!(count_calls_in_block(&cp_o0.body) > 0);
        assert_eq!(count_calls_in_block(&cp_o3.body), 0);

        // 3. Unproven caller keeps entry/ret guards (`x` is unconstrained `i64`)!
        let cu_o3 = mir_o3_a
            .sutras
            .iter()
            .find(|s| s.name == "caller_unproven")
            .unwrap();
        let unproven_asserts = count_asserts_in_block(&cu_o3.body);
        assert!(
            unproven_asserts >= 2,
            "must retain unproven guards: {unproven_asserts}"
        );

        // 4. Secret local is NEVER stripped by DCE
        let sec_o3 = mir_o3_a
            .sutras
            .iter()
            .find(|s| s.name == "use_secret")
            .unwrap();
        assert!(sec_o3.body.nodes.iter().any(
            |n| matches!(&n.stmt, MirStmt::Let { name, is_secret: true, .. } if name == "dead_copy")
        ));
    }

    fn count_calls_in_block(blk: &MirBlock) -> usize {
        blk.nodes
            .iter()
            .map(|n| match &n.stmt {
                MirStmt::Let { init, .. } => {
                    usize::from(matches!(init.kind, MirExprKind::CallSutra { .. }))
                }
                MirStmt::Phala { value: Some(v), .. } => {
                    usize::from(matches!(v.kind, MirExprKind::CallSutra { .. }))
                }
                MirStmt::Yadi {
                    then_blk, else_blk, ..
                } => {
                    count_calls_in_block(then_blk)
                        + else_blk.as_ref().map_or(0, count_calls_in_block)
                }
                _ => 0,
            })
            .sum()
    }

    fn count_asserts_in_block(blk: &MirBlock) -> usize {
        blk.nodes
            .iter()
            .map(|n| match &n.stmt {
                MirStmt::Assert { .. } => 1,
                MirStmt::Yadi {
                    then_blk, else_blk, ..
                } => {
                    count_asserts_in_block(then_blk)
                        + else_blk.as_ref().map_or(0, count_asserts_in_block)
                }
                MirStmt::Chakra { body, .. } => count_asserts_in_block(body),
                _ => 0,
            })
            .sum()
    }

    #[test]
    fn mir_concurrency_effect_secret_and_borrow_checks() {
        let ok_src = r#"
            @cap(io, clock, rng)
            sutra main() -> i64 {
                let ch: Chan<i64> = chan<i64>(2);
                let seed: i64 = rng_i64();
                let t0: i64 = clock_now_ns();
                scope {
                    let t1 = spawn {
                        send(ch:karana, 10:karma);
                        println("worker");
                        phala seed - seed;
                    };
                    let v: i64 = recv(ch:karana);
                    join(t1:karma);
                    phala;
                }
                phala t0 - t0;
            }
        "#;
        let _ = ok_src;
        let valid_src = r#"
            @cap(io, clock, rng)
            sutra main() -> i64 {
                let ch: Chan<i64> = chan<i64>(2);
                let r: i64 = rng_i64();
                let ts: i64 = clock_now_ns();
                let total: i64 = 0;
                scope {
                    let t1 = spawn {
                        send(ch:karana, 42:karma);
                        println("task");
                        phala r - r;
                    };
                    total = recv(ch:karana) + join(t1:karma);
                }
                phala total + (ts - ts);
            }
        "#;
        let ast = parse_source(FileId(0), valid_src).unwrap();
        let hir = lower_program(&ast).unwrap();
        let mir = lower_hir_to_mir_with_opt(&hir, OptLevel::O3).expect("valid conc + caps + O3");
        let rep = verify_program_effects(&mir).expect("effects ok");
        assert_ne!(rep.world_mask & crate::effect::CAP_CLOCK, 0);
        assert_ne!(rep.world_mask & crate::effect::CAP_RNG, 0);

        // Double move into two spawned tasks fails E_KR02_USE_AFTER_MOVE
        let double_move = r#"
            sutra main() -> i64 {
                let v: Vec<i64> = vec_new();
                scope {
                    let t1 = spawn { phala vec_len(v:karma); };
                    let t2 = spawn { phala vec_len(v:karma); };
                    join(t1:karma);
                    join(t2:karma);
                }
                phala 0;
            }
        "#;
        let dm_hir = lower_program(&parse_source(FileId(0), double_move).unwrap()).unwrap();
        assert_eq!(
            lower_hir_to_mir(&dm_hir).unwrap_err().code,
            "E_KR02_USE_AFTER_MOVE"
        );

        // Secret sent over channel or captured into spawned task fails E_SEC03_SECRET_LEAK
        let sec_chan = r#"
            sutra main() -> i64 {
                let @secret k: str = "secret";
                let ch: Chan<str> = chan<str>(2);
                send(ch:karana, k:karma);
                phala 0;
            }
        "#;
        let sc_hir = lower_program(&parse_source(FileId(0), sec_chan).unwrap()).unwrap();
        assert_eq!(
            lower_hir_to_mir(&sc_hir).unwrap_err().code,
            "E_SEC03_SECRET_LEAK"
        );

        // Clock capability missing under @pure fails E_EF01
        let pure_clk = r#"
            @pure
            sutra main() -> i64 {
                phala clock_now_ns();
            }
        "#;
        let pc_hir = lower_program(&parse_source(FileId(0), pure_clk).unwrap()).unwrap();
        assert_eq!(
            lower_hir_to_mir(&pc_hir).unwrap_err().code,
            "E_EF01_PURE_EFFECT_VIOLATION"
        );
    }
}
