#![forbid(unsafe_code)]

pub mod compiler;
pub mod parallel;
pub mod repl;
pub mod vm;

use vyak_hir::lower_program;
use vyak_mir::{lower_hir_to_mir_with_opt, MirProgram, OptLevel};
use vyak_parser::ast::Program;
use vyak_parser::{parse_source, resolve_std_imports};
use vyak_span::{Diagnostic, SourceMap};

pub use compiler::{compile_mir, BytecodeModule};
pub use parallel::{run_ast_parallel, run_mir_parallel, run_source_parallel};
pub use repl::ReplSession;
pub use vm::{
    execute_module, execute_module_with_mode, format_value, Value, VmExecMode, VmOutput,
    VmReplayOutcome,
};
pub use vyak_span::attest;

/// Compiles Vyak source code through Lexer -> Parser -> HIR -> MIR (`O0`).
pub fn compile_to_mir(file_name: &str, source: &str) -> Result<MirProgram, Diagnostic> {
    compile_to_mir_with_opt(file_name, source, OptLevel::O0)
}

/// Compiles Vyak source code through Lexer -> Parser -> HIR -> MIR at `opt`.
pub fn compile_to_mir_with_opt(
    file_name: &str,
    source: &str,
    opt: OptLevel,
) -> Result<MirProgram, Diagnostic> {
    let mut sm = SourceMap::new();
    let fid = sm.add_file(file_name, source);
    let ast = resolve_std_imports(parse_source(fid, source)?, &mut sm)?;
    compile_ast_to_mir_with_opt(&ast, opt)
}

/// Compiles a pre-parsed Vyak AST through HIR -> MIR (`O0`).
pub fn compile_ast_to_mir(ast: &Program) -> Result<MirProgram, Diagnostic> {
    compile_ast_to_mir_with_opt(ast, OptLevel::O0)
}

/// Compiles a pre-parsed Vyak AST through HIR -> MIR at `opt`.
pub fn compile_ast_to_mir_with_opt(ast: &Program, opt: OptLevel) -> Result<MirProgram, Diagnostic> {
    let hir = lower_program(ast)?;
    lower_hir_to_mir_with_opt(&hir, opt)
}

/// Compiles and executes Vyak source code on the register bytecode VM (`[RT-03|P4]`).
pub fn run_source(file_name: &str, source: &str) -> Result<VmOutput, Diagnostic> {
    let mir = compile_to_mir(file_name, source)?;
    let module = compile_mir(&mir)?;
    Ok(execute_module(&module))
}

/// Compiles and executes a pre-parsed Vyak AST on the register bytecode VM.
pub fn run_ast(ast: &Program) -> Result<VmOutput, Diagnostic> {
    let mir = compile_ast_to_mir(ast)?;
    let module = compile_mir(&mir)?;
    Ok(execute_module(&module))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rt03_ryu_float_formatting_and_checked_overflow_exit_101() {
        let src_floats = r#"
            sutra main() -> unit {
                let neg_zero: f64 = -0.0;
                let nan_v: f64 = 0.0 / 0.0;
                let inf_v: f64 = 1.0 / 0.0;
                let ninf_v: f64 = -1.0 / 0.0;
                println(neg_zero:karana);
                println(nan_v:karana);
                println(inf_v:karana);
                println(ninf_v:karana);
                println(3.25:karana);
            }
        "#;
        let out = run_source("floats.vk", src_floats).expect("run floats");
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, "0.0\nNaN\ninf\n-inf\n3.25\n");

        let src_ovf = r#"
            sutra main() -> i64 {
                let a: i64 = 9223372036854775807;
                phala a + 1;
            }
        "#;
        let ovf_out = run_source("overflow.vk", src_ovf).expect("compiles");
        assert_eq!(ovf_out.exit_code, 101);
        assert!(ovf_out.stderr.contains("overflow"));
    }

    #[test]
    fn vm_executes_closures_loops_and_ganas() {
        let src = r#"
            gana Pair { a: i64, b: i64 }
            sutra main() -> unit {
                let p: Pair = Pair { a: 3, b: 4 };
                let mul = |x:karana: i64| -> i64 { phala x * p.b; };
                let sum: i64 = 0;
                let i: i64 = 1;
                chakra i <= 3 {
                    sum = sum + mul(i:karma);
                    i = i + 1;
                }
                println(sum:karana);
            }
        "#;
        let out = run_source("closures_loops.vk", src).expect("run");
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, "24\n");
    }

    #[test]
    fn repl_persists_bindings_across_evaluations() {
        let mut repl = ReplSession::new();
        assert_eq!(repl.eval("let x: i64 = 10;").unwrap(), "");
        assert_eq!(repl.eval("x + 5").unwrap(), "15\n");
        assert!(repl.eval("let bad: i64 = \"oops\";").is_err());
        assert_eq!(repl.eval("x * 2").unwrap(), "20\n");
    }

    #[test]
    fn parallel_karaka_dag_waves_match_sequential_and_panic_order() {
        let src = r#"
            sutra fib(n:karma: i64) -> i64 {
                yadi n <= 1 {
                    phala n;
                }
                phala fib(n - 1) + fib(n - 2);
            }
            sutra main() -> unit {
                let a: i64 = fib(10);
                let b: i64 = fib(11);
                println((a + b):karana);
            }
        "#;
        let seq = run_source("par_fib.vk", src).unwrap();
        let par = run_source_parallel("par_fib.vk", src).unwrap();
        assert_eq!(seq.exit_code, par.exit_code);
        assert_eq!(seq.stdout, par.stdout);
        assert_eq!(par.stdout, "144\n");

        let panic_src = r#"
            sutra main() -> i64 {
                let x: i64 = 10 / 0;
                let y: i64 = 9223372036854775807 + 1;
                phala x + y;
            }
        "#;
        let p_seq = run_source("par_panic.vk", panic_src).unwrap();
        let p_par = run_source_parallel("par_panic.vk", panic_src).unwrap();
        assert_eq!(p_seq.exit_code, 101);
        assert_eq!(p_par.exit_code, 101);
        assert!(p_par.stderr.contains("division by zero"));
    }

    #[test]
    fn golden_rt_phase_contract() {
        let src = r#"
            sutra compute(a:karma: i64, b:karana: i64) -> i64 {
                phala (a * 3) + b;
            }
            sutra main() -> unit {
                let x: i64 = compute(10:karma, 12:karana);
                println(x:karana);
            }
        "#;
        let seq = run_source("rt_golden.vk", src).expect("seq RT golden");
        let par = run_source_parallel("rt_golden.vk", src).expect("par RT golden");
        assert_eq!(seq.exit_code, 0);
        assert_eq!(par.exit_code, 0);
        assert_eq!(seq.stdout, "42\n");
        assert_eq!(par.stdout, "42\n");

        let overflow_src = "sutra main() -> i64 { phala 9223372036854775807 + 1; }";
        let ov = run_source("rt_overflow.vk", overflow_src).expect("trap result");
        assert_eq!(ov.exit_code, 101);
        assert!(!ov.stderr.is_empty());
    }

    #[test]
    fn vm_deterministic_concurrency_deadlock_and_offline_vktr_replay() {
        let src = r#"
            @cap(io, clock, rng)
            sutra main() -> i64 {
                let ch1: Chan<i64> = chan<i64>(2);
                let ch2: Chan<i64> = chan<i64>(2);
                let r: i64 = rng_i64();
                let ts: i64 = clock_now_ns();
                scope {
                    let t1 = spawn {
                        let i: i64 = 0;
                        let acc: i64 = 0;
                        chakra i < 35 {
                            acc = acc + i;
                            yadi i % 10 == 0 {
                                yield_task();
                            }
                            i = i + 1;
                        }
                        send(ch1:karana, acc:karma);
                        phala 2;
                    };
                    let t2 = spawn {
                        let v: i64 = recv(ch1:karana);
                        send(ch2:karana, v + 5);
                    };
                    let out: i64 = recv(ch2:karana) + join(t1:karma);
                    join(t2:karma);
                    println(out:karana);
                }
                println(r:karana);
                println(ts:karana);
                phala 0;
            }
        "#;
        let mir = compile_to_mir("vm_conc_rec.vk", src).unwrap();
        let module = compile_mir(&mir).unwrap();
        let rec1 = execute_module_with_mode(
            &module,
            VmExecMode::Record {
                backend_id: 0,
                program_sha3_256: [0x11u8; 32],
            },
        );
        let rec2 = execute_module_with_mode(
            &module,
            VmExecMode::Record {
                backend_id: 0,
                program_sha3_256: [0x11u8; 32],
            },
        );
        assert_eq!(rec1.output.exit_code, 0);
        // Live runs differ in RNG/clock lines
        assert_ne!(rec1.output.stdout, rec2.output.stdout);

        let tr = rec1.trace.expect("recorded trace");
        let rep = execute_module_with_mode(
            &module,
            VmExecMode::Replay {
                trace: tr.clone(),
                stop_at_step: None,
            },
        );
        // Offline replay reproduces live stdout bit-for-bit!
        assert_eq!(rep.output.exit_code, rec1.output.exit_code);
        assert_eq!(rep.output.stdout, rec1.output.stdout);

        // Step-by-step replay stops before end
        let stepped = execute_module_with_mode(
            &module,
            VmExecMode::Replay {
                trace: tr,
                stop_at_step: Some(2),
            },
        );
        assert_eq!(stepped.stopped_at_step, Some(2));
        assert!(stepped.output.stdout.len() < rec1.output.stdout.len());

        // Deadlock detection
        let dl_src = r#"
            sutra main() -> i64 {
                let ch: Chan<i64> = chan<i64>(1);
                scope {
                    let t = spawn { let _x = recv(ch:karana); };
                    let _y = recv(ch:karana);
                    join(t:karma);
                }
                phala 0;
            }
        "#;
        let dl_out = run_source("vm_dl.vk", dl_src).unwrap();
        assert_eq!(dl_out.exit_code, 101);
        assert!(dl_out.stderr.contains("E_CONC03_DEADLOCK"));
    }
}
