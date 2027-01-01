use crate::compiler::compile_mir;
use crate::vm::{execute_module, Value, VmOutput};
use std::collections::HashMap;
use vyak_hir::{SutraId, Ty};
use vyak_mir::{MirBlock, MirExpr, MirExprKind, MirProgram, MirStmt};
use vyak_span::{primitives, Diagnostic, Span};

/// Thread-safe value snapshot for parallel pure Karaka DAG wave execution.
#[derive(Debug, Clone)]
enum SendVal {
    I32(i32),
    I64(i64),
    U32(u32),
    U64(u64),
    F64(f64),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
    Unit,
}

impl SendVal {
    fn from_value(v: &Value) -> Option<Self> {
        match v {
            Value::I32(x) => Some(SendVal::I32(*x)),
            Value::I64(x) => Some(SendVal::I64(*x)),
            Value::U32(x) => Some(SendVal::U32(*x)),
            Value::U64(x) => Some(SendVal::U64(*x)),
            Value::F64(x) => Some(SendVal::F64(*x)),
            Value::Bool(x) => Some(SendVal::Bool(*x)),
            Value::Str(x) => Some(SendVal::Str(x.clone())),
            Value::Bytes(x) => Some(SendVal::Bytes(x.clone())),
            Value::Unit => Some(SendVal::Unit),
            _ => None,
        }
    }

    fn to_mir_expr(&self, ty: Ty, span: Span) -> MirExpr {
        let kind = match self {
            SendVal::I32(x) => MirExprKind::Int(*x as i64),
            SendVal::I64(x) => MirExprKind::Int(*x),
            SendVal::U32(x) => MirExprKind::Int(*x as i64),
            SendVal::U64(x) => MirExprKind::Int(*x as i64),
            SendVal::F64(x) => MirExprKind::Float(*x),
            SendVal::Bool(x) => MirExprKind::Bool(*x),
            SendVal::Str(x) => MirExprKind::Str(x.clone()),
            SendVal::Bytes(x) => MirExprKind::Bytes(x.clone()),
            SendVal::Unit => MirExprKind::Unit,
        };
        MirExpr { kind, ty, span }
    }
}

/// Executes a Vyak program using multi-threaded `std::thread::scope` across pure
/// dependency-free Karaka DAG waves (`MirDag::parallel_waves`), preserving `[DG-04|P3a]`
/// deterministic lowest-`decl_idx` panic priority.
pub fn run_source_parallel(file_name: &str, source: &str) -> Result<VmOutput, Diagnostic> {
    let mir = crate::compile_to_mir(file_name, source)?;
    run_mir_parallel(&mir)
}

/// Executes a pre-parsed Vyak AST in parallel Karaka DAG wave mode.
pub fn run_ast_parallel(ast: &vyak_parser::ast::Program) -> Result<VmOutput, Diagnostic> {
    let mir = crate::compile_ast_to_mir(ast)?;
    run_mir_parallel(&mir)
}

/// Executes an already-lowered `MirProgram` in parallel Karaka DAG wave mode.
pub fn run_mir_parallel(mir: &MirProgram) -> Result<VmOutput, Diagnostic> {
    let Some(main_sutra) = mir
        .sutras
        .iter()
        .find(|s| s.name == "main" && !s.is_closure_fn)
    else {
        return Ok(VmOutput {
            exit_code: primitives::PANIC_EXIT_CODE,
            stdout: String::new(),
            stderr: "panic: missing `sutra main`\n".to_string(),
            value: Value::Unit,
        });
    };

    let waves = main_sutra.body.dag.parallel_waves();
    let node_by_decl: HashMap<usize, &_> = main_sutra
        .body
        .nodes
        .iter()
        .map(|n| (n.decl_idx, n))
        .collect();

    let mut env: HashMap<String, (Ty, SendVal)> = HashMap::new();
    let mut prefix_stmts: Vec<vyak_mir::MirDagNode> = Vec::new();
    let mut stdout = String::new();

    for wave in waves {
        let can_parallel = wave.len() > 1
            && wave.iter().all(|decl| {
                node_by_decl.get(decl).is_some_and(|n| {
                    !n.is_effectful
                        && matches!(&n.stmt, MirStmt::Let { ty, .. } if is_send_ty(ty))
                        && all_free_vars_in_env(&n.stmt, &env, mir)
                })
            });

        if can_parallel {
            let mut results: Vec<(usize, String, Ty, Result<SendVal, String>)> =
                std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(wave.len());
                    for &decl in &wave {
                        let node = node_by_decl[&decl];
                        let MirStmt::Let {
                            name,
                            ty,
                            init,
                            span,
                            ..
                        } = &node.stmt
                        else {
                            unreachable!();
                        };
                        let mir_ref = mir;
                        let env_ref = &env;
                        handles.push(scope.spawn(move || {
                            let res = eval_pure_let_in_thread(mir_ref, env_ref, init, ty, *span);
                            (decl, name.clone(), ty.clone(), res)
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("worker panic"))
                        .collect()
                });

            results.sort_by_key(|(decl, _, _, _)| *decl);
            for (decl, name, ty, res) in results {
                match res {
                    Ok(sv) => {
                        let expr = sv.to_mir_expr(ty.clone(), Span::DUMMY);
                        env.insert(name.clone(), (ty.clone(), sv));
                        prefix_stmts.push(vyak_mir::MirDagNode {
                            decl_idx: decl,
                            stmt: MirStmt::Let {
                                name,
                                role: None,
                                ty,
                                is_secret: false,
                                ref_id: None,
                                init: expr,
                                span: Span::DUMMY,
                            },
                            accesses: Vec::new(),
                            is_effectful: false,
                            span: Span::DUMMY,
                        });
                    }
                    Err(err_stderr) => {
                        return Ok(VmOutput {
                            exit_code: primitives::PANIC_EXIT_CODE,
                            stdout,
                            stderr: err_stderr,
                            value: Value::Unit,
                        });
                    }
                }
            }
            continue;
        }

        // Sequential execution of remaining wave nodes
        for decl in wave {
            let node = node_by_decl[&decl].clone();
            if !node.is_effectful {
                if let MirStmt::Let {
                    name,
                    ty,
                    init,
                    span,
                    ..
                } = &node.stmt
                {
                    if is_send_ty(ty) && all_free_vars_in_env(&node.stmt, &env, mir) {
                        match eval_pure_let_in_thread(mir, &env, init, ty, *span) {
                            Ok(sv) => {
                                let expr = sv.to_mir_expr(ty.clone(), Span::DUMMY);
                                env.insert(name.clone(), (ty.clone(), sv));
                                prefix_stmts.push(vyak_mir::MirDagNode {
                                    decl_idx: decl,
                                    stmt: MirStmt::Let {
                                        name: name.clone(),
                                        role: None,
                                        ty: ty.clone(),
                                        is_secret: false,
                                        ref_id: None,
                                        init: expr,
                                        span: Span::DUMMY,
                                    },
                                    accesses: Vec::new(),
                                    is_effectful: false,
                                    span: Span::DUMMY,
                                });
                                continue;
                            }
                            Err(err_stderr) => {
                                return Ok(VmOutput {
                                    exit_code: primitives::PANIC_EXIT_CODE,
                                    stdout,
                                    stderr: err_stderr,
                                    value: Value::Unit,
                                });
                            }
                        }
                    }
                }
            }
            prefix_stmts.push(node);
        }
    }

    // Run final assembled sequential MIR (with parallel waves already folded into constants)
    let mut final_mir = mir.clone();
    if let Some(m) = final_mir
        .sutras
        .iter_mut()
        .find(|s| s.name == "main" && !s.is_closure_fn)
    {
        m.body.nodes = prefix_stmts;
    }
    let module = compile_mir(&final_mir)?;
    let mut out = execute_module(&module);
    stdout.push_str(&out.stdout);
    out.stdout = stdout;
    Ok(out)
}

fn is_send_ty(ty: &Ty) -> bool {
    matches!(
        ty,
        Ty::I32 | Ty::I64 | Ty::U32 | Ty::U64 | Ty::F64 | Ty::Bool | Ty::Str | Ty::Bytes | Ty::Unit
    )
}

fn all_free_vars_in_env(
    stmt: &MirStmt,
    env: &HashMap<String, (Ty, SendVal)>,
    mir: &MirProgram,
) -> bool {
    let mut ok = true;
    let const_names: std::collections::HashSet<&str> =
        mir.consts.iter().map(|c| c.name.as_str()).collect();
    if let MirStmt::Let { init, .. } = stmt {
        check_expr_vars(init, env, &const_names, &mut ok);
    }
    ok
}

fn check_expr_vars(
    expr: &MirExpr,
    env: &HashMap<String, (Ty, SendVal)>,
    consts: &std::collections::HashSet<&str>,
    ok: &mut bool,
) {
    if !*ok {
        return;
    }
    match &expr.kind {
        MirExprKind::Var(n) => {
            if !env.contains_key(n) && !consts.contains(n.as_str()) {
                *ok = false;
            }
        }
        MirExprKind::RoleTagged { expr: e, .. }
        | MirExprKind::FieldAccess { base: e, .. }
        | MirExprKind::VariantTag(e)
        | MirExprKind::VariantField { expr: e, .. }
        | MirExprKind::Unary { expr: e, .. }
        | MirExprKind::Cast { expr: e, .. } => check_expr_vars(e, env, consts, ok),
        MirExprKind::Index { base, index } => {
            check_expr_vars(base, env, consts, ok);
            check_expr_vars(index, env, consts, ok);
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            check_expr_vars(lhs, env, consts, ok);
            check_expr_vars(rhs, env, consts, ok);
        }
        MirExprKind::CallSutra { args, .. }
        | MirExprKind::CallExtern { args, .. }
        | MirExprKind::CallBuiltin { args, .. } => {
            for a in args {
                check_expr_vars(&a.expr, env, consts, ok);
            }
        }
        MirExprKind::MakeClosure { .. }
        | MirExprKind::CallClosure { .. }
        | MirExprKind::Spawn { .. } => {
            *ok = false;
        }
        MirExprKind::ConstructVariant { args, .. } | MirExprKind::ArrayLit(args) => {
            for a in args {
                check_expr_vars(a, env, consts, ok);
            }
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, f) in fields {
                check_expr_vars(f, env, consts, ok);
            }
        }
        MirExprKind::Int(_)
        | MirExprKind::Float(_)
        | MirExprKind::Bool(_)
        | MirExprKind::Str(_)
        | MirExprKind::Bytes(_)
        | MirExprKind::Unit => {}
    }
}

fn eval_pure_let_in_thread(
    mir: &MirProgram,
    env: &HashMap<String, (Ty, SendVal)>,
    init: &MirExpr,
    ty: &Ty,
    span: Span,
) -> Result<SendVal, String> {
    let mut cloned = mir.clone();
    let mut nodes = Vec::new();
    for (idx, (name, (vty, sv))) in env.iter().enumerate() {
        nodes.push(vyak_mir::MirDagNode {
            decl_idx: idx,
            stmt: MirStmt::Let {
                name: name.clone(),
                role: None,
                ty: vty.clone(),
                is_secret: false,
                ref_id: None,
                init: sv.to_mir_expr(vty.clone(), span),
                span,
            },
            accesses: Vec::new(),
            is_effectful: false,
            span,
        });
    }
    let phala_idx = nodes.len();
    nodes.push(vyak_mir::MirDagNode {
        decl_idx: phala_idx,
        stmt: MirStmt::Phala {
            value: Some(init.clone()),
            span,
        },
        accesses: Vec::new(),
        is_effectful: true,
        span,
    });
    let dag = vyak_mir::MirDag {
        node_count: nodes.len(),
        edges: Vec::new(),
        topo_order: (0..nodes.len()).collect(),
    };
    let main_id = cloned
        .sutras
        .iter()
        .find(|s| s.name == "main" && !s.is_closure_fn)
        .map(|s| s.id)
        .unwrap_or(SutraId(0));
    for s in &mut cloned.sutras {
        if s.id == main_id {
            s.ret_ty = ty.clone();
            s.body = MirBlock { nodes, dag, span };
            break;
        }
    }
    let module = compile_mir(&cloned).map_err(|d| d.to_string())?;
    let out = execute_module(&module);
    if out.exit_code != 0 && !out.stderr.is_empty() {
        return Err(out.stderr);
    }
    SendVal::from_value(&out.value).ok_or_else(|| "non-send return value".to_string())
}
