use crate::dag::build_block_dag;
use crate::ir::*;
use std::collections::{HashMap, HashSet};
use vyak_hir::{
    BuiltinKind, GanaId, HirBlock, HirCallArg, HirExpr, HirExprKind, HirMatchArm, HirMatchPattern,
    HirProgram, HirRefinement, HirStmt, HirSutra, SutraId, Ty,
};
use vyak_lexer::Vibhakti;
use vyak_span::{Diagnostic, Span};

struct PendingStmt {
    stmt: MirStmt,
    accesses: Vec<VarAccess>,
    is_effectful: bool,
}

pub struct MirLowerer {
    ganas: Vec<MirGana>,
    sutras: Vec<MirSutra>,
    globals: HashSet<String>,
    temp_counter: usize,
    pre_stmts: Vec<PendingStmt>,
    extra_locals: Vec<MirLocal>,
}

pub fn lower_hir(hir: &HirProgram) -> Result<MirProgram, Diagnostic> {
    let mut ganas: Vec<MirGana> = hir
        .ganas
        .iter()
        .map(|g| MirGana {
            id: g.id,
            name: g.name.clone(),
            fields: g.fields.clone(),
            field_ref_ids: g.field_ref_ids.clone(),
            is_closure_env: false,
            span: g.span,
        })
        .collect();

    let globals: HashSet<String> = hir.consts.iter().map(|c| c.name.clone()).collect();
    let mut lowerer = MirLowerer {
        ganas: std::mem::take(&mut ganas),
        sutras: Vec::new(),
        globals,
        temp_counter: 0,
        pre_stmts: Vec::new(),
        extra_locals: Vec::new(),
    };

    let refinements = lowerer.lower_refinements(&hir.refinements)?;

    for s in &hir.sutras {
        let mir_s = lowerer.lower_sutra(s)?;
        lowerer.sutras.push(mir_s);
    }

    // Reorder sutras by SutraId so ids remain indexed cleanly
    lowerer.sutras.sort_by_key(|s| s.id.0);

    Ok(MirProgram {
        ganas: lowerer.ganas,
        pratyaharas: hir.pratyaharas.clone(),
        refinements,
        consts: hir.consts.clone(),
        extern_sutras: hir.extern_sutras.clone(),
        sutras: lowerer.sutras,
    })
}

impl MirLowerer {
    fn lower_refinements(
        &mut self,
        refs: &[HirRefinement],
    ) -> Result<Vec<MirRefinement>, Diagnostic> {
        let mut out = Vec::with_capacity(refs.len());
        for r in refs {
            let scope = HashMap::from([("self".to_string(), r.base_ty.clone())]);
            let mut acc = Vec::new();
            let mut eff = false;
            let pred = self.lower_expr(
                &r.predicate,
                &scope,
                &mut acc,
                &mut eff,
                Some(Vibhakti::Karana),
            )?;
            out.push(MirRefinement {
                id: r.id,
                name: r.name.clone(),
                base_ty: r.base_ty.clone(),
                parent_id: r.parent_id,
                is_secret: r.is_secret,
                predicate: pred,
                span: r.span,
            });
        }
        Ok(out)
    }

    fn lower_sutra(&mut self, s: &HirSutra) -> Result<MirSutra, Diagnostic> {
        let mut scope_types: HashMap<String, Ty> = HashMap::new();
        let mut locals: Vec<MirLocal> = Vec::new();
        let params: Vec<MirParam> = s
            .params
            .iter()
            .map(|p| {
                scope_types.insert(p.name.clone(), p.ty.clone());
                MirParam {
                    is_anuvritti: p.is_anuvritti,
                    is_secret: p.is_secret,
                    name: p.name.clone(),
                    role: p.role,
                    ty: p.ty.clone(),
                    ref_id: p.ref_id,
                    span: p.span,
                }
            })
            .collect();

        let mut reqs = Vec::with_capacity(s.requires.len());
        for req in &s.requires {
            let mut acc = Vec::new();
            let mut eff = false;
            reqs.push(self.lower_expr(
                req,
                &scope_types,
                &mut acc,
                &mut eff,
                Some(Vibhakti::Karana),
            )?);
        }
        let mut ens_scope = scope_types.clone();
        ens_scope.insert("result".to_string(), s.ret_ty.clone());
        let mut enss = Vec::with_capacity(s.ensures.len());
        for ens in &s.ensures {
            let mut acc = Vec::new();
            let mut eff = false;
            enss.push(self.lower_expr(
                ens,
                &ens_scope,
                &mut acc,
                &mut eff,
                Some(Vibhakti::Karana),
            )?);
        }

        let saved_extra = std::mem::take(&mut self.extra_locals);
        let body = self.lower_block(&s.body, &mut scope_types, &mut locals)?;
        locals.extend(std::mem::replace(&mut self.extra_locals, saved_extra));
        Ok(MirSutra {
            id: s.id,
            name: s.name.clone(),
            declared_effects: s.effects.clone(),
            params,
            ret_ty: s.ret_ty.clone(),
            ret_ref_id: s.ret_ref_id,
            ret_is_secret: s.ret_is_secret,
            requires: reqs,
            ensures: enss,
            locals,
            body,
            is_closure_fn: false,
            captured_roles: Vec::new(),
            span: s.span,
        })
    }

    fn next_temp(&mut self, prefix: &str) -> String {
        let id = self.temp_counter;
        self.temp_counter += 1;
        format!("{prefix}_{id}")
    }

    fn lower_block(
        &mut self,
        blk: &HirBlock,
        scope_types: &mut HashMap<String, Ty>,
        locals: &mut Vec<MirLocal>,
    ) -> Result<MirBlock, Diagnostic> {
        let saved_pre = std::mem::take(&mut self.pre_stmts);
        let mut raw_nodes = Vec::with_capacity(blk.stmts.len());
        let mut next_decl = 0usize;
        for stmt in &blk.stmts {
            let mut accesses = Vec::new();
            let mut is_effectful = false;
            let mir_stmt =
                self.lower_stmt(stmt, scope_types, locals, &mut accesses, &mut is_effectful)?;
            let generated = std::mem::take(&mut self.pre_stmts);
            for pre in generated {
                let pspan = stmt_span(&pre.stmt);
                raw_nodes.push(MirDagNode {
                    decl_idx: next_decl,
                    stmt: pre.stmt,
                    accesses: pre.accesses,
                    is_effectful: pre.is_effectful,
                    span: pspan,
                });
                next_decl += 1;
            }
            let span = stmt_span(&mir_stmt);
            raw_nodes.push(MirDagNode {
                decl_idx: next_decl,
                stmt: mir_stmt,
                accesses,
                is_effectful,
                span,
            });
            next_decl += 1;
        }
        self.pre_stmts = saved_pre;

        let dag = build_block_dag(&raw_nodes, blk.span)?;
        let mut ordered_nodes = Vec::with_capacity(raw_nodes.len());
        let mut opt_nodes: Vec<Option<MirDagNode>> = raw_nodes.into_iter().map(Some).collect();
        for &idx in &dag.topo_order {
            if let Some(node) = opt_nodes[idx].take() {
                ordered_nodes.push(node);
            }
        }

        Ok(MirBlock {
            nodes: ordered_nodes,
            dag,
            span: blk.span,
        })
    }

    fn lower_stmt(
        &mut self,
        stmt: &HirStmt,
        scope_types: &mut HashMap<String, Ty>,
        locals: &mut Vec<MirLocal>,
        accesses: &mut Vec<VarAccess>,
        is_effectful: &mut bool,
    ) -> Result<MirStmt, Diagnostic> {
        match stmt {
            HirStmt::Let {
                is_secret,
                name,
                role,
                ty,
                ref_id,
                init,
                span,
                ..
            } => {
                let mir_init = self.lower_expr(
                    init,
                    scope_types,
                    accesses,
                    is_effectful,
                    Some(Vibhakti::Sampradana),
                )?;
                scope_types.insert(name.clone(), ty.clone());
                locals.push(MirLocal {
                    name: name.clone(),
                    ty: ty.clone(),
                    slot: AllocSlot::Arena,
                    is_secret: *is_secret,
                });
                let sub_view_source = extract_apadana_source(&mir_init);
                accesses.push(VarAccess {
                    name: name.clone(),
                    role: AccessRole::Def,
                    sub_view_source,
                    ty: ty.clone(),
                });
                Ok(MirStmt::Let {
                    name: name.clone(),
                    role: *role,
                    ty: ty.clone(),
                    is_secret: *is_secret,
                    ref_id: *ref_id,
                    init: mir_init,
                    span: *span,
                })
            }
            HirStmt::Assign {
                target,
                target_ref_id,
                value,
                span,
            } => {
                *is_effectful = true;
                let mir_val = self.lower_expr(
                    value,
                    scope_types,
                    accesses,
                    is_effectful,
                    Some(Vibhakti::Sampradana),
                )?;
                let mir_target = self.lower_expr(
                    target,
                    scope_types,
                    accesses,
                    is_effectful,
                    Some(Vibhakti::Karta),
                )?;
                if let Some(root_name) = root_var_name(&mir_target) {
                    accesses.push(VarAccess {
                        name: root_name,
                        role: AccessRole::KartaWrite,
                        sub_view_source: None,
                        ty: mir_target.ty.clone(),
                    });
                }
                Ok(MirStmt::Assign {
                    target: mir_target,
                    target_ref_id: *target_ref_id,
                    value: mir_val,
                    span: *span,
                })
            }
            HirStmt::Phala { value, span } => {
                *is_effectful = true;
                let mir_val = match value {
                    Some(v) => Some(self.lower_expr(
                        v,
                        scope_types,
                        accesses,
                        is_effectful,
                        Some(Vibhakti::Sampradana),
                    )?),
                    None => None,
                };
                Ok(MirStmt::Phala {
                    value: mir_val,
                    span: *span,
                })
            }
            HirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                span,
            } => {
                *is_effectful = true;
                let mir_cond = self.lower_expr(
                    cond,
                    scope_types,
                    accesses,
                    is_effectful,
                    Some(Vibhakti::Karana),
                )?;
                let mut then_scope = scope_types.clone();
                let mir_then = self.lower_block(then_blk, &mut then_scope, locals)?;
                let mir_else = match else_blk {
                    Some(eb) => {
                        let mut else_scope = scope_types.clone();
                        Some(self.lower_block(eb, &mut else_scope, locals)?)
                    }
                    None => None,
                };
                Ok(MirStmt::Yadi {
                    cond: mir_cond,
                    then_blk: mir_then,
                    else_blk: mir_else,
                    span: *span,
                })
            }
            HirStmt::Chakra { cond, body, span } => {
                *is_effectful = true;
                let mir_cond = self.lower_expr(
                    cond,
                    scope_types,
                    accesses,
                    is_effectful,
                    Some(Vibhakti::Karana),
                )?;
                let mut body_scope = scope_types.clone();
                let mir_body = self.lower_block(body, &mut body_scope, locals)?;
                Ok(MirStmt::Chakra {
                    cond: mir_cond,
                    body: mir_body,
                    span: *span,
                })
            }
            HirStmt::Expr { expr, span } => {
                let mir_expr = self.lower_expr(expr, scope_types, accesses, is_effectful, None)?;
                Ok(MirStmt::Expr {
                    expr: mir_expr,
                    span: *span,
                })
            }
            HirStmt::Scope { body, span } => {
                *is_effectful = true;
                let mut scope_vars = scope_types.clone();
                let mir_body = self.lower_block(body, &mut scope_vars, locals)?;
                Ok(MirStmt::Scope {
                    body: mir_body,
                    span: *span,
                })
            }
        }
    }

    fn lower_expr(
        &mut self,
        expr: &HirExpr,
        scope_types: &HashMap<String, Ty>,
        accesses: &mut Vec<VarAccess>,
        is_effectful: &mut bool,
        context_role: Option<Vibhakti>,
    ) -> Result<MirExpr, Diagnostic> {
        let kind = match &expr.kind {
            HirExprKind::Int(v) => MirExprKind::Int(*v),
            HirExprKind::Float(v) => MirExprKind::Float(*v),
            HirExprKind::Bool(b) => MirExprKind::Bool(*b),
            HirExprKind::Str(s) => MirExprKind::Str(s.clone()),
            HirExprKind::Bytes(b) => MirExprKind::Bytes(b.clone()),
            HirExprKind::Unit => MirExprKind::Unit,
            HirExprKind::Var(name) => {
                if !self.globals.contains(name) {
                    let role = match context_role {
                        Some(Vibhakti::Karta) => AccessRole::KartaWrite,
                        Some(Vibhakti::Karma) => {
                            if expr.ty.is_copy() {
                                AccessRole::KaranaRead
                            } else {
                                AccessRole::KarmaMove
                            }
                        }
                        Some(Vibhakti::Sampradana) => {
                            if expr.ty.is_copy() {
                                AccessRole::KaranaRead
                            } else {
                                AccessRole::SampradanaMove
                            }
                        }
                        Some(Vibhakti::Apadana) => AccessRole::ApadanaSubView,
                        Some(Vibhakti::Karana) | Some(Vibhakti::Adhikarana) | None => {
                            AccessRole::KaranaRead
                        }
                    };
                    if matches!(role, AccessRole::KartaWrite) {
                        *is_effectful = true;
                    }
                    accesses.push(VarAccess {
                        name: name.clone(),
                        role,
                        sub_view_source: None,
                        ty: expr.ty.clone(),
                    });
                }
                MirExprKind::Var(name.clone())
            }
            HirExprKind::RoleTagged { expr: inner, role } => {
                if *role == Vibhakti::Karta {
                    *is_effectful = true;
                }
                let mir_inner =
                    self.lower_expr(inner, scope_types, accesses, is_effectful, Some(*role))?;
                MirExprKind::RoleTagged {
                    expr: Box::new(mir_inner),
                    role: *role,
                }
            }
            HirExprKind::CallSutra { sutra_id, args } => {
                let mir_args = self.lower_call_args(args, scope_types, accesses, is_effectful)?;
                MirExprKind::CallSutra {
                    sutra_id: *sutra_id,
                    args: mir_args,
                }
            }
            HirExprKind::CallExtern {
                extern_id,
                name,
                args,
            } => {
                *is_effectful = true;
                let mir_args = self.lower_call_args(args, scope_types, accesses, is_effectful)?;
                MirExprKind::CallExtern {
                    extern_id: *extern_id,
                    name: name.clone(),
                    args: mir_args,
                }
            }
            HirExprKind::CallBuiltin { builtin, args } => {
                if matches!(
                    builtin,
                    BuiltinKind::Print
                        | BuiltinKind::Println
                        | BuiltinKind::ReadFile
                        | BuiltinKind::WriteFile
                        | BuiltinKind::FileExists
                        | BuiltinKind::AppendFile
                        | BuiltinKind::DeleteFile
                        | BuiltinKind::CreateDir
                        | BuiltinKind::VecPush
                        | BuiltinKind::VecPop
                        | BuiltinKind::VecClear
                        | BuiltinKind::MapInsert
                        | BuiltinKind::MapRemove
                        | BuiltinKind::SetInsert
                        | BuiltinKind::SetRemove
                        | BuiltinKind::HttpRequest
                        | BuiltinKind::Panic
                        | BuiltinKind::ChanNew
                        | BuiltinKind::ChanSend
                        | BuiltinKind::ChanRecv
                        | BuiltinKind::TaskJoin
                        | BuiltinKind::YieldTask
                        | BuiltinKind::ClockNowNs
                        | BuiltinKind::RngI64
                ) {
                    *is_effectful = true;
                }
                let mir_args = self.lower_call_args(args, scope_types, accesses, is_effectful)?;
                MirExprKind::CallBuiltin {
                    builtin: *builtin,
                    args: mir_args,
                }
            }
            HirExprKind::CallValue { callee, args } => {
                let mir_callee = self.lower_expr(
                    callee,
                    scope_types,
                    accesses,
                    is_effectful,
                    Some(Vibhakti::Karana),
                )?;
                let mir_args = self.lower_call_args(args, scope_types, accesses, is_effectful)?;
                MirExprKind::CallClosure {
                    callee: Box::new(mir_callee),
                    args: mir_args,
                }
            }
            HirExprKind::ConstructVariant {
                pratyahara,
                variant_idx,
                args,
            } => {
                let mut mir_args = Vec::with_capacity(args.len());
                for a in args {
                    mir_args.push(self.lower_expr(
                        a,
                        scope_types,
                        accesses,
                        is_effectful,
                        Some(Vibhakti::Karma),
                    )?);
                }
                MirExprKind::ConstructVariant {
                    pratyahara: *pratyahara,
                    variant_idx: *variant_idx,
                    args: mir_args,
                }
            }
            HirExprKind::StructLit { gana, fields } => {
                let mut mir_fields = Vec::with_capacity(fields.len());
                for (fname, fexpr) in fields {
                    mir_fields.push((
                        fname.clone(),
                        self.lower_expr(
                            fexpr,
                            scope_types,
                            accesses,
                            is_effectful,
                            Some(Vibhakti::Karma),
                        )?,
                    ));
                }
                MirExprKind::StructLit {
                    gana: *gana,
                    fields: mir_fields,
                }
            }
            HirExprKind::ArrayLit(elems) => {
                let mut mir_elems = Vec::with_capacity(elems.len());
                for el in elems {
                    mir_elems.push(self.lower_expr(
                        el,
                        scope_types,
                        accesses,
                        is_effectful,
                        Some(Vibhakti::Karma),
                    )?);
                }
                MirExprKind::ArrayLit(mir_elems)
            }
            HirExprKind::FieldAccess { base, field } => {
                let mir_base = self.lower_expr(
                    base,
                    scope_types,
                    accesses,
                    is_effectful,
                    context_role.or(Some(Vibhakti::Karana)),
                )?;
                MirExprKind::FieldAccess {
                    base: Box::new(mir_base),
                    field: field.clone(),
                }
            }
            HirExprKind::Index { base, index } => {
                let mir_base = self.lower_expr(
                    base,
                    scope_types,
                    accesses,
                    is_effectful,
                    context_role.or(Some(Vibhakti::Karana)),
                )?;
                let mir_idx = self.lower_expr(
                    index,
                    scope_types,
                    accesses,
                    is_effectful,
                    Some(Vibhakti::Karana),
                )?;
                MirExprKind::Index {
                    base: Box::new(mir_base),
                    index: Box::new(mir_idx),
                }
            }
            HirExprKind::Unary { op, expr: inner } => {
                let mir_inner = self.lower_expr(
                    inner,
                    scope_types,
                    accesses,
                    is_effectful,
                    Some(Vibhakti::Karana),
                )?;
                MirExprKind::Unary {
                    op: *op,
                    expr: Box::new(mir_inner),
                }
            }
            HirExprKind::Binary { op, lhs, rhs } => {
                let mir_lhs = self.lower_expr(
                    lhs,
                    scope_types,
                    accesses,
                    is_effectful,
                    Some(Vibhakti::Karana),
                )?;
                let mir_rhs = self.lower_expr(
                    rhs,
                    scope_types,
                    accesses,
                    is_effectful,
                    Some(Vibhakti::Karana),
                )?;
                MirExprKind::Binary {
                    op: *op,
                    lhs: Box::new(mir_lhs),
                    rhs: Box::new(mir_rhs),
                }
            }
            HirExprKind::Cast {
                expr: inner,
                target_ty,
            } => {
                let mir_inner = self.lower_expr(
                    inner,
                    scope_types,
                    accesses,
                    is_effectful,
                    Some(Vibhakti::Karana),
                )?;
                MirExprKind::Cast {
                    expr: Box::new(mir_inner),
                    target_ty: target_ty.clone(),
                }
            }
            HirExprKind::Closure {
                params,
                ret_ty,
                body,
            } => self.desugar_closure(params, ret_ty, body, expr.span, scope_types, accesses)?,
            HirExprKind::Spawn { closure, .. } => {
                *is_effectful = true;
                let HirExprKind::Closure {
                    params,
                    ret_ty,
                    body,
                } = &closure.kind
                else {
                    return Err(Diagnostic::error(
                        "E_CONC01_TASK_ESCAPE",
                        "internal error: spawned task did not lower to closure",
                        Some(expr.span),
                    ));
                };
                let MirExprKind::MakeClosure {
                    fn_id,
                    env_gana,
                    captures,
                } = self.desugar_closure(params, ret_ty, body, expr.span, scope_types, accesses)?
                else {
                    unreachable!("desugar_closure always returns MakeClosure");
                };
                MirExprKind::Spawn {
                    fn_id,
                    env_gana,
                    captures,
                }
            }
            HirExprKind::Match { scrutinee, arms } => self.lower_match(
                scrutinee,
                arms,
                &expr.ty,
                expr.span,
                scope_types,
                is_effectful,
            )?,
        };

        Ok(MirExpr {
            kind,
            ty: expr.ty.clone(),
            span: expr.span,
        })
    }

    fn lower_call_args(
        &mut self,
        args: &[HirCallArg],
        scope_types: &HashMap<String, Ty>,
        accesses: &mut Vec<VarAccess>,
        is_effectful: &mut bool,
    ) -> Result<Vec<MirCallArg>, Diagnostic> {
        let mut out = Vec::with_capacity(args.len());
        for a in args {
            let mir_expr =
                self.lower_expr(&a.expr, scope_types, accesses, is_effectful, Some(a.role))?;
            out.push(MirCallArg {
                expr: mir_expr,
                role: a.role,
                is_implicit_temp: a.is_implicit_temp,
                span: a.span,
            });
        }
        Ok(out)
    }

    /// Desugars a closure into an anonymous `gana` capture environment and `sutra` function (`[GR-02|P1]`).
    fn desugar_closure(
        &mut self,
        params: &[(String, Vibhakti, Ty)],
        ret_ty: &Ty,
        body: &HirBlock,
        span: Span,
        outer_types: &HashMap<String, Ty>,
        outer_accesses: &mut Vec<VarAccess>,
    ) -> Result<MirExprKind, Diagnostic> {
        let mut bound_in_closure: HashSet<String> =
            params.iter().map(|(n, _, _)| n.clone()).collect();
        bound_in_closure.extend(self.globals.iter().cloned());

        let mut captures_map: HashMap<String, (Vibhakti, Ty)> = HashMap::new();
        let mut capture_order: Vec<String> = Vec::new();
        collect_captures_block(
            body,
            &mut bound_in_closure,
            outer_types,
            &mut captures_map,
            &mut capture_order,
        );

        let mut captures = Vec::with_capacity(capture_order.len());
        let mut env_fields = Vec::with_capacity(capture_order.len());
        for cname in capture_order {
            let (role, cty) = captures_map.remove(&cname).expect("present");
            // Record capture access in enclosing block for Karaka DAG & borrow checking
            let acc_role = match role {
                Vibhakti::Karma if !cty.is_copy() => AccessRole::KarmaMove,
                Vibhakti::Karta => AccessRole::KartaWrite,
                _ => AccessRole::KaranaRead,
            };
            outer_accesses.push(VarAccess {
                name: cname.clone(),
                role: acc_role,
                sub_view_source: None,
                ty: cty.clone(),
            });
            env_fields.push((cname.clone(), cty.clone()));
            captures.push((cname, role, cty));
        }

        let env_gana = GanaId(self.ganas.len());
        let env_name = format!("__ClosureEnv_{}", env_gana.0);
        let env_ref_ids: Vec<(String, Option<usize>)> =
            env_fields.iter().map(|(n, _)| (n.clone(), None)).collect();
        self.ganas.push(MirGana {
            id: env_gana,
            name: env_name,
            fields: env_fields,
            field_ref_ids: env_ref_ids,
            is_closure_env: true,
            span,
        });

        let fn_id = SutraId(self.sutras.len() + 10_000); // temporary distinct id, normalized after lower_hir? Wait: let's allocate sequentially!
        let actual_id = SutraId(self.next_sutra_id());
        let _ = fn_id;

        let mut closure_scope = HashMap::new();
        let mut closure_locals = Vec::new();
        let mut mir_params = Vec::with_capacity(params.len() + 1);
        mir_params.push(MirParam {
            is_anuvritti: false,
            is_secret: false,
            name: "__env".to_string(),
            role: Vibhakti::Karana,
            ty: Ty::Gana(env_gana),
            ref_id: None,
            span,
        });
        for (pname, prole, pty) in params {
            closure_scope.insert(pname.clone(), pty.clone());
            mir_params.push(MirParam {
                is_anuvritti: false,
                is_secret: false,
                name: pname.clone(),
                role: *prole,
                ty: pty.clone(),
                ref_id: None,
                span,
            });
        }
        for (cname, _, cty) in &captures {
            closure_scope.insert(cname.clone(), cty.clone());
        }

        let saved_extra = std::mem::take(&mut self.extra_locals);
        let mir_body = self.lower_block(body, &mut closure_scope, &mut closure_locals)?;
        closure_locals.extend(std::mem::replace(&mut self.extra_locals, saved_extra));
        let fn_name = format!("__closure_{}", actual_id.0);
        self.sutras.push(MirSutra {
            id: actual_id,
            name: fn_name,
            declared_effects: None,
            params: mir_params,
            ret_ty: ret_ty.clone(),
            ret_ref_id: None,
            ret_is_secret: false,
            requires: Vec::new(),
            ensures: Vec::new(),
            locals: closure_locals,
            body: mir_body,
            is_closure_fn: true,
            captured_roles: captures.clone(),
            span,
        });

        Ok(MirExprKind::MakeClosure {
            fn_id: actual_id,
            env_gana,
            captures,
        })
    }

    fn next_sutra_id(&self) -> usize {
        // Reserve max existing sutra id + 1, or compute monotonically from total sutras
        self.sutras
            .iter()
            .map(|s| s.id.0 + 1)
            .max()
            .unwrap_or(10_000)
            .max(10_000)
    }

    fn lower_match(
        &mut self,
        scrutinee: &HirExpr,
        arms: &[HirMatchArm],
        ret_ty: &Ty,
        span: Span,
        scope_types: &HashMap<String, Ty>,
        is_effectful: &mut bool,
    ) -> Result<MirExprKind, Diagnostic> {
        *is_effectful = true;
        let mut scrut_accesses = Vec::new();
        let mut scrut_eff = false;
        let mir_scrut = self.lower_expr(
            scrutinee,
            scope_types,
            &mut scrut_accesses,
            &mut scrut_eff,
            Some(Vibhakti::Karana),
        )?;
        let scrut_name = self.next_temp("__m_scrut");
        let scrut_ty = mir_scrut.ty.clone();
        self.extra_locals.push(MirLocal {
            name: scrut_name.clone(),
            ty: scrut_ty.clone(),
            slot: AllocSlot::Stack,
            is_secret: false,
        });
        scrut_accesses.push(VarAccess {
            name: scrut_name.clone(),
            role: AccessRole::Def,
            sub_view_source: None,
            ty: scrut_ty.clone(),
        });
        self.pre_stmts.push(PendingStmt {
            stmt: MirStmt::Let {
                name: scrut_name.clone(),
                role: Some(Vibhakti::Karana),
                ty: scrut_ty.clone(),
                is_secret: false,
                ref_id: None,
                init: mir_scrut,
                span,
            },
            accesses: scrut_accesses,
            is_effectful: true,
        });

        let has_result = *ret_ty != Ty::Unit;
        let res_name = if has_result {
            let rn = self.next_temp("__m_res");
            let def_init = if *ret_ty == Ty::F64 {
                MirExpr {
                    kind: MirExprKind::Float(0.0),
                    ty: Ty::F64,
                    span,
                }
            } else {
                MirExpr {
                    kind: MirExprKind::Int(0),
                    ty: ret_ty.clone(),
                    span,
                }
            };
            self.extra_locals.push(MirLocal {
                name: rn.clone(),
                ty: ret_ty.clone(),
                slot: AllocSlot::Arena,
                is_secret: false,
            });
            self.pre_stmts.push(PendingStmt {
                stmt: MirStmt::Let {
                    name: rn.clone(),
                    role: None,
                    ty: ret_ty.clone(),
                    is_secret: false,
                    ref_id: None,
                    init: def_init,
                    span,
                },
                accesses: vec![VarAccess {
                    name: rn.clone(),
                    role: AccessRole::Def,
                    sub_view_source: None,
                    ty: ret_ty.clone(),
                }],
                is_effectful: true,
            });
            Some(rn)
        } else {
            None
        };

        let mut else_blk: Option<MirBlock> = None;
        for arm in arms.iter().rev() {
            let mut arm_scope = scope_types.clone();
            let mut arm_nodes = Vec::new();
            let mut arm_locals = Vec::new();
            let mut idx_decl = 0usize;

            if let HirMatchPattern::Variant { bindings, .. } = &arm.pattern {
                for (fidx, (bname, bty)) in bindings.iter().enumerate() {
                    arm_scope.insert(bname.clone(), bty.clone());
                    self.extra_locals.push(MirLocal {
                        name: bname.clone(),
                        ty: bty.clone(),
                        slot: AllocSlot::Arena,
                        is_secret: false,
                    });
                    let fld_expr = MirExpr {
                        kind: MirExprKind::VariantField {
                            expr: Box::new(MirExpr {
                                kind: MirExprKind::RoleTagged {
                                    expr: Box::new(MirExpr {
                                        kind: MirExprKind::Var(scrut_name.clone()),
                                        ty: scrut_ty.clone(),
                                        span: arm.span,
                                    }),
                                    role: Vibhakti::Karana,
                                },
                                ty: scrut_ty.clone(),
                                span: arm.span,
                            }),
                            field_idx: fidx,
                        },
                        ty: bty.clone(),
                        span: arm.span,
                    };
                    arm_nodes.push(MirDagNode {
                        decl_idx: idx_decl,
                        stmt: MirStmt::Let {
                            name: bname.clone(),
                            role: Some(Vibhakti::Karana),
                            ty: bty.clone(),
                            is_secret: false,
                            ref_id: None,
                            init: fld_expr,
                            span: arm.span,
                        },
                        accesses: vec![
                            VarAccess {
                                name: scrut_name.clone(),
                                role: AccessRole::KaranaRead,
                                sub_view_source: None,
                                ty: scrut_ty.clone(),
                            },
                            VarAccess {
                                name: bname.clone(),
                                role: AccessRole::Def,
                                sub_view_source: None,
                                ty: bty.clone(),
                            },
                        ],
                        is_effectful: false,
                        span: arm.span,
                    });
                    idx_decl += 1;
                }
            }

            let saved_pre = std::mem::take(&mut self.pre_stmts);
            for st in &arm.stmts {
                let mut acc = Vec::new();
                let mut eff = false;
                let ms =
                    self.lower_stmt(st, &mut arm_scope, &mut arm_locals, &mut acc, &mut eff)?;
                for pre in std::mem::take(&mut self.pre_stmts) {
                    let psp = stmt_span(&pre.stmt);
                    arm_nodes.push(MirDagNode {
                        decl_idx: idx_decl,
                        stmt: pre.stmt,
                        accesses: pre.accesses,
                        is_effectful: pre.is_effectful,
                        span: psp,
                    });
                    idx_decl += 1;
                }
                let sp = stmt_span(&ms);
                arm_nodes.push(MirDagNode {
                    decl_idx: idx_decl,
                    stmt: ms,
                    accesses: acc,
                    is_effectful: eff,
                    span: sp,
                });
                idx_decl += 1;
            }
            if let Some(val_expr) = &arm.value {
                let mut acc = Vec::new();
                let mut eff = false;
                let mv = self.lower_expr(
                    val_expr,
                    &arm_scope,
                    &mut acc,
                    &mut eff,
                    Some(Vibhakti::Sampradana),
                )?;
                for pre in std::mem::take(&mut self.pre_stmts) {
                    let psp = stmt_span(&pre.stmt);
                    arm_nodes.push(MirDagNode {
                        decl_idx: idx_decl,
                        stmt: pre.stmt,
                        accesses: pre.accesses,
                        is_effectful: pre.is_effectful,
                        span: psp,
                    });
                    idx_decl += 1;
                }
                if let Some(rn) = &res_name {
                    acc.push(VarAccess {
                        name: rn.clone(),
                        role: AccessRole::KartaWrite,
                        sub_view_source: None,
                        ty: ret_ty.clone(),
                    });
                    arm_nodes.push(MirDagNode {
                        decl_idx: idx_decl,
                        stmt: MirStmt::Assign {
                            target: MirExpr {
                                kind: MirExprKind::Var(rn.clone()),
                                ty: ret_ty.clone(),
                                span: val_expr.span,
                            },
                            target_ref_id: None,
                            value: mv,
                            span: val_expr.span,
                        },
                        accesses: acc,
                        is_effectful: true,
                        span: val_expr.span,
                    });
                } else {
                    arm_nodes.push(MirDagNode {
                        decl_idx: idx_decl,
                        stmt: MirStmt::Expr {
                            expr: mv,
                            span: val_expr.span,
                        },
                        accesses: acc,
                        is_effectful: eff,
                        span: val_expr.span,
                    });
                }
            }
            self.pre_stmts = saved_pre;
            self.extra_locals.extend(arm_locals);

            let dag = build_block_dag(&arm_nodes, arm.span)?;
            let mut ordered = Vec::with_capacity(arm_nodes.len());
            let mut opt: Vec<Option<MirDagNode>> = arm_nodes.into_iter().map(Some).collect();
            for &i in &dag.topo_order {
                if let Some(n) = opt[i].take() {
                    ordered.push(n);
                }
            }
            let arm_blk = MirBlock {
                nodes: ordered,
                dag,
                span: arm.span,
            };

            let cond_opt = match &arm.pattern {
                HirMatchPattern::Wildcard(_) => None,
                HirMatchPattern::Int(v, psp) => Some(MirExpr {
                    kind: MirExprKind::Binary {
                        op: vyak_parser::ast::BinaryOp::Eq,
                        lhs: Box::new(MirExpr {
                            kind: MirExprKind::Var(scrut_name.clone()),
                            ty: scrut_ty.clone(),
                            span: *psp,
                        }),
                        rhs: Box::new(MirExpr {
                            kind: MirExprKind::Int(*v),
                            ty: scrut_ty.clone(),
                            span: *psp,
                        }),
                    },
                    ty: Ty::Bool,
                    span: *psp,
                }),
                HirMatchPattern::Bool(b, psp) => Some(MirExpr {
                    kind: MirExprKind::Binary {
                        op: vyak_parser::ast::BinaryOp::Eq,
                        lhs: Box::new(MirExpr {
                            kind: MirExprKind::Var(scrut_name.clone()),
                            ty: scrut_ty.clone(),
                            span: *psp,
                        }),
                        rhs: Box::new(MirExpr {
                            kind: MirExprKind::Bool(*b),
                            ty: Ty::Bool,
                            span: *psp,
                        }),
                    },
                    ty: Ty::Bool,
                    span: *psp,
                }),
                HirMatchPattern::Variant {
                    variant_idx,
                    span: psp,
                    ..
                } => Some(MirExpr {
                    kind: MirExprKind::Binary {
                        op: vyak_parser::ast::BinaryOp::Eq,
                        lhs: Box::new(MirExpr {
                            kind: MirExprKind::VariantTag(Box::new(MirExpr {
                                kind: MirExprKind::Var(scrut_name.clone()),
                                ty: scrut_ty.clone(),
                                span: *psp,
                            })),
                            ty: Ty::I64,
                            span: *psp,
                        }),
                        rhs: Box::new(MirExpr {
                            kind: MirExprKind::Int(*variant_idx as i64),
                            ty: Ty::I64,
                            span: *psp,
                        }),
                    },
                    ty: Ty::Bool,
                    span: *psp,
                }),
            };

            else_blk = Some(match cond_opt {
                None => arm_blk,
                Some(cond) => {
                    let yadi_stmt = MirStmt::Yadi {
                        cond,
                        then_blk: arm_blk,
                        else_blk,
                        span: arm.span,
                    };
                    let ynode = MirDagNode {
                        decl_idx: 0,
                        stmt: yadi_stmt,
                        accesses: vec![VarAccess {
                            name: scrut_name.clone(),
                            role: AccessRole::KaranaRead,
                            sub_view_source: None,
                            ty: scrut_ty.clone(),
                        }],
                        is_effectful: true,
                        span: arm.span,
                    };
                    let ydag = build_block_dag(&[ynode.clone()], arm.span)?;
                    MirBlock {
                        nodes: vec![ynode],
                        dag: ydag,
                        span: arm.span,
                    }
                }
            });
        }

        if let Some(root_blk) = else_blk {
            for node in root_blk.nodes {
                self.pre_stmts.push(PendingStmt {
                    stmt: node.stmt,
                    accesses: node.accesses,
                    is_effectful: node.is_effectful,
                });
            }
        }

        if let Some(rn) = res_name {
            Ok(MirExprKind::Var(rn))
        } else {
            Ok(MirExprKind::Unit)
        }
    }
}

fn stmt_span(stmt: &MirStmt) -> Span {
    match stmt {
        MirStmt::Let { span, .. }
        | MirStmt::Assign { span, .. }
        | MirStmt::Phala { span, .. }
        | MirStmt::Yadi { span, .. }
        | MirStmt::Chakra { span, .. }
        | MirStmt::Expr { span, .. }
        | MirStmt::Assert { span, .. }
        | MirStmt::Scope { span, .. } => *span,
    }
}

fn root_var_name(expr: &MirExpr) -> Option<String> {
    match &expr.kind {
        MirExprKind::Var(n) => Some(n.clone()),
        MirExprKind::RoleTagged { expr, .. }
        | MirExprKind::FieldAccess { base: expr, .. }
        | MirExprKind::Index { base: expr, .. } => root_var_name(expr),
        _ => None,
    }
}

fn extract_apadana_source(expr: &MirExpr) -> Option<String> {
    match &expr.kind {
        MirExprKind::RoleTagged {
            expr: inner,
            role: Vibhakti::Apadana,
        } => root_var_name(inner),
        MirExprKind::FieldAccess { base, .. } | MirExprKind::Index { base, .. } => {
            extract_apadana_source(base)
        }
        _ => None,
    }
}

fn collect_captures_block(
    blk: &HirBlock,
    bound: &mut HashSet<String>,
    outer_types: &HashMap<String, Ty>,
    captures: &mut HashMap<String, (Vibhakti, Ty)>,
    order: &mut Vec<String>,
) {
    let mut local_bound = bound.clone();
    collect_captures_stmts(&blk.stmts, &mut local_bound, outer_types, captures, order);
}

fn collect_captures_stmts(
    stmts: &[HirStmt],
    local_bound: &mut HashSet<String>,
    outer_types: &HashMap<String, Ty>,
    captures: &mut HashMap<String, (Vibhakti, Ty)>,
    order: &mut Vec<String>,
) {
    for stmt in stmts {
        match stmt {
            HirStmt::Let { name, init, .. } => {
                collect_captures_expr(init, local_bound, outer_types, captures, order, None);
                local_bound.insert(name.clone());
            }
            HirStmt::Assign { target, value, .. } => {
                collect_captures_expr(
                    target,
                    local_bound,
                    outer_types,
                    captures,
                    order,
                    Some(Vibhakti::Karta),
                );
                collect_captures_expr(value, local_bound, outer_types, captures, order, None);
            }
            HirStmt::Phala { value: Some(v), .. } => {
                collect_captures_expr(v, local_bound, outer_types, captures, order, None);
            }
            HirStmt::Phala { value: None, .. } => {}
            HirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                ..
            } => {
                collect_captures_expr(cond, local_bound, outer_types, captures, order, None);
                collect_captures_block(then_blk, local_bound, outer_types, captures, order);
                if let Some(eb) = else_blk {
                    collect_captures_block(eb, local_bound, outer_types, captures, order);
                }
            }
            HirStmt::Chakra { cond, body, .. } => {
                collect_captures_expr(cond, local_bound, outer_types, captures, order, None);
                collect_captures_block(body, local_bound, outer_types, captures, order);
            }
            HirStmt::Expr { expr, .. } => {
                collect_captures_expr(expr, local_bound, outer_types, captures, order, None);
            }
            HirStmt::Scope { body, .. } => {
                collect_captures_block(body, local_bound, outer_types, captures, order);
            }
        }
    }
}

fn collect_captures_expr(
    expr: &HirExpr,
    bound: &HashSet<String>,
    outer_types: &HashMap<String, Ty>,
    captures: &mut HashMap<String, (Vibhakti, Ty)>,
    order: &mut Vec<String>,
    role_hint: Option<Vibhakti>,
) {
    match &expr.kind {
        HirExprKind::Var(name) => {
            if !bound.contains(name) {
                if let Some(ty) = outer_types.get(name) {
                    let role = role_hint.unwrap_or(Vibhakti::Karana);
                    if !captures.contains_key(name) {
                        order.push(name.clone());
                        captures.insert(name.clone(), (role, ty.clone()));
                    } else if role == Vibhakti::Karma || role == Vibhakti::Karta {
                        captures.insert(name.clone(), (role, ty.clone()));
                    }
                }
            }
        }
        HirExprKind::RoleTagged { expr: inner, role } => {
            collect_captures_expr(inner, bound, outer_types, captures, order, Some(*role));
        }
        HirExprKind::CallSutra { args, .. }
        | HirExprKind::CallExtern { args, .. }
        | HirExprKind::CallBuiltin { args, .. } => {
            for a in args {
                collect_captures_expr(&a.expr, bound, outer_types, captures, order, Some(a.role));
            }
        }
        HirExprKind::CallValue { callee, args } => {
            collect_captures_expr(callee, bound, outer_types, captures, order, None);
            for a in args {
                collect_captures_expr(&a.expr, bound, outer_types, captures, order, Some(a.role));
            }
        }
        HirExprKind::ConstructVariant { args, .. } | HirExprKind::ArrayLit(args) => {
            for a in args {
                collect_captures_expr(a, bound, outer_types, captures, order, None);
            }
        }
        HirExprKind::StructLit { fields, .. } => {
            for (_, f) in fields {
                collect_captures_expr(f, bound, outer_types, captures, order, None);
            }
        }
        HirExprKind::FieldAccess { base, .. }
        | HirExprKind::Unary { expr: base, .. }
        | HirExprKind::Cast { expr: base, .. } => {
            collect_captures_expr(base, bound, outer_types, captures, order, role_hint);
        }
        HirExprKind::Index { base, index } => {
            collect_captures_expr(base, bound, outer_types, captures, order, role_hint);
            collect_captures_expr(index, bound, outer_types, captures, order, None);
        }
        HirExprKind::Binary { lhs, rhs, .. } => {
            collect_captures_expr(lhs, bound, outer_types, captures, order, None);
            collect_captures_expr(rhs, bound, outer_types, captures, order, None);
        }
        HirExprKind::Closure { params, body, .. } => {
            let mut inner_bound = bound.clone();
            for (p, _, _) in params {
                inner_bound.insert(p.clone());
            }
            collect_captures_block(body, &mut inner_bound, outer_types, captures, order);
        }
        HirExprKind::Match { scrutinee, arms } => {
            collect_captures_expr(
                scrutinee,
                bound,
                outer_types,
                captures,
                order,
                Some(Vibhakti::Karana),
            );
            for arm in arms {
                let mut inner_bound = bound.clone();
                if let HirMatchPattern::Variant { bindings, .. } = &arm.pattern {
                    for (b, _) in bindings {
                        inner_bound.insert(b.clone());
                    }
                }
                collect_captures_stmts(&arm.stmts, &mut inner_bound, outer_types, captures, order);
                if let Some(v) = &arm.value {
                    collect_captures_expr(v, &inner_bound, outer_types, captures, order, None);
                }
            }
        }
        HirExprKind::Spawn { closure, .. } => {
            collect_captures_expr(closure, bound, outer_types, captures, order, None);
        }
        HirExprKind::Int(_)
        | HirExprKind::Float(_)
        | HirExprKind::Bool(_)
        | HirExprKind::Str(_)
        | HirExprKind::Bytes(_)
        | HirExprKind::Unit => {}
    }
}
