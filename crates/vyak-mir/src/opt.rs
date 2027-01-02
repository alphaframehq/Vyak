//! Deterministic, zero-drift MIR optimization pipeline (`OptLevel::O0 | O2 | O3`).
//!
//! Uses `BTreeMap` and `BTreeSet` exclusively so optimization output is bit-for-bit
//! reproducible across hosts and runs. Runs strictly after semantic verification
//! (`contract`, `borrow`, `effect`, `secret`) and preserves:
//! - Checked arithmetic traps (overflow / division by zero never folded silently)
//! - Unproven `MirStmt::Assert` contract checks
//! - All `@secret` bindings and assignments (Anti-DSE invariant)

use crate::dag::build_block_dag;
use crate::effect::verify_program_effects;
use crate::ir::{
    AccessRole, AllocSlot, MirBlock, MirCallArg, MirDagNode, MirExpr, MirExprKind, MirLocal,
    MirProgram, MirStmt, MirSutra, VarAccess,
};
use std::collections::{BTreeMap, BTreeSet};
use vyak_hir::{BuiltinKind, SutraId, Ty};
use vyak_lexer::Vibhakti;
use vyak_parser::ast::{BinaryOp, UnaryOp};
use vyak_span::Diagnostic;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum OptLevel {
    #[default]
    O0,
    O2,
    O3,
}

impl MirProgram {
    /// Native loop ticks return immediately until a concurrency scope is entered.
    /// A spawned task can call any helper, including a pure one, so only omit ticks
    /// for a whole program with no scopes and no foreign calls into the runtime.
    pub fn needs_native_sched_ticks(&self, opt: OptLevel) -> bool {
        fn has_scope(block: &MirBlock) -> bool {
            block.nodes.iter().any(|node| match &node.stmt {
                MirStmt::Scope { .. } => true,
                MirStmt::Chakra { body, .. } => has_scope(body),
                MirStmt::Yadi {
                    then_blk, else_blk, ..
                } => has_scope(then_blk) || else_blk.as_ref().is_some_and(has_scope),
                MirStmt::Let { .. }
                | MirStmt::Assign { .. }
                | MirStmt::Phala { .. }
                | MirStmt::Expr { .. }
                | MirStmt::Assert { .. } => false,
            })
        }

        opt == OptLevel::O0
            || !self.extern_sutras.is_empty()
            || self.sutras.iter().any(|s| has_scope(&s.body))
    }
}

/// Runs deterministic MIR optimizations according to `opt`.
pub fn optimize_mir(mir: &mut MirProgram, opt: OptLevel) -> Result<(), Diagnostic> {
    if opt == OptLevel::O0 {
        return Ok(());
    }

    let eff_report = verify_program_effects(mir)?;
    let pure_sutras: BTreeSet<SutraId> = mir
        .sutras
        .iter()
        .filter(|s| {
            !s.is_closure_fn
                && !s.ret_is_secret
                && !s.params.iter().any(|p| p.is_secret)
                && s.name != "main"
                && (s.declared_effects.as_deref() == Some(&[])
                    || eff_report.sutra_effects.get(&s.id).copied().unwrap_or(1) == 0)
                && !block_contains_call(&s.body, s.id)
        })
        .map(|s| s.id)
        .collect();

    let mut inl_seq = 0usize;
    let rounds = if opt == OptLevel::O3 { 4 } else { 2 };
    let max_inline_nodes = if opt == OptLevel::O3 { 18 } else { 8 };

    for _round in 0..rounds {
        let mut changed = false;

        // Snapshot pure leaf candidates for deterministic cost-bounded inlining.
        let candidates: BTreeMap<SutraId, InlineCandidate> = mir
            .sutras
            .iter()
            .filter(|s| pure_sutras.contains(&s.id))
            .filter_map(|s| build_inline_candidate(s, max_inline_nodes).map(|c| (s.id, c)))
            .collect();

        for s in &mut mir.sutras {
            if !candidates.is_empty() && inline_sutra_calls(s, &candidates, &mut inl_seq) {
                changed = true;
            }
            if optimize_sutra_local(s, opt) {
                changed = true;
            }
        }

        if !changed {
            break;
        }
    }

    for s in &mut mir.sutras {
        rebuild_block_dag(&mut s.body)?;
    }

    Ok(())
}

#[derive(Clone)]
struct InlineCandidate {
    params: Vec<(String, Ty)>,
    locals: Vec<MirLocal>,
    prefix_stmts: Vec<MirStmt>,
    ret_expr: MirExpr,
    ret_ty: Ty,
    is_single_pure_expr: bool,
}

fn build_inline_candidate(s: &MirSutra, max_nodes: usize) -> Option<InlineCandidate> {
    if count_block_nodes(&s.body) > max_nodes || block_has_loop(&s.body) {
        return None;
    }
    let nodes = &s.body.nodes;
    if nodes.is_empty() {
        return None;
    }
    let last = &nodes[nodes.len() - 1].stmt;
    let MirStmt::Phala {
        value: Some(ret_expr),
        ..
    } = last
    else {
        return None;
    };
    let mut prefix_stmts = Vec::with_capacity(nodes.len() - 1);
    for n in &nodes[..nodes.len() - 1] {
        if stmt_has_phala(&n.stmt) {
            return None;
        }
        prefix_stmts.push(n.stmt.clone());
    }
    let params: Vec<(String, Ty)> = s
        .params
        .iter()
        .map(|p| (p.name.clone(), p.ty.clone()))
        .collect();
    let is_single_pure_expr = prefix_stmts.is_empty()
        && expr_is_pure_no_trap(ret_expr)
        && params
            .iter()
            .all(|(pname, _)| count_var_refs_expr(ret_expr, pname) <= 1);
    Some(InlineCandidate {
        params,
        locals: s.locals.clone(),
        prefix_stmts,
        ret_expr: ret_expr.clone(),
        ret_ty: s.ret_ty.clone(),
        is_single_pure_expr,
    })
}

fn count_block_nodes(blk: &MirBlock) -> usize {
    let mut n = 0usize;
    for node in &blk.nodes {
        n += 1;
        match &node.stmt {
            MirStmt::Yadi {
                then_blk, else_blk, ..
            } => {
                n += count_block_nodes(then_blk);
                if let Some(eb) = else_blk {
                    n += count_block_nodes(eb);
                }
            }
            MirStmt::Chakra { body, .. } => n += count_block_nodes(body),
            MirStmt::Scope { body, .. } => n += count_block_nodes(body),
            _ => {}
        }
    }
    n
}

fn block_has_loop(blk: &MirBlock) -> bool {
    blk.nodes.iter().any(|n| match &n.stmt {
        MirStmt::Chakra { .. } => true,
        MirStmt::Scope { .. } => true,
        MirStmt::Yadi {
            then_blk, else_blk, ..
        } => block_has_loop(then_blk) || else_blk.as_ref().is_some_and(block_has_loop),
        _ => false,
    })
}

fn stmt_has_phala(stmt: &MirStmt) -> bool {
    match stmt {
        MirStmt::Phala { .. } => true,
        MirStmt::Yadi {
            then_blk, else_blk, ..
        } => {
            then_blk.nodes.iter().any(|n| stmt_has_phala(&n.stmt))
                || else_blk
                    .as_ref()
                    .is_some_and(|eb| eb.nodes.iter().any(|n| stmt_has_phala(&n.stmt)))
        }
        MirStmt::Chakra { body, .. } => body.nodes.iter().any(|n| stmt_has_phala(&n.stmt)),
        MirStmt::Scope { body, .. } => body.nodes.iter().any(|n| stmt_has_phala(&n.stmt)),
        _ => false,
    }
}

fn block_contains_call(blk: &MirBlock, target: SutraId) -> bool {
    blk.nodes.iter().any(|n| match &n.stmt {
        MirStmt::Let { init, .. }
        | MirStmt::Expr { expr: init, .. }
        | MirStmt::Assert { cond: init, .. } => expr_contains_call(init, target),
        MirStmt::Assign {
            target: t, value, ..
        } => expr_contains_call(t, target) || expr_contains_call(value, target),
        MirStmt::Phala { value: Some(v), .. } => expr_contains_call(v, target),
        MirStmt::Phala { value: None, .. } => false,
        MirStmt::Yadi {
            cond,
            then_blk,
            else_blk,
            ..
        } => {
            expr_contains_call(cond, target)
                || block_contains_call(then_blk, target)
                || else_blk
                    .as_ref()
                    .is_some_and(|eb| block_contains_call(eb, target))
        }
        MirStmt::Chakra { cond, body, .. } => {
            expr_contains_call(cond, target) || block_contains_call(body, target)
        }
        MirStmt::Scope { body, .. } => block_contains_call(body, target),
    })
}

fn expr_contains_call(expr: &MirExpr, target: SutraId) -> bool {
    match &expr.kind {
        MirExprKind::CallSutra { sutra_id, args } => {
            *sutra_id == target || args.iter().any(|a| expr_contains_call(&a.expr, target))
        }
        MirExprKind::MakeClosure { fn_id, .. } | MirExprKind::Spawn { fn_id, .. } => {
            *fn_id == target
        }
        MirExprKind::CallBuiltin { args, .. } | MirExprKind::CallExtern { args, .. } => {
            args.iter().any(|a| expr_contains_call(&a.expr, target))
        }
        MirExprKind::CallClosure { callee, args } => {
            expr_contains_call(callee, target)
                || args.iter().any(|a| expr_contains_call(&a.expr, target))
        }
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => expr_contains_call(inner, target),
        MirExprKind::Index { base, index } => {
            expr_contains_call(base, target) || expr_contains_call(index, target)
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            expr_contains_call(lhs, target) || expr_contains_call(rhs, target)
        }
        MirExprKind::StructLit { fields, .. } => {
            fields.iter().any(|(_, v)| expr_contains_call(v, target))
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            elems.iter().any(|e| expr_contains_call(e, target))
        }
        _ => false,
    }
}

fn inline_sutra_calls(
    sutra: &mut MirSutra,
    candidates: &BTreeMap<SutraId, InlineCandidate>,
    inl_seq: &mut usize,
) -> bool {
    let mut new_locals = Vec::new();
    let changed = inline_block_calls(&mut sutra.body, candidates, inl_seq, &mut new_locals);
    sutra.locals.extend(new_locals);
    changed
}

fn inline_block_calls(
    blk: &mut MirBlock,
    candidates: &BTreeMap<SutraId, InlineCandidate>,
    inl_seq: &mut usize,
    extra_locals: &mut Vec<MirLocal>,
) -> bool {
    let mut changed = false;
    let old_nodes = std::mem::take(&mut blk.nodes);
    let mut new_nodes = Vec::with_capacity(old_nodes.len());

    for mut node in old_nodes {
        let mut hoisted = Vec::new();
        match &mut node.stmt {
            MirStmt::Let { init, .. } => {
                if inline_expr_stmt_level(init, candidates, inl_seq, &mut hoisted, extra_locals) {
                    changed = true;
                }
            }
            MirStmt::Assign { target, value, .. } => {
                if inline_expr_pure_only(target, candidates, inl_seq) {
                    changed = true;
                }
                if inline_expr_stmt_level(value, candidates, inl_seq, &mut hoisted, extra_locals) {
                    changed = true;
                }
            }
            MirStmt::Phala { value: Some(v), .. } => {
                if inline_expr_stmt_level(v, candidates, inl_seq, &mut hoisted, extra_locals) {
                    changed = true;
                }
            }
            MirStmt::Phala { value: None, .. } => {}
            MirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                ..
            } => {
                if inline_expr_stmt_level(cond, candidates, inl_seq, &mut hoisted, extra_locals) {
                    changed = true;
                }
                if inline_block_calls(then_blk, candidates, inl_seq, extra_locals) {
                    changed = true;
                }
                if let Some(eb) = else_blk {
                    if inline_block_calls(eb, candidates, inl_seq, extra_locals) {
                        changed = true;
                    }
                }
            }
            MirStmt::Chakra { cond, body, .. } => {
                // Only inline zero-hoist single-expr calls into loop condition to keep re-evaluation each iter.
                if inline_expr_pure_only(cond, candidates, inl_seq) {
                    changed = true;
                }
                if inline_block_calls(body, candidates, inl_seq, extra_locals) {
                    changed = true;
                }
            }
            MirStmt::Expr { expr, .. } => {
                if inline_expr_stmt_level(expr, candidates, inl_seq, &mut hoisted, extra_locals) {
                    changed = true;
                }
            }
            MirStmt::Assert { cond, .. } => {
                if inline_expr_stmt_level(cond, candidates, inl_seq, &mut hoisted, extra_locals) {
                    changed = true;
                }
            }
            MirStmt::Scope { body, .. } => {
                if inline_block_calls(body, candidates, inl_seq, extra_locals) {
                    changed = true;
                }
            }
        }
        for hs in hoisted {
            new_nodes.push(make_raw_node(hs));
        }
        new_nodes.push(node);
    }

    blk.nodes = new_nodes;
    changed
}

fn inline_expr_pure_only(
    expr: &mut MirExpr,
    candidates: &BTreeMap<SutraId, InlineCandidate>,
    inl_seq: &mut usize,
) -> bool {
    let mut changed = false;
    match &mut expr.kind {
        MirExprKind::CallSutra { sutra_id, args } => {
            for a in args.iter_mut() {
                if inline_expr_pure_only(&mut a.expr, candidates, inl_seq) {
                    changed = true;
                }
            }
            if let Some(cand) = candidates.get(sutra_id) {
                if cand.is_single_pure_expr {
                    let mut out_expr = cand.ret_expr.clone();
                    for ((pname, _), arg) in cand.params.iter().zip(args.iter()) {
                        out_expr = subst_expr_var(&out_expr, pname, &arg.expr);
                    }
                    *inl_seq += 1;
                    *expr = out_expr;
                    return true;
                }
            }
        }
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => {
            changed |= inline_expr_pure_only(inner, candidates, inl_seq);
        }
        MirExprKind::Index { base, index } => {
            changed |= inline_expr_pure_only(base, candidates, inl_seq);
            changed |= inline_expr_pure_only(index, candidates, inl_seq);
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            changed |= inline_expr_pure_only(lhs, candidates, inl_seq);
            changed |= inline_expr_pure_only(rhs, candidates, inl_seq);
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                changed |= inline_expr_pure_only(v, candidates, inl_seq);
            }
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            for e in elems {
                changed |= inline_expr_pure_only(e, candidates, inl_seq);
            }
        }
        MirExprKind::CallBuiltin { args, .. } | MirExprKind::CallExtern { args, .. } => {
            for a in args {
                changed |= inline_expr_pure_only(&mut a.expr, candidates, inl_seq);
            }
        }
        MirExprKind::CallClosure { callee, args } => {
            changed |= inline_expr_pure_only(callee, candidates, inl_seq);
            for a in args {
                changed |= inline_expr_pure_only(&mut a.expr, candidates, inl_seq);
            }
        }
        _ => {}
    }
    changed
}

fn inline_expr_stmt_level(
    expr: &mut MirExpr,
    candidates: &BTreeMap<SutraId, InlineCandidate>,
    inl_seq: &mut usize,
    hoisted: &mut Vec<MirStmt>,
    extra_locals: &mut Vec<MirLocal>,
) -> bool {
    let mut changed = false;
    match &mut expr.kind {
        MirExprKind::CallSutra { sutra_id, args } => {
            for a in args.iter_mut() {
                if inline_expr_stmt_level(&mut a.expr, candidates, inl_seq, hoisted, extra_locals) {
                    changed = true;
                }
            }
            if let Some(cand) = candidates.get(sutra_id) {
                let seq = *inl_seq;
                *inl_seq += 1;

                if cand.is_single_pure_expr {
                    let mut out_expr = cand.ret_expr.clone();
                    for ((pname, _), arg) in cand.params.iter().zip(args.iter()) {
                        out_expr = subst_expr_var(&out_expr, pname, &arg.expr);
                    }
                    *expr = out_expr;
                    return true;
                }

                let mut rename = BTreeMap::new();
                for ((pname, pty), arg) in cand.params.iter().zip(args.iter()) {
                    let new_name = format!("__inl_{seq}_{pname}");
                    extra_locals.push(MirLocal {
                        name: new_name.clone(),
                        ty: pty.clone(),
                        slot: AllocSlot::Arena,
                        is_secret: false,
                    });
                    hoisted.push(MirStmt::Let {
                        name: new_name.clone(),
                        role: None,
                        ty: pty.clone(),
                        is_secret: false,
                        ref_id: None,
                        init: arg.expr.clone(),
                        span: arg.span,
                    });
                    rename.insert(pname.clone(), new_name);
                }
                for l in &cand.locals {
                    if !rename.contains_key(&l.name) {
                        let new_name = format!("__inl_{seq}_{}", l.name);
                        extra_locals.push(MirLocal {
                            name: new_name.clone(),
                            ty: l.ty.clone(),
                            slot: AllocSlot::Arena,
                            is_secret: l.is_secret,
                        });
                        rename.insert(l.name.clone(), new_name);
                    }
                }
                for ps in &cand.prefix_stmts {
                    hoisted.push(rename_stmt_vars(ps, &rename));
                }
                let res_name = format!("__inl_{seq}_res");
                extra_locals.push(MirLocal {
                    name: res_name.clone(),
                    ty: cand.ret_ty.clone(),
                    slot: AllocSlot::Arena,
                    is_secret: false,
                });
                let renamed_ret = rename_expr_vars(&cand.ret_expr, &rename);
                hoisted.push(MirStmt::Let {
                    name: res_name.clone(),
                    role: None,
                    ty: cand.ret_ty.clone(),
                    is_secret: false,
                    ref_id: None,
                    init: renamed_ret,
                    span: expr.span,
                });
                *expr = MirExpr {
                    kind: MirExprKind::Var(res_name),
                    ty: cand.ret_ty.clone(),
                    span: expr.span,
                };
                return true;
            }
        }
        MirExprKind::Binary { op, lhs, rhs } => {
            changed |= inline_expr_stmt_level(lhs, candidates, inl_seq, hoisted, extra_locals);
            if matches!(op, BinaryOp::And | BinaryOp::Or) {
                // Short-circuit RHS must only inline non-hoisted pure single-expr functions.
                changed |= inline_expr_pure_only(rhs, candidates, inl_seq);
            } else {
                changed |= inline_expr_stmt_level(rhs, candidates, inl_seq, hoisted, extra_locals);
            }
        }
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => {
            changed |= inline_expr_stmt_level(inner, candidates, inl_seq, hoisted, extra_locals);
        }
        MirExprKind::Index { base, index } => {
            changed |= inline_expr_stmt_level(base, candidates, inl_seq, hoisted, extra_locals);
            changed |= inline_expr_stmt_level(index, candidates, inl_seq, hoisted, extra_locals);
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                changed |= inline_expr_stmt_level(v, candidates, inl_seq, hoisted, extra_locals);
            }
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            for e in elems {
                changed |= inline_expr_stmt_level(e, candidates, inl_seq, hoisted, extra_locals);
            }
        }
        MirExprKind::CallBuiltin { args, .. } | MirExprKind::CallExtern { args, .. } => {
            for a in args {
                changed |=
                    inline_expr_stmt_level(&mut a.expr, candidates, inl_seq, hoisted, extra_locals);
            }
        }
        MirExprKind::CallClosure { callee, args } => {
            changed |= inline_expr_stmt_level(callee, candidates, inl_seq, hoisted, extra_locals);
            for a in args {
                changed |=
                    inline_expr_stmt_level(&mut a.expr, candidates, inl_seq, hoisted, extra_locals);
            }
        }
        _ => {}
    }
    changed
}

fn rename_stmt_vars(stmt: &MirStmt, rename: &BTreeMap<String, String>) -> MirStmt {
    match stmt {
        MirStmt::Let {
            name,
            role,
            ty,
            is_secret,
            ref_id,
            init,
            span,
        } => MirStmt::Let {
            name: rename.get(name).cloned().unwrap_or_else(|| name.clone()),
            role: *role,
            ty: ty.clone(),
            is_secret: *is_secret,
            ref_id: *ref_id,
            init: rename_expr_vars(init, rename),
            span: *span,
        },
        MirStmt::Assign {
            target,
            target_ref_id,
            value,
            span,
        } => MirStmt::Assign {
            target: rename_expr_vars(target, rename),
            target_ref_id: *target_ref_id,
            value: rename_expr_vars(value, rename),
            span: *span,
        },
        MirStmt::Phala { value, span } => MirStmt::Phala {
            value: value.as_ref().map(|v| rename_expr_vars(v, rename)),
            span: *span,
        },
        MirStmt::Yadi {
            cond,
            then_blk,
            else_blk,
            span,
        } => MirStmt::Yadi {
            cond: rename_expr_vars(cond, rename),
            then_blk: rename_block_vars(then_blk, rename),
            else_blk: else_blk.as_ref().map(|eb| rename_block_vars(eb, rename)),
            span: *span,
        },
        MirStmt::Chakra { cond, body, span } => MirStmt::Chakra {
            cond: rename_expr_vars(cond, rename),
            body: rename_block_vars(body, rename),
            span: *span,
        },
        MirStmt::Expr { expr, span } => MirStmt::Expr {
            expr: rename_expr_vars(expr, rename),
            span: *span,
        },
        MirStmt::Assert {
            kind,
            cond,
            message,
            span,
        } => MirStmt::Assert {
            kind: *kind,
            cond: rename_expr_vars(cond, rename),
            message: message.clone(),
            span: *span,
        },
        MirStmt::Scope { body, span } => MirStmt::Scope {
            body: rename_block_vars(body, rename),
            span: *span,
        },
    }
}

fn rename_block_vars(blk: &MirBlock, rename: &BTreeMap<String, String>) -> MirBlock {
    MirBlock {
        nodes: blk
            .nodes
            .iter()
            .map(|n| make_raw_node(rename_stmt_vars(&n.stmt, rename)))
            .collect(),
        dag: blk.dag.clone(),
        span: blk.span,
    }
}

fn rename_expr_vars(expr: &MirExpr, rename: &BTreeMap<String, String>) -> MirExpr {
    let kind = match &expr.kind {
        MirExprKind::Var(n) => {
            MirExprKind::Var(rename.get(n).cloned().unwrap_or_else(|| n.clone()))
        }
        MirExprKind::RoleTagged { expr: inner, role } => MirExprKind::RoleTagged {
            expr: Box::new(rename_expr_vars(inner, rename)),
            role: *role,
        },
        MirExprKind::CallSutra { sutra_id, args } => MirExprKind::CallSutra {
            sutra_id: *sutra_id,
            args: args
                .iter()
                .map(|a| MirCallArg {
                    expr: rename_expr_vars(&a.expr, rename),
                    role: a.role,
                    is_implicit_temp: a.is_implicit_temp,
                    span: a.span,
                })
                .collect(),
        },
        MirExprKind::CallExtern {
            extern_id,
            name,
            args,
        } => MirExprKind::CallExtern {
            extern_id: *extern_id,
            name: name.clone(),
            args: args
                .iter()
                .map(|a| MirCallArg {
                    expr: rename_expr_vars(&a.expr, rename),
                    role: a.role,
                    is_implicit_temp: a.is_implicit_temp,
                    span: a.span,
                })
                .collect(),
        },
        MirExprKind::CallBuiltin { builtin, args } => MirExprKind::CallBuiltin {
            builtin: *builtin,
            args: args
                .iter()
                .map(|a| MirCallArg {
                    expr: rename_expr_vars(&a.expr, rename),
                    role: a.role,
                    is_implicit_temp: a.is_implicit_temp,
                    span: a.span,
                })
                .collect(),
        },
        MirExprKind::CallClosure { callee, args } => MirExprKind::CallClosure {
            callee: Box::new(rename_expr_vars(callee, rename)),
            args: args
                .iter()
                .map(|a| MirCallArg {
                    expr: rename_expr_vars(&a.expr, rename),
                    role: a.role,
                    is_implicit_temp: a.is_implicit_temp,
                    span: a.span,
                })
                .collect(),
        },
        MirExprKind::ConstructVariant {
            pratyahara,
            variant_idx,
            args,
        } => MirExprKind::ConstructVariant {
            pratyahara: *pratyahara,
            variant_idx: *variant_idx,
            args: args.iter().map(|a| rename_expr_vars(a, rename)).collect(),
        },
        MirExprKind::VariantTag(inner) => {
            MirExprKind::VariantTag(Box::new(rename_expr_vars(inner, rename)))
        }
        MirExprKind::VariantField {
            expr: inner,
            field_idx,
        } => MirExprKind::VariantField {
            expr: Box::new(rename_expr_vars(inner, rename)),
            field_idx: *field_idx,
        },
        MirExprKind::StructLit { gana, fields } => MirExprKind::StructLit {
            gana: *gana,
            fields: fields
                .iter()
                .map(|(k, v)| (k.clone(), rename_expr_vars(v, rename)))
                .collect(),
        },
        MirExprKind::ArrayLit(elems) => {
            MirExprKind::ArrayLit(elems.iter().map(|e| rename_expr_vars(e, rename)).collect())
        }
        MirExprKind::FieldAccess { base, field } => MirExprKind::FieldAccess {
            base: Box::new(rename_expr_vars(base, rename)),
            field: field.clone(),
        },
        MirExprKind::Index { base, index } => MirExprKind::Index {
            base: Box::new(rename_expr_vars(base, rename)),
            index: Box::new(rename_expr_vars(index, rename)),
        },
        MirExprKind::Unary { op, expr: inner } => MirExprKind::Unary {
            op: *op,
            expr: Box::new(rename_expr_vars(inner, rename)),
        },
        MirExprKind::Binary { op, lhs, rhs } => MirExprKind::Binary {
            op: *op,
            lhs: Box::new(rename_expr_vars(lhs, rename)),
            rhs: Box::new(rename_expr_vars(rhs, rename)),
        },
        MirExprKind::Cast {
            expr: inner,
            target_ty,
        } => MirExprKind::Cast {
            expr: Box::new(rename_expr_vars(inner, rename)),
            target_ty: target_ty.clone(),
        },
        other => other.clone(),
    };
    MirExpr {
        kind,
        ty: expr.ty.clone(),
        span: expr.span,
    }
}

fn subst_expr_var(expr: &MirExpr, target: &str, replacement: &MirExpr) -> MirExpr {
    if let MirExprKind::Var(n) = &expr.kind {
        if n == target {
            return replacement.clone();
        }
    }
    let kind = match &expr.kind {
        MirExprKind::RoleTagged { expr: inner, role } => MirExprKind::RoleTagged {
            expr: Box::new(subst_expr_var(inner, target, replacement)),
            role: *role,
        },
        MirExprKind::CallSutra { sutra_id, args } => MirExprKind::CallSutra {
            sutra_id: *sutra_id,
            args: args
                .iter()
                .map(|a| MirCallArg {
                    expr: subst_expr_var(&a.expr, target, replacement),
                    role: a.role,
                    is_implicit_temp: a.is_implicit_temp,
                    span: a.span,
                })
                .collect(),
        },
        MirExprKind::CallBuiltin { builtin, args } => MirExprKind::CallBuiltin {
            builtin: *builtin,
            args: args
                .iter()
                .map(|a| MirCallArg {
                    expr: subst_expr_var(&a.expr, target, replacement),
                    role: a.role,
                    is_implicit_temp: a.is_implicit_temp,
                    span: a.span,
                })
                .collect(),
        },
        MirExprKind::FieldAccess { base, field } => MirExprKind::FieldAccess {
            base: Box::new(subst_expr_var(base, target, replacement)),
            field: field.clone(),
        },
        MirExprKind::Index { base, index } => MirExprKind::Index {
            base: Box::new(subst_expr_var(base, target, replacement)),
            index: Box::new(subst_expr_var(index, target, replacement)),
        },
        MirExprKind::Unary { op, expr: inner } => MirExprKind::Unary {
            op: *op,
            expr: Box::new(subst_expr_var(inner, target, replacement)),
        },
        MirExprKind::Binary { op, lhs, rhs } => MirExprKind::Binary {
            op: *op,
            lhs: Box::new(subst_expr_var(lhs, target, replacement)),
            rhs: Box::new(subst_expr_var(rhs, target, replacement)),
        },
        MirExprKind::Cast {
            expr: inner,
            target_ty,
        } => MirExprKind::Cast {
            expr: Box::new(subst_expr_var(inner, target, replacement)),
            target_ty: target_ty.clone(),
        },
        other => other.clone(),
    };
    MirExpr {
        kind,
        ty: expr.ty.clone(),
        span: expr.span,
    }
}

#[derive(Clone, Default)]
struct OptFacts {
    intervals: BTreeMap<String, (i64, i64)>,
    proven_preds: Vec<MirExpr>,
}

impl OptFacts {
    fn invalidate_var(&mut self, name: &str) {
        self.intervals.remove(name);
        self.proven_preds.retain(|p| !expr_mentions_var(p, name));
    }

    fn learn_assert(&mut self, cond: &MirExpr) {
        match &cond.kind {
            MirExprKind::Binary {
                op: BinaryOp::And,
                lhs,
                rhs,
            } => {
                self.learn_assert(lhs);
                self.learn_assert(rhs);
            }
            MirExprKind::Binary { op, lhs, rhs } => {
                if let (Some(v), Some(c)) = (unwrap_var(lhs), unwrap_int(rhs)) {
                    self.learn_rel(v, *op, c);
                } else if let (Some(c), Some(v)) = (unwrap_int(lhs), unwrap_var(rhs)) {
                    let flipped = match op {
                        BinaryOp::Lt => Some(BinaryOp::Gt),
                        BinaryOp::Le => Some(BinaryOp::Ge),
                        BinaryOp::Gt => Some(BinaryOp::Lt),
                        BinaryOp::Ge => Some(BinaryOp::Le),
                        BinaryOp::Eq => Some(BinaryOp::Eq),
                        _ => None,
                    };
                    if let Some(fop) = flipped {
                        self.learn_rel(v, fop, c);
                    }
                }
            }
            _ => {}
        }
        if !self.proven_preds.contains(cond) {
            self.proven_preds.push(cond.clone());
        }
    }

    fn learn_rel(&mut self, var: &str, op: BinaryOp, c: i64) {
        let cur = self
            .intervals
            .get(var)
            .copied()
            .unwrap_or((i64::MIN, i64::MAX));
        let next = match op {
            BinaryOp::Ge => (cur.0.max(c), cur.1),
            BinaryOp::Gt => (cur.0.max(c.saturating_add(1)), cur.1),
            BinaryOp::Le => (cur.0, cur.1.min(c)),
            BinaryOp::Lt => (cur.0, cur.1.min(c.saturating_sub(1))),
            BinaryOp::Eq => (cur.0.max(c), cur.1.min(c)),
            _ => return,
        };
        self.intervals.insert(var.to_string(), next);
    }

    fn is_proven_true(&self, cond: &MirExpr) -> bool {
        if let MirExprKind::Bool(true) = cond.kind {
            return true;
        }
        if self.proven_preds.contains(cond) {
            return true;
        }
        match &cond.kind {
            MirExprKind::Binary {
                op: BinaryOp::And,
                lhs,
                rhs,
            } => self.is_proven_true(lhs) && self.is_proven_true(rhs),
            MirExprKind::Binary {
                op: BinaryOp::Or,
                lhs,
                rhs,
            } => self.is_proven_true(lhs) || self.is_proven_true(rhs),
            MirExprKind::Binary { op, lhs, rhs } => {
                if let (Some((l0, l1)), Some((r0, r1))) = (
                    eval_interval(lhs, &self.intervals),
                    eval_interval(rhs, &self.intervals),
                ) {
                    return match op {
                        BinaryOp::Lt => l1 < r0,
                        BinaryOp::Le => l1 <= r0,
                        BinaryOp::Gt => l0 > r1,
                        BinaryOp::Ge => l0 >= r1,
                        BinaryOp::Eq => l0 == l1 && r0 == r1 && l0 == r0,
                        BinaryOp::Neq => l1 < r0 || r1 < l0,
                        _ => false,
                    };
                }
                false
            }
            MirExprKind::Unary {
                op: UnaryOp::Not,
                expr: inner,
            } => self.is_proven_false(inner),
            _ => false,
        }
    }

    fn is_proven_false(&self, cond: &MirExpr) -> bool {
        if let MirExprKind::Bool(false) = cond.kind {
            return true;
        }
        if let MirExprKind::Binary { op, lhs, rhs } = &cond.kind {
            if let (Some((l0, l1)), Some((r0, r1))) = (
                eval_interval(lhs, &self.intervals),
                eval_interval(rhs, &self.intervals),
            ) {
                return match op {
                    BinaryOp::Lt => l0 >= r1,
                    BinaryOp::Le => l0 > r1,
                    BinaryOp::Gt => l1 <= r0,
                    BinaryOp::Ge => l1 < r0,
                    BinaryOp::Eq => l1 < r0 || r1 < l0,
                    BinaryOp::Neq => l0 == l1 && r0 == r1 && l0 == r0,
                    _ => false,
                };
            }
        }
        false
    }
}

fn eval_interval(expr: &MirExpr, intervals: &BTreeMap<String, (i64, i64)>) -> Option<(i64, i64)> {
    match &expr.kind {
        MirExprKind::Int(v) => Some((*v, *v)),
        MirExprKind::Var(n) => intervals.get(n).copied(),
        MirExprKind::RoleTagged { expr: inner, .. } => eval_interval(inner, intervals),
        MirExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => {
            let (lo, hi) = eval_interval(inner, intervals)?;
            Some((hi.checked_neg()?, lo.checked_neg()?))
        }
        MirExprKind::Binary { op, lhs, rhs } => {
            let (l0, l1) = eval_interval(lhs, intervals)?;
            let (r0, r1) = eval_interval(rhs, intervals)?;
            match op {
                BinaryOp::Add => Some((l0.checked_add(r0)?, l1.checked_add(r1)?)),
                BinaryOp::Sub => Some((l0.checked_sub(r1)?, l1.checked_sub(r0)?)),
                BinaryOp::Mul => {
                    let p1 = l0.checked_mul(r0)?;
                    let p2 = l0.checked_mul(r1)?;
                    let p3 = l1.checked_mul(r0)?;
                    let p4 = l1.checked_mul(r1)?;
                    Some((p1.min(p2).min(p3).min(p4), p1.max(p2).max(p3).max(p4)))
                }
                BinaryOp::Div if r0 > 0 => Some((l0 / r1, l1 / r0)),
                _ => None,
            }
        }
        _ => None,
    }
}

fn unwrap_var(expr: &MirExpr) -> Option<&str> {
    match &expr.kind {
        MirExprKind::Var(n) => Some(n.as_str()),
        MirExprKind::RoleTagged { expr: inner, .. } => unwrap_var(inner),
        _ => None,
    }
}

fn unwrap_int(expr: &MirExpr) -> Option<i64> {
    match &expr.kind {
        MirExprKind::Int(v) => Some(*v),
        MirExprKind::RoleTagged { expr: inner, .. } => unwrap_int(inner),
        _ => None,
    }
}

fn optimize_sutra_local(s: &mut MirSutra, opt: OptLevel) -> bool {
    let mut secret_vars = BTreeSet::new();
    for p in &s.params {
        if p.is_secret {
            secret_vars.insert(p.name.clone());
        }
    }
    for l in &s.locals {
        if l.is_secret {
            secret_vars.insert(l.name.clone());
        }
    }

    let mut assigned = BTreeSet::new();
    collect_assigned_vars_block(&s.body, &mut assigned);

    let mut copies: BTreeMap<String, MirExpr> = BTreeMap::new();
    let mut facts = OptFacts::default();
    let mut changed = optimize_block(
        &mut s.body,
        opt,
        &secret_vars,
        &assigned,
        &mut copies,
        &mut facts,
    );

    // Dead Code Elimination: count references over remaining statements (preserve @secret & captures)
    let mut refs = BTreeMap::new();
    count_refs_block(&s.body, &mut refs);
    if remove_dead_lets_block(&mut s.body, &secret_vars, &assigned, &refs) {
        changed = true;
    }

    changed
}

fn optimize_block(
    blk: &mut MirBlock,
    opt: OptLevel,
    secret_vars: &BTreeSet<String>,
    assigned: &BTreeSet<String>,
    copies: &mut BTreeMap<String, MirExpr>,
    facts: &mut OptFacts,
) -> bool {
    let mut changed = false;
    let old_nodes = std::mem::take(&mut blk.nodes);
    let mut new_nodes = Vec::with_capacity(old_nodes.len());

    for mut node in old_nodes {
        match &mut node.stmt {
            MirStmt::Let {
                name,
                is_secret,
                init,
                ..
            } => {
                if !*is_secret && !secret_vars.contains(name) {
                    if subst_copies_and_fold(init, copies, opt) {
                        changed = true;
                    }
                } else {
                    // Do not copy-propagate secret destinations; still fold non-secret subexprs carefully.
                    if fold_expr(init, opt) {
                        changed = true;
                    }
                }

                if !*is_secret && !secret_vars.contains(name) && !assigned.contains(name) {
                    let is_safe_copy = match &init.kind {
                        MirExprKind::Int(_) | MirExprKind::Float(_) | MirExprKind::Bool(_) => true,
                        MirExprKind::Var(src) => {
                            !secret_vars.contains(src) && !assigned.contains(src)
                        }
                        _ => false,
                    };
                    if is_safe_copy {
                        copies.insert(name.clone(), init.clone());
                    }
                }
                if let Some(iv) = eval_interval(init, &facts.intervals) {
                    facts.intervals.insert(name.clone(), iv);
                } else {
                    facts.invalidate_var(name);
                }
                new_nodes.push(node);
            }
            MirStmt::Assign { target, value, .. } => {
                if subst_copies_and_fold(value, copies, opt) {
                    changed = true;
                }
                if let Some(root) = extract_root_var(target) {
                    facts.invalidate_var(&root);
                    if matches!(target.kind, MirExprKind::Var(_)) {
                        if let Some(iv) = eval_interval(value, &facts.intervals) {
                            facts.intervals.insert(root, iv);
                        }
                    }
                }
                new_nodes.push(node);
            }
            MirStmt::Phala { value, .. } => {
                if let Some(v) = value {
                    if subst_copies_and_fold(v, copies, opt) {
                        changed = true;
                    }
                }
                new_nodes.push(node);
                // Unreachable code elimination after unconditional return
                if new_nodes.len() < blk.nodes.len() {
                    changed = true;
                }
                break;
            }
            MirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                ..
            } => {
                if subst_copies_and_fold(cond, copies, opt) {
                    changed = true;
                }
                if let MirExprKind::Bool(b) = cond.kind {
                    changed = true;
                    let mut chosen = if b {
                        let mut c_then = copies.clone();
                        let mut f_then = facts.clone();
                        optimize_block(
                            then_blk,
                            opt,
                            secret_vars,
                            assigned,
                            &mut c_then,
                            &mut f_then,
                        );
                        *facts = f_then;
                        std::mem::take(&mut then_blk.nodes)
                    } else if let Some(eb) = else_blk {
                        let mut c_else = copies.clone();
                        let mut f_else = facts.clone();
                        optimize_block(eb, opt, secret_vars, assigned, &mut c_else, &mut f_else);
                        *facts = f_else;
                        std::mem::take(&mut eb.nodes)
                    } else {
                        Vec::new()
                    };
                    let hit_phala = chosen
                        .iter()
                        .any(|n| matches!(n.stmt, MirStmt::Phala { .. }));
                    new_nodes.append(&mut chosen);
                    if hit_phala {
                        break;
                    }
                    continue;
                }

                let mut then_copies = copies.clone();
                let mut then_facts = facts.clone();
                then_facts.learn_assert(cond);
                if optimize_block(
                    then_blk,
                    opt,
                    secret_vars,
                    assigned,
                    &mut then_copies,
                    &mut then_facts,
                ) {
                    changed = true;
                }
                let mut mutated_branch = BTreeSet::new();
                collect_assigned_vars_block(then_blk, &mut mutated_branch);

                if let Some(eb) = else_blk {
                    let mut else_copies = copies.clone();
                    let mut else_facts = facts.clone();
                    if optimize_block(
                        eb,
                        opt,
                        secret_vars,
                        assigned,
                        &mut else_copies,
                        &mut else_facts,
                    ) {
                        changed = true;
                    }
                    collect_assigned_vars_block(eb, &mut mutated_branch);
                }
                for mv in mutated_branch {
                    facts.invalidate_var(&mv);
                }
                new_nodes.push(node);
            }
            MirStmt::Chakra { cond, body, .. } => {
                let mut loop_mut = BTreeSet::new();
                collect_assigned_vars_block(body, &mut loop_mut);
                for lm in &loop_mut {
                    facts.invalidate_var(lm);
                }
                if subst_copies_and_fold(cond, copies, opt) {
                    changed = true;
                }
                let mut body_copies = copies.clone();
                let mut body_facts = facts.clone();
                body_facts.learn_assert(cond);
                if optimize_block(
                    body,
                    opt,
                    secret_vars,
                    assigned,
                    &mut body_copies,
                    &mut body_facts,
                ) {
                    changed = true;
                }
                for lm in &loop_mut {
                    facts.invalidate_var(lm);
                }
                new_nodes.push(node);
            }
            MirStmt::Expr { expr, .. } => {
                if subst_copies_and_fold(expr, copies, opt) {
                    changed = true;
                }
                new_nodes.push(node);
            }
            MirStmt::Assert { cond, .. } => {
                if subst_copies_and_fold(cond, copies, opt) {
                    changed = true;
                }
                if facts.is_proven_true(cond) {
                    changed = true;
                    continue;
                }
                facts.learn_assert(cond);
                new_nodes.push(node);
            }
            MirStmt::Scope { body, .. } => {
                let mut scope_mut = BTreeSet::new();
                collect_assigned_vars_block(body, &mut scope_mut);
                let mut body_copies = copies.clone();
                let mut body_facts = OptFacts::default();
                if optimize_block(
                    body,
                    opt,
                    secret_vars,
                    assigned,
                    &mut body_copies,
                    &mut body_facts,
                ) {
                    changed = true;
                }
                for sm in &scope_mut {
                    facts.invalidate_var(sm);
                    copies.remove(sm);
                }
                new_nodes.push(node);
            }
        }
    }

    if new_nodes.len() != blk.nodes.len() {
        // Check if broken early after Phala dropped statements
    }
    blk.nodes = new_nodes;
    changed
}

fn subst_copies_and_fold(
    expr: &mut MirExpr,
    copies: &BTreeMap<String, MirExpr>,
    opt: OptLevel,
) -> bool {
    let mut changed = false;
    match &mut expr.kind {
        MirExprKind::Var(n) => {
            if let Some(repl) = copies.get(n) {
                *expr = MirExpr {
                    kind: repl.kind.clone(),
                    ty: expr.ty.clone(),
                    span: expr.span,
                };
                return true;
            }
        }
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => {
            changed |= subst_copies_and_fold(inner, copies, opt);
        }
        MirExprKind::Index { base, index } => {
            changed |= subst_copies_and_fold(base, copies, opt);
            changed |= subst_copies_and_fold(index, copies, opt);
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            changed |= subst_copies_and_fold(lhs, copies, opt);
            changed |= subst_copies_and_fold(rhs, copies, opt);
        }
        MirExprKind::CallSutra { args, .. }
        | MirExprKind::CallBuiltin { args, .. }
        | MirExprKind::CallExtern { args, .. } => {
            for a in args {
                changed |= subst_copies_and_fold(&mut a.expr, copies, opt);
            }
        }
        MirExprKind::CallClosure { callee, args } => {
            changed |= subst_copies_and_fold(callee, copies, opt);
            for a in args {
                changed |= subst_copies_and_fold(&mut a.expr, copies, opt);
            }
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                changed |= subst_copies_and_fold(v, copies, opt);
            }
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            for e in elems {
                changed |= subst_copies_and_fold(e, copies, opt);
            }
        }
        MirExprKind::MakeClosure { .. }
        | MirExprKind::Spawn { .. }
        | MirExprKind::Int(_)
        | MirExprKind::Float(_)
        | MirExprKind::Bool(_)
        | MirExprKind::Str(_)
        | MirExprKind::Bytes(_)
        | MirExprKind::Unit => {}
    }
    if fold_expr(expr, opt) {
        changed = true;
    }
    changed
}

fn fold_expr(expr: &mut MirExpr, _opt: OptLevel) -> bool {
    let sp = expr.span;
    let ty = expr.ty.clone();
    let new_kind = match &mut expr.kind {
        MirExprKind::RoleTagged { expr: inner, .. } => {
            if matches!(
                inner.kind,
                MirExprKind::Int(_) | MirExprKind::Float(_) | MirExprKind::Bool(_)
            ) {
                Some(inner.kind.clone())
            } else {
                None
            }
        }
        MirExprKind::Unary { op, expr: inner } => match (op, &inner.kind) {
            (UnaryOp::Neg, MirExprKind::Int(v)) => {
                if ty == Ty::I32 {
                    (*v as i32)
                        .checked_neg()
                        .map(|x| MirExprKind::Int(i64::from(x)))
                } else {
                    v.checked_neg().map(MirExprKind::Int)
                }
            }
            (UnaryOp::Neg, MirExprKind::Float(f)) => Some(MirExprKind::Float(-*f)),
            (UnaryOp::Not, MirExprKind::Bool(b)) => Some(MirExprKind::Bool(!*b)),
            (
                UnaryOp::Not,
                MirExprKind::Unary {
                    op: UnaryOp::Not,
                    expr: dbl,
                },
            ) => Some(dbl.kind.clone()),
            _ => None,
        },
        MirExprKind::Cast {
            expr: inner,
            target_ty,
        } => match (&inner.kind, target_ty) {
            (MirExprKind::Int(i), Ty::I64) => Some(MirExprKind::Int(*i)),
            (MirExprKind::Int(i), Ty::I32) => Some(MirExprKind::Int(i64::from(*i as i32))),
            (MirExprKind::Int(i), Ty::U32) => Some(MirExprKind::Int(i64::from(*i as u32))),
            (MirExprKind::Int(i), Ty::U64) => Some(MirExprKind::Int(*i)),
            (MirExprKind::Int(i), Ty::F64) => Some(MirExprKind::Float(*i as f64)),
            (MirExprKind::Bool(b), Ty::I64 | Ty::I32 | Ty::U32 | Ty::U64) => {
                Some(MirExprKind::Int(i64::from(*b)))
            }
            _ => None,
        },
        MirExprKind::CallBuiltin { builtin, args } if args.len() == 1 => match builtin {
            BuiltinKind::StrLen => match &args[0].expr.kind {
                MirExprKind::Str(s) => Some(MirExprKind::Int(s.len() as i64)),
                _ => None,
            },
            BuiltinKind::BytesLen => match &args[0].expr.kind {
                MirExprKind::Bytes(b) => Some(MirExprKind::Int(b.len() as i64)),
                _ => None,
            },
            _ => None,
        },
        MirExprKind::Binary { op, lhs, rhs } => {
            if let Some(folded) = fold_binary_consts(*op, &lhs.kind, &rhs.kind, &lhs.ty) {
                Some(folded)
            } else if matches!(lhs.ty, Ty::I64 | Ty::U64 | Ty::I32 | Ty::U32) {
                match (*op, &lhs.kind, &rhs.kind) {
                    (BinaryOp::Add, _, MirExprKind::Int(0))
                    | (BinaryOp::Sub, _, MirExprKind::Int(0))
                    | (BinaryOp::Mul, _, MirExprKind::Int(1))
                    | (BinaryOp::Div, _, MirExprKind::Int(1)) => Some(lhs.kind.clone()),
                    (BinaryOp::Add, MirExprKind::Int(0), _)
                    | (BinaryOp::Mul, MirExprKind::Int(1), _) => Some(rhs.kind.clone()),
                    (BinaryOp::Mul, _, MirExprKind::Int(0)) if expr_is_pure_no_trap(lhs) => {
                        Some(MirExprKind::Int(0))
                    }
                    (BinaryOp::Mul, MirExprKind::Int(0), _) if expr_is_pure_no_trap(rhs) => {
                        Some(MirExprKind::Int(0))
                    }
                    _ => None,
                }
            } else if lhs.ty == Ty::Bool {
                match (*op, &lhs.kind, &rhs.kind) {
                    (BinaryOp::And, MirExprKind::Bool(true), _)
                    | (BinaryOp::Or, MirExprKind::Bool(false), _) => Some(rhs.kind.clone()),
                    (BinaryOp::And, _, MirExprKind::Bool(true))
                    | (BinaryOp::Or, _, MirExprKind::Bool(false)) => Some(lhs.kind.clone()),
                    (BinaryOp::And, MirExprKind::Bool(false), _) => Some(MirExprKind::Bool(false)),
                    (BinaryOp::Or, MirExprKind::Bool(true), _) => Some(MirExprKind::Bool(true)),
                    _ => None,
                }
            } else {
                None
            }
        }
        _ => None,
    };
    if let Some(nk) = new_kind {
        expr.kind = nk;
        expr.ty = ty;
        expr.span = sp;
        true
    } else {
        false
    }
}

fn fold_binary_consts(
    op: BinaryOp,
    lhs: &MirExprKind,
    rhs: &MirExprKind,
    op_ty: &Ty,
) -> Option<MirExprKind> {
    match (lhs, rhs) {
        (MirExprKind::Int(a), MirExprKind::Int(b)) => match op_ty {
            Ty::I32 => {
                let (x, y) = (*a as i32, *b as i32);
                match op {
                    BinaryOp::Add => x.checked_add(y).map(|r| MirExprKind::Int(i64::from(r))),
                    BinaryOp::Sub => x.checked_sub(y).map(|r| MirExprKind::Int(i64::from(r))),
                    BinaryOp::Mul => x.checked_mul(y).map(|r| MirExprKind::Int(i64::from(r))),
                    BinaryOp::Div => x.checked_div(y).map(|r| MirExprKind::Int(i64::from(r))),
                    BinaryOp::Rem => x.checked_rem(y).map(|r| MirExprKind::Int(i64::from(r))),
                    BinaryOp::Eq => Some(MirExprKind::Bool(x == y)),
                    BinaryOp::Neq => Some(MirExprKind::Bool(x != y)),
                    BinaryOp::Lt => Some(MirExprKind::Bool(x < y)),
                    BinaryOp::Le => Some(MirExprKind::Bool(x <= y)),
                    BinaryOp::Gt => Some(MirExprKind::Bool(x > y)),
                    BinaryOp::Ge => Some(MirExprKind::Bool(x >= y)),
                    _ => None,
                }
            }
            Ty::U64 => {
                let (x, y) = (*a as u64, *b as u64);
                match op {
                    BinaryOp::Add => x.checked_add(y).map(|r| MirExprKind::Int(r as i64)),
                    BinaryOp::Sub => x.checked_sub(y).map(|r| MirExprKind::Int(r as i64)),
                    BinaryOp::Mul => x.checked_mul(y).map(|r| MirExprKind::Int(r as i64)),
                    BinaryOp::Div => x.checked_div(y).map(|r| MirExprKind::Int(r as i64)),
                    BinaryOp::Rem => x.checked_rem(y).map(|r| MirExprKind::Int(r as i64)),
                    BinaryOp::Eq => Some(MirExprKind::Bool(x == y)),
                    BinaryOp::Neq => Some(MirExprKind::Bool(x != y)),
                    BinaryOp::Lt => Some(MirExprKind::Bool(x < y)),
                    BinaryOp::Le => Some(MirExprKind::Bool(x <= y)),
                    BinaryOp::Gt => Some(MirExprKind::Bool(x > y)),
                    BinaryOp::Ge => Some(MirExprKind::Bool(x >= y)),
                    _ => None,
                }
            }
            Ty::U32 => {
                let (x, y) = (*a as u32, *b as u32);
                match op {
                    BinaryOp::Add => x.checked_add(y).map(|r| MirExprKind::Int(i64::from(r))),
                    BinaryOp::Sub => x.checked_sub(y).map(|r| MirExprKind::Int(i64::from(r))),
                    BinaryOp::Mul => x.checked_mul(y).map(|r| MirExprKind::Int(i64::from(r))),
                    BinaryOp::Div => x.checked_div(y).map(|r| MirExprKind::Int(i64::from(r))),
                    BinaryOp::Rem => x.checked_rem(y).map(|r| MirExprKind::Int(i64::from(r))),
                    BinaryOp::Eq => Some(MirExprKind::Bool(x == y)),
                    BinaryOp::Neq => Some(MirExprKind::Bool(x != y)),
                    BinaryOp::Lt => Some(MirExprKind::Bool(x < y)),
                    BinaryOp::Le => Some(MirExprKind::Bool(x <= y)),
                    BinaryOp::Gt => Some(MirExprKind::Bool(x > y)),
                    BinaryOp::Ge => Some(MirExprKind::Bool(x >= y)),
                    _ => None,
                }
            }
            _ => match op {
                BinaryOp::Add => a.checked_add(*b).map(MirExprKind::Int),
                BinaryOp::Sub => a.checked_sub(*b).map(MirExprKind::Int),
                BinaryOp::Mul => a.checked_mul(*b).map(MirExprKind::Int),
                BinaryOp::Div => a.checked_div(*b).map(MirExprKind::Int),
                BinaryOp::Rem => a.checked_rem(*b).map(MirExprKind::Int),
                BinaryOp::Eq => Some(MirExprKind::Bool(a == b)),
                BinaryOp::Neq => Some(MirExprKind::Bool(a != b)),
                BinaryOp::Lt => Some(MirExprKind::Bool(a < b)),
                BinaryOp::Le => Some(MirExprKind::Bool(a <= b)),
                BinaryOp::Gt => Some(MirExprKind::Bool(a > b)),
                BinaryOp::Ge => Some(MirExprKind::Bool(a >= b)),
                _ => None,
            },
        },
        (MirExprKind::Bool(a), MirExprKind::Bool(b)) => match op {
            BinaryOp::Eq => Some(MirExprKind::Bool(a == b)),
            BinaryOp::Neq => Some(MirExprKind::Bool(a != b)),
            BinaryOp::And => Some(MirExprKind::Bool(*a && *b)),
            BinaryOp::Or => Some(MirExprKind::Bool(*a || *b)),
            _ => None,
        },
        (MirExprKind::Float(a), MirExprKind::Float(b)) => match op {
            BinaryOp::Add => Some(MirExprKind::Float(*a + *b)),
            BinaryOp::Sub => Some(MirExprKind::Float(*a - *b)),
            BinaryOp::Mul => Some(MirExprKind::Float(*a * *b)),
            BinaryOp::Div if *b != 0.0 => Some(MirExprKind::Float(*a / *b)),
            BinaryOp::Eq => Some(MirExprKind::Bool(*a == *b)),
            BinaryOp::Neq => Some(MirExprKind::Bool(*a != *b)),
            BinaryOp::Lt => Some(MirExprKind::Bool(*a < *b)),
            BinaryOp::Le => Some(MirExprKind::Bool(*a <= *b)),
            BinaryOp::Gt => Some(MirExprKind::Bool(*a > *b)),
            BinaryOp::Ge => Some(MirExprKind::Bool(*a >= *b)),
            _ => None,
        },
        (MirExprKind::Str(a), MirExprKind::Str(b)) => match op {
            BinaryOp::Eq => Some(MirExprKind::Bool(a == b)),
            BinaryOp::Neq => Some(MirExprKind::Bool(a != b)),
            _ => None,
        },
        _ => None,
    }
}

fn expr_is_pure_no_trap(expr: &MirExpr) -> bool {
    match &expr.kind {
        MirExprKind::Int(_)
        | MirExprKind::Float(_)
        | MirExprKind::Bool(_)
        | MirExprKind::Str(_)
        | MirExprKind::Bytes(_)
        | MirExprKind::Unit
        | MirExprKind::Var(_) => true,
        MirExprKind::RoleTagged { expr: inner, .. } | MirExprKind::Cast { expr: inner, .. } => {
            expr_is_pure_no_trap(inner)
        }
        MirExprKind::Unary { op, expr: inner } => {
            *op == UnaryOp::Not && expr_is_pure_no_trap(inner)
        }
        MirExprKind::Binary { op, lhs, rhs } => {
            !matches!(
                op,
                BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem
            ) && expr_is_pure_no_trap(lhs)
                && expr_is_pure_no_trap(rhs)
        }
        MirExprKind::StructLit { fields, .. } => {
            fields.iter().all(|(_, v)| expr_is_pure_no_trap(v))
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            elems.iter().all(expr_is_pure_no_trap)
        }
        _ => false,
    }
}

fn remove_dead_lets_block(
    blk: &mut MirBlock,
    secret_vars: &BTreeSet<String>,
    assigned: &BTreeSet<String>,
    refs: &BTreeMap<String, usize>,
) -> bool {
    let mut changed = false;
    let old = std::mem::take(&mut blk.nodes);
    let mut kept = Vec::with_capacity(old.len());
    for mut node in old {
        match &mut node.stmt {
            MirStmt::Let {
                name,
                is_secret,
                init,
                ..
            } => {
                let ref_count = refs.get(name).copied().unwrap_or(0);
                if !*is_secret
                    && !secret_vars.contains(name)
                    && !assigned.contains(name)
                    && ref_count == 0
                    && expr_is_pure_no_trap(init)
                {
                    changed = true;
                    continue;
                }
            }
            MirStmt::Yadi {
                then_blk, else_blk, ..
            } => {
                changed |= remove_dead_lets_block(then_blk, secret_vars, assigned, refs);
                if let Some(eb) = else_blk {
                    changed |= remove_dead_lets_block(eb, secret_vars, assigned, refs);
                }
            }
            MirStmt::Chakra { body, .. } => {
                changed |= remove_dead_lets_block(body, secret_vars, assigned, refs);
            }
            MirStmt::Scope { body, .. } => {
                changed |= remove_dead_lets_block(body, secret_vars, assigned, refs);
            }
            _ => {}
        }
        kept.push(node);
    }
    blk.nodes = kept;
    changed
}

fn collect_assigned_vars_block(blk: &MirBlock, out: &mut BTreeSet<String>) {
    for n in &blk.nodes {
        match &n.stmt {
            MirStmt::Assign { target, .. } => {
                if let Some(root) = extract_root_var(target) {
                    out.insert(root);
                }
            }
            MirStmt::Yadi {
                then_blk, else_blk, ..
            } => {
                collect_assigned_vars_block(then_blk, out);
                if let Some(eb) = else_blk {
                    collect_assigned_vars_block(eb, out);
                }
            }
            MirStmt::Chakra { body, .. } => collect_assigned_vars_block(body, out),
            MirStmt::Scope { body, .. } => collect_assigned_vars_block(body, out),
            _ => {}
        }
    }
}

fn count_refs_block(blk: &MirBlock, out: &mut BTreeMap<String, usize>) {
    for n in &blk.nodes {
        match &n.stmt {
            MirStmt::Let { init, .. }
            | MirStmt::Expr { expr: init, .. }
            | MirStmt::Assert { cond: init, .. } => count_refs_expr(init, out),
            MirStmt::Assign { target, value, .. } => {
                count_refs_expr(target, out);
                count_refs_expr(value, out);
            }
            MirStmt::Phala { value: Some(v), .. } => count_refs_expr(v, out),
            MirStmt::Phala { value: None, .. } => {}
            MirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                ..
            } => {
                count_refs_expr(cond, out);
                count_refs_block(then_blk, out);
                if let Some(eb) = else_blk {
                    count_refs_block(eb, out);
                }
            }
            MirStmt::Chakra { cond, body, .. } => {
                count_refs_expr(cond, out);
                count_refs_block(body, out);
            }
            MirStmt::Scope { body, .. } => {
                count_refs_block(body, out);
            }
        }
    }
}

fn count_refs_expr(expr: &MirExpr, out: &mut BTreeMap<String, usize>) {
    match &expr.kind {
        MirExprKind::Var(n) => {
            *out.entry(n.clone()).or_insert(0) += 1;
        }
        MirExprKind::MakeClosure { captures, .. } | MirExprKind::Spawn { captures, .. } => {
            for (cname, _, _) in captures {
                *out.entry(cname.clone()).or_insert(0) += 1;
            }
        }
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => count_refs_expr(inner, out),
        MirExprKind::Index { base, index } => {
            count_refs_expr(base, out);
            count_refs_expr(index, out);
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            count_refs_expr(lhs, out);
            count_refs_expr(rhs, out);
        }
        MirExprKind::CallSutra { args, .. }
        | MirExprKind::CallBuiltin { args, .. }
        | MirExprKind::CallExtern { args, .. } => {
            for a in args {
                count_refs_expr(&a.expr, out);
            }
        }
        MirExprKind::CallClosure { callee, args } => {
            count_refs_expr(callee, out);
            for a in args {
                count_refs_expr(&a.expr, out);
            }
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                count_refs_expr(v, out);
            }
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            for e in elems {
                count_refs_expr(e, out);
            }
        }
        _ => {}
    }
}

fn count_var_refs_expr(expr: &MirExpr, target: &str) -> usize {
    let mut map = BTreeMap::new();
    count_refs_expr(expr, &mut map);
    map.get(target).copied().unwrap_or(0)
}

fn expr_mentions_var(expr: &MirExpr, target: &str) -> bool {
    count_var_refs_expr(expr, target) > 0
}

fn extract_root_var(expr: &MirExpr) -> Option<String> {
    match &expr.kind {
        MirExprKind::Var(v) => Some(v.clone()),
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::Index { base: inner, .. } => extract_root_var(inner),
        _ => None,
    }
}

fn make_raw_node(stmt: MirStmt) -> MirDagNode {
    let span = match &stmt {
        MirStmt::Let { span, .. }
        | MirStmt::Assign { span, .. }
        | MirStmt::Phala { span, .. }
        | MirStmt::Yadi { span, .. }
        | MirStmt::Chakra { span, .. }
        | MirStmt::Expr { span, .. }
        | MirStmt::Assert { span, .. }
        | MirStmt::Scope { span, .. } => *span,
    };
    let mut accesses = Vec::new();
    let is_effectful = collect_stmt_accesses(&stmt, &mut accesses);
    MirDagNode {
        decl_idx: 0,
        stmt,
        accesses,
        is_effectful,
        span,
    }
}

fn collect_stmt_accesses(stmt: &MirStmt, accesses: &mut Vec<VarAccess>) -> bool {
    match stmt {
        MirStmt::Let { name, ty, init, .. } => {
            let mut eff = false;
            collect_expr_reads(init, accesses, &mut eff);
            accesses.push(VarAccess {
                name: name.clone(),
                role: AccessRole::Def,
                sub_view_source: None,
                ty: ty.clone(),
            });
            eff
        }
        MirStmt::Assign { target, value, .. } => {
            let mut eff = true;
            collect_expr_reads(value, accesses, &mut eff);
            if let Some(root) = extract_root_var(target) {
                accesses.push(VarAccess {
                    name: root,
                    role: AccessRole::KartaWrite,
                    sub_view_source: None,
                    ty: target.ty.clone(),
                });
            }
            true
        }
        MirStmt::Phala { value: Some(v), .. } => {
            let mut eff = true;
            collect_expr_reads(v, accesses, &mut eff);
            true
        }
        MirStmt::Phala { value: None, .. } => true,
        MirStmt::Yadi { cond, .. } => {
            let mut eff = true;
            collect_expr_reads(cond, accesses, &mut eff);
            true
        }
        MirStmt::Chakra { cond, .. } => {
            let mut eff = true;
            collect_expr_reads(cond, accesses, &mut eff);
            true
        }
        MirStmt::Expr { expr, .. } => {
            let mut eff = false;
            collect_expr_reads(expr, accesses, &mut eff);
            eff
        }
        MirStmt::Assert { cond, .. } => {
            let mut eff = true;
            collect_expr_reads(cond, accesses, &mut eff);
            true
        }
        MirStmt::Scope { .. } => true,
    }
}

fn collect_expr_reads(expr: &MirExpr, accesses: &mut Vec<VarAccess>, eff: &mut bool) {
    match &expr.kind {
        MirExprKind::Var(n) => accesses.push(VarAccess {
            name: n.clone(),
            role: AccessRole::KaranaRead,
            sub_view_source: None,
            ty: expr.ty.clone(),
        }),
        MirExprKind::CallSutra { args, .. }
        | MirExprKind::CallBuiltin { args, .. }
        | MirExprKind::CallExtern { args, .. } => {
            *eff = true;
            for a in args {
                collect_expr_reads(&a.expr, accesses, eff);
            }
        }
        MirExprKind::CallClosure { callee, args } => {
            *eff = true;
            collect_expr_reads(callee, accesses, eff);
            for a in args {
                collect_expr_reads(&a.expr, accesses, eff);
            }
        }
        MirExprKind::RoleTagged { expr: inner, role } => {
            if *role == Vibhakti::Karma {
                if let MirExprKind::Var(n) = &inner.kind {
                    accesses.push(VarAccess {
                        name: n.clone(),
                        role: AccessRole::KarmaMove,
                        sub_view_source: None,
                        ty: inner.ty.clone(),
                    });
                    return;
                }
            }
            collect_expr_reads(inner, accesses, eff);
        }
        MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => collect_expr_reads(inner, accesses, eff),
        MirExprKind::Index { base, index } => {
            collect_expr_reads(base, accesses, eff);
            collect_expr_reads(index, accesses, eff);
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            collect_expr_reads(lhs, accesses, eff);
            collect_expr_reads(rhs, accesses, eff);
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_expr_reads(v, accesses, eff);
            }
        }
        MirExprKind::MakeClosure { captures, .. } | MirExprKind::Spawn { captures, .. } => {
            *eff = true;
            for (cname, role, cty) in captures {
                let acc_role = match role {
                    Vibhakti::Karma if !cty.is_copy() => AccessRole::KarmaMove,
                    Vibhakti::Karta => AccessRole::KartaWrite,
                    _ => AccessRole::KaranaRead,
                };
                accesses.push(VarAccess {
                    name: cname.clone(),
                    role: acc_role,
                    sub_view_source: None,
                    ty: cty.clone(),
                });
            }
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            for e in elems {
                collect_expr_reads(e, accesses, eff);
            }
        }
        _ => {}
    }
}

fn rebuild_block_dag(blk: &mut MirBlock) -> Result<(), Diagnostic> {
    for (idx, node) in blk.nodes.iter_mut().enumerate() {
        node.decl_idx = idx;
        match &mut node.stmt {
            MirStmt::Yadi {
                then_blk, else_blk, ..
            } => {
                rebuild_block_dag(then_blk)?;
                if let Some(eb) = else_blk {
                    rebuild_block_dag(eb)?;
                }
            }
            MirStmt::Chakra { body, .. } => rebuild_block_dag(body)?,
            MirStmt::Scope { body, .. } => rebuild_block_dag(body)?,
            _ => {}
        }
    }
    blk.dag = build_block_dag(&blk.nodes, blk.span)?;
    Ok(())
}
