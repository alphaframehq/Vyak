use crate::dag::build_block_dag;
use crate::effect::builtin_effect_mask;
use crate::ir::{
    AccessRole, AllocSlot, ContractKind, MirBlock, MirCallArg, MirDagNode, MirExpr, MirExprKind,
    MirGana, MirLocal, MirProgram, MirRefinement, MirStmt, MirSutra, VarAccess,
};
use std::collections::HashMap;
use vyak_hir::{BuiltinKind, ConstVal, GanaId, SutraId, Ty};
use vyak_parser::ast::{BinaryOp, UnaryOp};
use vyak_span::{Diagnostic, Span};

/// Validates purity (`E_REF02_IMPURE_PREDICATE`, `E_CON03_IMPURE_CONTRACT`), folds static
/// refinement expressions (`E_REF01_REFINEMENT_VIOLATION`), and lowers dynamic refinement guards,
/// `@requires`, and `@ensures` contracts into `MirStmt::Assert` nodes across all entry and exit paths.
pub fn verify_and_lower_contracts(mir: &mut MirProgram) -> Result<(), Diagnostic> {
    let impure_map = compute_impure_sutras(mir);

    for r in &mir.refinements {
        check_expr_purity(
            &r.predicate,
            &impure_map,
            "E_REF02_IMPURE_PREDICATE",
            &format!("refinement `{}`", r.name),
        )?;
    }

    for s in &mir.sutras {
        for req in &s.requires {
            check_expr_purity(
                req,
                &impure_map,
                "E_CON03_IMPURE_CONTRACT",
                &format!("@requires on `{}`", s.name),
            )?;
        }
        for ens in &s.ensures {
            check_expr_purity(
                ens,
                &impure_map,
                "E_CON03_IMPURE_CONTRACT",
                &format!("@ensures on `{}`", s.name),
            )?;
        }
    }

    let refinements = mir.refinements.clone();
    let ganas: HashMap<GanaId, MirGana> = mir.ganas.iter().map(|g| (g.id, g.clone())).collect();
    let global_consts: HashMap<String, ConstMir> = mir
        .consts
        .iter()
        .map(|c| (c.name.clone(), ConstMir::from_hir(&c.value)))
        .collect();

    // Validate top-level constant items against any refined type alias.
    for c in &mir.consts {
        if let Some(rid) = c.ref_id {
            let val = ConstMir::from_hir(&c.value);
            check_static_refinement_const(rid, &val, &refinements, &global_consts, c.span)?;
        }
    }

    let sutra_param_refs: HashMap<SutraId, (String, Vec<Option<usize>>)> = mir
        .sutras
        .iter()
        .map(|s| {
            (
                s.id,
                (s.name.clone(), s.params.iter().map(|p| p.ref_id).collect()),
            )
        })
        .collect();

    let mut tmp_counter = 0usize;
    for s in &mut mir.sutras {
        lower_sutra_contracts(
            s,
            &refinements,
            &ganas,
            &global_consts,
            &sutra_param_refs,
            &mut tmp_counter,
        )?;
    }

    Ok(())
}

fn compute_impure_sutras(mir: &MirProgram) -> HashMap<SutraId, bool> {
    let mut impure: HashMap<SutraId, bool> = HashMap::new();
    let mut calls: HashMap<SutraId, Vec<SutraId>> = HashMap::new();

    for s in &mir.sutras {
        let mut dir_impure = block_has_impure_ops(&s.body);
        if let Some(effs) = &s.declared_effects {
            if !effs.is_empty() {
                dir_impure = true;
            }
        }
        impure.insert(s.id, dir_impure);
        let mut c = Vec::new();
        collect_block_calls(&s.body, &mut c);
        calls.insert(s.id, c);
    }

    let mut changed = true;
    while changed {
        changed = false;
        for s in &mir.sutras {
            if impure.get(&s.id).copied().unwrap_or(false) {
                continue;
            }
            if let Some(cs) = calls.get(&s.id) {
                if cs
                    .iter()
                    .any(|cid| impure.get(cid).copied().unwrap_or(false))
                {
                    impure.insert(s.id, true);
                    changed = true;
                }
            }
        }
    }
    impure
}

fn block_has_impure_ops(blk: &MirBlock) -> bool {
    blk.nodes.iter().any(|n| stmt_has_impure_ops(&n.stmt))
}

fn stmt_has_impure_ops(stmt: &MirStmt) -> bool {
    match stmt {
        MirStmt::Let { init, .. } | MirStmt::Expr { expr: init, .. } => expr_has_impure_ops(init),
        MirStmt::Assign { target, value, .. } => {
            expr_has_impure_ops(target) || expr_has_impure_ops(value)
        }
        MirStmt::Phala { value: Some(v), .. } => expr_has_impure_ops(v),
        MirStmt::Phala { value: None, .. } => false,
        MirStmt::Yadi {
            cond,
            then_blk,
            else_blk,
            ..
        } => {
            expr_has_impure_ops(cond)
                || block_has_impure_ops(then_blk)
                || else_blk.as_ref().is_some_and(block_has_impure_ops)
        }
        MirStmt::Chakra { cond, body, .. } => {
            expr_has_impure_ops(cond) || block_has_impure_ops(body)
        }
        MirStmt::Assert { cond, .. } => expr_has_impure_ops(cond),
        MirStmt::Scope { body, .. } => block_has_impure_ops(body),
    }
}

fn expr_has_impure_ops(expr: &MirExpr) -> bool {
    match &expr.kind {
        MirExprKind::CallBuiltin { builtin, args } => {
            builtin_effect_mask(*builtin) != 0
                || is_mutating_builtin(*builtin)
                || args.iter().any(|a| expr_has_impure_ops(&a.expr))
        }
        MirExprKind::CallExtern { .. }
        | MirExprKind::CallClosure { .. }
        | MirExprKind::Spawn { .. } => true,
        MirExprKind::CallSutra { args, .. } => args.iter().any(|a| expr_has_impure_ops(&a.expr)),
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => expr_has_impure_ops(inner),
        MirExprKind::Index { base, index } => {
            expr_has_impure_ops(base) || expr_has_impure_ops(index)
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            expr_has_impure_ops(lhs) || expr_has_impure_ops(rhs)
        }
        MirExprKind::StructLit { fields, .. } => fields.iter().any(|(_, v)| expr_has_impure_ops(v)),
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            elems.iter().any(expr_has_impure_ops)
        }
        MirExprKind::MakeClosure { .. }
        | MirExprKind::Int(_)
        | MirExprKind::Float(_)
        | MirExprKind::Bool(_)
        | MirExprKind::Str(_)
        | MirExprKind::Bytes(_)
        | MirExprKind::Unit
        | MirExprKind::Var(_) => false,
    }
}

fn collect_block_calls(blk: &MirBlock, out: &mut Vec<SutraId>) {
    for n in &blk.nodes {
        collect_stmt_calls(&n.stmt, out);
    }
}

fn collect_stmt_calls(stmt: &MirStmt, out: &mut Vec<SutraId>) {
    match stmt {
        MirStmt::Let { init, .. }
        | MirStmt::Expr { expr: init, .. }
        | MirStmt::Assert { cond: init, .. } => collect_expr_calls(init, out),
        MirStmt::Assign { target, value, .. } => {
            collect_expr_calls(target, out);
            collect_expr_calls(value, out);
        }
        MirStmt::Phala { value: Some(v), .. } => collect_expr_calls(v, out),
        MirStmt::Phala { value: None, .. } => {}
        MirStmt::Yadi {
            cond,
            then_blk,
            else_blk,
            ..
        } => {
            collect_expr_calls(cond, out);
            collect_block_calls(then_blk, out);
            if let Some(eb) = else_blk {
                collect_block_calls(eb, out);
            }
        }
        MirStmt::Chakra { cond, body, .. } => {
            collect_expr_calls(cond, out);
            collect_block_calls(body, out);
        }
        MirStmt::Scope { body, .. } => collect_block_calls(body, out),
    }
}

fn collect_expr_calls(expr: &MirExpr, out: &mut Vec<SutraId>) {
    match &expr.kind {
        MirExprKind::CallSutra { sutra_id, args } => {
            out.push(*sutra_id);
            for a in args {
                collect_expr_calls(&a.expr, out);
            }
        }
        MirExprKind::CallBuiltin { args, .. } | MirExprKind::CallExtern { args, .. } => {
            for a in args {
                collect_expr_calls(&a.expr, out);
            }
        }
        MirExprKind::CallClosure { callee, args } => {
            collect_expr_calls(callee, out);
            for a in args {
                collect_expr_calls(&a.expr, out);
            }
        }
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => collect_expr_calls(inner, out),
        MirExprKind::Index { base, index } => {
            collect_expr_calls(base, out);
            collect_expr_calls(index, out);
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            collect_expr_calls(lhs, out);
            collect_expr_calls(rhs, out);
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_expr_calls(v, out);
            }
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            for e in elems {
                collect_expr_calls(e, out);
            }
        }
        MirExprKind::MakeClosure { .. }
        | MirExprKind::Spawn { .. }
        | MirExprKind::Int(_)
        | MirExprKind::Float(_)
        | MirExprKind::Bool(_)
        | MirExprKind::Str(_)
        | MirExprKind::Bytes(_)
        | MirExprKind::Unit
        | MirExprKind::Var(_) => {}
    }
}

fn is_mutating_builtin(b: BuiltinKind) -> bool {
    matches!(
        b,
        BuiltinKind::VecPush
            | BuiltinKind::VecPop
            | BuiltinKind::VecClear
            | BuiltinKind::MapInsert
            | BuiltinKind::MapRemove
            | BuiltinKind::SetInsert
            | BuiltinKind::SetRemove
            | BuiltinKind::HttpRequest
            | BuiltinKind::ChanNew
            | BuiltinKind::ChanSend
            | BuiltinKind::ChanRecv
            | BuiltinKind::TaskJoin
            | BuiltinKind::YieldTask
    )
}

fn check_expr_purity(
    expr: &MirExpr,
    impure_sutras: &HashMap<SutraId, bool>,
    err_code: &'static str,
    context: &str,
) -> Result<(), Diagnostic> {
    match &expr.kind {
        MirExprKind::CallBuiltin { builtin, args } => {
            if builtin_effect_mask(*builtin) != 0 || is_mutating_builtin(*builtin) {
                return Err(Diagnostic::error(
                    err_code,
                    format!("{context} must be strictly @pure (cannot invoke `{builtin:?}`)"),
                    Some(expr.span),
                ));
            }
            for a in args {
                check_expr_purity(&a.expr, impure_sutras, err_code, context)?;
            }
        }
        MirExprKind::CallExtern { name, .. } => {
            return Err(Diagnostic::error(
                err_code,
                format!("{context} must be strictly @pure (cannot invoke extern `{name}`)"),
                Some(expr.span),
            ));
        }
        MirExprKind::CallClosure { .. } | MirExprKind::Spawn { .. } => {
            return Err(Diagnostic::error(
                err_code,
                format!(
                    "{context} must be strictly @pure (cannot invoke dynamic closure or spawn)"
                ),
                Some(expr.span),
            ));
        }
        MirExprKind::CallSutra { sutra_id, args } => {
            if impure_sutras.get(sutra_id).copied().unwrap_or(true) {
                return Err(Diagnostic::error(
                    err_code,
                    format!(
                        "{context} must be strictly @pure (callee #{} is not pure)",
                        sutra_id.0
                    ),
                    Some(expr.span),
                ));
            }
            for a in args {
                check_expr_purity(&a.expr, impure_sutras, err_code, context)?;
            }
        }
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => {
            check_expr_purity(inner, impure_sutras, err_code, context)?;
        }
        MirExprKind::Index { base, index } => {
            check_expr_purity(base, impure_sutras, err_code, context)?;
            check_expr_purity(index, impure_sutras, err_code, context)?;
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            check_expr_purity(lhs, impure_sutras, err_code, context)?;
            check_expr_purity(rhs, impure_sutras, err_code, context)?;
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                check_expr_purity(v, impure_sutras, err_code, context)?;
            }
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            for el in elems {
                check_expr_purity(el, impure_sutras, err_code, context)?;
            }
        }
        MirExprKind::MakeClosure { .. }
        | MirExprKind::Int(_)
        | MirExprKind::Float(_)
        | MirExprKind::Bool(_)
        | MirExprKind::Str(_)
        | MirExprKind::Bytes(_)
        | MirExprKind::Unit
        | MirExprKind::Var(_) => {}
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
enum ConstMir {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
    Unit,
    Struct(HashMap<String, ConstMir>),
    Array(Vec<ConstMir>),
}

impl ConstMir {
    fn from_hir(v: &ConstVal) -> Self {
        match v {
            ConstVal::Int(i) => Self::Int(*i),
            ConstVal::Float(f) => Self::Float(*f),
            ConstVal::Bool(b) => Self::Bool(*b),
            ConstVal::Str(s) => Self::Str(s.clone()),
        }
    }
}

fn eval_const_mir(
    expr: &MirExpr,
    local_consts: &HashMap<String, ConstMir>,
    global_consts: &HashMap<String, ConstMir>,
) -> Option<ConstMir> {
    match &expr.kind {
        MirExprKind::Int(i) => Some(ConstMir::Int(*i)),
        MirExprKind::Float(f) => Some(ConstMir::Float(*f)),
        MirExprKind::Bool(b) => Some(ConstMir::Bool(*b)),
        MirExprKind::Str(s) => Some(ConstMir::Str(s.clone())),
        MirExprKind::Bytes(b) => Some(ConstMir::Bytes(b.clone())),
        MirExprKind::Unit => Some(ConstMir::Unit),
        MirExprKind::Var(n) => local_consts
            .get(n)
            .cloned()
            .or_else(|| global_consts.get(n).cloned()),
        MirExprKind::RoleTagged { expr: inner, .. } => {
            eval_const_mir(inner, local_consts, global_consts)
        }
        MirExprKind::StructLit { fields, .. } => {
            let mut map = HashMap::with_capacity(fields.len());
            for (k, v) in fields {
                map.insert(k.clone(), eval_const_mir(v, local_consts, global_consts)?);
            }
            Some(ConstMir::Struct(map))
        }
        MirExprKind::ArrayLit(elems) => {
            let mut out = Vec::with_capacity(elems.len());
            for el in elems {
                out.push(eval_const_mir(el, local_consts, global_consts)?);
            }
            Some(ConstMir::Array(out))
        }
        MirExprKind::FieldAccess { base, field } => {
            match eval_const_mir(base, local_consts, global_consts)? {
                ConstMir::Struct(m) => m.get(field).cloned(),
                _ => None,
            }
        }
        MirExprKind::Unary { op, expr: inner } => {
            match (op, eval_const_mir(inner, local_consts, global_consts)?) {
                (UnaryOp::Neg, ConstMir::Int(i)) => i.checked_neg().map(ConstMir::Int),
                (UnaryOp::Neg, ConstMir::Float(f)) => Some(ConstMir::Float(-f)),
                (UnaryOp::Not, ConstMir::Bool(b)) => Some(ConstMir::Bool(!b)),
                _ => None,
            }
        }
        MirExprKind::Binary { op, lhs, rhs } => {
            if *op == BinaryOp::And {
                if let Some(ConstMir::Bool(false)) =
                    eval_const_mir(lhs, local_consts, global_consts)
                {
                    return Some(ConstMir::Bool(false));
                }
            }
            if *op == BinaryOp::Or {
                if let Some(ConstMir::Bool(true)) = eval_const_mir(lhs, local_consts, global_consts)
                {
                    return Some(ConstMir::Bool(true));
                }
            }
            let l = eval_const_mir(lhs, local_consts, global_consts)?;
            let r = eval_const_mir(rhs, local_consts, global_consts)?;
            eval_binary_const(*op, l, r)
        }
        MirExprKind::Cast {
            expr: inner,
            target_ty,
        } => {
            let v = eval_const_mir(inner, local_consts, global_consts)?;
            match (v, target_ty) {
                (ConstMir::Int(i), Ty::I64 | Ty::I32 | Ty::U32 | Ty::U64) => Some(ConstMir::Int(i)),
                (ConstMir::Int(i), Ty::F64) => Some(ConstMir::Float(i as f64)),
                (ConstMir::Float(f), Ty::I64 | Ty::I32 | Ty::U32 | Ty::U64) => {
                    Some(ConstMir::Int(f as i64))
                }
                (ConstMir::Float(f), Ty::F64) => Some(ConstMir::Float(f)),
                (ConstMir::Bool(b), Ty::I64 | Ty::I32 | Ty::U32 | Ty::U64) => {
                    Some(ConstMir::Int(i64::from(b)))
                }
                _ => None,
            }
        }
        MirExprKind::CallBuiltin { builtin, args } => match builtin {
            BuiltinKind::StrLen if args.len() == 1 => {
                match eval_const_mir(&args[0].expr, local_consts, global_consts)? {
                    ConstMir::Str(s) => Some(ConstMir::Int(s.len() as i64)),
                    _ => None,
                }
            }
            BuiltinKind::BytesLen if args.len() == 1 => {
                match eval_const_mir(&args[0].expr, local_consts, global_consts)? {
                    ConstMir::Bytes(b) => Some(ConstMir::Int(b.len() as i64)),
                    _ => None,
                }
            }
            BuiltinKind::StrContains if args.len() == 2 => {
                let a = eval_const_mir(&args[0].expr, local_consts, global_consts)?;
                let b = eval_const_mir(&args[1].expr, local_consts, global_consts)?;
                match (a, b) {
                    (ConstMir::Str(s), ConstMir::Str(p)) => Some(ConstMir::Bool(s.contains(&p))),
                    _ => None,
                }
            }
            _ => None,
        },
        _ => None,
    }
}

fn eval_binary_const(op: BinaryOp, l: ConstMir, r: ConstMir) -> Option<ConstMir> {
    match (l, r) {
        (ConstMir::Int(a), ConstMir::Int(b)) => match op {
            BinaryOp::Add => a.checked_add(b).map(ConstMir::Int),
            BinaryOp::Sub => a.checked_sub(b).map(ConstMir::Int),
            BinaryOp::Mul => a.checked_mul(b).map(ConstMir::Int),
            BinaryOp::Div => a.checked_div(b).map(ConstMir::Int),
            BinaryOp::Rem => a.checked_rem(b).map(ConstMir::Int),
            BinaryOp::Eq => Some(ConstMir::Bool(a == b)),
            BinaryOp::Neq => Some(ConstMir::Bool(a != b)),
            BinaryOp::Lt => Some(ConstMir::Bool(a < b)),
            BinaryOp::Le => Some(ConstMir::Bool(a <= b)),
            BinaryOp::Gt => Some(ConstMir::Bool(a > b)),
            BinaryOp::Ge => Some(ConstMir::Bool(a >= b)),
            _ => None,
        },
        (ConstMir::Float(a), ConstMir::Float(b)) => match op {
            BinaryOp::Add => Some(ConstMir::Float(a + b)),
            BinaryOp::Sub => Some(ConstMir::Float(a - b)),
            BinaryOp::Mul => Some(ConstMir::Float(a * b)),
            BinaryOp::Div => Some(ConstMir::Float(a / b)),
            BinaryOp::Rem => Some(ConstMir::Float(a % b)),
            BinaryOp::Eq => Some(ConstMir::Bool(a == b)),
            BinaryOp::Neq => Some(ConstMir::Bool(a != b)),
            BinaryOp::Lt => Some(ConstMir::Bool(a < b)),
            BinaryOp::Le => Some(ConstMir::Bool(a <= b)),
            BinaryOp::Gt => Some(ConstMir::Bool(a > b)),
            BinaryOp::Ge => Some(ConstMir::Bool(a >= b)),
            _ => None,
        },
        (ConstMir::Bool(a), ConstMir::Bool(b)) => match op {
            BinaryOp::Eq => Some(ConstMir::Bool(a == b)),
            BinaryOp::Neq => Some(ConstMir::Bool(a != b)),
            BinaryOp::And => Some(ConstMir::Bool(a && b)),
            BinaryOp::Or => Some(ConstMir::Bool(a || b)),
            _ => None,
        },
        (ConstMir::Str(a), ConstMir::Str(b)) => match op {
            BinaryOp::Eq => Some(ConstMir::Bool(a == b)),
            BinaryOp::Neq => Some(ConstMir::Bool(a != b)),
            _ => None,
        },
        (ConstMir::Bytes(a), ConstMir::Bytes(b)) => match op {
            BinaryOp::Eq => Some(ConstMir::Bool(a == b)),
            BinaryOp::Neq => Some(ConstMir::Bool(a != b)),
            _ => None,
        },
        _ => None,
    }
}

fn refinement_chain(rid: usize, refinements: &[MirRefinement]) -> Vec<usize> {
    let mut chain = Vec::new();
    let mut cur = Some(rid);
    while let Some(id) = cur {
        chain.push(id);
        cur = refinements.get(id).and_then(|r| r.parent_id);
    }
    chain.reverse();
    chain
}

fn check_static_refinement_const(
    rid: usize,
    val: &ConstMir,
    refinements: &[MirRefinement],
    global_consts: &HashMap<String, ConstMir>,
    span: Span,
) -> Result<(), Diagnostic> {
    for r_idx in refinement_chain(rid, refinements) {
        let r = &refinements[r_idx];
        let mut pred_env = HashMap::new();
        pred_env.insert("self".to_string(), val.clone());
        if let Some(ConstMir::Bool(false)) = eval_const_mir(&r.predicate, &pred_env, global_consts)
        {
            return Err(Diagnostic::error(
                "E_REF01_REFINEMENT_VIOLATION",
                format!(
                    "compile-time value {:?} violates refinement `{}`",
                    val, r.name
                ),
                Some(span),
            ));
        }
    }
    Ok(())
}

fn check_expr_static_refinements(
    expr: &MirExpr,
    local_consts: &HashMap<String, ConstMir>,
    global_consts: &HashMap<String, ConstMir>,
    refinements: &[MirRefinement],
    ganas: &HashMap<GanaId, MirGana>,
    sutra_param_refs: &HashMap<SutraId, (String, Vec<Option<usize>>)>,
) -> Result<(), Diagnostic> {
    match &expr.kind {
        MirExprKind::CallSutra { sutra_id, args } => {
            if let Some((_sname, pref_ids)) = sutra_param_refs.get(sutra_id) {
                for (arg, maybe_rid) in args.iter().zip(pref_ids.iter()) {
                    if let Some(rid) = maybe_rid {
                        if let Some(val) = eval_const_mir(&arg.expr, local_consts, global_consts) {
                            check_static_refinement_const(
                                *rid,
                                &val,
                                refinements,
                                global_consts,
                                arg.span,
                            )?;
                        }
                    }
                }
            }
            for a in args {
                check_expr_static_refinements(
                    &a.expr,
                    local_consts,
                    global_consts,
                    refinements,
                    ganas,
                    sutra_param_refs,
                )?;
            }
        }
        MirExprKind::StructLit { gana, fields } => {
            if let Some(g) = ganas.get(gana) {
                for (fname, fexpr) in fields {
                    if let Some(rid) = g
                        .field_ref_ids
                        .iter()
                        .find(|(n, _)| n == fname)
                        .and_then(|(_, r)| *r)
                    {
                        if let Some(val) = eval_const_mir(fexpr, local_consts, global_consts) {
                            check_static_refinement_const(
                                rid,
                                &val,
                                refinements,
                                global_consts,
                                fexpr.span,
                            )?;
                        }
                    }
                    check_expr_static_refinements(
                        fexpr,
                        local_consts,
                        global_consts,
                        refinements,
                        ganas,
                        sutra_param_refs,
                    )?;
                }
            }
        }
        MirExprKind::CallBuiltin { args, .. } | MirExprKind::CallExtern { args, .. } => {
            for a in args {
                check_expr_static_refinements(
                    &a.expr,
                    local_consts,
                    global_consts,
                    refinements,
                    ganas,
                    sutra_param_refs,
                )?;
            }
        }
        MirExprKind::CallClosure { callee, args } => {
            check_expr_static_refinements(
                callee,
                local_consts,
                global_consts,
                refinements,
                ganas,
                sutra_param_refs,
            )?;
            for a in args {
                check_expr_static_refinements(
                    &a.expr,
                    local_consts,
                    global_consts,
                    refinements,
                    ganas,
                    sutra_param_refs,
                )?;
            }
        }
        MirExprKind::Spawn { .. } => {}
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => {
            check_expr_static_refinements(
                inner,
                local_consts,
                global_consts,
                refinements,
                ganas,
                sutra_param_refs,
            )?;
        }
        MirExprKind::Index { base, index } => {
            check_expr_static_refinements(
                base,
                local_consts,
                global_consts,
                refinements,
                ganas,
                sutra_param_refs,
            )?;
            check_expr_static_refinements(
                index,
                local_consts,
                global_consts,
                refinements,
                ganas,
                sutra_param_refs,
            )?;
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            check_expr_static_refinements(
                lhs,
                local_consts,
                global_consts,
                refinements,
                ganas,
                sutra_param_refs,
            )?;
            check_expr_static_refinements(
                rhs,
                local_consts,
                global_consts,
                refinements,
                ganas,
                sutra_param_refs,
            )?;
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            for el in elems {
                check_expr_static_refinements(
                    el,
                    local_consts,
                    global_consts,
                    refinements,
                    ganas,
                    sutra_param_refs,
                )?;
            }
        }
        MirExprKind::MakeClosure { .. }
        | MirExprKind::Int(_)
        | MirExprKind::Float(_)
        | MirExprKind::Bool(_)
        | MirExprKind::Str(_)
        | MirExprKind::Bytes(_)
        | MirExprKind::Unit
        | MirExprKind::Var(_) => {}
    }
    Ok(())
}

fn subst_var(expr: &MirExpr, var_name: &str, replacement: &MirExpr) -> MirExpr {
    let kind = match &expr.kind {
        MirExprKind::Var(n) if n == var_name => return replacement.clone(),
        MirExprKind::RoleTagged { expr: inner, role } => MirExprKind::RoleTagged {
            expr: Box::new(subst_var(inner, var_name, replacement)),
            role: *role,
        },
        MirExprKind::CallSutra { sutra_id, args } => MirExprKind::CallSutra {
            sutra_id: *sutra_id,
            args: args
                .iter()
                .map(|a| MirCallArg {
                    expr: subst_var(&a.expr, var_name, replacement),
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
                    expr: subst_var(&a.expr, var_name, replacement),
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
                    expr: subst_var(&a.expr, var_name, replacement),
                    role: a.role,
                    is_implicit_temp: a.is_implicit_temp,
                    span: a.span,
                })
                .collect(),
        },
        MirExprKind::CallClosure { callee, args } => MirExprKind::CallClosure {
            callee: Box::new(subst_var(callee, var_name, replacement)),
            args: args
                .iter()
                .map(|a| MirCallArg {
                    expr: subst_var(&a.expr, var_name, replacement),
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
            args: args
                .iter()
                .map(|a| subst_var(a, var_name, replacement))
                .collect(),
        },
        MirExprKind::VariantTag(inner) => {
            MirExprKind::VariantTag(Box::new(subst_var(inner, var_name, replacement)))
        }
        MirExprKind::VariantField {
            expr: inner,
            field_idx,
        } => MirExprKind::VariantField {
            expr: Box::new(subst_var(inner, var_name, replacement)),
            field_idx: *field_idx,
        },
        MirExprKind::StructLit { gana, fields } => MirExprKind::StructLit {
            gana: *gana,
            fields: fields
                .iter()
                .map(|(k, v)| (k.clone(), subst_var(v, var_name, replacement)))
                .collect(),
        },
        MirExprKind::ArrayLit(elems) => MirExprKind::ArrayLit(
            elems
                .iter()
                .map(|e| subst_var(e, var_name, replacement))
                .collect(),
        ),
        MirExprKind::FieldAccess { base, field } => MirExprKind::FieldAccess {
            base: Box::new(subst_var(base, var_name, replacement)),
            field: field.clone(),
        },
        MirExprKind::Index { base, index } => MirExprKind::Index {
            base: Box::new(subst_var(base, var_name, replacement)),
            index: Box::new(subst_var(index, var_name, replacement)),
        },
        MirExprKind::Unary { op, expr: inner } => MirExprKind::Unary {
            op: *op,
            expr: Box::new(subst_var(inner, var_name, replacement)),
        },
        MirExprKind::Binary { op, lhs, rhs } => MirExprKind::Binary {
            op: *op,
            lhs: Box::new(subst_var(lhs, var_name, replacement)),
            rhs: Box::new(subst_var(rhs, var_name, replacement)),
        },
        MirExprKind::Cast {
            expr: inner,
            target_ty,
        } => MirExprKind::Cast {
            expr: Box::new(subst_var(inner, var_name, replacement)),
            target_ty: target_ty.clone(),
        },
        _ => expr.kind.clone(),
    };
    MirExpr {
        kind,
        ty: expr.ty.clone(),
        span: expr.span,
    }
}

fn collect_read_accesses(expr: &MirExpr, out: &mut Vec<VarAccess>) {
    match &expr.kind {
        MirExprKind::Var(n) => {
            out.push(VarAccess {
                name: n.clone(),
                role: AccessRole::KaranaRead,
                sub_view_source: None,
                ty: expr.ty.clone(),
            });
        }
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => collect_read_accesses(inner, out),
        MirExprKind::Index { base, index } => {
            collect_read_accesses(base, out);
            collect_read_accesses(index, out);
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            collect_read_accesses(lhs, out);
            collect_read_accesses(rhs, out);
        }
        MirExprKind::CallSutra { args, .. }
        | MirExprKind::CallExtern { args, .. }
        | MirExprKind::CallBuiltin { args, .. } => {
            for a in args {
                collect_read_accesses(&a.expr, out);
            }
        }
        MirExprKind::CallClosure { callee, args } => {
            collect_read_accesses(callee, out);
            for a in args {
                collect_read_accesses(&a.expr, out);
            }
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_read_accesses(v, out);
            }
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            for el in elems {
                collect_read_accesses(el, out);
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
}

fn make_assert_node(kind: ContractKind, cond: MirExpr, message: String, span: Span) -> MirDagNode {
    let mut accesses = Vec::new();
    collect_read_accesses(&cond, &mut accesses);
    MirDagNode {
        decl_idx: 0,
        stmt: MirStmt::Assert {
            kind,
            cond,
            message,
            span,
        },
        accesses,
        is_effectful: true,
        span,
    }
}

fn push_refinement_asserts(
    subject: &MirExpr,
    rid: usize,
    refinements: &[MirRefinement],
    context_label: &str,
    span: Span,
    out: &mut Vec<MirDagNode>,
) {
    for r_idx in refinement_chain(rid, refinements) {
        let r = &refinements[r_idx];
        let cond = subst_var(&r.predicate, "self", subject);
        let msg = format!(
            "E_REF01_REFINEMENT_VIOLATION: {context_label} violates refinement `{}`",
            r.name
        );
        out.push(make_assert_node(ContractKind::Refinement, cond, msg, span));
    }
}

fn push_struct_field_refinement_asserts(
    holder_expr: &MirExpr,
    gana_id: GanaId,
    ganas: &HashMap<GanaId, MirGana>,
    refinements: &[MirRefinement],
    span: Span,
    out: &mut Vec<MirDagNode>,
) {
    let Some(g) = ganas.get(&gana_id) else {
        return;
    };
    for (fname, maybe_rid) in &g.field_ref_ids {
        let Some(rid) = maybe_rid else {
            continue;
        };
        let fty = g
            .fields
            .iter()
            .find(|(n, _)| n == fname)
            .map(|(_, t)| t.clone())
            .unwrap_or(Ty::Unit);
        let field_subj = MirExpr {
            kind: MirExprKind::FieldAccess {
                base: Box::new(holder_expr.clone()),
                field: fname.clone(),
            },
            ty: fty,
            span,
        };
        push_refinement_asserts(
            &field_subj,
            *rid,
            refinements,
            &format!("field `{}.{}`", g.name, fname),
            span,
            out,
        );
    }
}

fn lower_sutra_contracts(
    sutra: &mut MirSutra,
    refinements: &[MirRefinement],
    ganas: &HashMap<GanaId, MirGana>,
    global_consts: &HashMap<String, ConstMir>,
    sutra_param_refs: &HashMap<SutraId, (String, Vec<Option<usize>>)>,
    tmp_counter: &mut usize,
) -> Result<(), Diagnostic> {
    let mut entry_nodes = Vec::new();
    for p in &sutra.params {
        if let Some(rid) = p.ref_id {
            let p_expr = MirExpr {
                kind: MirExprKind::Var(p.name.clone()),
                ty: p.ty.clone(),
                span: p.span,
            };
            push_refinement_asserts(
                &p_expr,
                rid,
                refinements,
                &format!("parameter `{}` of `{}`", p.name, sutra.name),
                p.span,
                &mut entry_nodes,
            );
        }
    }
    for req in &sutra.requires {
        let msg = format!(
            "E_CON01_PRECONDITION_FAILED: precondition failed in `{}`",
            sutra.name
        );
        entry_nodes.push(make_assert_node(
            ContractKind::Requires,
            req.clone(),
            msg,
            req.span,
        ));
    }

    let mut local_consts = HashMap::new();
    let mut body = std::mem::replace(
        &mut sutra.body,
        MirBlock {
            nodes: Vec::new(),
            dag: crate::ir::MirDag {
                node_count: 0,
                edges: Vec::new(),
                topo_order: Vec::new(),
            },
            span: sutra.span,
        },
    );

    let mut extra_locals = Vec::new();
    rewrite_block(
        &mut body,
        Some(entry_nodes),
        sutra,
        refinements,
        ganas,
        global_consts,
        &mut local_consts,
        sutra_param_refs,
        tmp_counter,
        &mut extra_locals,
        true,
    )?;

    sutra.locals.extend(extra_locals);
    sutra.body = body;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn rewrite_block(
    blk: &mut MirBlock,
    prefix_nodes: Option<Vec<MirDagNode>>,
    sutra: &MirSutra,
    refinements: &[MirRefinement],
    ganas: &HashMap<GanaId, MirGana>,
    global_consts: &HashMap<String, ConstMir>,
    local_consts: &mut HashMap<String, ConstMir>,
    sutra_param_refs: &HashMap<SutraId, (String, Vec<Option<usize>>)>,
    tmp_counter: &mut usize,
    extra_locals: &mut Vec<MirLocal>,
    is_top_level_body: bool,
) -> Result<(), Diagnostic> {
    let old_nodes = std::mem::take(&mut blk.nodes);
    let mut new_nodes = prefix_nodes.unwrap_or_default();

    for mut node in old_nodes {
        match &mut node.stmt {
            MirStmt::Let {
                name,
                ty,
                ref_id,
                init,
                span,
                ..
            } => {
                check_expr_static_refinements(
                    init,
                    local_consts,
                    global_consts,
                    refinements,
                    ganas,
                    sutra_param_refs,
                )?;
                let folded = eval_const_mir(init, local_consts, global_consts);
                if let Some(rid) = *ref_id {
                    if let Some(ref cval) = folded {
                        check_static_refinement_const(
                            rid,
                            cval,
                            refinements,
                            global_consts,
                            *span,
                        )?;
                    }
                }
                if let Some(cval) = folded {
                    local_consts.insert(name.clone(), cval);
                } else {
                    local_consts.remove(name);
                }

                let init_struct_gana = match &init.kind {
                    MirExprKind::StructLit { gana, .. } => Some(*gana),
                    _ => None,
                };
                let post_var = MirExpr {
                    kind: MirExprKind::Var(name.clone()),
                    ty: ty.clone(),
                    span: *span,
                };
                let saved_ref = *ref_id;
                let saved_span = *span;
                let saved_name = name.clone();

                new_nodes.push(node);

                if let Some(rid) = saved_ref {
                    push_refinement_asserts(
                        &post_var,
                        rid,
                        refinements,
                        &format!("local `{saved_name}`"),
                        saved_span,
                        &mut new_nodes,
                    );
                }
                if let Some(gid) = init_struct_gana {
                    push_struct_field_refinement_asserts(
                        &post_var,
                        gid,
                        ganas,
                        refinements,
                        saved_span,
                        &mut new_nodes,
                    );
                }
            }
            MirStmt::Assign {
                target,
                target_ref_id,
                value,
                span,
            } => {
                check_expr_static_refinements(
                    value,
                    local_consts,
                    global_consts,
                    refinements,
                    ganas,
                    sutra_param_refs,
                )?;
                let folded = eval_const_mir(value, local_consts, global_consts);
                if let Some(rid) = *target_ref_id {
                    if let Some(ref cval) = folded {
                        check_static_refinement_const(
                            rid,
                            cval,
                            refinements,
                            global_consts,
                            *span,
                        )?;
                    }
                }
                if let MirExprKind::Var(v) = &target.kind {
                    if let Some(cval) = folded {
                        local_consts.insert(v.clone(), cval);
                    } else {
                        local_consts.remove(v);
                    }
                }
                let val_struct_gana = match &value.kind {
                    MirExprKind::StructLit { gana, .. } => Some(*gana),
                    _ => None,
                };
                let post_target = target.clone();
                let saved_ref = *target_ref_id;
                let saved_span = *span;

                new_nodes.push(node);

                if let Some(rid) = saved_ref {
                    push_refinement_asserts(
                        &post_target,
                        rid,
                        refinements,
                        "assignment target",
                        saved_span,
                        &mut new_nodes,
                    );
                }
                if let Some(gid) = val_struct_gana {
                    push_struct_field_refinement_asserts(
                        &post_target,
                        gid,
                        ganas,
                        refinements,
                        saved_span,
                        &mut new_nodes,
                    );
                }
            }
            MirStmt::Phala { value, span } => {
                if let Some(v) = value {
                    check_expr_static_refinements(
                        v,
                        local_consts,
                        global_consts,
                        refinements,
                        ganas,
                        sutra_param_refs,
                    )?;
                    if let Some(ret_rid) = sutra.ret_ref_id {
                        if let Some(cval) = eval_const_mir(v, local_consts, global_consts) {
                            check_static_refinement_const(
                                ret_rid,
                                &cval,
                                refinements,
                                global_consts,
                                *span,
                            )?;
                        }
                    }
                }
                let needs_exit_checks = sutra.ret_ref_id.is_some()
                    || !sutra.ensures.is_empty()
                    || matches!(
                        value.as_ref().map(|e| &e.kind),
                        Some(MirExprKind::StructLit { .. })
                    );

                if !needs_exit_checks {
                    new_nodes.push(node);
                } else {
                    let saved_span = *span;
                    let saved_val = value.take();
                    if let Some(val_expr) = saved_val {
                        let tmp_id = *tmp_counter;
                        *tmp_counter += 1;
                        let tmp_name = format!("__contract_res_{tmp_id}");
                        let val_struct_gana = match &val_expr.kind {
                            MirExprKind::StructLit { gana, .. } => Some(*gana),
                            _ => None,
                        };
                        let mut let_accesses = Vec::new();
                        collect_read_accesses(&val_expr, &mut let_accesses);
                        let_accesses.push(VarAccess {
                            name: tmp_name.clone(),
                            role: AccessRole::Def,
                            sub_view_source: None,
                            ty: sutra.ret_ty.clone(),
                        });
                        extra_locals.push(MirLocal {
                            name: tmp_name.clone(),
                            ty: sutra.ret_ty.clone(),
                            slot: AllocSlot::Arena,
                            is_secret: sutra.ret_is_secret,
                        });
                        new_nodes.push(MirDagNode {
                            decl_idx: 0,
                            stmt: MirStmt::Let {
                                name: tmp_name.clone(),
                                role: None,
                                ty: sutra.ret_ty.clone(),
                                is_secret: sutra.ret_is_secret,
                                ref_id: None,
                                init: val_expr,
                                span: saved_span,
                            },
                            accesses: let_accesses,
                            is_effectful: true,
                            span: saved_span,
                        });
                        let res_var = MirExpr {
                            kind: MirExprKind::Var(tmp_name.clone()),
                            ty: sutra.ret_ty.clone(),
                            span: saved_span,
                        };
                        if let Some(gid) = val_struct_gana {
                            push_struct_field_refinement_asserts(
                                &res_var,
                                gid,
                                ganas,
                                refinements,
                                saved_span,
                                &mut new_nodes,
                            );
                        }
                        if let Some(ret_rid) = sutra.ret_ref_id {
                            push_refinement_asserts(
                                &res_var,
                                ret_rid,
                                refinements,
                                &format!("return value of `{}`", sutra.name),
                                saved_span,
                                &mut new_nodes,
                            );
                        }
                        for ens in &sutra.ensures {
                            let cond = subst_var(ens, "result", &res_var);
                            let msg = format!(
                                "E_CON02_POSTCONDITION_FAILED: postcondition failed in `{}`",
                                sutra.name
                            );
                            new_nodes.push(make_assert_node(
                                ContractKind::Ensures,
                                cond,
                                msg,
                                ens.span,
                            ));
                        }
                        new_nodes.push(MirDagNode {
                            decl_idx: 0,
                            stmt: MirStmt::Phala {
                                value: Some(res_var),
                                span: saved_span,
                            },
                            accesses: vec![VarAccess {
                                name: tmp_name,
                                role: AccessRole::KarmaMove,
                                sub_view_source: None,
                                ty: sutra.ret_ty.clone(),
                            }],
                            is_effectful: true,
                            span: saved_span,
                        });
                    } else {
                        let unit_res = MirExpr {
                            kind: MirExprKind::Unit,
                            ty: Ty::Unit,
                            span: saved_span,
                        };
                        for ens in &sutra.ensures {
                            let cond = subst_var(ens, "result", &unit_res);
                            let msg = format!(
                                "E_CON02_POSTCONDITION_FAILED: postcondition failed in `{}`",
                                sutra.name
                            );
                            new_nodes.push(make_assert_node(
                                ContractKind::Ensures,
                                cond,
                                msg,
                                ens.span,
                            ));
                        }
                        new_nodes.push(MirDagNode {
                            decl_idx: 0,
                            stmt: MirStmt::Phala {
                                value: None,
                                span: saved_span,
                            },
                            accesses: Vec::new(),
                            is_effectful: true,
                            span: saved_span,
                        });
                    }
                }
            }
            MirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                ..
            } => {
                check_expr_static_refinements(
                    cond,
                    local_consts,
                    global_consts,
                    refinements,
                    ganas,
                    sutra_param_refs,
                )?;
                let mut then_consts = local_consts.clone();
                rewrite_block(
                    then_blk,
                    None,
                    sutra,
                    refinements,
                    ganas,
                    global_consts,
                    &mut then_consts,
                    sutra_param_refs,
                    tmp_counter,
                    extra_locals,
                    false,
                )?;
                if let Some(eb) = else_blk {
                    let mut else_consts = local_consts.clone();
                    rewrite_block(
                        eb,
                        None,
                        sutra,
                        refinements,
                        ganas,
                        global_consts,
                        &mut else_consts,
                        sutra_param_refs,
                        tmp_counter,
                        extra_locals,
                        false,
                    )?;
                }
                // Variables may diverge across branches; invalidate outer local const cache.
                local_consts.clear();
                new_nodes.push(node);
            }
            MirStmt::Chakra { cond, body, .. } => {
                local_consts.clear();
                check_expr_static_refinements(
                    cond,
                    local_consts,
                    global_consts,
                    refinements,
                    ganas,
                    sutra_param_refs,
                )?;
                let mut loop_consts = HashMap::new();
                rewrite_block(
                    body,
                    None,
                    sutra,
                    refinements,
                    ganas,
                    global_consts,
                    &mut loop_consts,
                    sutra_param_refs,
                    tmp_counter,
                    extra_locals,
                    false,
                )?;
                new_nodes.push(node);
            }
            MirStmt::Expr { expr, .. } => {
                check_expr_static_refinements(
                    expr,
                    local_consts,
                    global_consts,
                    refinements,
                    ganas,
                    sutra_param_refs,
                )?;
                new_nodes.push(node);
            }
            MirStmt::Assert { .. } => {
                new_nodes.push(node);
            }
            MirStmt::Scope { body, .. } => {
                local_consts.clear();
                rewrite_block(
                    body,
                    None,
                    sutra,
                    refinements,
                    ganas,
                    global_consts,
                    local_consts,
                    sutra_param_refs,
                    tmp_counter,
                    extra_locals,
                    false,
                )?;
                local_consts.clear();
                new_nodes.push(node);
            }
        }
    }

    // If a `-> unit` function can fall off the end without an explicit `phala;`,
    // still enforce all `@ensures(...)` postconditions before returning.
    if is_top_level_body
        && sutra.ret_ty == Ty::Unit
        && !sutra.ensures.is_empty()
        && !matches!(
            new_nodes.last().map(|n| &n.stmt),
            Some(MirStmt::Phala { .. })
        )
    {
        let unit_res = MirExpr {
            kind: MirExprKind::Unit,
            ty: Ty::Unit,
            span: sutra.span,
        };
        for ens in &sutra.ensures {
            let cond = subst_var(ens, "result", &unit_res);
            let msg = format!(
                "E_CON02_POSTCONDITION_FAILED: postcondition failed in `{}`",
                sutra.name
            );
            new_nodes.push(make_assert_node(ContractKind::Ensures, cond, msg, ens.span));
        }
    }

    for (idx, n) in new_nodes.iter_mut().enumerate() {
        n.decl_idx = idx;
    }
    let dag = build_block_dag(&new_nodes, blk.span)?;
    let mut ordered = Vec::with_capacity(new_nodes.len());
    let mut opt_nodes: Vec<Option<MirDagNode>> = new_nodes.into_iter().map(Some).collect();
    for &idx in &dag.topo_order {
        if let Some(n) = opt_nodes[idx].take() {
            ordered.push(n);
        }
    }
    blk.nodes = ordered;
    blk.dag = dag;
    Ok(())
}
