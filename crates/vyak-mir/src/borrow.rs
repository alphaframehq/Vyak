use crate::ir::*;
use std::collections::{HashMap, HashSet};
use vyak_hir::Ty;
use vyak_lexer::Vibhakti;
use vyak_span::{Diagnostic, Span};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnState {
    Owned,
    Moved,
    MaybeMoved,
}

#[derive(Clone)]
struct BorrowEntry {
    end_pos: usize,
}

#[derive(Clone)]
struct BorrowState {
    vars: HashMap<String, (OwnState, Ty)>,
    /// Variables that hold a `:karana` or `:apadana` borrow (cannot be returned via `phala`).
    borrowed_vars: HashMap<String, String>,
    /// Active borrows keyed by the source owner variable name.
    active_borrows: HashMap<String, Vec<BorrowEntry>>,
    /// Closures that captured at least one `:karana` / `:apadana` borrow.
    borrowed_closures: HashSet<String>,
}

impl BorrowState {
    fn new() -> Self {
        Self {
            vars: HashMap::new(),
            borrowed_vars: HashMap::new(),
            active_borrows: HashMap::new(),
            borrowed_closures: HashSet::new(),
        }
    }

    fn expire_before(&mut self, pos: usize) {
        for entries in self.active_borrows.values_mut() {
            entries.retain(|e| e.end_pos >= pos);
        }
        self.active_borrows.retain(|_, v| !v.is_empty());
    }

    fn has_active_borrow(&self, owner: &str, pos: usize) -> bool {
        self.active_borrows
            .get(owner)
            .is_some_and(|entries| entries.iter().any(|e| e.end_pos >= pos))
    }
}

/// Runs flow-sensitive 6-tag Karaka ownership and borrow checking on the canonical topological DAG
/// (`[DG-02|P3a]`, `[KR-01|P3b]`..`[KR-08|P3b]`).
pub fn check_program_borrows(mir: &MirProgram) -> Result<(), Diagnostic> {
    let sutra_by_id: HashMap<_, _> = mir.sutras.iter().map(|s| (s.id, s)).collect();
    for s in &mir.sutras {
        if s.is_closure_fn {
            continue;
        }
        check_sutra_borrows(s, &sutra_by_id)?;
    }
    Ok(())
}

fn check_sutra_borrows(
    s: &MirSutra,
    sutra_by_id: &HashMap<vyak_hir::SutraId, &MirSutra>,
) -> Result<(), Diagnostic> {
    let mut state = BorrowState::new();
    for p in &s.params {
        state
            .vars
            .insert(p.name.clone(), (OwnState::Owned, p.ty.clone()));
        if matches!(p.role, Vibhakti::Karana | Vibhakti::Apadana) && !p.ty.is_copy() {
            state.borrowed_vars.insert(p.name.clone(), p.name.clone());
        }
    }
    check_block_borrows(&s.body, &mut state, sutra_by_id)
}

fn compute_last_uses(block: &MirBlock) -> HashMap<String, usize> {
    let mut last_use: HashMap<String, usize> = HashMap::new();
    for (pos, node) in block.nodes.iter().enumerate() {
        let mut names = HashSet::new();
        collect_stmt_var_names(&node.stmt, &mut names);
        for name in names {
            last_use.insert(name, pos);
        }
    }
    last_use
}

fn collect_stmt_var_names(stmt: &MirStmt, out: &mut HashSet<String>) {
    match stmt {
        MirStmt::Let { init, .. } => collect_expr_var_names(init, out),
        MirStmt::Assign { target, value, .. } => {
            collect_expr_var_names(target, out);
            collect_expr_var_names(value, out);
        }
        MirStmt::Phala { value: Some(v), .. } => collect_expr_var_names(v, out),
        MirStmt::Phala { value: None, .. } => {}
        MirStmt::Yadi {
            cond,
            then_blk,
            else_blk,
            ..
        } => {
            collect_expr_var_names(cond, out);
            for n in &then_blk.nodes {
                collect_stmt_var_names(&n.stmt, out);
            }
            if let Some(eb) = else_blk {
                for n in &eb.nodes {
                    collect_stmt_var_names(&n.stmt, out);
                }
            }
        }
        MirStmt::Chakra { cond, body, .. } => {
            collect_expr_var_names(cond, out);
            for n in &body.nodes {
                collect_stmt_var_names(&n.stmt, out);
            }
        }
        MirStmt::Expr { expr, .. } => collect_expr_var_names(expr, out),
        MirStmt::Scope { body, .. } => {
            for n in &body.nodes {
                collect_stmt_var_names(&n.stmt, out);
            }
        }
        MirStmt::Assert { cond, .. } => collect_expr_var_names(cond, out),
    }
}

fn collect_expr_var_names(expr: &MirExpr, out: &mut HashSet<String>) {
    match &expr.kind {
        MirExprKind::Var(n) => {
            out.insert(n.clone());
        }
        MirExprKind::RoleTagged { expr, .. }
        | MirExprKind::FieldAccess { base: expr, .. }
        | MirExprKind::VariantTag(expr)
        | MirExprKind::VariantField { expr, .. }
        | MirExprKind::Unary { expr, .. }
        | MirExprKind::Cast { expr, .. } => collect_expr_var_names(expr, out),
        MirExprKind::Index { base, index } => {
            collect_expr_var_names(base, out);
            collect_expr_var_names(index, out);
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            collect_expr_var_names(lhs, out);
            collect_expr_var_names(rhs, out);
        }
        MirExprKind::CallSutra { args, .. }
        | MirExprKind::CallExtern { args, .. }
        | MirExprKind::CallBuiltin { args, .. } => {
            for a in args {
                collect_expr_var_names(&a.expr, out);
            }
        }
        MirExprKind::CallClosure { callee, args } => {
            collect_expr_var_names(callee, out);
            for a in args {
                collect_expr_var_names(&a.expr, out);
            }
        }
        MirExprKind::MakeClosure { captures, .. } | MirExprKind::Spawn { captures, .. } => {
            for (cname, _, _) in captures {
                out.insert(cname.clone());
            }
        }
        MirExprKind::ConstructVariant { args, .. } | MirExprKind::ArrayLit(args) => {
            for a in args {
                collect_expr_var_names(a, out);
            }
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, f) in fields {
                collect_expr_var_names(f, out);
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

fn check_block_borrows(
    block: &MirBlock,
    state: &mut BorrowState,
    sutra_by_id: &HashMap<vyak_hir::SutraId, &MirSutra>,
) -> Result<(), Diagnostic> {
    let last_uses = compute_last_uses(block);

    for (pos, node) in block.nodes.iter().enumerate() {
        // [KR-06|P3b] Lexical-NLL expiration of borrows whose final DAG use preceded `pos`
        state.expire_before(pos);

        match &node.stmt {
            MirStmt::Let {
                name,
                role,
                ty,
                init,
                span,
                ..
            } => {
                check_expr_borrows(init, state, pos, sutra_by_id)?;
                if let Some((origin, is_borrow)) = detect_borrow_origin(init, *role, state) {
                    if is_borrow && !ty.is_copy() {
                        let end_pos = last_uses.get(name).copied().unwrap_or(pos);
                        state.borrowed_vars.insert(name.clone(), origin.clone());
                        state
                            .active_borrows
                            .entry(origin)
                            .or_default()
                            .push(BorrowEntry { end_pos });
                    }
                }
                if expr_is_borrowed_closure(init, state, sutra_by_id) {
                    state.borrowed_closures.insert(name.clone());
                }
                state
                    .vars
                    .insert(name.clone(), (OwnState::Owned, ty.clone()));
                let _ = span;
            }
            MirStmt::Assign {
                target,
                value,
                span,
                ..
            } => {
                check_expr_borrows(value, state, pos, sutra_by_id)?;
                match &target.kind {
                    MirExprKind::Var(name) => {
                        if state.has_active_borrow(name, pos) {
                            return Err(Diagnostic::error(
                                "E_KR05_BORROWED_MOVE",
                                format!(
                                    "cannot overwrite `{name}` while a sub-view borrow is active"
                                ),
                                Some(*span),
                            ));
                        }
                        if expr_is_borrowed_closure(value, state, sutra_by_id) {
                            state.borrowed_closures.insert(name.clone());
                        } else {
                            state.borrowed_closures.remove(name);
                        }
                        state
                            .vars
                            .insert(name.clone(), (OwnState::Owned, target.ty.clone()));
                    }
                    _ => {
                        // Field/index mutation via :karta
                        check_lvalue_karta(target, state, pos, *span)?;
                    }
                }
            }
            MirStmt::Phala { value, span } => {
                if let Some(val) = value {
                    if is_returning_borrow(val, state, sutra_by_id) {
                        return Err(Diagnostic::error(
                            "E_KR06_RETURN_BORROW",
                            "cannot return a :karana/:apadana borrow or a closure capturing a borrow",
                            Some(*span),
                        ));
                    }
                    check_expr_borrows(val, state, pos, sutra_by_id)?;
                }
            }
            MirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                ..
            } => {
                check_expr_borrows(cond, state, pos, sutra_by_id)?;
                let pre_outer_names: Vec<(String, OwnState, Ty)> = state
                    .vars
                    .iter()
                    .map(|(k, (st, ty))| (k.clone(), *st, ty.clone()))
                    .collect();

                let mut then_state = state.clone();
                check_block_borrows(then_blk, &mut then_state, sutra_by_id)?;

                let mut else_state = state.clone();
                if let Some(eb) = else_blk {
                    check_block_borrows(eb, &mut else_state, sutra_by_id)?;
                }

                // [KR-07|P3b] Join conditional branch ownership states
                for (name, _, ty) in pre_outer_names {
                    let s_then = then_state
                        .vars
                        .get(&name)
                        .map(|(st, _)| *st)
                        .unwrap_or(OwnState::Owned);
                    let s_else = else_state
                        .vars
                        .get(&name)
                        .map(|(st, _)| *st)
                        .unwrap_or(OwnState::Owned);
                    let joined = match (s_then, s_else) {
                        (OwnState::Owned, OwnState::Owned) => OwnState::Owned,
                        (OwnState::Moved, OwnState::Moved) => OwnState::Moved,
                        _ => OwnState::MaybeMoved,
                    };
                    state.vars.insert(name, (joined, ty));
                }
            }
            MirStmt::Chakra { cond, body, span } => {
                check_expr_borrows(cond, state, pos, sutra_by_id)?;
                let outer_owned: Vec<String> = state
                    .vars
                    .iter()
                    .filter(|(_, (st, ty))| *st == OwnState::Owned && !ty.is_copy())
                    .map(|(n, _)| n.clone())
                    .collect();

                let mut loop_state = state.clone();
                check_block_borrows(body, &mut loop_state, sutra_by_id)?;

                // [KR-08|P3b] Moving a move-only outer binding inside `chakra` without re-initializing fails
                for name in outer_owned {
                    if let Some((end_st, _)) = loop_state.vars.get(&name) {
                        if *end_st != OwnState::Owned {
                            return Err(Diagnostic::error(
                                "E_KR08_MOVE_IN_LOOP",
                                format!(
                                    "cannot move move-only outer binding `{name}` inside `chakra` loop without re-initializing"
                                ),
                                Some(*span),
                            ));
                        }
                    }
                }
            }
            MirStmt::Expr { expr, .. } => {
                check_expr_borrows(expr, state, pos, sutra_by_id)?;
            }
            MirStmt::Assert { cond, .. } => {
                check_expr_borrows(cond, state, pos, sutra_by_id)?;
            }
            MirStmt::Scope { body, .. } => {
                check_block_borrows(body, state, sutra_by_id)?;
            }
        }
    }

    Ok(())
}

fn check_expr_borrows(
    expr: &MirExpr,
    state: &mut BorrowState,
    pos: usize,
    sutra_by_id: &HashMap<vyak_hir::SutraId, &MirSutra>,
) -> Result<(), Diagnostic> {
    match &expr.kind {
        MirExprKind::Var(name) => {
            ensure_usable(name, false, state, pos, expr.span)?;
        }
        MirExprKind::RoleTagged { expr: inner, role } => {
            check_role_use(inner, *role, state, pos, sutra_by_id)?;
        }
        MirExprKind::CallSutra { args, .. } | MirExprKind::CallExtern { args, .. } => {
            check_call_args_borrows(args, state, pos, sutra_by_id)?;
        }
        MirExprKind::CallBuiltin { builtin, args } => {
            if matches!(
                builtin,
                vyak_hir::BuiltinKind::VecPush
                    | vyak_hir::BuiltinKind::ChanSend
                    | vyak_hir::BuiltinKind::MapInsert
                    | vyak_hir::BuiltinKind::SetInsert
            ) && args.len() >= 2
                && args.iter().skip(1).any(|a| a.expr.ty.contains_task())
            {
                return Err(Diagnostic::error(
                    "E_CONC01_TASK_ESCAPE",
                    "cannot store or send `Task<T>` handle across collection or channel",
                    Some(args[1].span),
                ));
            }
            if matches!(
                builtin,
                vyak_hir::BuiltinKind::ChanSend | vyak_hir::BuiltinKind::ChanRecv
            ) && !args.is_empty()
                && args[0].role == Vibhakti::Karta
            {
                return Err(Diagnostic::error(
                    "E_CONC02_DATA_RACE",
                    "channel handle cannot be captured or passed as mutable :karta",
                    Some(args[0].span),
                ));
            }
            check_call_args_borrows(args, state, pos, sutra_by_id)?;
        }
        MirExprKind::CallClosure { callee, args } => {
            check_expr_borrows(callee, state, pos, sutra_by_id)?;
            check_call_args_borrows(args, state, pos, sutra_by_id)?;
        }
        MirExprKind::MakeClosure {
            fn_id, captures, ..
        } => {
            let _ = fn_id;
            for (cname, crole, cty) in captures {
                let is_move =
                    matches!(crole, Vibhakti::Karma | Vibhakti::Sampradana) && !cty.is_copy();
                ensure_usable(cname, is_move, state, pos, expr.span)?;
                if is_move {
                    if state.has_active_borrow(cname, pos) {
                        return Err(Diagnostic::error(
                            "E_KR05_BORROWED_MOVE",
                            format!("cannot move `{cname}` into closure while borrowed"),
                            Some(expr.span),
                        ));
                    }
                    state
                        .vars
                        .insert(cname.clone(), (OwnState::Moved, cty.clone()));
                } else if *crole == Vibhakti::Karta && state.has_active_borrow(cname, pos) {
                    return Err(Diagnostic::error(
                        "E_KR05_BORROWED_MOVE",
                        format!("cannot mutably capture `{cname}` while borrowed"),
                        Some(expr.span),
                    ));
                }
            }
        }
        MirExprKind::Spawn { captures, .. } => {
            for (cname, crole, cty) in captures {
                if cty.contains_task() {
                    return Err(Diagnostic::error(
                        "E_CONC01_TASK_ESCAPE",
                        format!("spawned task cannot capture `Task<T>` binding `{cname}`"),
                        Some(expr.span),
                    ));
                }
                if *crole == Vibhakti::Karta {
                    return Err(Diagnostic::error(
                        "E_CONC02_DATA_RACE",
                        format!("spawned task cannot mutably capture `{cname}` (:karta)"),
                        Some(expr.span),
                    ));
                }
                let is_move =
                    matches!(crole, Vibhakti::Karma | Vibhakti::Sampradana) && !cty.is_copy();
                ensure_usable(cname, is_move, state, pos, expr.span)?;
                if is_move {
                    if state.has_active_borrow(cname, pos) {
                        return Err(Diagnostic::error(
                            "E_KR05_BORROWED_MOVE",
                            format!("cannot move `{cname}` into spawned task while borrowed"),
                            Some(expr.span),
                        ));
                    }
                    state
                        .vars
                        .insert(cname.clone(), (OwnState::Moved, cty.clone()));
                }
            }
        }
        MirExprKind::ConstructVariant { args, .. } | MirExprKind::ArrayLit(args) => {
            for a in args {
                if a.ty.contains_task() {
                    return Err(Diagnostic::error(
                        "E_CONC01_TASK_ESCAPE",
                        "cannot store `Task<T>` handle in array or variant",
                        Some(a.span),
                    ));
                }
                check_role_use(a, Vibhakti::Karma, state, pos, sutra_by_id)?;
            }
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, f) in fields {
                if f.ty.contains_task() {
                    return Err(Diagnostic::error(
                        "E_CONC01_TASK_ESCAPE",
                        "cannot store `Task<T>` handle in struct literal",
                        Some(f.span),
                    ));
                }
                check_role_use(f, Vibhakti::Karma, state, pos, sutra_by_id)?;
            }
        }
        MirExprKind::FieldAccess { base, .. }
        | MirExprKind::VariantTag(base)
        | MirExprKind::VariantField { expr: base, .. } => {
            check_expr_borrows(base, state, pos, sutra_by_id)?;
        }
        MirExprKind::Index { base, index } => {
            check_expr_borrows(base, state, pos, sutra_by_id)?;
            check_expr_borrows(index, state, pos, sutra_by_id)?;
        }
        MirExprKind::Unary { expr: inner, .. } | MirExprKind::Cast { expr: inner, .. } => {
            check_expr_borrows(inner, state, pos, sutra_by_id)?;
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            check_expr_borrows(lhs, state, pos, sutra_by_id)?;
            check_expr_borrows(rhs, state, pos, sutra_by_id)?;
        }
        MirExprKind::Int(_)
        | MirExprKind::Float(_)
        | MirExprKind::Bool(_)
        | MirExprKind::Str(_)
        | MirExprKind::Bytes(_)
        | MirExprKind::Unit => {}
    }
    Ok(())
}

fn check_call_args_borrows(
    args: &[MirCallArg],
    state: &mut BorrowState,
    pos: usize,
    sutra_by_id: &HashMap<vyak_hir::SutraId, &MirSutra>,
) -> Result<(), Diagnostic> {
    // [KR-01|P3b] Check concurrent :karta conflicts across call arguments
    let mut arg_var_roles: HashMap<String, Vec<(Vibhakti, Span)>> = HashMap::new();
    for a in args {
        if let Some(root) = expr_root_var(&a.expr) {
            arg_var_roles
                .entry(root)
                .or_default()
                .push((a.role, a.span));
        }
    }
    for (vname, uses) in &arg_var_roles {
        if uses.len() > 1 && uses.iter().any(|(r, _)| *r == Vibhakti::Karta) {
            return Err(Diagnostic::error(
                "E_KR01_KARTA_CONFLICT",
                format!(
                    "concurrent :karta access on `{vname}` conflicts with another argument in the same call"
                ),
                Some(uses[0].1),
            ));
        }
    }

    for a in args {
        check_role_use(&a.expr, a.role, state, pos, sutra_by_id)?;
    }
    Ok(())
}

fn check_role_use(
    expr: &MirExpr,
    role: Vibhakti,
    state: &mut BorrowState,
    pos: usize,
    sutra_by_id: &HashMap<vyak_hir::SutraId, &MirSutra>,
) -> Result<(), Diagnostic> {
    match &expr.kind {
        MirExprKind::RoleTagged {
            expr: inner,
            role: inner_role,
        } => check_role_use(inner, *inner_role, state, pos, sutra_by_id),
        MirExprKind::Var(name) => {
            let is_move =
                matches!(role, Vibhakti::Karma | Vibhakti::Sampradana) && !expr.ty.is_copy();
            ensure_usable(name, is_move, state, pos, expr.span)?;
            if role == Vibhakti::Karta && state.has_active_borrow(name, pos) {
                return Err(Diagnostic::error(
                    "E_KR05_BORROWED_MOVE",
                    format!("cannot borrow `{name}` as :karta while an :apadana/:karana borrow is active"),
                    Some(expr.span),
                ));
            }
            if is_move {
                if state.has_active_borrow(name, pos) {
                    return Err(Diagnostic::error(
                        "E_KR05_BORROWED_MOVE",
                        format!("cannot move `{name}` while an :apadana sub-view borrow is active"),
                        Some(expr.span),
                    ));
                }
                state
                    .vars
                    .insert(name.clone(), (OwnState::Moved, expr.ty.clone()));
            }
            Ok(())
        }
        _ => check_expr_borrows(expr, state, pos, sutra_by_id),
    }
}

fn check_lvalue_karta(
    target: &MirExpr,
    state: &BorrowState,
    pos: usize,
    span: Span,
) -> Result<(), Diagnostic> {
    if let Some(root) = expr_root_var(target) {
        ensure_usable(&root, false, state, pos, span)?;
        if state.has_active_borrow(&root, pos) {
            return Err(Diagnostic::error(
                "E_KR05_BORROWED_MOVE",
                format!("cannot mutate `{root}` while an :apadana sub-view borrow is active"),
                Some(span),
            ));
        }
    }
    Ok(())
}

fn ensure_usable(
    name: &str,
    _is_move: bool,
    state: &BorrowState,
    _pos: usize,
    span: Span,
) -> Result<(), Diagnostic> {
    if let Some((st, _)) = state.vars.get(name) {
        match st {
            OwnState::Owned => Ok(()),
            OwnState::Moved => Err(Diagnostic::error(
                "E_KR02_USE_AFTER_MOVE",
                format!("use of moved binding `{name}`"),
                Some(span),
            )),
            OwnState::MaybeMoved => Err(Diagnostic::error(
                "E_KR07_MAYBE_MOVED",
                format!("use of maybe-moved binding `{name}` after conditional branch"),
                Some(span),
            )),
        }
    } else {
        Ok(())
    }
}

fn expr_root_var(expr: &MirExpr) -> Option<String> {
    match &expr.kind {
        MirExprKind::Var(n) => Some(n.clone()),
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::Index { base: inner, .. } => expr_root_var(inner),
        _ => None,
    }
}

fn detect_borrow_origin(
    init: &MirExpr,
    stmt_role: Option<Vibhakti>,
    state: &BorrowState,
) -> Option<(String, bool)> {
    match &init.kind {
        MirExprKind::RoleTagged { expr: inner, role } => {
            if matches!(role, Vibhakti::Apadana | Vibhakti::Karana) {
                return expr_root_var(inner).map(|o| (o, true));
            }
            None
        }
        MirExprKind::Var(name) => {
            if matches!(stmt_role, Some(Vibhakti::Karana | Vibhakti::Apadana)) {
                return Some((name.clone(), true));
            }
            if let Some(orig) = state.borrowed_vars.get(name) {
                return Some((orig.clone(), true));
            }
            None
        }
        MirExprKind::FieldAccess { base, .. } | MirExprKind::Index { base, .. } => {
            if matches!(stmt_role, Some(Vibhakti::Karana | Vibhakti::Apadana)) {
                return expr_root_var(base).map(|o| (o, true));
            }
            detect_borrow_origin(base, stmt_role, state)
        }
        _ => None,
    }
}

fn expr_is_borrowed_closure(
    expr: &MirExpr,
    state: &BorrowState,
    sutra_by_id: &HashMap<vyak_hir::SutraId, &MirSutra>,
) -> bool {
    match &expr.kind {
        MirExprKind::MakeClosure {
            captures, fn_id, ..
        } => {
            let _ = sutra_by_id.get(fn_id);
            captures.iter().any(|(cname, role, cty)| {
                matches!(role, Vibhakti::Karana | Vibhakti::Apadana)
                    || state.borrowed_vars.contains_key(cname)
                    || (!cty.is_copy() && *role != Vibhakti::Karma && *role != Vibhakti::Sampradana)
            })
        }
        MirExprKind::Var(name) => state.borrowed_closures.contains(name),
        MirExprKind::RoleTagged { expr: inner, .. } => {
            expr_is_borrowed_closure(inner, state, sutra_by_id)
        }
        _ => false,
    }
}

fn is_returning_borrow(
    expr: &MirExpr,
    state: &BorrowState,
    sutra_by_id: &HashMap<vyak_hir::SutraId, &MirSutra>,
) -> bool {
    match &expr.kind {
        MirExprKind::RoleTagged { expr: inner, role } => {
            if matches!(role, Vibhakti::Karana | Vibhakti::Apadana) && !expr.ty.is_copy() {
                return true;
            }
            is_returning_borrow(inner, state, sutra_by_id)
        }
        MirExprKind::Var(name) => {
            state.borrowed_vars.contains_key(name) || state.borrowed_closures.contains(name)
        }
        MirExprKind::MakeClosure { .. } => expr_is_borrowed_closure(expr, state, sutra_by_id),
        _ => false,
    }
}

/// Checks if a borrow state tracks any live borrows (used by tests/diagnostics).
pub fn active_borrow_count(mir: &MirProgram) -> usize {
    let mut count = 0usize;
    for s in &mir.sutras {
        for n in &s.body.nodes {
            for a in &n.accesses {
                if matches!(a.role, AccessRole::ApadanaSubView) {
                    count += 1;
                }
            }
        }
    }
    count
}
