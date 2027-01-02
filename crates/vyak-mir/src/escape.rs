use crate::ir::*;
use std::collections::{HashMap, HashSet};
use vyak_hir::{BuiltinKind, GanaId, HirPratyahara, PratyaharaId, Ty};

const STACK_LIMIT_GANA: usize = 256;
const STACK_LIMIT_ARRAY: usize = 1024;
const STACK_LIMIT_VEC: usize = 512;

/// Runs bounded escape analysis (`[RT-02|P3b]`) across all functions in `MirProgram`,
/// promoting eligible non-escaping locals to `AllocSlot::Stack` (`slot: stack`).
pub fn analyze_escapes(mir: &mut MirProgram) {
    let ganas = mir.ganas.clone();
    let pratyaharas = mir.pratyaharas.clone();

    for sutra in &mut mir.sutras {
        let mut escaping: HashSet<String> = HashSet::new();
        let mut known_vec_cap: HashMap<String, usize> = HashMap::new();
        collect_escapes_block(&sutra.body, &mut escaping, &mut known_vec_cap);

        for local in &mut sutra.locals {
            if escaping.contains(&local.name) {
                local.slot = AllocSlot::Arena;
                continue;
            }
            local.slot = match &local.ty {
                Ty::Gana(gid) => {
                    let sz = size_of_ty(&Ty::Gana(*gid), &ganas, &pratyaharas);
                    if sz <= STACK_LIMIT_GANA {
                        AllocSlot::Stack
                    } else {
                        AllocSlot::Arena
                    }
                }
                Ty::Array(elem, len) => {
                    let sz = size_of_ty(elem, &ganas, &pratyaharas).saturating_mul(*len);
                    if sz <= STACK_LIMIT_ARRAY {
                        AllocSlot::Stack
                    } else {
                        AllocSlot::Arena
                    }
                }
                Ty::Vec(elem) => {
                    if let Some(&cap) = known_vec_cap.get(&local.name) {
                        let elem_sz = size_of_ty(elem, &ganas, &pratyaharas).max(8);
                        if cap.saturating_mul(elem_sz) <= STACK_LIMIT_VEC {
                            AllocSlot::Stack
                        } else {
                            AllocSlot::Arena
                        }
                    } else {
                        AllocSlot::Arena
                    }
                }
                ty if ty.is_copy() => AllocSlot::Stack,
                _ => AllocSlot::Arena,
            };
        }
    }
}

pub fn size_of_ty(ty: &Ty, ganas: &[MirGana], pratyaharas: &[HirPratyahara]) -> usize {
    match ty {
        Ty::Unit => 0,
        Ty::Bool => 1,
        Ty::I32 | Ty::U32 => 4,
        Ty::I64 | Ty::U64 | Ty::F64 | Ty::Chan(_) | Ty::Task(_) => 8,
        Ty::Str
        | Ty::Bytes
        | Ty::Vec(_)
        | Ty::Map(_, _)
        | Ty::Set(_)
        | Ty::Sutra(_, _)
        | Ty::Wildcard => 24,
        Ty::Gana(GanaId(id)) => ganas
            .get(*id)
            .map(|g| {
                g.fields
                    .iter()
                    .map(|(_, fty)| size_of_ty(fty, ganas, pratyaharas))
                    .sum()
            })
            .unwrap_or(8),
        Ty::Array(elem, len) => size_of_ty(elem, ganas, pratyaharas).saturating_mul(*len),
        Ty::Pratyahara(PratyaharaId(id)) | Ty::PratyaharaVariant(PratyaharaId(id), _) => {
            let max_payload = pratyaharas
                .get(*id)
                .map(|p| {
                    p.variants
                        .iter()
                        .map(|v| {
                            v.fields
                                .iter()
                                .map(|ft| size_of_ty(ft, ganas, pratyaharas))
                                .sum::<usize>()
                        })
                        .max()
                        .unwrap_or(0)
                })
                .unwrap_or(0);
            8 + max_payload
        }
    }
}

fn collect_escapes_block(
    block: &MirBlock,
    escaping: &mut HashSet<String>,
    known_vec_cap: &mut HashMap<String, usize>,
) {
    for node in &block.nodes {
        match &node.stmt {
            MirStmt::Let { name, init, .. } => {
                if let MirExprKind::CallBuiltin {
                    builtin: BuiltinKind::VecWithCapacity,
                    args,
                } = &init.kind
                {
                    if let Some(arg0) = args.first() {
                        if let MirExprKind::Int(cap) = arg0.expr.kind {
                            if cap >= 0 {
                                known_vec_cap.insert(name.clone(), cap as usize);
                            }
                        }
                    }
                }
                collect_escapes_expr(init, escaping, false);
            }
            MirStmt::Assign { value, .. } => {
                collect_escapes_expr(value, escaping, false);
            }
            MirStmt::Phala { value: Some(v), .. } => {
                collect_escapes_expr(v, escaping, true);
            }
            MirStmt::Phala { value: None, .. } => {}
            MirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                ..
            } => {
                collect_escapes_expr(cond, escaping, false);
                collect_escapes_block(then_blk, escaping, known_vec_cap);
                if let Some(eb) = else_blk {
                    collect_escapes_block(eb, escaping, known_vec_cap);
                }
            }
            MirStmt::Chakra { cond, body, .. } => {
                collect_escapes_expr(cond, escaping, false);
                collect_escapes_block(body, escaping, known_vec_cap);
            }
            MirStmt::Expr { expr, .. } => {
                collect_escapes_expr(expr, escaping, false);
            }
            MirStmt::Assert { cond, .. } => {
                collect_escapes_expr(cond, escaping, false);
            }
            MirStmt::Scope { body, .. } => {
                collect_escapes_block(body, escaping, known_vec_cap);
            }
        }
    }
}

fn collect_escapes_expr(expr: &MirExpr, escaping: &mut HashSet<String>, is_return_ctx: bool) {
    match &expr.kind {
        MirExprKind::Var(n) => {
            if is_return_ctx {
                escaping.insert(n.clone());
            }
        }
        MirExprKind::RoleTagged { expr: inner, .. } => {
            collect_escapes_expr(inner, escaping, is_return_ctx);
        }
        MirExprKind::CallSutra { args, .. }
        | MirExprKind::CallExtern { args, .. }
        | MirExprKind::CallClosure { args, .. } => {
            for a in args {
                let moves_out = matches!(
                    a.role,
                    vyak_lexer::Vibhakti::Karma | vyak_lexer::Vibhakti::Sampradana
                ) && !a.expr.ty.is_copy();
                collect_escapes_expr(&a.expr, escaping, moves_out);
            }
        }
        MirExprKind::CallBuiltin { builtin, args } => {
            for (idx, a) in args.iter().enumerate() {
                let moves_out =
                    *builtin == BuiltinKind::VecPush && idx == 1 && !a.expr.ty.is_copy();
                collect_escapes_expr(&a.expr, escaping, moves_out);
            }
        }
        MirExprKind::MakeClosure { captures, .. } => {
            if is_return_ctx {
                for (cname, _, _) in captures {
                    escaping.insert(cname.clone());
                }
            }
        }
        MirExprKind::Spawn { captures, .. } => {
            for (cname, _, _) in captures {
                escaping.insert(cname.clone());
            }
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, f) in fields {
                collect_escapes_expr(f, escaping, is_return_ctx);
            }
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            for el in elems {
                collect_escapes_expr(el, escaping, is_return_ctx);
            }
        }
        MirExprKind::FieldAccess { base, .. }
        | MirExprKind::VariantTag(base)
        | MirExprKind::VariantField { expr: base, .. }
        | MirExprKind::Unary { expr: base, .. }
        | MirExprKind::Cast { expr: base, .. } => {
            collect_escapes_expr(base, escaping, is_return_ctx);
        }
        MirExprKind::Index { base, index } => {
            collect_escapes_expr(base, escaping, is_return_ctx);
            collect_escapes_expr(index, escaping, false);
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            collect_escapes_expr(lhs, escaping, false);
            collect_escapes_expr(rhs, escaping, false);
        }
        MirExprKind::Int(_)
        | MirExprKind::Float(_)
        | MirExprKind::Bool(_)
        | MirExprKind::Str(_)
        | MirExprKind::Bytes(_)
        | MirExprKind::Unit => {}
    }
}

/// Formats a human-readable MIR dump showing allocation slots (`slot: stack` / `slot: arena`)
/// and topological DAG execution order (`[RT-02|P3b]`).
pub fn dump_mir(mir: &MirProgram) -> String {
    let mut out = String::new();
    for s in &mir.sutras {
        out.push_str(&format!("sutra {}(", s.name));
        for (i, p) in s.params.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!("{}: {:?}", p.name, p.ty));
        }
        out.push_str(&format!(") -> {:?} {{\n", s.ret_ty));
        for l in &s.locals {
            let slot_str = match l.slot {
                AllocSlot::Stack => "slot: stack",
                AllocSlot::Arena => "slot: arena",
            };
            out.push_str(&format!("  local {}: {:?} [{}]\n", l.name, l.ty, slot_str));
        }
        for n in &s.body.nodes {
            out.push_str(&format!("  dag[decl_idx={}] {:?}\n", n.decl_idx, n.stmt));
        }
        out.push_str("}\n");
    }
    out
}
