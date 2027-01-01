//! Compile-time Karaka & `decl_idx` Effect Isolation (`@pure`, `@cap(...)`).
//!
//! Computes deterministic transitive capability requirements per `SutraId` and enforces
//! that `@pure` and `@cap(...)` functions cannot invoke undeclared I/O, filesystem,
//! network, clock, RNG, or ambient FFI state at any statement (`decl_idx`) or call edge.

use crate::ir::{MirBlock, MirExpr, MirExprKind, MirProgram, MirStmt};
use std::collections::{BTreeSet, HashMap};
use vyak_hir::{BuiltinKind, SutraId};
use vyak_span::{Diagnostic, Span};

pub const CAP_IO: u8 = 1 << 0;
pub const CAP_FS: u8 = 1 << 1;
pub const CAP_NET: u8 = 1 << 2;
pub const CAP_CLOCK: u8 = 1 << 3;
pub const CAP_RNG: u8 = 1 << 4;
pub const CAP_STATE: u8 = 1 << 5;

/// Canonical string capability names accepted by `@cap(...)`.
pub fn parse_cap_mask(caps: &[String]) -> u8 {
    let mut mask = 0u8;
    for c in caps {
        mask |= match c.as_str() {
            "io" => CAP_IO,
            "fs" => CAP_FS,
            "net" => CAP_NET,
            "clock" => CAP_CLOCK,
            "rng" => CAP_RNG,
            "state" => CAP_STATE,
            _ => 0,
        };
    }
    mask
}

/// Formats a capability bitmask deterministically (`"io, fs"` or `"pure"`).
pub fn format_cap_mask(mask: u8) -> String {
    if mask == 0 {
        return "pure".to_string();
    }
    let mut names = Vec::new();
    if mask & CAP_IO != 0 {
        names.push("io");
    }
    if mask & CAP_FS != 0 {
        names.push("fs");
    }
    if mask & CAP_NET != 0 {
        names.push("net");
    }
    if mask & CAP_CLOCK != 0 {
        names.push("clock");
    }
    if mask & CAP_RNG != 0 {
        names.push("rng");
    }
    if mask & CAP_STATE != 0 {
        names.push("state");
    }
    names.join(", ")
}

/// Maps each `BuiltinKind` to its required runtime capability bitmask.
pub fn builtin_effect_mask(b: BuiltinKind) -> u8 {
    match b {
        BuiltinKind::Print | BuiltinKind::Println => CAP_IO,
        BuiltinKind::ReadFile
        | BuiltinKind::WriteFile
        | BuiltinKind::FileExists
        | BuiltinKind::AppendFile
        | BuiltinKind::DeleteFile
        | BuiltinKind::CreateDir => CAP_FS,
        BuiltinKind::PqcKemPk
        | BuiltinKind::PqcKemSk
        | BuiltinKind::PqcKemEncaps
        | BuiltinKind::PqcKemDecaps
        | BuiltinKind::HttpRequest => CAP_NET,
        BuiltinKind::JsonValidate
        | BuiltinKind::JsonHas
        | BuiltinKind::JsonGet
        | BuiltinKind::JsonSet
        | BuiltinKind::JsonQuote
        | BuiltinKind::JsonParseRaw
        | BuiltinKind::JsonFieldRaw
        | BuiltinKind::JsonSerializeMap
        | BuiltinKind::PqcSha3_256
        | BuiltinKind::PqcSha3_512
        | BuiltinKind::PqcCtEq
        | BuiltinKind::PqcKemCt
        | BuiltinKind::PqcKemSs
        | BuiltinKind::PqcSignPk
        | BuiltinKind::PqcSignSk
        | BuiltinKind::PqcSign
        | BuiltinKind::PqcSignVerify
        | BuiltinKind::PqcHybridPk
        | BuiltinKind::PqcHybridSk
        | BuiltinKind::PqcHybridSign
        | BuiltinKind::PqcHybridVerify
        | BuiltinKind::PqcKdf
        | BuiltinKind::PqcAeadSeal
        | BuiltinKind::PqcAeadVerify
        | BuiltinKind::PqcAeadOpen
        | BuiltinKind::PqcAeadSealAd
        | BuiltinKind::PqcAeadVerifyAd
        | BuiltinKind::PqcAeadOpenAd
        | BuiltinKind::PqcHmacSha3_256
        | BuiltinKind::VecNew
        | BuiltinKind::VecWithCapacity
        | BuiltinKind::VecPush
        | BuiltinKind::VecPop
        | BuiltinKind::VecClear
        | BuiltinKind::VecLen
        | BuiltinKind::VecGet
        | BuiltinKind::MapNew
        | BuiltinKind::MapInsert
        | BuiltinKind::MapGet
        | BuiltinKind::MapGetOr
        | BuiltinKind::MapRemove
        | BuiltinKind::MapContains
        | BuiltinKind::MapLen
        | BuiltinKind::MapKeys
        | BuiltinKind::MapValues
        | BuiltinKind::SetNew
        | BuiltinKind::SetInsert
        | BuiltinKind::SetRemove
        | BuiltinKind::SetContains
        | BuiltinKind::SetLen
        | BuiltinKind::SetValues
        | BuiltinKind::StrLen
        | BuiltinKind::StrConcat
        | BuiltinKind::StrContains
        | BuiltinKind::StrStartsWith
        | BuiltinKind::StrEndsWith
        | BuiltinKind::StrReplace
        | BuiltinKind::StrTrim
        | BuiltinKind::StrSplit
        | BuiltinKind::StrSlice
        | BuiltinKind::StrIndexOf
        | BuiltinKind::ParseI64
        | BuiltinKind::I64ToStr
        | BuiltinKind::F64ToStr
        | BuiltinKind::BytesFromStr
        | BuiltinKind::BytesToStr
        | BuiltinKind::BytesToHex
        | BuiltinKind::BytesFromHex
        | BuiltinKind::BytesLen
        | BuiltinKind::BytesGet
        | BuiltinKind::Panic
        | BuiltinKind::ChanNew
        | BuiltinKind::ChanSend
        | BuiltinKind::ChanRecv
        | BuiltinKind::TaskJoin
        | BuiltinKind::YieldTask => 0,
        BuiltinKind::ClockNowNs => CAP_CLOCK,
        BuiltinKind::RngI64 => CAP_RNG,
    }
}

/// Summary of inferred capabilities across a verified `MirProgram`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectReport {
    pub sutra_effects: HashMap<SutraId, u8>,
    pub world_mask: u8,
}

#[derive(Clone)]
struct EffectSite {
    decl_idx: usize,
    mask: u8,
    desc: String,
    span: Span,
}

#[derive(Clone)]
struct CallSite {
    decl_idx: usize,
    callee: SutraId,
    callee_name: String,
    span: Span,
}

/// Verifies `@pure` and `@cap(...)` contracts across all basic blocks (`decl_idx` order)
/// and call chains in `mir`. Fails loudly with `E_EF01_PURE_EFFECT_VIOLATION` or
/// `E_EF03_CAPABILITY_MISSING` on any transgression.
pub fn verify_program_effects(mir: &MirProgram) -> Result<EffectReport, Diagnostic> {
    let sutra_names: HashMap<SutraId, &str> =
        mir.sutras.iter().map(|s| (s.id, s.name.as_str())).collect();

    let mut direct_sites: HashMap<SutraId, Vec<EffectSite>> = HashMap::new();
    let mut call_sites: HashMap<SutraId, Vec<CallSite>> = HashMap::new();
    let mut masks: HashMap<SutraId, u8> = HashMap::new();

    for s in &mir.sutras {
        let mut effects = Vec::new();
        let mut calls = Vec::new();
        collect_block_effects(&s.body, &sutra_names, &mut effects, &mut calls);
        let mut direct_mask = 0u8;
        for ef in &effects {
            direct_mask |= ef.mask;
        }
        masks.insert(s.id, direct_mask);
        direct_sites.insert(s.id, effects);
        call_sites.insert(s.id, calls);
    }

    // Fixed-point transitive effect propagation across call chains & closure bindings.
    let mut changed = true;
    while changed {
        changed = false;
        for s in &mir.sutras {
            let mut cur = masks.get(&s.id).copied().unwrap_or(0);
            if let Some(calls) = call_sites.get(&s.id) {
                for cs in calls {
                    let cmask = masks.get(&cs.callee).copied().unwrap_or(0);
                    let next = cur | cmask;
                    if next != cur {
                        cur = next;
                        changed = true;
                    }
                }
            }
            masks.insert(s.id, cur);
        }
    }

    // Enforce declared @pure / @cap contracts in deterministic sutra + decl_idx order.
    for s in &mir.sutras {
        let Some(ref decl_list) = s.declared_effects else {
            continue;
        };
        let allowed = parse_cap_mask(decl_list);
        let required = masks.get(&s.id).copied().unwrap_or(0);
        let missing = required & !allowed;
        if missing == 0 {
            continue;
        }

        if let Some(sites) = direct_sites.get(&s.id) {
            for ef in sites {
                let bad = ef.mask & !allowed;
                if bad != 0 {
                    return Err(effect_error(
                        &s.name,
                        allowed,
                        bad,
                        ef.decl_idx,
                        &ef.desc,
                        ef.span,
                    ));
                }
            }
        }
        if let Some(calls) = call_sites.get(&s.id) {
            for cs in calls {
                let cmask = masks.get(&cs.callee).copied().unwrap_or(0);
                let bad = cmask & !allowed;
                if bad != 0 {
                    return Err(effect_error(
                        &s.name,
                        allowed,
                        bad,
                        cs.decl_idx,
                        &format!("call to `{}`", cs.callee_name),
                        cs.span,
                    ));
                }
            }
        }
        return Err(effect_error(
            &s.name,
            allowed,
            missing,
            0,
            "transitive effect",
            s.span,
        ));
    }

    let mut world_mask = 0u8;
    let mut sorted_ids: BTreeSet<usize> = BTreeSet::new();
    for s in &mir.sutras {
        sorted_ids.insert(s.id.0);
        world_mask |= masks.get(&s.id).copied().unwrap_or(0);
    }

    Ok(EffectReport {
        sutra_effects: masks,
        world_mask,
    })
}

fn effect_error(
    sutra_name: &str,
    allowed: u8,
    missing: u8,
    decl_idx: usize,
    desc: &str,
    span: Span,
) -> Diagnostic {
    if allowed == 0 {
        Diagnostic::error(
            "E_EF01_PURE_EFFECT_VIOLATION",
            format!(
                "@pure sutra `{sutra_name}` violates purity at decl_idx={decl_idx} ({desc}): requires [{}]",
                format_cap_mask(missing)
            ),
            Some(span),
        )
    } else {
        Diagnostic::error(
            "E_EF03_CAPABILITY_MISSING",
            format!(
                "sutra `{sutra_name}` at decl_idx={decl_idx} ({desc}) requires capability [{}], declared @cap({})",
                format_cap_mask(missing),
                format_cap_mask(allowed)
            ),
            Some(span),
        )
    }
}

fn collect_block_effects(
    blk: &MirBlock,
    sutra_names: &HashMap<SutraId, &str>,
    effects: &mut Vec<EffectSite>,
    calls: &mut Vec<CallSite>,
) {
    for node in &blk.nodes {
        collect_stmt_effects(node.decl_idx, &node.stmt, sutra_names, effects, calls);
    }
}

fn collect_stmt_effects(
    decl_idx: usize,
    stmt: &MirStmt,
    sutra_names: &HashMap<SutraId, &str>,
    effects: &mut Vec<EffectSite>,
    calls: &mut Vec<CallSite>,
) {
    match stmt {
        MirStmt::Let { init, .. } => {
            collect_expr_effects(decl_idx, init, sutra_names, effects, calls)
        }
        MirStmt::Assign { target, value, .. } => {
            collect_expr_effects(decl_idx, target, sutra_names, effects, calls);
            collect_expr_effects(decl_idx, value, sutra_names, effects, calls);
        }
        MirStmt::Phala { value: Some(v), .. }
        | MirStmt::Expr { expr: v, .. }
        | MirStmt::Assert { cond: v, .. } => {
            collect_expr_effects(decl_idx, v, sutra_names, effects, calls);
        }
        MirStmt::Phala { value: None, .. } => {}
        MirStmt::Yadi {
            cond,
            then_blk,
            else_blk,
            ..
        } => {
            collect_expr_effects(decl_idx, cond, sutra_names, effects, calls);
            collect_block_effects(then_blk, sutra_names, effects, calls);
            if let Some(eb) = else_blk {
                collect_block_effects(eb, sutra_names, effects, calls);
            }
        }
        MirStmt::Chakra { cond, body, .. } => {
            collect_expr_effects(decl_idx, cond, sutra_names, effects, calls);
            collect_block_effects(body, sutra_names, effects, calls);
        }
        MirStmt::Scope { body, .. } => {
            collect_block_effects(body, sutra_names, effects, calls);
        }
    }
}

fn collect_expr_effects(
    decl_idx: usize,
    expr: &MirExpr,
    sutra_names: &HashMap<SutraId, &str>,
    effects: &mut Vec<EffectSite>,
    calls: &mut Vec<CallSite>,
) {
    match &expr.kind {
        MirExprKind::CallBuiltin { builtin, args } => {
            let mask = builtin_effect_mask(*builtin);
            if mask != 0 {
                effects.push(EffectSite {
                    decl_idx,
                    mask,
                    desc: format!("builtin `{builtin:?}`"),
                    span: expr.span,
                });
            }
            for a in args {
                collect_expr_effects(decl_idx, &a.expr, sutra_names, effects, calls);
            }
        }
        MirExprKind::CallExtern { name, args, .. } => {
            effects.push(EffectSite {
                decl_idx,
                mask: CAP_STATE | CAP_IO,
                desc: format!("extern `{name}`"),
                span: expr.span,
            });
            for a in args {
                collect_expr_effects(decl_idx, &a.expr, sutra_names, effects, calls);
            }
        }
        MirExprKind::CallSutra { sutra_id, args } => {
            let cname = sutra_names
                .get(sutra_id)
                .copied()
                .unwrap_or("unknown")
                .to_string();
            calls.push(CallSite {
                decl_idx,
                callee: *sutra_id,
                callee_name: cname,
                span: expr.span,
            });
            for a in args {
                collect_expr_effects(decl_idx, &a.expr, sutra_names, effects, calls);
            }
        }
        MirExprKind::MakeClosure { fn_id, .. } | MirExprKind::Spawn { fn_id, .. } => {
            let cname = sutra_names
                .get(fn_id)
                .copied()
                .unwrap_or("closure")
                .to_string();
            calls.push(CallSite {
                decl_idx,
                callee: *fn_id,
                callee_name: cname,
                span: expr.span,
            });
        }
        MirExprKind::CallClosure { callee, args } => {
            collect_expr_effects(decl_idx, callee, sutra_names, effects, calls);
            for a in args {
                collect_expr_effects(decl_idx, &a.expr, sutra_names, effects, calls);
            }
        }
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => {
            collect_expr_effects(decl_idx, inner, sutra_names, effects, calls);
        }
        MirExprKind::Index { base, index } => {
            collect_expr_effects(decl_idx, base, sutra_names, effects, calls);
            collect_expr_effects(decl_idx, index, sutra_names, effects, calls);
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            collect_expr_effects(decl_idx, lhs, sutra_names, effects, calls);
            collect_expr_effects(decl_idx, rhs, sutra_names, effects, calls);
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_expr_effects(decl_idx, v, sutra_names, effects, calls);
            }
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            for el in elems {
                collect_expr_effects(decl_idx, el, sutra_names, effects, calls);
            }
        }
        MirExprKind::Int(_)
        | MirExprKind::Float(_)
        | MirExprKind::Bool(_)
        | MirExprKind::Str(_)
        | MirExprKind::Bytes(_)
        | MirExprKind::Unit
        | MirExprKind::Var(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lower_hir_to_mir;
    use vyak_hir::lower_program;
    use vyak_parser::parse_source;
    use vyak_span::FileId;

    #[test]
    fn pure_sutra_rejects_direct_and_transitive_io_with_decl_idx() {
        let direct_bad = r#"
            @pure
            sutra helper(x:karma: i64) -> i64 {
                println(x:karana);
                phala x + 1;
            }
            sutra main() -> i64 { phala helper(5:karma); }
        "#;
        let e1 = lower_hir_to_mir(
            &lower_program(&parse_source(FileId(0), direct_bad).unwrap()).unwrap(),
        )
        .unwrap_err();
        assert_eq!(e1.code, "E_EF01_PURE_EFFECT_VIOLATION");
        assert!(e1.message.contains("decl_idx=0"));

        let transitive_bad = r#"
            sutra log_step(v:karana: i64) -> unit { println(v:karana); }
            @pure
            sutra compute(x:karma: i64) -> i64 {
                let y: i64 = x * 2;
                log_step(y:karana);
                phala y;
            }
            sutra main() -> i64 { phala compute(7:karma); }
        "#;
        let e2 = lower_hir_to_mir(
            &lower_program(&parse_source(FileId(0), transitive_bad).unwrap()).unwrap(),
        )
        .unwrap_err();
        assert_eq!(e2.code, "E_EF01_PURE_EFFECT_VIOLATION");
        assert!(e2.message.contains("decl_idx=1"));
        assert!(e2.message.contains("log_step"));
    }

    #[test]
    fn cap_annotation_enforces_exact_capabilities_and_allows_pure_crypto() {
        let fs_missing = r#"
            @cap(io)
            sutra load_and_print(p:karana: str) -> unit {
                let raw: str = read_file(p:karana);
                println(raw:karana);
            }
            sutra main() -> unit { load_and_print("missing.txt":karana); }
        "#;
        let e = lower_hir_to_mir(
            &lower_program(&parse_source(FileId(0), fs_missing).unwrap()).unwrap(),
        )
        .unwrap_err();
        assert_eq!(e.code, "E_EF03_CAPABILITY_MISSING");

        let ok = r#"
            @pure
            sutra hash_twice(msg:karana: str) -> str {
                let d1: str = pqc_sha3_256(msg:karana);
                phala pqc_sha3_256(d1:karana);
            }
            @cap(io)
            sutra main() -> unit {
                let out: str = hash_twice("vyak":karana);
                println(out:karana);
            }
        "#;
        let mir = lower_hir_to_mir(&lower_program(&parse_source(FileId(0), ok).unwrap()).unwrap())
            .expect("valid pure + cap(io) passes");
        let rep = verify_program_effects(&mir).unwrap();
        assert_eq!(rep.world_mask, CAP_IO);
    }

    #[test]
    fn ml_kem_operations_require_net_capability_e_ef03() {
        let missing_net = r#"
            @cap(io)
            sutra try_kem() -> str {
                let pk: str = pqc_kem_pk("seed":karana);
                phala pqc_kem_encaps(pk:karana, "e":karana);
            }
            sutra main() -> unit { let _x: str = try_kem(); }
        "#;
        let err = lower_hir_to_mir(
            &lower_program(&parse_source(FileId(0), missing_net).unwrap()).unwrap(),
        )
        .unwrap_err();
        assert_eq!(err.code, "E_EF03_CAPABILITY_MISSING");
        assert!(err.message.contains("net"));

        let ok_net = r#"
            @cap(net)
            sutra do_kem() -> str {
                let pk: str = pqc_kem_pk("seed":karana);
                phala pqc_kem_encaps(pk:karana, "e":karana);
            }
            @cap(net)
            sutra main() -> unit { let _x: str = do_kem(); }
        "#;
        let mir =
            lower_hir_to_mir(&lower_program(&parse_source(FileId(0), ok_net).unwrap()).unwrap())
                .expect("@cap(net) allows ML-KEM");
        let rep = verify_program_effects(&mir).unwrap();
        assert_eq!(rep.world_mask, CAP_NET);
    }
}
