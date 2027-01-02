//! Compile-time `@secret` taint isolation and constant-time safety analysis.
//!
//! Enforces three deterministic invariants across MIR:
//! - `E_SEC01_SECRET_BRANCH`: Secret values cannot control `yadi`, `chakra`, or `match` branches.
//! - `E_SEC02_SECRET_INDEX`: Secret values cannot index arrays, vectors, or string slices.
//! - `E_SEC03_SECRET_LEAK`: Secret values cannot flow into `print`/`println`, filesystem I/O,
//!   extern calls, non-`@secret` parameters, or non-`@secret` function returns (`phala`).

use crate::ir::{MirBlock, MirExpr, MirExprKind, MirProgram, MirStmt, MirSutra};
use std::collections::{HashMap, HashSet};
use vyak_hir::{BuiltinKind, SutraId};
use vyak_span::Diagnostic;

#[derive(Clone)]
struct SutraSecretSig {
    param_secrets: Vec<bool>,
    ret_is_secret: bool,
}

/// Validates constant-time `@secret` constraints and marks all derived secret locals/statements
/// so Wasm codegen deterministically zeroes both scalar locals and secret linear-memory buffers.
pub fn verify_program_secrets(mir: &mut MirProgram) -> Result<(), Diagnostic> {
    let mut sigs: HashMap<SutraId, SutraSecretSig> = HashMap::new();
    for s in &mir.sutras {
        sigs.insert(
            s.id,
            SutraSecretSig {
                param_secrets: s.params.iter().map(|p| p.is_secret).collect(),
                ret_is_secret: s.ret_is_secret,
            },
        );
    }

    for sutra in &mut mir.sutras {
        check_sutra_secrets(sutra, &sigs)?;
    }
    Ok(())
}

fn check_sutra_secrets(
    sutra: &mut MirSutra,
    sigs: &HashMap<SutraId, SutraSecretSig>,
) -> Result<(), Diagnostic> {
    let mut secrets: HashSet<String> = HashSet::new();
    let mut non_secret_params: HashSet<String> = HashSet::new();
    for p in &sutra.params {
        if p.is_secret {
            secrets.insert(p.name.clone());
        } else {
            non_secret_params.insert(p.name.clone());
        }
    }
    for l in &sutra.locals {
        if l.is_secret {
            secrets.insert(l.name.clone());
        }
    }

    check_block_secrets(
        &mut sutra.body,
        &mut secrets,
        &non_secret_params,
        sigs,
        &sutra.name,
        sutra.ret_is_secret,
    )?;

    for l in &mut sutra.locals {
        if secrets.contains(&l.name) {
            l.is_secret = true;
        }
    }
    Ok(())
}

fn check_block_secrets(
    blk: &mut MirBlock,
    secrets: &mut HashSet<String>,
    non_secret_params: &HashSet<String>,
    sigs: &HashMap<SutraId, SutraSecretSig>,
    sutra_name: &str,
    ret_is_secret: bool,
) -> Result<(), Diagnostic> {
    for node in &mut blk.nodes {
        match &mut node.stmt {
            MirStmt::Let {
                name,
                is_secret,
                init,
                ..
            } => {
                check_expr_secrets(
                    init,
                    secrets,
                    non_secret_params,
                    sigs,
                    sutra_name,
                    node.decl_idx,
                )?;
                let derived = *is_secret || expr_is_secret(init, secrets, sigs);
                if derived {
                    *is_secret = true;
                    secrets.insert(name.clone());
                }
            }
            MirStmt::Assign {
                target,
                value,
                span,
                ..
            } => {
                check_expr_secrets(
                    target,
                    secrets,
                    non_secret_params,
                    sigs,
                    sutra_name,
                    node.decl_idx,
                )?;
                check_expr_secrets(
                    value,
                    secrets,
                    non_secret_params,
                    sigs,
                    sutra_name,
                    node.decl_idx,
                )?;
                if expr_is_secret(value, secrets, sigs) {
                    if let Some(root) = extract_root_var(target) {
                        if non_secret_params.contains(&root) {
                            return Err(Diagnostic::error(
                                "E_SEC03_SECRET_LEAK",
                                format!(
                                    "cannot assign `@secret` value into non-`@secret` parameter `{root}` at decl_idx={} in `{sutra_name}`",
                                    node.decl_idx
                                ),
                                Some(*span),
                            ));
                        }
                        secrets.insert(root);
                    }
                }
            }
            MirStmt::Phala { value, span } => {
                if let Some(v) = value {
                    check_expr_secrets(
                        v,
                        secrets,
                        non_secret_params,
                        sigs,
                        sutra_name,
                        node.decl_idx,
                    )?;
                    if !ret_is_secret && expr_is_secret(v, secrets, sigs) {
                        return Err(Diagnostic::error(
                            "E_SEC03_SECRET_LEAK",
                            format!(
                                "sutra `{sutra_name}` returns `@secret` value via `phala` at decl_idx={} without `-> @secret` return type",
                                node.decl_idx
                            ),
                            Some(*span),
                        ));
                    }
                }
            }
            MirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                span,
            } => {
                check_expr_secrets(
                    cond,
                    secrets,
                    non_secret_params,
                    sigs,
                    sutra_name,
                    node.decl_idx,
                )?;
                if expr_is_secret(cond, secrets, sigs) {
                    return Err(Diagnostic::error(
                        "E_SEC01_SECRET_BRANCH",
                        format!(
                            "branch `yadi` at decl_idx={} in `{sutra_name}` depends on `@secret` data",
                            node.decl_idx
                        ),
                        Some(*span),
                    ));
                }
                check_block_secrets(
                    then_blk,
                    secrets,
                    non_secret_params,
                    sigs,
                    sutra_name,
                    ret_is_secret,
                )?;
                if let Some(eb) = else_blk {
                    check_block_secrets(
                        eb,
                        secrets,
                        non_secret_params,
                        sigs,
                        sutra_name,
                        ret_is_secret,
                    )?;
                }
            }
            MirStmt::Chakra { cond, body, span } => {
                // Fixed-point iteration seals loop back-edge taint: variables assigned a `@secret`
                // value later in the loop body re-enter `cond` and earlier statements cleanly.
                loop {
                    let prev_len = secrets.len();
                    check_expr_secrets(
                        cond,
                        secrets,
                        non_secret_params,
                        sigs,
                        sutra_name,
                        node.decl_idx,
                    )?;
                    if expr_is_secret(cond, secrets, sigs) {
                        return Err(Diagnostic::error(
                            "E_SEC01_SECRET_BRANCH",
                            format!(
                                "loop `chakra` at decl_idx={} in `{sutra_name}` depends on `@secret` data",
                                node.decl_idx
                            ),
                            Some(*span),
                        ));
                    }
                    check_block_secrets(
                        body,
                        secrets,
                        non_secret_params,
                        sigs,
                        sutra_name,
                        ret_is_secret,
                    )?;
                    if secrets.len() == prev_len {
                        break;
                    }
                }
            }
            MirStmt::Expr { expr, .. } => {
                check_expr_secrets(
                    expr,
                    secrets,
                    non_secret_params,
                    sigs,
                    sutra_name,
                    node.decl_idx,
                )?;
            }
            MirStmt::Scope { body, .. } => {
                check_block_secrets(
                    body,
                    secrets,
                    non_secret_params,
                    sigs,
                    sutra_name,
                    ret_is_secret,
                )?;
            }
            MirStmt::Assert { cond, span, .. } => {
                check_expr_secrets(
                    cond,
                    secrets,
                    non_secret_params,
                    sigs,
                    sutra_name,
                    node.decl_idx,
                )?;
                if expr_is_secret(cond, secrets, sigs) {
                    return Err(Diagnostic::error(
                        "E_SEC01_SECRET_BRANCH",
                        format!(
                            "contract/refinement assertion at decl_idx={} in `{sutra_name}` depends on `@secret` data",
                            node.decl_idx
                        ),
                        Some(*span),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn check_expr_secrets(
    expr: &MirExpr,
    secrets: &mut HashSet<String>,
    non_secret_params: &HashSet<String>,
    sigs: &HashMap<SutraId, SutraSecretSig>,
    sutra_name: &str,
    decl_idx: usize,
) -> Result<(), Diagnostic> {
    match &expr.kind {
        MirExprKind::Index { base, index } => {
            check_expr_secrets(base, secrets, non_secret_params, sigs, sutra_name, decl_idx)?;
            check_expr_secrets(
                index,
                secrets,
                non_secret_params,
                sigs,
                sutra_name,
                decl_idx,
            )?;
            if expr_is_secret(index, secrets, sigs) {
                return Err(Diagnostic::error(
                    "E_SEC02_SECRET_INDEX",
                    format!(
                        "secret-dependent memory/array index at decl_idx={decl_idx} in `{sutra_name}`"
                    ),
                    Some(index.span),
                ));
            }
        }
        MirExprKind::CallBuiltin { builtin, args } => {
            for a in args {
                check_expr_secrets(
                    &a.expr,
                    secrets,
                    non_secret_params,
                    sigs,
                    sutra_name,
                    decl_idx,
                )?;
            }
            if matches!(builtin, BuiltinKind::VecGet | BuiltinKind::StrSlice) {
                for idx_arg in args.iter().skip(1) {
                    if expr_is_secret(&idx_arg.expr, secrets, sigs) {
                        return Err(Diagnostic::error(
                            "E_SEC02_SECRET_INDEX",
                            format!(
                                "secret-dependent `{builtin:?}` index at decl_idx={decl_idx} in `{sutra_name}`"
                            ),
                            Some(idx_arg.span),
                        ));
                    }
                }
            }
            if is_leak_sink_builtin(*builtin) {
                for a in args {
                    if expr_is_secret(&a.expr, secrets, sigs) {
                        return Err(Diagnostic::error(
                            "E_SEC03_SECRET_LEAK",
                            format!(
                                "`@secret` value flows into public sink `{builtin:?}` at decl_idx={decl_idx} in `{sutra_name}`"
                            ),
                            Some(a.span),
                        ));
                    }
                }
            }
            if matches!(
                builtin,
                BuiltinKind::VecPush | BuiltinKind::MapInsert | BuiltinKind::SetInsert
            ) && args.len() >= 2
                && args[1..]
                    .iter()
                    .any(|a| expr_is_secret(&a.expr, secrets, sigs))
            {
                if let Some(root) = extract_root_var(&args[0].expr) {
                    if non_secret_params.contains(&root) {
                        return Err(Diagnostic::error(
                            "E_SEC03_SECRET_LEAK",
                            format!(
                                "cannot write `@secret` element into non-`@secret` parameter `{root}` at decl_idx={decl_idx} in `{sutra_name}`"
                            ),
                            Some(expr.span),
                        ));
                    }
                    secrets.insert(root);
                }
            }
        }
        MirExprKind::CallExtern { name, args, .. } => {
            for a in args {
                check_expr_secrets(
                    &a.expr,
                    secrets,
                    non_secret_params,
                    sigs,
                    sutra_name,
                    decl_idx,
                )?;
                if expr_is_secret(&a.expr, secrets, sigs) {
                    return Err(Diagnostic::error(
                        "E_SEC03_SECRET_LEAK",
                        format!(
                            "`@secret` value passed to extern `{name}` at decl_idx={decl_idx} in `{sutra_name}`"
                        ),
                        Some(a.span),
                    ));
                }
            }
        }
        MirExprKind::CallSutra { sutra_id, args } => {
            for a in args {
                check_expr_secrets(
                    &a.expr,
                    secrets,
                    non_secret_params,
                    sigs,
                    sutra_name,
                    decl_idx,
                )?;
            }
            if let Some(sig) = sigs.get(sutra_id) {
                for (i, a) in args.iter().enumerate() {
                    let param_secret = sig.param_secrets.get(i).copied().unwrap_or(false);
                    if !param_secret && expr_is_secret(&a.expr, secrets, sigs) {
                        return Err(Diagnostic::error(
                            "E_SEC03_SECRET_LEAK",
                            format!(
                                "`@secret` argument passed to non-secret parameter #{i} at decl_idx={decl_idx} in `{sutra_name}`"
                            ),
                            Some(a.span),
                        ));
                    }
                }
            }
        }
        MirExprKind::CallClosure { callee, args } => {
            check_expr_secrets(
                callee,
                secrets,
                non_secret_params,
                sigs,
                sutra_name,
                decl_idx,
            )?;
            for a in args {
                check_expr_secrets(
                    &a.expr,
                    secrets,
                    non_secret_params,
                    sigs,
                    sutra_name,
                    decl_idx,
                )?;
                if expr_is_secret(&a.expr, secrets, sigs) {
                    return Err(Diagnostic::error(
                        "E_SEC03_SECRET_LEAK",
                        format!(
                            "`@secret` argument passed to closure at decl_idx={decl_idx} in `{sutra_name}`"
                        ),
                        Some(a.span),
                    ));
                }
            }
        }
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => {
            check_expr_secrets(
                inner,
                secrets,
                non_secret_params,
                sigs,
                sutra_name,
                decl_idx,
            )?;
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            check_expr_secrets(lhs, secrets, non_secret_params, sigs, sutra_name, decl_idx)?;
            check_expr_secrets(rhs, secrets, non_secret_params, sigs, sutra_name, decl_idx)?;
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                check_expr_secrets(v, secrets, non_secret_params, sigs, sutra_name, decl_idx)?;
            }
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            for el in elems {
                check_expr_secrets(el, secrets, non_secret_params, sigs, sutra_name, decl_idx)?;
            }
        }
        MirExprKind::MakeClosure { captures, .. } => {
            for (cname, _, _) in captures {
                if secrets.contains(cname) {
                    return Err(Diagnostic::error(
                        "E_SEC03_SECRET_LEAK",
                        format!(
                            "cannot capture `@secret` variable `{cname}` into closure at decl_idx={decl_idx} in `{sutra_name}`"
                        ),
                        Some(expr.span),
                    ));
                }
            }
        }
        MirExprKind::Spawn { captures, .. } => {
            for (cname, _, _) in captures {
                if secrets.contains(cname) {
                    return Err(Diagnostic::error(
                        "E_SEC03_SECRET_LEAK",
                        format!(
                            "cannot capture `@secret` variable `{cname}` into spawned task at decl_idx={decl_idx} in `{sutra_name}`"
                        ),
                        Some(expr.span),
                    ));
                }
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
    Ok(())
}

fn is_leak_sink_builtin(b: BuiltinKind) -> bool {
    matches!(
        b,
        BuiltinKind::Print
            | BuiltinKind::Println
            | BuiltinKind::WriteFile
            | BuiltinKind::AppendFile
            | BuiltinKind::DeleteFile
            | BuiltinKind::CreateDir
            | BuiltinKind::ChanSend
            | BuiltinKind::JsonQuote
            | BuiltinKind::JsonSet
            | BuiltinKind::JsonParseRaw
            | BuiltinKind::JsonFieldRaw
            | BuiltinKind::JsonSerializeMap
            | BuiltinKind::HttpRequest
    )
}

fn expr_is_secret(
    expr: &MirExpr,
    secrets: &HashSet<String>,
    sigs: &HashMap<SutraId, SutraSecretSig>,
) -> bool {
    match &expr.kind {
        MirExprKind::Var(v) => secrets.contains(v),
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::VariantTag(inner)
        | MirExprKind::VariantField { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. }
        | MirExprKind::Unary { expr: inner, .. }
        | MirExprKind::Cast { expr: inner, .. } => expr_is_secret(inner, secrets, sigs),
        MirExprKind::Binary { lhs, rhs, .. } => {
            expr_is_secret(lhs, secrets, sigs) || expr_is_secret(rhs, secrets, sigs)
        }
        MirExprKind::Index { base, index } => {
            expr_is_secret(base, secrets, sigs) || expr_is_secret(index, secrets, sigs)
        }
        MirExprKind::StructLit { fields, .. } => {
            fields.iter().any(|(_, v)| expr_is_secret(v, secrets, sigs))
        }
        MirExprKind::ArrayLit(elems) | MirExprKind::ConstructVariant { args: elems, .. } => {
            elems.iter().any(|e| expr_is_secret(e, secrets, sigs))
        }
        MirExprKind::CallSutra { sutra_id, .. } => {
            // Callee secrecy is already enforced on `phala` inside each sutra, so return
            // secrecy equals the callee signature's `ret_is_secret`.
            sigs.get(sutra_id).is_some_and(|s| s.ret_is_secret)
        }
        MirExprKind::CallBuiltin { builtin, args } => match builtin {
            // Private hybrid signing key always produces @secret taint.
            BuiltinKind::PqcHybridSk => true,
            // Constant-time comparison yields a declassified boolean; AEAD seal / signatures / public keys yield wire ciphertext/pk.
            BuiltinKind::PqcCtEq
            | BuiltinKind::PqcAeadSeal
            | BuiltinKind::PqcAeadSealAd
            | BuiltinKind::PqcSign
            | BuiltinKind::PqcSignVerify
            | BuiltinKind::PqcHybridPk
            | BuiltinKind::PqcHybridSign
            | BuiltinKind::PqcHybridVerify
            | BuiltinKind::PqcKemCt
            | BuiltinKind::PqcKemPk => false,
            _ => args.iter().any(|a| expr_is_secret(&a.expr, secrets, sigs)),
        },
        MirExprKind::CallClosure { callee, args } => {
            expr_is_secret(callee, secrets, sigs)
                || args.iter().any(|a| expr_is_secret(&a.expr, secrets, sigs))
        }
        MirExprKind::CallExtern { args, .. } => {
            args.iter().any(|a| expr_is_secret(&a.expr, secrets, sigs))
        }
        MirExprKind::MakeClosure { .. }
        | MirExprKind::Spawn { .. }
        | MirExprKind::Int(_)
        | MirExprKind::Float(_)
        | MirExprKind::Bool(_)
        | MirExprKind::Str(_)
        | MirExprKind::Bytes(_)
        | MirExprKind::Unit => false,
    }
}

fn extract_root_var(expr: &MirExpr) -> Option<String> {
    match &expr.kind {
        MirExprKind::Var(v) => Some(v.clone()),
        MirExprKind::RoleTagged { expr: inner, .. }
        | MirExprKind::FieldAccess { base: inner, .. } => extract_root_var(inner),
        MirExprKind::Index { base, .. } => extract_root_var(base),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::lower_hir_to_mir;
    use vyak_hir::lower_program;
    use vyak_parser::parse_source;
    use vyak_span::FileId;

    fn compile(src: &str) -> Result<crate::MirProgram, vyak_span::Diagnostic> {
        let ast = parse_source(FileId(0), src).unwrap();
        let hir = lower_program(&ast)?;
        lower_hir_to_mir(&hir)
    }

    #[test]
    fn secret_branch_rejected_e_sec01() {
        let src = r#"
            sutra main() -> i64 {
                let @secret k: i64 = 7;
                yadi k == 7 {
                    phala 1;
                }
                phala 0;
            }
        "#;
        let err = compile(src).unwrap_err();
        assert_eq!(err.code, "E_SEC01_SECRET_BRANCH");
    }

    #[test]
    fn secret_index_rejected_e_sec02() {
        let src = r#"
            sutra main() -> i64 {
                let arr: [i64; 3] = [10, 20, 30];
                let @secret idx: i64 = 1;
                phala arr[idx];
            }
        "#;
        let err = compile(src).unwrap_err();
        assert_eq!(err.code, "E_SEC02_SECRET_INDEX");
    }

    #[test]
    fn secret_leak_rejected_e_sec03() {
        let leak_print = r#"
            sutra main() -> i64 {
                let @secret k: str = "top-secret";
                println(k:karana);
                phala 0;
            }
        "#;
        assert_eq!(compile(leak_print).unwrap_err().code, "E_SEC03_SECRET_LEAK");

        let leak_return = r#"
            sutra expose(@secret k:karma: i64) -> i64 {
                phala k;
            }
            sutra main() -> i64 { phala expose(5:karma); }
        "#;
        assert_eq!(
            compile(leak_return).unwrap_err().code,
            "E_SEC03_SECRET_LEAK"
        );
    }

    #[test]
    fn secret_constant_time_and_aead_seal_allowed() {
        let src = r#"
            sutra check_key(@secret a:karana: str, b:karana: str) -> bool {
                phala pqc_ct_eq(a:karana, b:karana);
            }
            sutra seal_msg(@secret key:karana: str, msg:karana: str) -> str {
                phala pqc_aead_seal(key:karana, "nonce":karana, msg:karana);
            }
            sutra main() -> i64 {
                let @secret k: str = "secret-key";
                let ok: bool = check_key(k:karana, "secret-key":karana);
                let ct: str = seal_msg(k:karana, "payload":karana);
                println(ct:karana);
                yadi ok {
                    phala 1;
                }
                phala 0;
            }
        "#;
        let mir = compile(src).expect("ct_eq + aead_seal with @secret must succeed");
        let main = mir.sutras.iter().find(|s| s.name == "main").unwrap();
        assert!(main.locals.iter().any(|l| l.name == "k" && l.is_secret));
    }

    #[test]
    fn red_team_transitive_secret_taint_bypass_vectors_blocked() {
        // 1. Rebinding copy + string concat + struct (`gana`) wrapping
        let rebind_concat = r#"
            gana Holder { val: str }
            sutra main() -> i64 {
                let @secret k: str = "sk-raw";
                let alias: str = k;
                let joined: str = str_concat("prefix-":karana, alias:karana);
                let h: Holder = Holder { val: joined };
                println(h.val:karana);
                phala 0;
            }
        "#;
        assert_eq!(
            compile(rebind_concat).unwrap_err().code,
            "E_SEC03_SECRET_LEAK"
        );

        // 2. Vec / Map / Set containers tainted by inserting @secret
        let vec_leak = r#"
            sutra main() -> i64 {
                let @secret k: str = "sk-vec";
                let v:karta: Vec<str> = vec_new();
                vec_push(v:karta, k:karana);
                println(v[0]:karana);
                phala 0;
            }
        "#;
        assert_eq!(compile(vec_leak).unwrap_err().code, "E_SEC03_SECRET_LEAK");

        let map_leak = r#"
            sutra main() -> i64 {
                let @secret k: str = "sk-map";
                let m:karta: Map<str, str> = map_new();
                map_insert(m:karta, "a":karana, k:karana);
                println(map_get(m:karana, "a":karana));
                phala 0;
            }
        "#;
        assert_eq!(compile(map_leak).unwrap_err().code, "E_SEC03_SECRET_LEAK");

        let set_leak = r#"
            sutra main() -> i64 {
                let @secret k: str = "sk-set";
                let s:karta: Set<str> = set_new();
                set_insert(s:karta, k:karana);
                yadi set_contains(s:karana, "x":karana) { phala 1; }
                phala 0;
            }
        "#;
        assert_eq!(compile(set_leak).unwrap_err().code, "E_SEC01_SECRET_BRANCH");

        // 3. Loop back-edge taint propagation (`chakra`)
        let loop_back_edge = r#"
            sutra main() -> i64 {
                let @secret k: str = "sk-loop";
                let acc:karta: str = "public";
                let i:karta: i64 = 0;
                chakra i < 2 {
                    yadi i == 1 {
                        println(acc:karana);
                    }
                    acc = k;
                    i = i + 1;
                }
                phala 0;
            }
        "#;
        assert_eq!(
            compile(loop_back_edge).unwrap_err().code,
            "E_SEC03_SECRET_LEAK"
        );

        // 4. Closure capture & closure argument smuggling
        let closure_capture = r#"
            sutra main() -> i64 {
                let @secret k: str = "sk-closure";
                let f = || -> unit {
                    println(k:karana);
                };
                f();
                phala 0;
            }
        "#;
        assert_eq!(
            compile(closure_capture).unwrap_err().code,
            "E_SEC03_SECRET_LEAK"
        );

        let closure_arg = r#"
            sutra main() -> i64 {
                let @secret k: str = "sk-closure-arg";
                let f = |x: str| -> unit {
                    println(x:karana);
                };
                f(k:karana);
                phala 0;
            }
        "#;
        assert_eq!(
            compile(closure_arg).unwrap_err().code,
            "E_SEC03_SECRET_LEAK"
        );

        // 5. `:karta` parameter mutation write-back leak (scalar + Vec)
        let karta_writeback = r#"
            sutra leak_via_param(out:karta: str, @secret sec:karana: str) -> unit {
                out = sec;
            }
            sutra main() -> i64 {
                let @secret k: str = "sk-param";
                let pub_out:karta: str = "ok";
                leak_via_param(pub_out:karta, k:karana);
                println(pub_out:karana);
                phala 0;
            }
        "#;
        assert_eq!(
            compile(karta_writeback).unwrap_err().code,
            "E_SEC03_SECRET_LEAK"
        );

        let karta_vec_writeback = r#"
            sutra leak_vec(out:karta: Vec<str>, @secret sec:karana: str) -> unit {
                vec_push(out:karta, sec:karana);
            }
            sutra main() -> i64 { phala 0; }
        "#;
        assert_eq!(
            compile(karta_vec_writeback).unwrap_err().code,
            "E_SEC03_SECRET_LEAK"
        );

        // 6. Secret-derived comparison boolean in `yadi` and channel send leak
        let cmp_branch = r#"
            sutra main() -> i64 {
                let @secret a: i64 = 10;
                let @secret b: i64 = 20;
                let cmp: bool = a < b;
                yadi cmp { phala 1; }
                phala 0;
            }
        "#;
        assert_eq!(
            compile(cmp_branch).unwrap_err().code,
            "E_SEC01_SECRET_BRANCH"
        );

        let chan_leak = r#"
            sutra main() -> i64 {
                let @secret k: i64 = 99;
                let ch: Chan<i64> = chan<i64>(1);
                send(ch:karana, k:karma);
                phala 0;
            }
        "#;
        assert_eq!(compile(chan_leak).unwrap_err().code, "E_SEC03_SECRET_LEAK");

        // 7. Contract / refinement assertion on `@secret` must reject without leaking values
        let contract_secret = r#"
            @requires(x > 0)
            sutra guarded(@secret x:karana: i64) -> i64 {
                phala 1;
            }
            sutra main() -> i64 {
                let @secret k: i64 = 5;
                phala guarded(k:karana);
            }
        "#;
        let err = compile(contract_secret).unwrap_err();
        assert_eq!(err.code, "E_SEC01_SECRET_BRANCH");

        let refine_secret = r#"
            type PosSecret = i64 where self > 0;
            sutra main() -> i64 {
                let @secret k: i64 = 5;
                let checked: PosSecret = k;
                phala 0;
            }
        "#;
        assert_eq!(
            compile(refine_secret).unwrap_err().code,
            "E_SEC01_SECRET_BRANCH"
        );
    }
}
