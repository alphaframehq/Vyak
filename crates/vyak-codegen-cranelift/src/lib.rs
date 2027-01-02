#![forbid(unsafe_code)]

use cranelift_codegen::ir::condcodes::{FloatCC, IntCC};
use cranelift_codegen::ir::{types, AbiParam, InstBuilder, MemFlags, Signature, Type};
use cranelift_codegen::settings::{self, Configurable};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use cranelift_module::{DataDescription, DataId, FuncId, Linkage, Module};
use cranelift_object::{ObjectBuilder, ObjectModule};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;
use vyak_hir::{BuiltinKind, ConstVal, GanaId, SutraId, Ty};
use vyak_mir::{MirBlock, MirExpr, MirExprKind, MirProgram, MirStmt, OptLevel};
use vyak_parser::ast::{BinaryOp, UnaryOp};
use vyak_span::Diagnostic;

fn extract_ret_var_name(expr: &MirExpr) -> Option<&str> {
    match &expr.kind {
        MirExprKind::Var(n) => Some(n.as_str()),
        MirExprKind::RoleTagged { expr: inner, .. } => extract_ret_var_name(inner),
        _ => None,
    }
}

fn cl_ty(ty: &Ty) -> Type {
    match ty {
        Ty::F64 => types::F64,
        _ => types::I64,
    }
}

fn c_abi_ty(ty: &Ty) -> Option<Type> {
    match ty {
        Ty::I32 | Ty::U32 => Some(types::I32),
        Ty::I64 | Ty::U64 => Some(types::I64),
        Ty::F64 => Some(types::F64),
        Ty::Bool => Some(types::I8),
        Ty::Unit => None,
        _ => Some(types::I64),
    }
}

// The C ABI carries booleans and print flags as unsigned bytes. A narrow
// return can leave high register bits unspecified. At higher optimization
// levels a widen followed by a truncate can disappear, so require extension
// at the outgoing call boundary itself.
fn c_abi_arg(ty: Type) -> AbiParam {
    let arg = AbiParam::new(ty);
    if ty == types::I8 {
        arg.uext()
    } else {
        arg
    }
}

fn c_call_conv(isa: &dyn cranelift_codegen::isa::TargetIsa) -> cranelift_codegen::isa::CallConv {
    isa.default_call_conv()
}

struct RuntimeDecls {
    alloc: FuncId,
    region_enter: FuncId,
    region_exit: FuncId,
    panic: FuncId,
    print_i64: FuncId,
    print_u64: FuncId,
    print_f64: FuncId,
    print_bool: FuncId,
    print_str: FuncId,
    str_from_parts: FuncId,
    str_len: FuncId,
    str_eq: FuncId,
    str_concat: FuncId,
    str_contains: FuncId,
    str_starts_with: FuncId,
    str_ends_with: FuncId,
    str_replace: FuncId,
    str_trim: FuncId,
    str_split: FuncId,
    parse_i64: FuncId,
    i64_to_str: FuncId,
    f64_to_str: FuncId,
    str_slice: FuncId,
    str_index_of: FuncId,
    bytes_from_str: FuncId,
    bytes_to_str: FuncId,
    bytes_to_hex: FuncId,
    bytes_from_hex: FuncId,
    bytes_len: FuncId,
    bytes_get: FuncId,
    pqc_hmac_sha3_256: FuncId,
    read_file: FuncId,
    write_file: FuncId,
    file_exists: FuncId,
    append_file: FuncId,
    delete_file: FuncId,
    create_dir: FuncId,
    json_validate: FuncId,
    json_has: FuncId,
    json_get: FuncId,
    json_set: FuncId,
    json_quote: FuncId,
    pqc_sha3_256: FuncId,
    pqc_ct_eq: FuncId,
    pqc_kem_pk: FuncId,
    pqc_kem_sk: FuncId,
    pqc_kem_encaps: FuncId,
    pqc_kem_ct: FuncId,
    pqc_kem_ss: FuncId,
    pqc_kem_decaps: FuncId,
    pqc_sign_pk: FuncId,
    pqc_sign_sk: FuncId,
    pqc_sign: FuncId,
    pqc_sign_verify: FuncId,
    pqc_kdf: FuncId,
    pqc_aead_seal: FuncId,
    pqc_aead_verify: FuncId,
    pqc_aead_open: FuncId,
    pqc_aead_seal_ad: FuncId,
    pqc_aead_verify_ad: FuncId,
    pqc_aead_open_ad: FuncId,
    vec_new: FuncId,
    vec_push: FuncId,
    vec_pop: FuncId,
    vec_clear: FuncId,
    vec_len: FuncId,
    vec_get: FuncId,
    vec_set: FuncId,
    bounds_check: FuncId,
    checked_add_i64: FuncId,
    checked_sub_i64: FuncId,
    checked_mul_i64: FuncId,
    checked_div_i64: FuncId,
    checked_rem_i64: FuncId,
    checked_neg_i64: FuncId,
    checked_add_i32: FuncId,
    checked_sub_i32: FuncId,
    checked_mul_i32: FuncId,
    checked_div_i32: FuncId,
    checked_rem_i32: FuncId,
    checked_neg_i32: FuncId,
    checked_add_u64: FuncId,
    checked_sub_u64: FuncId,
    checked_mul_u64: FuncId,
    checked_div_u64: FuncId,
    checked_rem_u64: FuncId,
    checked_add_u32: FuncId,
    checked_sub_u32: FuncId,
    checked_mul_u32: FuncId,
    checked_div_u32: FuncId,
    checked_rem_u32: FuncId,
    zeroize_words: FuncId,
    zeroize_str: FuncId,
    zeroize_scalar: FuncId,
    scope_enter: FuncId,
    scope_exit: FuncId,
    spawn: FuncId,
    join: FuncId,
    yield_task: FuncId,
    sched_tick: Option<FuncId>,
    chan_new: FuncId,
    chan_send: FuncId,
    chan_recv: FuncId,
    clock_now_ns: FuncId,
    rng_i64: FuncId,
    json_parse_raw: FuncId,
    json_field_raw: FuncId,
    json_serialize_map: FuncId,
    http_request: FuncId,
    pqc_sha3_512: FuncId,
    pqc_hybrid_pk: FuncId,
    pqc_hybrid_sk: FuncId,
    pqc_hybrid_sign: FuncId,
    pqc_hybrid_verify: FuncId,
    map_new: FuncId,
    map_insert: FuncId,
    map_get: FuncId,
    map_get_or: FuncId,
    map_remove: FuncId,
    map_contains: FuncId,
    map_len: FuncId,
    map_keys: FuncId,
    map_values: FuncId,
    set_new: FuncId,
    set_insert: FuncId,
    set_remove: FuncId,
    set_contains: FuncId,
    set_len: FuncId,
    set_values: FuncId,
}

fn declare_rt(
    module: &mut ObjectModule,
    name: &str,
    params: &[Type],
    ret: Option<Type>,
) -> Result<FuncId, Diagnostic> {
    let mut sig = module.make_signature();
    for &p in params {
        sig.params.push(c_abi_arg(p));
    }
    if let Some(r) = ret {
        sig.returns.push(AbiParam::new(r));
    }
    module
        .declare_function(name, Linkage::Import, &sig)
        .map_err(|e| Diagnostic::error("E_CRANELIFT", format!("declare {name}: {e}"), None))
}

fn declare_all_runtime(
    module: &mut ObjectModule,
    needs_sched_ticks: bool,
) -> Result<RuntimeDecls, Diagnostic> {
    use types::{F64, I32, I64, I8};
    Ok(RuntimeDecls {
        alloc: declare_rt(module, "vyak_rt_alloc", &[I64, I64], Some(I64))?,
        region_enter: declare_rt(module, "vyak_rt_region_enter", &[], Some(I64))?,
        region_exit: declare_rt(module, "vyak_rt_region_exit", &[I64], None)?,
        panic: declare_rt(module, "vyak_rt_panic", &[I64, I64], None)?,
        print_i64: declare_rt(module, "vyak_rt_print_i64", &[I64, I8], None)?,
        print_u64: declare_rt(module, "vyak_rt_print_u64", &[I64, I8], None)?,
        print_f64: declare_rt(module, "vyak_rt_print_f64", &[F64, I8], None)?,
        print_bool: declare_rt(module, "vyak_rt_print_bool", &[I8, I8], None)?,
        print_str: declare_rt(module, "vyak_rt_print_str", &[I64, I8], None)?,
        str_from_parts: declare_rt(module, "vyak_rt_str_from_parts", &[I64, I64], Some(I64))?,
        str_len: declare_rt(module, "vyak_rt_str_len", &[I64], Some(I64))?,
        str_eq: declare_rt(module, "vyak_rt_str_eq", &[I64, I64], Some(I8))?,
        str_concat: declare_rt(module, "vyak_rt_str_concat", &[I64, I64], Some(I64))?,
        str_contains: declare_rt(module, "vyak_rt_str_contains", &[I64, I64], Some(I8))?,
        str_starts_with: declare_rt(module, "vyak_rt_str_starts_with", &[I64, I64], Some(I8))?,
        str_ends_with: declare_rt(module, "vyak_rt_str_ends_with", &[I64, I64], Some(I8))?,
        str_replace: declare_rt(module, "vyak_rt_str_replace", &[I64, I64, I64], Some(I64))?,
        str_trim: declare_rt(module, "vyak_rt_str_trim", &[I64], Some(I64))?,
        str_split: declare_rt(module, "vyak_rt_str_split", &[I64, I64], Some(I64))?,
        parse_i64: declare_rt(module, "vyak_rt_parse_i64", &[I64], Some(I64))?,
        i64_to_str: declare_rt(module, "vyak_rt_i64_to_str", &[I64], Some(I64))?,
        f64_to_str: declare_rt(module, "vyak_rt_f64_to_str", &[F64], Some(I64))?,
        str_slice: declare_rt(module, "vyak_rt_str_slice", &[I64, I64, I64], Some(I64))?,
        str_index_of: declare_rt(module, "vyak_rt_str_index_of", &[I64, I64], Some(I64))?,
        bytes_from_str: declare_rt(module, "vyak_rt_bytes_from_str", &[I64], Some(I64))?,
        bytes_to_str: declare_rt(module, "vyak_rt_bytes_to_str", &[I64], Some(I64))?,
        bytes_to_hex: declare_rt(module, "vyak_rt_bytes_to_hex", &[I64], Some(I64))?,
        bytes_from_hex: declare_rt(module, "vyak_rt_bytes_from_hex", &[I64], Some(I64))?,
        bytes_len: declare_rt(module, "vyak_rt_bytes_len", &[I64], Some(I64))?,
        bytes_get: declare_rt(module, "vyak_rt_bytes_get", &[I64, I64], Some(I64))?,
        pqc_hmac_sha3_256: declare_rt(module, "vyak_rt_pqc_hmac_sha3_256", &[I64, I64], Some(I64))?,
        read_file: declare_rt(module, "vyak_rt_read_file", &[I64], Some(I64))?,
        write_file: declare_rt(module, "vyak_rt_write_file", &[I64, I64], None)?,
        file_exists: declare_rt(module, "vyak_rt_file_exists", &[I64], Some(I8))?,
        append_file: declare_rt(module, "vyak_rt_append_file", &[I64, I64], None)?,
        delete_file: declare_rt(module, "vyak_rt_delete_file", &[I64], None)?,
        create_dir: declare_rt(module, "vyak_rt_create_dir", &[I64], None)?,
        json_validate: declare_rt(module, "vyak_rt_json_validate", &[I64], Some(I8))?,
        json_has: declare_rt(module, "vyak_rt_json_has", &[I64, I64], Some(I8))?,
        json_get: declare_rt(module, "vyak_rt_json_get", &[I64, I64], Some(I64))?,
        json_set: declare_rt(module, "vyak_rt_json_set", &[I64, I64, I64], Some(I64))?,
        json_quote: declare_rt(module, "vyak_rt_json_quote", &[I64], Some(I64))?,
        pqc_sha3_256: declare_rt(module, "vyak_rt_pqc_sha3_256", &[I64], Some(I64))?,
        pqc_ct_eq: declare_rt(module, "vyak_rt_pqc_ct_eq", &[I64, I64], Some(I8))?,
        pqc_kem_pk: declare_rt(module, "vyak_rt_pqc_kem_pk", &[I64], Some(I64))?,
        pqc_kem_sk: declare_rt(module, "vyak_rt_pqc_kem_sk", &[I64], Some(I64))?,
        pqc_kem_encaps: declare_rt(module, "vyak_rt_pqc_kem_encaps", &[I64, I64], Some(I64))?,
        pqc_kem_ct: declare_rt(module, "vyak_rt_pqc_kem_ct", &[I64], Some(I64))?,
        pqc_kem_ss: declare_rt(module, "vyak_rt_pqc_kem_ss", &[I64], Some(I64))?,
        pqc_kem_decaps: declare_rt(module, "vyak_rt_pqc_kem_decaps", &[I64, I64], Some(I64))?,
        pqc_sign_pk: declare_rt(module, "vyak_rt_pqc_sign_pk", &[I64], Some(I64))?,
        pqc_sign_sk: declare_rt(module, "vyak_rt_pqc_sign_sk", &[I64], Some(I64))?,
        pqc_sign: declare_rt(module, "vyak_rt_pqc_sign", &[I64, I64], Some(I64))?,
        pqc_sign_verify: declare_rt(
            module,
            "vyak_rt_pqc_sign_verify",
            &[I64, I64, I64],
            Some(I8),
        )?,
        pqc_kdf: declare_rt(module, "vyak_rt_pqc_kdf", &[I64, I64], Some(I64))?,
        pqc_aead_seal: declare_rt(module, "vyak_rt_pqc_aead_seal", &[I64, I64, I64], Some(I64))?,
        pqc_aead_verify: declare_rt(
            module,
            "vyak_rt_pqc_aead_verify",
            &[I64, I64, I64],
            Some(I8),
        )?,
        pqc_aead_open: declare_rt(module, "vyak_rt_pqc_aead_open", &[I64, I64, I64], Some(I64))?,
        pqc_aead_seal_ad: declare_rt(
            module,
            "vyak_rt_pqc_aead_seal_ad",
            &[I64, I64, I64, I64],
            Some(I64),
        )?,
        pqc_aead_verify_ad: declare_rt(
            module,
            "vyak_rt_pqc_aead_verify_ad",
            &[I64, I64, I64, I64],
            Some(I8),
        )?,
        pqc_aead_open_ad: declare_rt(
            module,
            "vyak_rt_pqc_aead_open_ad",
            &[I64, I64, I64, I64],
            Some(I64),
        )?,
        vec_new: declare_rt(module, "vyak_rt_vec_new", &[I64], Some(I64))?,
        vec_push: declare_rt(module, "vyak_rt_vec_push", &[I64, I64], None)?,
        vec_pop: declare_rt(module, "vyak_rt_vec_pop", &[I64], Some(I64))?,
        vec_clear: declare_rt(module, "vyak_rt_vec_clear", &[I64], None)?,
        vec_len: declare_rt(module, "vyak_rt_vec_len", &[I64], Some(I64))?,
        vec_get: declare_rt(module, "vyak_rt_vec_get", &[I64, I64], Some(I64))?,
        vec_set: declare_rt(module, "vyak_rt_vec_set", &[I64, I64, I64], None)?,
        bounds_check: declare_rt(module, "vyak_rt_bounds_check", &[I64, I64], None)?,
        checked_add_i64: declare_rt(module, "vyak_rt_checked_add_i64", &[I64, I64], Some(I64))?,
        checked_sub_i64: declare_rt(module, "vyak_rt_checked_sub_i64", &[I64, I64], Some(I64))?,
        checked_mul_i64: declare_rt(module, "vyak_rt_checked_mul_i64", &[I64, I64], Some(I64))?,
        checked_div_i64: declare_rt(module, "vyak_rt_checked_div_i64", &[I64, I64], Some(I64))?,
        checked_rem_i64: declare_rt(module, "vyak_rt_checked_rem_i64", &[I64, I64], Some(I64))?,
        checked_neg_i64: declare_rt(module, "vyak_rt_checked_neg_i64", &[I64], Some(I64))?,
        checked_add_i32: declare_rt(module, "vyak_rt_checked_add_i32", &[I32, I32], Some(I32))?,
        checked_sub_i32: declare_rt(module, "vyak_rt_checked_sub_i32", &[I32, I32], Some(I32))?,
        checked_mul_i32: declare_rt(module, "vyak_rt_checked_mul_i32", &[I32, I32], Some(I32))?,
        checked_div_i32: declare_rt(module, "vyak_rt_checked_div_i32", &[I32, I32], Some(I32))?,
        checked_rem_i32: declare_rt(module, "vyak_rt_checked_rem_i32", &[I32, I32], Some(I32))?,
        checked_neg_i32: declare_rt(module, "vyak_rt_checked_neg_i32", &[I32], Some(I32))?,
        checked_add_u64: declare_rt(module, "vyak_rt_checked_add_u64", &[I64, I64], Some(I64))?,
        checked_sub_u64: declare_rt(module, "vyak_rt_checked_sub_u64", &[I64, I64], Some(I64))?,
        checked_mul_u64: declare_rt(module, "vyak_rt_checked_mul_u64", &[I64, I64], Some(I64))?,
        checked_div_u64: declare_rt(module, "vyak_rt_checked_div_u64", &[I64, I64], Some(I64))?,
        checked_rem_u64: declare_rt(module, "vyak_rt_checked_rem_u64", &[I64, I64], Some(I64))?,
        checked_add_u32: declare_rt(module, "vyak_rt_checked_add_u32", &[I32, I32], Some(I32))?,
        checked_sub_u32: declare_rt(module, "vyak_rt_checked_sub_u32", &[I32, I32], Some(I32))?,
        checked_mul_u32: declare_rt(module, "vyak_rt_checked_mul_u32", &[I32, I32], Some(I32))?,
        checked_div_u32: declare_rt(module, "vyak_rt_checked_div_u32", &[I32, I32], Some(I32))?,
        checked_rem_u32: declare_rt(module, "vyak_rt_checked_rem_u32", &[I32, I32], Some(I32))?,
        zeroize_words: declare_rt(module, "vyak_rt_zeroize_words", &[I64, I64], None)?,
        zeroize_str: declare_rt(module, "vyak_rt_zeroize_str", &[I64], None)?,
        zeroize_scalar: declare_rt(module, "vyak_rt_zeroize_scalar", &[I64], None)?,
        scope_enter: declare_rt(module, "vyak_rt_scope_enter", &[], Some(I64))?,
        scope_exit: declare_rt(module, "vyak_rt_scope_exit", &[I64], None)?,
        spawn: declare_rt(module, "vyak_rt_spawn", &[I64, I64, I64], Some(I64))?,
        join: declare_rt(module, "vyak_rt_join", &[I64], Some(I64))?,
        yield_task: declare_rt(module, "vyak_rt_yield", &[], None)?,
        sched_tick: if needs_sched_ticks {
            Some(declare_rt(module, "vyak_rt_sched_tick", &[], None)?)
        } else {
            None
        },
        chan_new: declare_rt(module, "vyak_rt_chan_new", &[I64], Some(I64))?,
        chan_send: declare_rt(module, "vyak_rt_chan_send", &[I64, I64], None)?,
        chan_recv: declare_rt(module, "vyak_rt_chan_recv", &[I64], Some(I64))?,
        clock_now_ns: declare_rt(module, "vyak_rt_clock_now_ns", &[], Some(I64))?,
        rng_i64: declare_rt(module, "vyak_rt_rng_i64", &[], Some(I64))?,
        json_parse_raw: declare_rt(module, "vyak_rt_json_parse_raw", &[I64], Some(I64))?,
        json_field_raw: declare_rt(module, "vyak_rt_json_field_raw", &[I64, I64], Some(I64))?,
        json_serialize_map: declare_rt(module, "vyak_rt_json_serialize_map", &[I64], Some(I64))?,
        http_request: declare_rt(
            module,
            "vyak_rt_http_request",
            &[I64, I64, I64, I64],
            Some(I64),
        )?,
        pqc_sha3_512: declare_rt(module, "vyak_rt_pqc_sha3_512", &[I64], Some(I64))?,
        pqc_hybrid_pk: declare_rt(module, "vyak_rt_pqc_hybrid_pk", &[I64], Some(I64))?,
        pqc_hybrid_sk: declare_rt(module, "vyak_rt_pqc_hybrid_sk", &[I64], Some(I64))?,
        pqc_hybrid_sign: declare_rt(module, "vyak_rt_pqc_hybrid_sign", &[I64, I64], Some(I64))?,
        pqc_hybrid_verify: declare_rt(
            module,
            "vyak_rt_pqc_hybrid_verify",
            &[I64, I64, I64],
            Some(types::I8),
        )?,
        map_new: declare_rt(module, "vyak_rt_map_new", &[I64], Some(I64))?,
        map_insert: declare_rt(module, "vyak_rt_map_insert", &[I64, I64, I64], None)?,
        map_get: declare_rt(module, "vyak_rt_map_get", &[I64, I64], Some(I64))?,
        map_get_or: declare_rt(module, "vyak_rt_map_get_or", &[I64, I64, I64], Some(I64))?,
        map_remove: declare_rt(module, "vyak_rt_map_remove", &[I64, I64], Some(types::I8))?,
        map_contains: declare_rt(module, "vyak_rt_map_contains", &[I64, I64], Some(types::I8))?,
        map_len: declare_rt(module, "vyak_rt_map_len", &[I64], Some(I64))?,
        map_keys: declare_rt(module, "vyak_rt_map_keys", &[I64], Some(I64))?,
        map_values: declare_rt(module, "vyak_rt_map_values", &[I64], Some(I64))?,
        set_new: declare_rt(module, "vyak_rt_set_new", &[I64], Some(I64))?,
        set_insert: declare_rt(module, "vyak_rt_set_insert", &[I64, I64], Some(types::I8))?,
        set_remove: declare_rt(module, "vyak_rt_set_remove", &[I64, I64], Some(types::I8))?,
        set_contains: declare_rt(module, "vyak_rt_set_contains", &[I64, I64], Some(types::I8))?,
        set_len: declare_rt(module, "vyak_rt_set_len", &[I64], Some(I64))?,
        set_values: declare_rt(module, "vyak_rt_set_values", &[I64], Some(I64))?,
    })
}

/// Compiles `MirProgram` to a host object file byte vector using Cranelift.
pub fn compile_mir_to_object(mir: &MirProgram) -> Result<Vec<u8>, Diagnostic> {
    compile_mir_to_object_with_opt(mir, OptLevel::O0)
}

/// Compiles `MirProgram` to a host object file byte vector using Cranelift at `opt`.
pub fn compile_mir_to_object_with_opt(
    mir: &MirProgram,
    opt: OptLevel,
) -> Result<Vec<u8>, Diagnostic> {
    let mut flag_builder = settings::builder();
    flag_builder
        .set("is_pic", "true")
        .map_err(|e| Diagnostic::error("E_CRANELIFT", e.to_string(), None))?;
    let cl_opt = match opt {
        OptLevel::O0 => "none",
        OptLevel::O2 | OptLevel::O3 => "speed",
    };
    flag_builder
        .set("opt_level", cl_opt)
        .map_err(|e| Diagnostic::error("E_CRANELIFT", e.to_string(), None))?;
    let isa_builder = cranelift_codegen::isa::lookup(target_lexicon::Triple::host())
        .map_err(|e| Diagnostic::error("E_CRANELIFT", e.to_string(), None))?;
    let isa = isa_builder
        .finish(settings::Flags::new(flag_builder))
        .map_err(|e| Diagnostic::error("E_CRANELIFT", e.to_string(), None))?;

    let call_conv = c_call_conv(isa.as_ref());
    let obj_builder = ObjectBuilder::new(
        isa,
        "vyak_module",
        cranelift_module::default_libcall_names(),
    )
    .map_err(|e| Diagnostic::error("E_CRANELIFT", e.to_string(), None))?;
    let mut module = ObjectModule::new(obj_builder);
    let rt = declare_all_runtime(&mut module, mir.needs_native_sched_ticks(opt))?;

    let mut extern_funcs: HashMap<usize, (FuncId, Vec<Ty>, Ty)> = HashMap::new();
    for ex in &mir.extern_sutras {
        let mut sig = module.make_signature();
        let mut ptys = Vec::with_capacity(ex.params.len());
        for p in &ex.params {
            if let Some(ct) = c_abi_ty(&p.ty) {
                sig.params.push(c_abi_arg(ct));
            }
            ptys.push(p.ty.clone());
        }
        if let Some(rt_ty) = c_abi_ty(&ex.ret_ty) {
            sig.returns.push(AbiParam::new(rt_ty));
        }
        let fid = module
            .declare_function(&ex.name, Linkage::Import, &sig)
            .map_err(|e| {
                Diagnostic::error(
                    "E_CRANELIFT",
                    format!("extern {}: {e}", ex.name),
                    Some(ex.span),
                )
            })?;
        extern_funcs.insert(ex.id, (fid, ptys, ex.ret_ty.clone()));
    }

    let mut sutra_funcs: HashMap<SutraId, FuncId> = HashMap::new();
    let mut user_main: Option<(FuncId, Ty)> = None;
    for (idx, s) in mir.sutras.iter().enumerate() {
        let mut sig = module.make_signature();
        for p in &s.params {
            sig.params.push(AbiParam::new(cl_ty(&p.ty)));
        }
        sig.returns.push(AbiParam::new(cl_ty(&s.ret_ty)));

        let sym_name = if s.name == "main" && !s.is_closure_fn {
            "__vyak_user_main".to_string()
        } else {
            format!("__vyak_fn_{}_{}", idx, s.id.0)
        };
        let fid = module
            .declare_function(&sym_name, Linkage::Local, &sig)
            .map_err(|e| Diagnostic::error("E_CRANELIFT", e.to_string(), Some(s.span)))?;
        sutra_funcs.insert(s.id, fid);
        if s.name == "main" && !s.is_closure_fn {
            user_main = Some((fid, s.ret_ty.clone()));
        }
    }

    let Some((user_main_fid, user_main_ret_ty)) = user_main else {
        return Err(Diagnostic::error(
            "E_CRANELIFT_NO_MAIN",
            "missing `sutra main` entry point",
            None,
        ));
    };

    let mut consts: HashMap<String, (Ty, ConstVal)> = HashMap::new();
    for c in &mir.consts {
        consts.insert(c.name.clone(), (c.ty.clone(), c.value.clone()));
    }

    let mut gana_fields: HashMap<GanaId, Vec<(String, Ty)>> = HashMap::new();
    for g in &mir.ganas {
        gana_fields.insert(g.id, g.fields.clone());
    }

    let mut string_pool: HashMap<Vec<u8>, (DataId, usize)> = HashMap::new();
    let mut str_counter = 0usize;
    let mut fb_ctx = FunctionBuilderContext::new();

    let mut spawn_f64_thunks: HashMap<SutraId, FuncId> = HashMap::new();
    for s in &mir.sutras {
        if s.is_closure_fn && s.ret_ty == Ty::F64 {
            let mut ts = module.make_signature();
            ts.params.push(AbiParam::new(types::I64));
            ts.returns.push(AbiParam::new(types::I64));
            let tname = format!("__vyak_spawn_f64_thunk_{}", s.id.0);
            let tfid = module
                .declare_function(&tname, Linkage::Local, &ts)
                .map_err(|e| Diagnostic::error("E_CRANELIFT", e.to_string(), Some(s.span)))?;
            let mut tctx = module.make_context();
            tctx.func.signature = ts;
            {
                let mut tb = FunctionBuilder::new(&mut tctx.func, &mut fb_ctx);
                let blk = tb.create_block();
                tb.append_block_params_for_function_params(blk);
                tb.switch_to_block(blk);
                tb.seal_block(blk);
                let env = tb.block_params(blk)[0];
                let fref = module.declare_func_in_func(sutra_funcs[&s.id], tb.func);
                let call = tb.ins().call(fref, &[env]);
                let fval = tb.inst_results(call)[0];
                let word = tb.ins().bitcast(types::I64, MemFlags::new(), fval);
                tb.ins().return_(&[word]);
                tb.finalize();
            }
            module
                .define_function(tfid, &mut tctx)
                .map_err(|e| Diagnostic::error("E_CRANELIFT", e.to_string(), Some(s.span)))?;
            module.clear_context(&mut tctx);
            spawn_f64_thunks.insert(s.id, tfid);
        }
    }

    for s in &mir.sutras {
        let fid = sutra_funcs[&s.id];
        let mut ctx = module.make_context();
        let mut sig = module.make_signature();
        for p in &s.params {
            sig.params.push(AbiParam::new(cl_ty(&p.ty)));
        }
        sig.returns.push(AbiParam::new(cl_ty(&s.ret_ty)));
        ctx.func.signature = sig;

        {
            let mut builder = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
            let entry_blk = builder.create_block();
            builder.append_block_params_for_function_params(entry_blk);
            builder.switch_to_block(entry_blk);
            builder.seal_block(entry_blk);

            let mut secret_vars: Vec<(String, Ty, bool)> = Vec::new();
            let mut seen_secrets = BTreeSet::new();
            let mut param_names = BTreeSet::new();
            for p in &s.params {
                param_names.insert(p.name.clone());
                if p.is_secret && seen_secrets.insert(p.name.clone()) {
                    secret_vars.push((p.name.clone(), p.ty.clone(), p.is_owned_secret()));
                }
            }
            for l in &s.locals {
                if l.is_secret && seen_secrets.insert(l.name.clone()) {
                    secret_vars.push((l.name.clone(), l.ty.clone(), true));
                }
            }

            let mut cg = FnCodegen {
                opt,
                module: &mut module,
                rt: &rt,
                sutra_funcs: &sutra_funcs,
                spawn_f64_thunks: &spawn_f64_thunks,
                extern_funcs: &extern_funcs,
                consts: &consts,
                gana_fields: &gana_fields,
                string_pool: &mut string_pool,
                str_counter: &mut str_counter,
                builder: &mut builder,
                vars: HashMap::new(),
                next_var: 0,
                call_conv,
                is_closure_fn: s.is_closure_fn,
                captured_names: s.captured_roles.iter().map(|(n, _, _)| n.clone()).collect(),
                ret_ty: s.ret_ty.clone(),
                secret_vars: secret_vars.clone(),
                conc_scopes: Vec::new(),
                terminated: false,
            };

            for (i, p) in s.params.iter().enumerate() {
                let param_val = cg.builder.block_params(entry_blk)[i];
                let var = cg.declare_var(&p.name, cl_ty(&p.ty));
                cg.builder.def_var(var, param_val);
            }
            // Pre-declare all secret locals in `entry_blk` with zero so early returns
            // or conditional initialization never read uninitialized Cranelift SSA vars.
            for (name, ty, _) in &secret_vars {
                if !param_names.contains(name) {
                    let var = cg.declare_var(name, cl_ty(ty));
                    let zero = match ty {
                        Ty::F64 => cg.builder.ins().f64const(0.0),
                        _ => cg.builder.ins().iconst(types::I64, 0),
                    };
                    cg.builder.def_var(var, zero);
                }
            }

            cg.emit_block(&s.body)?;
            if !cg.terminated {
                cg.emit_zeroize_secrets(None, None);
                let zero = match s.ret_ty {
                    Ty::F64 => cg.builder.ins().f64const(0.0),
                    _ => cg.builder.ins().iconst(types::I64, 0),
                };
                cg.builder.ins().return_(&[zero]);
            }
            builder.finalize();
        }

        module.define_function(fid, &mut ctx).map_err(|e| {
            Diagnostic::error(
                "E_CRANELIFT",
                format!("define {}: {e}", s.name),
                Some(s.span),
            )
        })?;
        module.clear_context(&mut ctx);
    }

    // Emit C ABI `main(argc: i32, argv: i64) -> i32` wrapper
    {
        let mut main_sig = module.make_signature();
        main_sig.params.push(AbiParam::new(types::I32));
        main_sig.params.push(AbiParam::new(types::I64));
        main_sig.returns.push(AbiParam::new(types::I32));
        let main_fid = module
            .declare_function("main", Linkage::Export, &main_sig)
            .map_err(|e| Diagnostic::error("E_CRANELIFT", e.to_string(), None))?;

        let mut ctx = module.make_context();
        ctx.func.signature = main_sig;
        {
            let mut builder = FunctionBuilder::new(&mut ctx.func, &mut fb_ctx);
            let entry = builder.create_block();
            builder.append_block_params_for_function_params(entry);
            builder.switch_to_block(entry);
            builder.seal_block(entry);

            let enter_ref = module.declare_func_in_func(rt.region_enter, builder.func);
            let mark_call = builder.ins().call(enter_ref, &[]);
            let mark = builder.inst_results(mark_call)[0];

            let user_ref = module.declare_func_in_func(user_main_fid, builder.func);
            let user_call = builder.ins().call(user_ref, &[]);
            let user_ret = builder.inst_results(user_call)[0];

            let exit_ref = module.declare_func_in_func(rt.region_exit, builder.func);
            builder.ins().call(exit_ref, &[mark]);

            let status = match user_main_ret_ty {
                Ty::I64 | Ty::I32 | Ty::U64 | Ty::U32 => {
                    let masked = builder.ins().band_imm(user_ret, 0xff);
                    builder.ins().ireduce(types::I32, masked)
                }
                _ => builder.ins().iconst(types::I32, 0),
            };
            builder.ins().return_(&[status]);
            builder.finalize();
        }
        module
            .define_function(main_fid, &mut ctx)
            .map_err(|e| Diagnostic::error("E_CRANELIFT", format!("define main: {e}"), None))?;
        module.clear_context(&mut ctx);
    }

    let product = module.finish();
    product
        .emit()
        .map_err(|e| Diagnostic::error("E_CRANELIFT_EMIT", e.to_string(), None))
}

struct FnCodegen<'a, 'b> {
    opt: OptLevel,
    module: &'a mut ObjectModule,
    rt: &'a RuntimeDecls,
    sutra_funcs: &'a HashMap<SutraId, FuncId>,
    spawn_f64_thunks: &'a HashMap<SutraId, FuncId>,
    extern_funcs: &'a HashMap<usize, (FuncId, Vec<Ty>, Ty)>,
    consts: &'a HashMap<String, (Ty, ConstVal)>,
    gana_fields: &'a HashMap<GanaId, Vec<(String, Ty)>>,
    string_pool: &'a mut HashMap<Vec<u8>, (DataId, usize)>,
    str_counter: &'a mut usize,
    builder: &'a mut FunctionBuilder<'b>,
    vars: HashMap<String, Variable>,
    next_var: usize,
    call_conv: cranelift_codegen::isa::CallConv,
    is_closure_fn: bool,
    captured_names: Vec<String>,
    ret_ty: Ty,
    secret_vars: Vec<(String, Ty, bool)>,
    conc_scopes: Vec<cranelift_codegen::ir::Value>,
    terminated: bool,
}

impl<'a, 'b> FnCodegen<'a, 'b> {
    fn emit_guarded_ptr_zeroize<F>(
        &mut self,
        val: cranelift_codegen::ir::Value,
        exclude_ret: Option<cranelift_codegen::ir::Value>,
        ty: &Ty,
        wipe_fn: F,
    ) where
        F: FnOnce(&mut Self, cranelift_codegen::ir::Value),
    {
        let need_cmp = matches!(
            (&self.ret_ty, ty),
            (Ty::Str | Ty::Bytes, Ty::Str | Ty::Bytes)
                | (Ty::Array(_, _), Ty::Array(_, _))
                | (Ty::Gana(_), Ty::Gana(_))
        );
        if need_cmp {
            if let Some(rv) = exclude_ret {
                let not_ret = self.builder.ins().icmp(IntCC::NotEqual, val, rv);
                let wipe_blk = self.builder.create_block();
                let skip_blk = self.builder.create_block();
                self.builder
                    .ins()
                    .brif(not_ret, wipe_blk, &[], skip_blk, &[]);
                self.builder.switch_to_block(wipe_blk);
                self.builder.seal_block(wipe_blk);
                wipe_fn(self, val);
                self.builder.ins().jump(skip_blk, &[]);
                self.builder.switch_to_block(skip_blk);
                self.builder.seal_block(skip_blk);
                return;
            }
        }
        wipe_fn(self, val);
    }

    fn emit_zeroize_secrets(
        &mut self,
        exclude_var: Option<&str>,
        exclude_ret: Option<cranelift_codegen::ir::Value>,
    ) {
        if self.secret_vars.is_empty() {
            return;
        }
        let secrets = self.secret_vars.clone();
        for (name, ty, wipe_heap) in secrets {
            if exclude_var == Some(name.as_str()) {
                continue;
            }
            let Some(&var) = self.vars.get(&name) else {
                continue;
            };
            let val = self.builder.use_var(var);
            if wipe_heap {
                match &ty {
                    Ty::Str | Ty::Bytes => {
                        self.emit_guarded_ptr_zeroize(val, exclude_ret, &ty, |this, v| {
                            this.call_rt(this.rt.zeroize_str, &[v]);
                        });
                    }
                    Ty::Array(_, len) => {
                        let count = self.builder.ins().iconst(types::I64, *len as i64);
                        self.emit_guarded_ptr_zeroize(val, exclude_ret, &ty, |this, v| {
                            this.call_rt(this.rt.zeroize_words, &[v, count]);
                        });
                    }
                    Ty::Gana(gid) => {
                        let count_val = self.gana_fields.get(gid).map(|f| f.len()).unwrap_or(0);
                        let count = self.builder.ins().iconst(types::I64, count_val as i64);
                        self.emit_guarded_ptr_zeroize(val, exclude_ret, &ty, |this, v| {
                            this.call_rt(this.rt.zeroize_words, &[v, count]);
                        });
                    }
                    Ty::F64 => {
                        let bits = self.builder.ins().bitcast(types::I64, MemFlags::new(), val);
                        self.call_rt(self.rt.zeroize_scalar, &[bits]);
                    }
                    _ => {
                        self.call_rt(self.rt.zeroize_scalar, &[val]);
                    }
                }
            } else {
                let bits = if ty == Ty::F64 {
                    self.builder.ins().bitcast(types::I64, MemFlags::new(), val)
                } else {
                    val
                };
                self.call_rt(self.rt.zeroize_scalar, &[bits]);
            }
            let zero = match ty {
                Ty::F64 => self.builder.ins().f64const(0.0),
                _ => self.builder.ins().iconst(types::I64, 0),
            };
            self.builder.def_var(var, zero);
        }
    }

    fn declare_var(&mut self, name: &str, ty: Type) -> Variable {
        if let Some(&v) = self.vars.get(name) {
            return v;
        }
        let v = Variable::from_u32(self.next_var as u32);
        self.next_var += 1;
        self.builder.declare_var(v, ty);
        self.vars.insert(name.to_string(), v);
        v
    }

    fn call_rt(
        &mut self,
        fid: FuncId,
        args: &[cranelift_codegen::ir::Value],
    ) -> Option<cranelift_codegen::ir::Value> {
        let fref = self.module.declare_func_in_func(fid, self.builder.func);
        let inst = self.builder.ins().call(fref, args);
        self.builder.inst_results(inst).first().copied()
    }

    fn store_slot_val(
        &mut self,
        ptr: cranelift_codegen::ir::Value,
        offset: i32,
        val: cranelift_codegen::ir::Value,
        ty: &Ty,
    ) {
        let as_i64 = if *ty == Ty::F64 {
            self.builder.ins().bitcast(types::I64, MemFlags::new(), val)
        } else {
            val
        };
        self.builder
            .ins()
            .store(MemFlags::new(), as_i64, ptr, offset);
    }

    fn load_slot_val(
        &mut self,
        ptr: cranelift_codegen::ir::Value,
        offset: i32,
        ty: &Ty,
    ) -> cranelift_codegen::ir::Value {
        let raw = self
            .builder
            .ins()
            .load(types::I64, MemFlags::new(), ptr, offset);
        if *ty == Ty::F64 {
            self.builder.ins().bitcast(types::F64, MemFlags::new(), raw)
        } else {
            raw
        }
    }

    fn intern_bytes_ptr(
        &mut self,
        bytes: &[u8],
    ) -> Result<(cranelift_codegen::ir::Value, usize), Diagnostic> {
        let len = bytes.len();
        let data_id = if let Some(&(id, _)) = self.string_pool.get(bytes) {
            id
        } else {
            let sym = format!("__vyak_str_{}", *self.str_counter);
            *self.str_counter += 1;
            let id = self
                .module
                .declare_data(&sym, Linkage::Local, false, false)
                .map_err(|e| Diagnostic::error("E_CRANELIFT", e.to_string(), None))?;
            let mut desc = DataDescription::new();
            let payload = if bytes.is_empty() {
                vec![0u8]
            } else {
                bytes.to_vec()
            };
            desc.define(payload.into_boxed_slice());
            self.module
                .define_data(id, &desc)
                .map_err(|e| Diagnostic::error("E_CRANELIFT", e.to_string(), None))?;
            self.string_pool.insert(bytes.to_vec(), (id, len));
            id
        };
        let gv = self.module.declare_data_in_func(data_id, self.builder.func);
        let ptr = self.builder.ins().global_value(types::I64, gv);
        Ok((ptr, len))
    }

    fn emit_block(&mut self, blk: &MirBlock) -> Result<(), Diagnostic> {
        for node in &blk.nodes {
            if self.terminated {
                break;
            }
            self.emit_stmt(&node.stmt)?;
        }
        Ok(())
    }

    fn emit_stmt(&mut self, stmt: &MirStmt) -> Result<(), Diagnostic> {
        match stmt {
            MirStmt::Let { name, ty, init, .. } => {
                let val = self.emit_expr(init)?;
                let var = self.declare_var(name, cl_ty(ty));
                self.builder.def_var(var, val);
            }
            MirStmt::Assign { target, value, .. } => {
                let val = self.emit_expr(value)?;
                self.emit_assign(target, val, &value.ty)?;
            }
            MirStmt::Phala { value, .. } => {
                let rv = match value {
                    Some(v) => self.emit_expr(v)?,
                    None => match self.ret_ty {
                        Ty::F64 => self.builder.ins().f64const(0.0),
                        _ => self.builder.ins().iconst(types::I64, 0),
                    },
                };
                let exclude_var = value
                    .as_ref()
                    .and_then(extract_ret_var_name)
                    .map(str::to_string);
                let active_scopes = self.conc_scopes.clone();
                for sid in active_scopes.into_iter().rev() {
                    self.call_rt(self.rt.scope_exit, &[sid]);
                }
                self.emit_zeroize_secrets(exclude_var.as_deref(), Some(rv));
                self.builder.ins().return_(&[rv]);
                self.terminated = true;
            }
            MirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                ..
            } => {
                let cond_i64 = self.emit_expr(cond)?;
                let cond_bool = self.builder.ins().icmp_imm(IntCC::NotEqual, cond_i64, 0);

                let then_cl = self.builder.create_block();
                let else_cl = self.builder.create_block();
                let merge_cl = self.builder.create_block();

                self.builder
                    .ins()
                    .brif(cond_bool, then_cl, &[], else_cl, &[]);

                self.builder.switch_to_block(then_cl);
                self.builder.seal_block(then_cl);
                self.terminated = false;
                self.emit_block(then_blk)?;
                let then_term = self.terminated;
                if !then_term {
                    self.builder.ins().jump(merge_cl, &[]);
                }

                self.builder.switch_to_block(else_cl);
                self.builder.seal_block(else_cl);
                self.terminated = false;
                if let Some(eb) = else_blk {
                    self.emit_block(eb)?;
                }
                let else_term = self.terminated;
                if !else_term {
                    self.builder.ins().jump(merge_cl, &[]);
                }

                self.builder.switch_to_block(merge_cl);
                self.builder.seal_block(merge_cl);
                self.terminated = then_term && else_term;
            }
            MirStmt::Chakra { cond, body, .. } => {
                let header_cl = self.builder.create_block();
                let body_cl = self.builder.create_block();
                let exit_cl = self.builder.create_block();

                self.builder.ins().jump(header_cl, &[]);
                self.builder.switch_to_block(header_cl);

                if let Some(tick) = self.rt.sched_tick {
                    self.call_rt(tick, &[]);
                }
                let cond_i64 = self.emit_expr(cond)?;
                let cond_bool = self.builder.ins().icmp_imm(IntCC::NotEqual, cond_i64, 0);
                self.builder
                    .ins()
                    .brif(cond_bool, body_cl, &[], exit_cl, &[]);

                self.builder.switch_to_block(body_cl);
                self.builder.seal_block(body_cl);
                self.terminated = false;
                self.emit_block(body)?;
                if !self.terminated {
                    self.builder.ins().jump(header_cl, &[]);
                }

                self.builder.seal_block(header_cl);
                self.builder.switch_to_block(exit_cl);
                self.builder.seal_block(exit_cl);
                self.terminated = false;
            }
            MirStmt::Expr { expr, .. } => {
                let _ = self.emit_expr(expr)?;
            }
            MirStmt::Assert { cond, message, .. } => {
                let cond_i64 = self.emit_expr(cond)?;
                let cond_bool = self.builder.ins().icmp_imm(IntCC::NotEqual, cond_i64, 0);
                let trap_cl = self.builder.create_block();
                let ok_cl = self.builder.create_block();
                self.builder.ins().brif(cond_bool, ok_cl, &[], trap_cl, &[]);

                self.builder.switch_to_block(trap_cl);
                self.builder.seal_block(trap_cl);
                let (ptr, len) = self.intern_bytes_ptr(message.as_bytes())?;
                let len_v = self.builder.ins().iconst(types::I64, len as i64);
                self.call_rt(self.rt.panic, &[ptr, len_v]);
                let dummy = match self.ret_ty {
                    Ty::F64 => self.builder.ins().f64const(0.0),
                    _ => self.builder.ins().iconst(types::I64, 0),
                };
                self.builder.ins().return_(&[dummy]);

                self.builder.switch_to_block(ok_cl);
                self.builder.seal_block(ok_cl);
            }
            MirStmt::Scope { body, .. } => {
                let sid = self.call_rt(self.rt.scope_enter, &[]).expect("ret");
                self.conc_scopes.push(sid);
                self.emit_block(body)?;
                self.conc_scopes.pop();
                if !self.terminated {
                    self.call_rt(self.rt.scope_exit, &[sid]);
                }
            }
        }
        Ok(())
    }

    fn emit_assign(
        &mut self,
        target: &MirExpr,
        val: cranelift_codegen::ir::Value,
        val_ty: &Ty,
    ) -> Result<(), Diagnostic> {
        match &target.kind {
            MirExprKind::Var(name) => {
                let var = self.declare_var(name, cl_ty(val_ty));
                self.builder.def_var(var, val);
                Ok(())
            }
            MirExprKind::RoleTagged { expr: inner, .. } => self.emit_assign(inner, val, val_ty),
            MirExprKind::FieldAccess { base, field } => {
                let base_ptr = self.emit_expr(base)?;
                let off = self.field_offset(&base.ty, field, target.span)?;
                self.store_slot_val(base_ptr, off, val, val_ty);
                Ok(())
            }
            MirExprKind::Index { base, index } => {
                let base_ptr = self.emit_expr(base)?;
                match &base.ty {
                    Ty::Array(_, len) => {
                        if let MirExprKind::Int(k) = &index.kind {
                            if *k >= 0 && (*k as usize) < *len {
                                if let Some(byte_off) =
                                    k.checked_mul(8).and_then(|b| i32::try_from(b).ok())
                                {
                                    self.store_slot_val(base_ptr, byte_off, val, val_ty);
                                    return Ok(());
                                }
                            }
                        }
                        let idx = self.emit_expr(index)?;
                        let len_v = self.builder.ins().iconst(types::I64, *len as i64);
                        self.call_rt(self.rt.bounds_check, &[idx, len_v]);
                        let eight = self.builder.ins().iconst(types::I64, 8);
                        let byte_off = self.builder.ins().imul(idx, eight);
                        let elem_ptr = self.builder.ins().iadd(base_ptr, byte_off);
                        self.store_slot_val(elem_ptr, 0, val, val_ty);
                        Ok(())
                    }
                    Ty::Vec(_) => {
                        let idx = self.emit_expr(index)?;
                        let as_i64 = if *val_ty == Ty::F64 {
                            self.builder.ins().bitcast(types::I64, MemFlags::new(), val)
                        } else {
                            val
                        };
                        self.call_rt(self.rt.vec_set, &[base_ptr, idx, as_i64]);
                        Ok(())
                    }
                    _ => Err(Diagnostic::error(
                        "E_CRANELIFT",
                        "invalid index assignment target",
                        Some(target.span),
                    )),
                }
            }
            _ => Err(Diagnostic::error(
                "E_CRANELIFT",
                "invalid assignment target",
                Some(target.span),
            )),
        }
    }

    fn field_offset(
        &self,
        base_ty: &Ty,
        field: &str,
        span: vyak_span::Span,
    ) -> Result<i32, Diagnostic> {
        if let Ty::Gana(gid) = base_ty {
            let fields = self
                .gana_fields
                .get(gid)
                .ok_or_else(|| Diagnostic::error("E_CRANELIFT", "unknown gana id", Some(span)))?;
            let idx = fields
                .iter()
                .position(|(n, _)| n == field)
                .ok_or_else(|| Diagnostic::error("E_CRANELIFT", "unknown field", Some(span)))?;
            return Ok((idx * 8) as i32);
        }
        Err(Diagnostic::error(
            "E_CRANELIFT",
            "field access on non-gana",
            Some(span),
        ))
    }

    fn emit_expr(&mut self, expr: &MirExpr) -> Result<cranelift_codegen::ir::Value, Diagnostic> {
        match &expr.kind {
            MirExprKind::Int(v) => {
                let norm = match expr.ty {
                    Ty::I32 => (*v as i32) as i64,
                    Ty::U32 => (*v as u32) as i64,
                    _ => *v,
                };
                Ok(self.builder.ins().iconst(types::I64, norm))
            }
            MirExprKind::Float(v) => Ok(self.builder.ins().f64const(*v)),
            MirExprKind::Bool(b) => Ok(self.builder.ins().iconst(types::I64, i64::from(*b))),
            MirExprKind::Unit => Ok(self.builder.ins().iconst(types::I64, 0)),
            MirExprKind::Str(s) => {
                let (ptr, len) = self.intern_bytes_ptr(s.as_bytes())?;
                let len_v = self.builder.ins().iconst(types::I64, len as i64);
                Ok(self
                    .call_rt(self.rt.str_from_parts, &[ptr, len_v])
                    .expect("ret"))
            }
            MirExprKind::Bytes(b) => {
                let (ptr, len) = self.intern_bytes_ptr(b)?;
                let len_v = self.builder.ins().iconst(types::I64, len as i64);
                Ok(self
                    .call_rt(self.rt.str_from_parts, &[ptr, len_v])
                    .expect("ret"))
            }
            MirExprKind::Var(name) => {
                if let Some(&v) = self.vars.get(name) {
                    return Ok(self.builder.use_var(v));
                }
                if self.is_closure_fn {
                    if let Some(cap_idx) = self.captured_names.iter().position(|c| c == name) {
                        let env_var = self.vars["__env"];
                        let env_ptr = self.builder.use_var(env_var);
                        return Ok(self.load_slot_val(env_ptr, (cap_idx * 8) as i32, &expr.ty));
                    }
                }
                if let Some((_, cv)) = self.consts.get(name) {
                    return match cv {
                        ConstVal::Int(i) => Ok(self.builder.ins().iconst(types::I64, *i)),
                        ConstVal::Float(f) => Ok(self.builder.ins().f64const(*f)),
                        ConstVal::Bool(b) => {
                            Ok(self.builder.ins().iconst(types::I64, i64::from(*b)))
                        }
                        ConstVal::Str(s) => {
                            let (ptr, len) = self.intern_bytes_ptr(s.as_bytes())?;
                            let len_v = self.builder.ins().iconst(types::I64, len as i64);
                            Ok(self
                                .call_rt(self.rt.str_from_parts, &[ptr, len_v])
                                .expect("ret"))
                        }
                    };
                }
                Err(Diagnostic::error(
                    "E_CRANELIFT",
                    format!("unbound variable `{name}`"),
                    Some(expr.span),
                ))
            }
            MirExprKind::RoleTagged { expr: inner, .. } => self.emit_expr(inner),
            MirExprKind::CallSutra { sutra_id, args } => {
                let fid = self.sutra_funcs[sutra_id];
                let mut vals = Vec::with_capacity(args.len());
                for a in args {
                    vals.push(self.emit_expr(&a.expr)?);
                }
                let fref = self.module.declare_func_in_func(fid, self.builder.func);
                let call = self.builder.ins().call(fref, &vals);
                Ok(self.builder.inst_results(call)[0])
            }
            MirExprKind::CallExtern {
                extern_id, args, ..
            } => {
                let (fid, ptys, ret_ty) = self.extern_funcs[extern_id].clone();
                let mut vals = Vec::with_capacity(args.len());
                for (a, pty) in args.iter().zip(ptys.iter()) {
                    let v = self.emit_expr(&a.expr)?;
                    let c_val = match pty {
                        Ty::I32 | Ty::U32 => self.builder.ins().ireduce(types::I32, v),
                        Ty::Bool => self.builder.ins().ireduce(types::I8, v),
                        _ => v,
                    };
                    vals.push(c_val);
                }
                let fref = self.module.declare_func_in_func(fid, self.builder.func);
                let call = self.builder.ins().call(fref, &vals);
                let r0 = self.builder.inst_results(call).first().copied();
                match ret_ty {
                    Ty::Unit => Ok(self.builder.ins().iconst(types::I64, 0)),
                    Ty::I32 => Ok(self.builder.ins().sextend(types::I64, r0.expect("ret"))),
                    Ty::U32 | Ty::Bool => {
                        Ok(self.builder.ins().uextend(types::I64, r0.expect("ret")))
                    }
                    _ => Ok(r0.expect("ret")),
                }
            }
            MirExprKind::CallBuiltin { builtin, args } => self.emit_builtin(*builtin, args),
            MirExprKind::Spawn {
                fn_id, captures, ..
            } => {
                let env_sz = (captures.len().max(1) * 8) as i64;
                let sz_v = self.builder.ins().iconst(types::I64, env_sz);
                let al_v = self.builder.ins().iconst(types::I64, 8);
                let env_ptr = self.call_rt(self.rt.alloc, &[sz_v, al_v]).expect("ret");
                for (idx, (cname, _, cty)) in captures.iter().enumerate() {
                    let val = if let Some(&var) = self.vars.get(cname) {
                        self.builder.use_var(var)
                    } else if *cty == Ty::F64 {
                        self.builder.ins().f64const(0.0)
                    } else {
                        self.builder.ins().iconst(types::I64, 0)
                    };
                    self.store_slot_val(env_ptr, (idx * 8) as i32, val, cty);
                }
                let target_fid = self
                    .spawn_f64_thunks
                    .get(fn_id)
                    .copied()
                    .unwrap_or_else(|| self.sutra_funcs[fn_id]);
                let fref = self
                    .module
                    .declare_func_in_func(target_fid, self.builder.func);
                let faddr = self.builder.ins().func_addr(types::I64, fref);
                let sid = self
                    .conc_scopes
                    .last()
                    .copied()
                    .unwrap_or_else(|| self.builder.ins().iconst(types::I64, 0));
                Ok(self
                    .call_rt(self.rt.spawn, &[sid, faddr, env_ptr])
                    .expect("ret"))
            }
            MirExprKind::CallClosure { callee, args } => {
                let closure_ptr = self.emit_expr(callee)?;
                let fn_ptr = self
                    .builder
                    .ins()
                    .load(types::I64, MemFlags::new(), closure_ptr, 0);
                let env_ptr = self
                    .builder
                    .ins()
                    .load(types::I64, MemFlags::new(), closure_ptr, 8);
                let mut sig = Signature::new(self.call_conv);
                sig.params.push(AbiParam::new(types::I64));
                let mut arg_vals = Vec::with_capacity(args.len() + 1);
                arg_vals.push(env_ptr);
                for a in args {
                    sig.params.push(AbiParam::new(cl_ty(&a.expr.ty)));
                    arg_vals.push(self.emit_expr(&a.expr)?);
                }
                sig.returns.push(AbiParam::new(cl_ty(&expr.ty)));
                let sig_ref = self.builder.import_signature(sig);
                let call = self.builder.ins().call_indirect(sig_ref, fn_ptr, &arg_vals);
                Ok(self.builder.inst_results(call)[0])
            }
            MirExprKind::MakeClosure {
                fn_id, captures, ..
            } => {
                let env_size = (captures.len().max(1) * 8) as i64;
                let sz_v = self.builder.ins().iconst(types::I64, env_size);
                let align_v = self.builder.ins().iconst(types::I64, 8);
                let env_ptr = self
                    .call_rt(self.rt.alloc, &[sz_v, align_v])
                    .expect("alloc");

                for (i, (cname, _, cty)) in captures.iter().enumerate() {
                    let v = self.vars.get(cname).copied().ok_or_else(|| {
                        Diagnostic::error(
                            "E_CRANELIFT",
                            format!("missing capture `{cname}`"),
                            Some(expr.span),
                        )
                    })?;
                    let cval = self.builder.use_var(v);
                    self.store_slot_val(env_ptr, (i * 8) as i32, cval, cty);
                }

                let csz = self.builder.ins().iconst(types::I64, 16);
                let calign = self.builder.ins().iconst(types::I64, 8);
                let closure_ptr = self.call_rt(self.rt.alloc, &[csz, calign]).expect("alloc");

                let fid = self.sutra_funcs[fn_id];
                let fref = self.module.declare_func_in_func(fid, self.builder.func);
                let faddr = self.builder.ins().func_addr(types::I64, fref);
                self.builder
                    .ins()
                    .store(MemFlags::new(), faddr, closure_ptr, 0);
                self.builder
                    .ins()
                    .store(MemFlags::new(), env_ptr, closure_ptr, 8);
                Ok(closure_ptr)
            }
            MirExprKind::ConstructVariant {
                variant_idx, args, ..
            } => {
                let sz = ((args.len() + 1) * 8) as i64;
                let sz_v = self.builder.ins().iconst(types::I64, sz);
                let align_v = self.builder.ins().iconst(types::I64, 8);
                let ptr = self
                    .call_rt(self.rt.alloc, &[sz_v, align_v])
                    .expect("alloc");
                let tag_v = self.builder.ins().iconst(types::I64, *variant_idx as i64);
                self.builder.ins().store(MemFlags::new(), tag_v, ptr, 0);
                for (i, a) in args.iter().enumerate() {
                    let av = self.emit_expr(a)?;
                    self.store_slot_val(ptr, ((i + 1) * 8) as i32, av, &a.ty);
                }
                Ok(ptr)
            }
            MirExprKind::VariantTag(inner) => {
                let ptr = self.emit_expr(inner)?;
                Ok(self.builder.ins().load(types::I64, MemFlags::new(), ptr, 0))
            }
            MirExprKind::VariantField {
                expr: inner,
                field_idx,
            } => {
                let ptr = self.emit_expr(inner)?;
                Ok(self.load_slot_val(ptr, ((*field_idx + 1) * 8) as i32, &expr.ty))
            }
            MirExprKind::StructLit { gana, fields } => {
                let ordered = self.gana_fields[gana].clone();
                let sz = (ordered.len().max(1) * 8) as i64;
                let sz_v = self.builder.ins().iconst(types::I64, sz);
                let align_v = self.builder.ins().iconst(types::I64, 8);
                let ptr = self
                    .call_rt(self.rt.alloc, &[sz_v, align_v])
                    .expect("alloc");
                for (fname, fexpr) in fields {
                    let fv = self.emit_expr(fexpr)?;
                    let idx = ordered
                        .iter()
                        .position(|(n, _)| n == fname)
                        .expect("field exists");
                    self.store_slot_val(ptr, (idx * 8) as i32, fv, &fexpr.ty);
                }
                Ok(ptr)
            }
            MirExprKind::ArrayLit(elems) => {
                let bytes = (elems.len().max(1) * 8) as i64;
                let sz_v = self.builder.ins().iconst(types::I64, bytes);
                let align_v = self.builder.ins().iconst(types::I64, 8);
                let ptr = self
                    .call_rt(self.rt.alloc, &[sz_v, align_v])
                    .expect("alloc");
                for (i, el) in elems.iter().enumerate() {
                    let ev = self.emit_expr(el)?;
                    self.store_slot_val(ptr, (i * 8) as i32, ev, &el.ty);
                }
                Ok(ptr)
            }
            MirExprKind::FieldAccess { base, field } => {
                let base_ptr = self.emit_expr(base)?;
                let off = self.field_offset(&base.ty, field, expr.span)?;
                Ok(self.load_slot_val(base_ptr, off, &expr.ty))
            }
            MirExprKind::Index { base, index } => {
                let base_ptr = self.emit_expr(base)?;
                match &base.ty {
                    Ty::Array(_, len) => {
                        if let MirExprKind::Int(k) = &index.kind {
                            if *k >= 0 && (*k as usize) < *len {
                                if let Some(byte_off) =
                                    k.checked_mul(8).and_then(|b| i32::try_from(b).ok())
                                {
                                    return Ok(self.load_slot_val(base_ptr, byte_off, &expr.ty));
                                }
                            }
                        }
                        let idx = self.emit_expr(index)?;
                        let len_v = self.builder.ins().iconst(types::I64, *len as i64);
                        self.call_rt(self.rt.bounds_check, &[idx, len_v]);
                        let eight = self.builder.ins().iconst(types::I64, 8);
                        let byte_off = self.builder.ins().imul(idx, eight);
                        let elem_ptr = self.builder.ins().iadd(base_ptr, byte_off);
                        Ok(self.load_slot_val(elem_ptr, 0, &expr.ty))
                    }
                    Ty::Vec(_) => {
                        let idx = self.emit_expr(index)?;
                        let raw = self
                            .call_rt(self.rt.vec_get, &[base_ptr, idx])
                            .expect("ret");
                        if expr.ty == Ty::F64 {
                            Ok(self.builder.ins().bitcast(types::F64, MemFlags::new(), raw))
                        } else {
                            Ok(raw)
                        }
                    }
                    _ => Err(Diagnostic::error(
                        "E_CRANELIFT",
                        "unsupported index target",
                        Some(expr.span),
                    )),
                }
            }
            MirExprKind::Unary { op, expr: inner } => {
                let iv = self.emit_expr(inner)?;
                match op {
                    UnaryOp::Neg => match &expr.ty {
                        Ty::I64 => Ok(self.call_rt(self.rt.checked_neg_i64, &[iv]).expect("ret")),
                        Ty::I32 => {
                            let iv32 = self.builder.ins().ireduce(types::I32, iv);
                            let r32 = self.call_rt(self.rt.checked_neg_i32, &[iv32]).expect("ret");
                            Ok(self.builder.ins().sextend(types::I64, r32))
                        }
                        Ty::F64 => Ok(self.builder.ins().fneg(iv)),
                        _ => Err(Diagnostic::error(
                            "E_CRANELIFT",
                            "invalid unary neg",
                            Some(expr.span),
                        )),
                    },
                    UnaryOp::Not => {
                        let one = self.builder.ins().iconst(types::I64, 1);
                        Ok(self.builder.ins().bxor(iv, one))
                    }
                }
            }
            MirExprKind::Binary { op, lhs, rhs } => self.emit_binary(*op, lhs, rhs),
            MirExprKind::Cast {
                expr: inner,
                target_ty,
            } => {
                let iv = self.emit_expr(inner)?;
                self.emit_cast(iv, &inner.ty, target_ty)
            }
        }
    }

    fn emit_builtin(
        &mut self,
        builtin: BuiltinKind,
        args: &[vyak_mir::MirCallArg],
    ) -> Result<cranelift_codegen::ir::Value, Diagnostic> {
        match builtin {
            BuiltinKind::Print | BuiltinKind::Println => {
                let nl = self
                    .builder
                    .ins()
                    .iconst(types::I8, i64::from(builtin == BuiltinKind::Println));
                let val = self.emit_expr(&args[0].expr)?;
                match &args[0].expr.ty {
                    Ty::I64 | Ty::I32 => {
                        self.call_rt(self.rt.print_i64, &[val, nl]);
                    }
                    Ty::U64 | Ty::U32 => {
                        self.call_rt(self.rt.print_u64, &[val, nl]);
                    }
                    Ty::F64 => {
                        self.call_rt(self.rt.print_f64, &[val, nl]);
                    }
                    Ty::Bool => {
                        let b8 = self.builder.ins().ireduce(types::I8, val);
                        self.call_rt(self.rt.print_bool, &[b8, nl]);
                    }
                    Ty::Str => {
                        self.call_rt(self.rt.print_str, &[val, nl]);
                    }
                    _ => {
                        let (ptr, len) = self.intern_bytes_ptr(b"<value>")?;
                        let len_v = self.builder.ins().iconst(types::I64, len as i64);
                        let s = self
                            .call_rt(self.rt.str_from_parts, &[ptr, len_v])
                            .expect("ret");
                        self.call_rt(self.rt.print_str, &[s, nl]);
                    }
                }
                Ok(self.builder.ins().iconst(types::I64, 0))
            }
            BuiltinKind::ReadFile => {
                let path = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.read_file, &[path]).expect("ret"))
            }
            BuiltinKind::WriteFile => {
                let path = self.emit_expr(&args[0].expr)?;
                let content = self.emit_expr(&args[1].expr)?;
                self.call_rt(self.rt.write_file, &[path, content]);
                Ok(self.builder.ins().iconst(types::I64, 0))
            }
            BuiltinKind::FileExists => {
                let path = self.emit_expr(&args[0].expr)?;
                let b8 = self.call_rt(self.rt.file_exists, &[path]).expect("ret");
                Ok(self.builder.ins().uextend(types::I64, b8))
            }
            BuiltinKind::AppendFile => {
                let path = self.emit_expr(&args[0].expr)?;
                let content = self.emit_expr(&args[1].expr)?;
                self.call_rt(self.rt.append_file, &[path, content]);
                Ok(self.builder.ins().iconst(types::I64, 0))
            }
            BuiltinKind::DeleteFile => {
                let path = self.emit_expr(&args[0].expr)?;
                self.call_rt(self.rt.delete_file, &[path]);
                Ok(self.builder.ins().iconst(types::I64, 0))
            }
            BuiltinKind::CreateDir => {
                let path = self.emit_expr(&args[0].expr)?;
                self.call_rt(self.rt.create_dir, &[path]);
                Ok(self.builder.ins().iconst(types::I64, 0))
            }
            BuiltinKind::JsonValidate => {
                let s = self.emit_expr(&args[0].expr)?;
                let b8 = self.call_rt(self.rt.json_validate, &[s]).expect("ret");
                Ok(self.builder.ins().uextend(types::I64, b8))
            }
            BuiltinKind::JsonHas => {
                let s = self.emit_expr(&args[0].expr)?;
                let k = self.emit_expr(&args[1].expr)?;
                let b8 = self.call_rt(self.rt.json_has, &[s, k]).expect("ret");
                Ok(self.builder.ins().uextend(types::I64, b8))
            }
            BuiltinKind::JsonGet => {
                let s = self.emit_expr(&args[0].expr)?;
                let k = self.emit_expr(&args[1].expr)?;
                Ok(self.call_rt(self.rt.json_get, &[s, k]).expect("ret"))
            }
            BuiltinKind::JsonSet => {
                let s = self.emit_expr(&args[0].expr)?;
                let k = self.emit_expr(&args[1].expr)?;
                let v = self.emit_expr(&args[2].expr)?;
                Ok(self.call_rt(self.rt.json_set, &[s, k, v]).expect("ret"))
            }
            BuiltinKind::JsonQuote => {
                let s = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.json_quote, &[s]).expect("ret"))
            }
            BuiltinKind::PqcCtEq => {
                let a = self.emit_expr(&args[0].expr)?;
                let b = self.emit_expr(&args[1].expr)?;
                let b8 = self.call_rt(self.rt.pqc_ct_eq, &[a, b]).expect("ret");
                Ok(self.builder.ins().uextend(types::I64, b8))
            }
            BuiltinKind::PqcSignVerify | BuiltinKind::PqcAeadVerify => {
                let a0 = self.emit_expr(&args[0].expr)?;
                let a1 = self.emit_expr(&args[1].expr)?;
                let a2 = self.emit_expr(&args[2].expr)?;
                let func = if builtin == BuiltinKind::PqcSignVerify {
                    self.rt.pqc_sign_verify
                } else {
                    self.rt.pqc_aead_verify
                };
                let b8 = self.call_rt(func, &[a0, a1, a2]).expect("ret");
                Ok(self.builder.ins().uextend(types::I64, b8))
            }
            BuiltinKind::PqcAeadSeal | BuiltinKind::PqcAeadOpen => {
                let a0 = self.emit_expr(&args[0].expr)?;
                let a1 = self.emit_expr(&args[1].expr)?;
                let a2 = self.emit_expr(&args[2].expr)?;
                let func = if builtin == BuiltinKind::PqcAeadSeal {
                    self.rt.pqc_aead_seal
                } else {
                    self.rt.pqc_aead_open
                };
                Ok(self.call_rt(func, &[a0, a1, a2]).expect("ret"))
            }
            BuiltinKind::PqcAeadVerifyAd => {
                let a0 = self.emit_expr(&args[0].expr)?;
                let a1 = self.emit_expr(&args[1].expr)?;
                let a2 = self.emit_expr(&args[2].expr)?;
                let a3 = self.emit_expr(&args[3].expr)?;
                let b8 = self
                    .call_rt(self.rt.pqc_aead_verify_ad, &[a0, a1, a2, a3])
                    .expect("ret");
                Ok(self.builder.ins().uextend(types::I64, b8))
            }
            BuiltinKind::PqcAeadSealAd | BuiltinKind::PqcAeadOpenAd => {
                let a0 = self.emit_expr(&args[0].expr)?;
                let a1 = self.emit_expr(&args[1].expr)?;
                let a2 = self.emit_expr(&args[2].expr)?;
                let a3 = self.emit_expr(&args[3].expr)?;
                let func = if builtin == BuiltinKind::PqcAeadSealAd {
                    self.rt.pqc_aead_seal_ad
                } else {
                    self.rt.pqc_aead_open_ad
                };
                Ok(self.call_rt(func, &[a0, a1, a2, a3]).expect("ret"))
            }
            BuiltinKind::PqcSha3_256
            | BuiltinKind::PqcKemPk
            | BuiltinKind::PqcKemSk
            | BuiltinKind::PqcKemCt
            | BuiltinKind::PqcKemSs
            | BuiltinKind::PqcSignPk
            | BuiltinKind::PqcSignSk => {
                let s = self.emit_expr(&args[0].expr)?;
                let func = match builtin {
                    BuiltinKind::PqcSha3_256 => self.rt.pqc_sha3_256,
                    BuiltinKind::PqcKemPk => self.rt.pqc_kem_pk,
                    BuiltinKind::PqcKemSk => self.rt.pqc_kem_sk,
                    BuiltinKind::PqcKemCt => self.rt.pqc_kem_ct,
                    BuiltinKind::PqcKemSs => self.rt.pqc_kem_ss,
                    BuiltinKind::PqcSignPk => self.rt.pqc_sign_pk,
                    _ => self.rt.pqc_sign_sk,
                };
                Ok(self.call_rt(func, &[s]).expect("ret"))
            }
            BuiltinKind::PqcKemEncaps
            | BuiltinKind::PqcKemDecaps
            | BuiltinKind::PqcSign
            | BuiltinKind::PqcKdf
            | BuiltinKind::PqcHmacSha3_256 => {
                let a = self.emit_expr(&args[0].expr)?;
                let b = self.emit_expr(&args[1].expr)?;
                let func = match builtin {
                    BuiltinKind::PqcKemEncaps => self.rt.pqc_kem_encaps,
                    BuiltinKind::PqcKemDecaps => self.rt.pqc_kem_decaps,
                    BuiltinKind::PqcSign => self.rt.pqc_sign,
                    BuiltinKind::PqcKdf => self.rt.pqc_kdf,
                    _ => self.rt.pqc_hmac_sha3_256,
                };
                Ok(self.call_rt(func, &[a, b]).expect("ret"))
            }
            BuiltinKind::VecNew => {
                let cap = self.builder.ins().iconst(types::I64, 4);
                Ok(self.call_rt(self.rt.vec_new, &[cap]).expect("ret"))
            }
            BuiltinKind::VecWithCapacity => {
                let cap = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.vec_new, &[cap]).expect("ret"))
            }
            BuiltinKind::VecPush => {
                let vec_p = self.emit_expr(&args[0].expr)?;
                let item = self.emit_expr(&args[1].expr)?;
                let as_i64 = if args[1].expr.ty == Ty::F64 {
                    self.builder
                        .ins()
                        .bitcast(types::I64, MemFlags::new(), item)
                } else {
                    item
                };
                self.call_rt(self.rt.vec_push, &[vec_p, as_i64]);
                Ok(self.builder.ins().iconst(types::I64, 0))
            }
            BuiltinKind::VecPop => {
                let vec_p = self.emit_expr(&args[0].expr)?;
                let raw = self.call_rt(self.rt.vec_pop, &[vec_p]).expect("ret");
                if matches!(&args[0].expr.ty, Ty::Vec(inner) if **inner == Ty::F64) {
                    Ok(self.builder.ins().bitcast(types::F64, MemFlags::new(), raw))
                } else {
                    Ok(raw)
                }
            }
            BuiltinKind::VecClear => {
                let vec_p = self.emit_expr(&args[0].expr)?;
                self.call_rt(self.rt.vec_clear, &[vec_p]);
                Ok(self.builder.ins().iconst(types::I64, 0))
            }
            BuiltinKind::VecLen => {
                let vec_p = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.vec_len, &[vec_p]).expect("ret"))
            }
            BuiltinKind::VecGet => {
                let vec_p = self.emit_expr(&args[0].expr)?;
                let idx = self.emit_expr(&args[1].expr)?;
                let raw = self.call_rt(self.rt.vec_get, &[vec_p, idx]).expect("ret");
                if matches!(&args[0].expr.ty, Ty::Vec(inner) if **inner == Ty::F64) {
                    Ok(self.builder.ins().bitcast(types::F64, MemFlags::new(), raw))
                } else {
                    Ok(raw)
                }
            }
            BuiltinKind::StrLen => {
                let s = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.str_len, &[s]).expect("ret"))
            }
            BuiltinKind::StrConcat => {
                let a = self.emit_expr(&args[0].expr)?;
                let b = self.emit_expr(&args[1].expr)?;
                Ok(self.call_rt(self.rt.str_concat, &[a, b]).expect("ret"))
            }
            BuiltinKind::StrContains | BuiltinKind::StrStartsWith | BuiltinKind::StrEndsWith => {
                let a = self.emit_expr(&args[0].expr)?;
                let b = self.emit_expr(&args[1].expr)?;
                let func = match builtin {
                    BuiltinKind::StrContains => self.rt.str_contains,
                    BuiltinKind::StrStartsWith => self.rt.str_starts_with,
                    _ => self.rt.str_ends_with,
                };
                let b8 = self.call_rt(func, &[a, b]).expect("ret");
                Ok(self.builder.ins().uextend(types::I64, b8))
            }
            BuiltinKind::StrReplace => {
                let s = self.emit_expr(&args[0].expr)?;
                let f = self.emit_expr(&args[1].expr)?;
                let t = self.emit_expr(&args[2].expr)?;
                Ok(self.call_rt(self.rt.str_replace, &[s, f, t]).expect("ret"))
            }
            BuiltinKind::StrTrim => {
                let s = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.str_trim, &[s]).expect("ret"))
            }
            BuiltinKind::StrSplit => {
                let a = self.emit_expr(&args[0].expr)?;
                let b = self.emit_expr(&args[1].expr)?;
                Ok(self.call_rt(self.rt.str_split, &[a, b]).expect("ret"))
            }
            BuiltinKind::ParseI64 => {
                let s = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.parse_i64, &[s]).expect("ret"))
            }
            BuiltinKind::I64ToStr => {
                let n = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.i64_to_str, &[n]).expect("ret"))
            }
            BuiltinKind::F64ToStr => {
                let f = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.f64_to_str, &[f]).expect("ret"))
            }
            BuiltinKind::StrSlice => {
                let s = self.emit_expr(&args[0].expr)?;
                let st = self.emit_expr(&args[1].expr)?;
                let en = self.emit_expr(&args[2].expr)?;
                Ok(self.call_rt(self.rt.str_slice, &[s, st, en]).expect("ret"))
            }
            BuiltinKind::StrIndexOf => {
                let a = self.emit_expr(&args[0].expr)?;
                let b = self.emit_expr(&args[1].expr)?;
                Ok(self.call_rt(self.rt.str_index_of, &[a, b]).expect("ret"))
            }
            BuiltinKind::BytesFromStr => {
                let s = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.bytes_from_str, &[s]).expect("ret"))
            }
            BuiltinKind::BytesToStr => {
                let b = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.bytes_to_str, &[b]).expect("ret"))
            }
            BuiltinKind::BytesToHex => {
                let b = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.bytes_to_hex, &[b]).expect("ret"))
            }
            BuiltinKind::BytesFromHex => {
                let h = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.bytes_from_hex, &[h]).expect("ret"))
            }
            BuiltinKind::BytesLen => {
                let b = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.bytes_len, &[b]).expect("ret"))
            }
            BuiltinKind::BytesGet => {
                let b = self.emit_expr(&args[0].expr)?;
                let i = self.emit_expr(&args[1].expr)?;
                Ok(self.call_rt(self.rt.bytes_get, &[b, i]).expect("ret"))
            }
            BuiltinKind::Panic => {
                let s = self.emit_expr(&args[0].expr)?;
                let ptr = self.builder.ins().load(types::I64, MemFlags::new(), s, 0);
                let len = self.builder.ins().load(types::I64, MemFlags::new(), s, 8);
                self.call_rt(self.rt.panic, &[ptr, len]);
                Ok(self.builder.ins().iconst(types::I64, 0))
            }
            BuiltinKind::ChanNew => {
                let cap = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.chan_new, &[cap]).expect("ret"))
            }
            BuiltinKind::ChanSend => {
                let ch = self.emit_expr(&args[0].expr)?;
                let v = self.emit_expr(&args[1].expr)?;
                let w = if args[1].expr.ty == Ty::F64 {
                    self.builder.ins().bitcast(types::I64, MemFlags::new(), v)
                } else {
                    v
                };
                self.call_rt(self.rt.chan_send, &[ch, w]);
                Ok(self.builder.ins().iconst(types::I64, 0))
            }
            BuiltinKind::ChanRecv => {
                let ch = self.emit_expr(&args[0].expr)?;
                let word = self.call_rt(self.rt.chan_recv, &[ch]).expect("ret");
                if matches!(&args[0].expr.ty, Ty::Chan(inner) if **inner == Ty::F64) {
                    Ok(self
                        .builder
                        .ins()
                        .bitcast(types::F64, MemFlags::new(), word))
                } else {
                    Ok(word)
                }
            }
            BuiltinKind::TaskJoin => {
                let tid = self.emit_expr(&args[0].expr)?;
                let word = self.call_rt(self.rt.join, &[tid]).expect("ret");
                if matches!(&args[0].expr.ty, Ty::Task(inner) if **inner == Ty::F64) {
                    Ok(self
                        .builder
                        .ins()
                        .bitcast(types::F64, MemFlags::new(), word))
                } else {
                    Ok(word)
                }
            }
            BuiltinKind::YieldTask => {
                self.call_rt(self.rt.yield_task, &[]);
                Ok(self.builder.ins().iconst(types::I64, 0))
            }
            BuiltinKind::ClockNowNs => Ok(self.call_rt(self.rt.clock_now_ns, &[]).expect("ret")),
            BuiltinKind::RngI64 => Ok(self.call_rt(self.rt.rng_i64, &[]).expect("ret")),
            BuiltinKind::JsonParseRaw => {
                let s = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.json_parse_raw, &[s]).expect("ret"))
            }
            BuiltinKind::JsonFieldRaw => {
                let s = self.emit_expr(&args[0].expr)?;
                let k = self.emit_expr(&args[1].expr)?;
                Ok(self.call_rt(self.rt.json_field_raw, &[s, k]).expect("ret"))
            }
            BuiltinKind::JsonSerializeMap => {
                let m = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.json_serialize_map, &[m]).expect("ret"))
            }
            BuiltinKind::HttpRequest => {
                let method = self.emit_expr(&args[0].expr)?;
                let url = self.emit_expr(&args[1].expr)?;
                let headers = self.emit_expr(&args[2].expr)?;
                let body = self.emit_expr(&args[3].expr)?;
                Ok(self
                    .call_rt(self.rt.http_request, &[method, url, headers, body])
                    .expect("ret"))
            }
            BuiltinKind::PqcSha3_512 => {
                let s = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.pqc_sha3_512, &[s]).expect("ret"))
            }
            BuiltinKind::PqcHybridPk => {
                let s = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.pqc_hybrid_pk, &[s]).expect("ret"))
            }
            BuiltinKind::PqcHybridSk => {
                let s = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.pqc_hybrid_sk, &[s]).expect("ret"))
            }
            BuiltinKind::PqcHybridSign => {
                let sk = self.emit_expr(&args[0].expr)?;
                let msg = self.emit_expr(&args[1].expr)?;
                Ok(self
                    .call_rt(self.rt.pqc_hybrid_sign, &[sk, msg])
                    .expect("ret"))
            }
            BuiltinKind::PqcHybridVerify => {
                let pk = self.emit_expr(&args[0].expr)?;
                let msg = self.emit_expr(&args[1].expr)?;
                let sig = self.emit_expr(&args[2].expr)?;
                let b8 = self
                    .call_rt(self.rt.pqc_hybrid_verify, &[pk, msg, sig])
                    .expect("ret");
                Ok(self.builder.ins().uextend(types::I64, b8))
            }
            BuiltinKind::MapNew => {
                let kind = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.map_new, &[kind]).expect("ret"))
            }
            BuiltinKind::MapInsert => {
                let m = self.emit_expr(&args[0].expr)?;
                let k = self.emit_expr(&args[1].expr)?;
                let v = self.emit_expr(&args[2].expr)?;
                let v_word = if args[2].expr.ty == Ty::F64 {
                    self.builder.ins().bitcast(types::I64, MemFlags::new(), v)
                } else {
                    v
                };
                self.call_rt(self.rt.map_insert, &[m, k, v_word]);
                Ok(self.builder.ins().iconst(types::I64, 0))
            }
            BuiltinKind::MapGet => {
                let m = self.emit_expr(&args[0].expr)?;
                let k = self.emit_expr(&args[1].expr)?;
                let word = self.call_rt(self.rt.map_get, &[m, k]).expect("ret");
                if matches!(&args[0].expr.ty, Ty::Map(_, val) if **val == Ty::F64) {
                    Ok(self
                        .builder
                        .ins()
                        .bitcast(types::F64, MemFlags::new(), word))
                } else {
                    Ok(word)
                }
            }
            BuiltinKind::MapGetOr => {
                let m = self.emit_expr(&args[0].expr)?;
                let k = self.emit_expr(&args[1].expr)?;
                let fb = self.emit_expr(&args[2].expr)?;
                let fb_word = if args[2].expr.ty == Ty::F64 {
                    self.builder.ins().bitcast(types::I64, MemFlags::new(), fb)
                } else {
                    fb
                };
                let word = self
                    .call_rt(self.rt.map_get_or, &[m, k, fb_word])
                    .expect("ret");
                if matches!(&args[0].expr.ty, Ty::Map(_, val) if **val == Ty::F64) {
                    Ok(self
                        .builder
                        .ins()
                        .bitcast(types::F64, MemFlags::new(), word))
                } else {
                    Ok(word)
                }
            }
            BuiltinKind::MapRemove => {
                let m = self.emit_expr(&args[0].expr)?;
                let k = self.emit_expr(&args[1].expr)?;
                let b8 = self.call_rt(self.rt.map_remove, &[m, k]).expect("ret");
                Ok(self.builder.ins().uextend(types::I64, b8))
            }
            BuiltinKind::MapContains => {
                let m = self.emit_expr(&args[0].expr)?;
                let k = self.emit_expr(&args[1].expr)?;
                let b8 = self.call_rt(self.rt.map_contains, &[m, k]).expect("ret");
                Ok(self.builder.ins().uextend(types::I64, b8))
            }
            BuiltinKind::MapLen => {
                let m = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.map_len, &[m]).expect("ret"))
            }
            BuiltinKind::MapKeys => {
                let m = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.map_keys, &[m]).expect("ret"))
            }
            BuiltinKind::MapValues => {
                let m = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.map_values, &[m]).expect("ret"))
            }
            BuiltinKind::SetNew => {
                let kind = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.set_new, &[kind]).expect("ret"))
            }
            BuiltinKind::SetInsert => {
                let s = self.emit_expr(&args[0].expr)?;
                let elem = self.emit_expr(&args[1].expr)?;
                let b8 = self.call_rt(self.rt.set_insert, &[s, elem]).expect("ret");
                Ok(self.builder.ins().uextend(types::I64, b8))
            }
            BuiltinKind::SetRemove => {
                let s = self.emit_expr(&args[0].expr)?;
                let elem = self.emit_expr(&args[1].expr)?;
                let b8 = self.call_rt(self.rt.set_remove, &[s, elem]).expect("ret");
                Ok(self.builder.ins().uextend(types::I64, b8))
            }
            BuiltinKind::SetContains => {
                let s = self.emit_expr(&args[0].expr)?;
                let elem = self.emit_expr(&args[1].expr)?;
                let b8 = self.call_rt(self.rt.set_contains, &[s, elem]).expect("ret");
                Ok(self.builder.ins().uextend(types::I64, b8))
            }
            BuiltinKind::SetLen => {
                let s = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.set_len, &[s]).expect("ret"))
            }
            BuiltinKind::SetValues => {
                let s = self.emit_expr(&args[0].expr)?;
                Ok(self.call_rt(self.rt.set_values, &[s]).expect("ret"))
            }
        }
    }

    // The operands have already been evaluated left to right. Keep the existing
    // runtime call on overflow so the first error and panic exit remain identical.
    fn checked_i64(
        &mut self,
        op: BinaryOp,
        a: cranelift_codegen::ir::Value,
        b: cranelift_codegen::ir::Value,
    ) -> cranelift_codegen::ir::Value {
        let helper = match op {
            BinaryOp::Add => self.rt.checked_add_i64,
            BinaryOp::Sub => self.rt.checked_sub_i64,
            BinaryOp::Mul => self.rt.checked_mul_i64,
            _ => unreachable!(),
        };
        if self.opt == OptLevel::O0 {
            return self.call_rt(helper, &[a, b]).expect("ret");
        }

        let (value, overflow) = match op {
            BinaryOp::Add => self.builder.ins().sadd_overflow(a, b),
            BinaryOp::Sub => self.builder.ins().ssub_overflow(a, b),
            BinaryOp::Mul => self.builder.ins().smul_overflow(a, b),
            _ => unreachable!(),
        };
        let slow = self.builder.create_block();
        let done = self.builder.create_block();
        self.builder.set_cold_block(slow);
        self.builder.append_block_param(done, types::I64);
        self.builder.ins().brif(overflow, slow, &[], done, &[value]);
        self.builder.switch_to_block(slow);
        self.builder.seal_block(slow);
        let checked = self.call_rt(helper, &[a, b]).expect("ret");
        self.builder.ins().jump(done, &[checked]);
        self.builder.switch_to_block(done);
        self.builder.seal_block(done);
        self.builder.block_params(done)[0]
    }

    fn emit_binary(
        &mut self,
        op: BinaryOp,
        lhs: &MirExpr,
        rhs: &MirExpr,
    ) -> Result<cranelift_codegen::ir::Value, Diagnostic> {
        if matches!(op, BinaryOp::And | BinaryOp::Or) {
            let lv = self.emit_expr(lhs)?;
            let rhs_blk = self.builder.create_block();
            let merge_blk = self.builder.create_block();
            self.builder.append_block_param(merge_blk, types::I64);

            let lbool = self.builder.ins().icmp_imm(IntCC::NotEqual, lv, 0);
            if op == BinaryOp::And {
                self.builder
                    .ins()
                    .brif(lbool, rhs_blk, &[], merge_blk, &[lv]);
            } else {
                self.builder
                    .ins()
                    .brif(lbool, merge_blk, &[lv], rhs_blk, &[]);
            }

            self.builder.switch_to_block(rhs_blk);
            self.builder.seal_block(rhs_blk);
            let rv = self.emit_expr(rhs)?;
            self.builder.ins().jump(merge_blk, &[rv]);

            self.builder.switch_to_block(merge_blk);
            self.builder.seal_block(merge_blk);
            return Ok(self.builder.block_params(merge_blk)[0]);
        }

        let lv = self.emit_expr(lhs)?;
        let rv = self.emit_expr(rhs)?;

        // Positive literals exclude both division by zero and MIN / -1.
        let positive = matches!(rhs.kind, MirExprKind::Int(d) if d > 0);
        let direct_div = positive && self.opt != OptLevel::O0;
        match &lhs.ty {
            Ty::I64 => match op {
                BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul => Ok(self.checked_i64(op, lv, rv)),
                BinaryOp::Div if direct_div => Ok(self.builder.ins().sdiv(lv, rv)),
                BinaryOp::Rem if direct_div => Ok(self.builder.ins().srem(lv, rv)),
                BinaryOp::Div => Ok(self
                    .call_rt(self.rt.checked_div_i64, &[lv, rv])
                    .expect("ret")),
                BinaryOp::Rem => Ok(self
                    .call_rt(self.rt.checked_rem_i64, &[lv, rv])
                    .expect("ret")),
                BinaryOp::Eq
                | BinaryOp::Neq
                | BinaryOp::Lt
                | BinaryOp::Le
                | BinaryOp::Gt
                | BinaryOp::Ge => {
                    let cc = signed_cc(op);
                    let b = self.builder.ins().icmp(cc, lv, rv);
                    Ok(self.builder.ins().uextend(types::I64, b))
                }
                _ => unreachable!(),
            },
            Ty::I32 => match op {
                BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem => {
                    let l32 = self.builder.ins().ireduce(types::I32, lv);
                    let r32 = self.builder.ins().ireduce(types::I32, rv);
                    let fid = match op {
                        BinaryOp::Add => self.rt.checked_add_i32,
                        BinaryOp::Sub => self.rt.checked_sub_i32,
                        BinaryOp::Mul => self.rt.checked_mul_i32,
                        BinaryOp::Div => self.rt.checked_div_i32,
                        BinaryOp::Rem => self.rt.checked_rem_i32,
                        _ => unreachable!(),
                    };
                    let res32 = self.call_rt(fid, &[l32, r32]).expect("ret");
                    Ok(self.builder.ins().sextend(types::I64, res32))
                }
                _ => {
                    let cc = signed_cc(op);
                    let b = self.builder.ins().icmp(cc, lv, rv);
                    Ok(self.builder.ins().uextend(types::I64, b))
                }
            },
            Ty::U64 => match op {
                BinaryOp::Add => Ok(self
                    .call_rt(self.rt.checked_add_u64, &[lv, rv])
                    .expect("ret")),
                BinaryOp::Sub => Ok(self
                    .call_rt(self.rt.checked_sub_u64, &[lv, rv])
                    .expect("ret")),
                BinaryOp::Mul => Ok(self
                    .call_rt(self.rt.checked_mul_u64, &[lv, rv])
                    .expect("ret")),
                BinaryOp::Div => Ok(self
                    .call_rt(self.rt.checked_div_u64, &[lv, rv])
                    .expect("ret")),
                BinaryOp::Rem => Ok(self
                    .call_rt(self.rt.checked_rem_u64, &[lv, rv])
                    .expect("ret")),
                _ => {
                    let cc = unsigned_cc(op);
                    let b = self.builder.ins().icmp(cc, lv, rv);
                    Ok(self.builder.ins().uextend(types::I64, b))
                }
            },
            Ty::U32 => match op {
                BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem => {
                    let l32 = self.builder.ins().ireduce(types::I32, lv);
                    let r32 = self.builder.ins().ireduce(types::I32, rv);
                    let fid = match op {
                        BinaryOp::Add => self.rt.checked_add_u32,
                        BinaryOp::Sub => self.rt.checked_sub_u32,
                        BinaryOp::Mul => self.rt.checked_mul_u32,
                        BinaryOp::Div => self.rt.checked_div_u32,
                        BinaryOp::Rem => self.rt.checked_rem_u32,
                        _ => unreachable!(),
                    };
                    let res32 = self.call_rt(fid, &[l32, r32]).expect("ret");
                    Ok(self.builder.ins().uextend(types::I64, res32))
                }
                _ => {
                    let cc = unsigned_cc(op);
                    let b = self.builder.ins().icmp(cc, lv, rv);
                    Ok(self.builder.ins().uextend(types::I64, b))
                }
            },
            Ty::F64 => match op {
                BinaryOp::Add => Ok(self.builder.ins().fadd(lv, rv)),
                BinaryOp::Sub => Ok(self.builder.ins().fsub(lv, rv)),
                BinaryOp::Mul => Ok(self.builder.ins().fmul(lv, rv)),
                BinaryOp::Div => Ok(self.builder.ins().fdiv(lv, rv)),
                BinaryOp::Rem => {
                    // a - trunc(a / b) * b
                    let q = self.builder.ins().fdiv(lv, rv);
                    let t = self.builder.ins().trunc(q);
                    let p = self.builder.ins().fmul(t, rv);
                    Ok(self.builder.ins().fsub(lv, p))
                }
                _ => {
                    let cc = match op {
                        BinaryOp::Eq => FloatCC::Equal,
                        BinaryOp::Neq => FloatCC::NotEqual,
                        BinaryOp::Lt => FloatCC::LessThan,
                        BinaryOp::Le => FloatCC::LessThanOrEqual,
                        BinaryOp::Gt => FloatCC::GreaterThan,
                        BinaryOp::Ge => FloatCC::GreaterThanOrEqual,
                        _ => unreachable!(),
                    };
                    let b = self.builder.ins().fcmp(cc, lv, rv);
                    Ok(self.builder.ins().uextend(types::I64, b))
                }
            },
            Ty::Bool => {
                let cc = if op == BinaryOp::Eq {
                    IntCC::Equal
                } else {
                    IntCC::NotEqual
                };
                let b = self.builder.ins().icmp(cc, lv, rv);
                Ok(self.builder.ins().uextend(types::I64, b))
            }
            Ty::Str => {
                let eq8 = self.call_rt(self.rt.str_eq, &[lv, rv]).expect("ret");
                let eq64 = self.builder.ins().uextend(types::I64, eq8);
                if op == BinaryOp::Neq {
                    let one = self.builder.ins().iconst(types::I64, 1);
                    Ok(self.builder.ins().bxor(eq64, one))
                } else {
                    Ok(eq64)
                }
            }
            _ => Err(Diagnostic::error(
                "E_CRANELIFT",
                "unsupported binary operand type",
                Some(lhs.span),
            )),
        }
    }

    fn emit_cast(
        &mut self,
        v: cranelift_codegen::ir::Value,
        src: &Ty,
        dst: &Ty,
    ) -> Result<cranelift_codegen::ir::Value, Diagnostic> {
        if src == dst {
            return Ok(v);
        }
        match (src, dst) {
            (Ty::I32 | Ty::I64 | Ty::U32 | Ty::U64 | Ty::Bool, Ty::I64) => Ok(v),
            (Ty::I32 | Ty::I64 | Ty::U32 | Ty::U64 | Ty::Bool, Ty::I32) => {
                let r = self.builder.ins().ireduce(types::I32, v);
                Ok(self.builder.ins().sextend(types::I64, r))
            }
            (Ty::I32 | Ty::I64 | Ty::U32 | Ty::U64 | Ty::Bool, Ty::U32) => {
                let r = self.builder.ins().ireduce(types::I32, v);
                Ok(self.builder.ins().uextend(types::I64, r))
            }
            (Ty::I32 | Ty::I64 | Ty::U32 | Ty::U64 | Ty::Bool, Ty::U64) => Ok(v),
            (Ty::I32 | Ty::I64 | Ty::Bool, Ty::F64) => {
                Ok(self.builder.ins().fcvt_from_sint(types::F64, v))
            }
            (Ty::U32 | Ty::U64, Ty::F64) => Ok(self.builder.ins().fcvt_from_uint(types::F64, v)),
            (Ty::F64, Ty::I64) => Ok(self.builder.ins().fcvt_to_sint_sat(types::I64, v)),
            (Ty::F64, Ty::I32) => {
                let r = self.builder.ins().fcvt_to_sint_sat(types::I32, v);
                Ok(self.builder.ins().sextend(types::I64, r))
            }
            (Ty::F64, Ty::U64) => Ok(self.builder.ins().fcvt_to_uint_sat(types::I64, v)),
            (Ty::F64, Ty::U32) => {
                let r = self.builder.ins().fcvt_to_uint_sat(types::I32, v);
                Ok(self.builder.ins().uextend(types::I64, r))
            }
            _ => Err(Diagnostic::error(
                "E_CRANELIFT",
                format!("unsupported cast from {src:?} to {dst:?}"),
                None,
            )),
        }
    }
}

fn signed_cc(op: BinaryOp) -> IntCC {
    match op {
        BinaryOp::Eq => IntCC::Equal,
        BinaryOp::Neq => IntCC::NotEqual,
        BinaryOp::Lt => IntCC::SignedLessThan,
        BinaryOp::Le => IntCC::SignedLessThanOrEqual,
        BinaryOp::Gt => IntCC::SignedGreaterThan,
        BinaryOp::Ge => IntCC::SignedGreaterThanOrEqual,
        _ => unreachable!(),
    }
}

fn unsigned_cc(op: BinaryOp) -> IntCC {
    match op {
        BinaryOp::Eq => IntCC::Equal,
        BinaryOp::Neq => IntCC::NotEqual,
        BinaryOp::Lt => IntCC::UnsignedLessThan,
        BinaryOp::Le => IntCC::UnsignedLessThanOrEqual,
        BinaryOp::Gt => IntCC::UnsignedGreaterThan,
        BinaryOp::Ge => IntCC::UnsignedGreaterThanOrEqual,
        _ => unreachable!(),
    }
}

/// Discovers `libvyak_rt.a` (or `vyak_rt.lib` on Windows) per ADR-002.
pub fn find_runtime_lib() -> Result<PathBuf, Diagnostic> {
    if let Ok(p) = std::env::var("VYAK_RT_LIB") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Ok(pb);
        }
    }
    let lib_name = if cfg!(windows) {
        "vyak_rt.lib"
    } else {
        "libvyak_rt.a"
    };
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join(lib_name));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join(lib_name));
            }
        }
    }
    if let Ok(tdir) = std::env::var("CARGO_TARGET_DIR") {
        candidates.push(PathBuf::from(&tdir).join("debug").join(lib_name));
        candidates.push(PathBuf::from(&tdir).join("release").join(lib_name));
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("target").join("debug").join(lib_name));
        candidates.push(cwd.join("target").join("release").join(lib_name));
        candidates.push(cwd.join("../../target/debug").join(lib_name));
        candidates.push(cwd.join("../../target/release").join(lib_name));
    }
    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }
    Err(Diagnostic::error(
        "E_LINKER_NO_RUNTIME",
        format!(
            "could not locate `{lib_name}` (set VYAK_RT_LIB or run `cargo build -p vyak-runtime`)"
        ),
        None,
    ))
}

/// Compiles `MirProgram` and links it with `libvyak_rt.a` into a standalone native executable.
pub fn build_native_executable(mir: &MirProgram, out_bin: &Path) -> Result<(), Diagnostic> {
    build_native_executable_with_opt(mir, out_bin, OptLevel::O0)
}

/// Compiles `MirProgram` at `opt` and links it with `libvyak_rt.a` into a standalone native executable.
pub fn build_native_executable_with_opt(
    mir: &MirProgram,
    out_bin: &Path,
    opt: OptLevel,
) -> Result<(), Diagnostic> {
    let obj_bytes = compile_mir_to_object_with_opt(mir, opt)?;
    let obj_path = out_bin.with_extension("o");
    if let Some(parent) = out_bin.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| Diagnostic::error("E_LINKER_IO", e.to_string(), None))?;
    }
    std::fs::write(&obj_path, obj_bytes)
        .map_err(|e| Diagnostic::error("E_LINKER_IO", e.to_string(), None))?;

    let rt_lib = find_runtime_lib()?;
    let cc = vyak_span::native::c_driver();
    let output = Command::new(&cc)
        .arg(&obj_path)
        .arg(&rt_lib)
        .args(vyak_span::native::runtime_link_args())
        .arg("-o")
        .arg(out_bin)
        .output()
        .map_err(|e| Diagnostic::error("E_LINKER_EXEC", format!("{cc}: {e}"), None))?;

    let _ = std::fs::remove_file(&obj_path);
    if !output.status.success() {
        let detail = vyak_span::native::link_error(&output);
        return Err(Diagnostic::error(
            "E_LINKER_FAILED",
            format!("linker failed: {detail}"),
            None,
        ));
    }
    Ok(())
}

/// Compiles Vyak source code directly into a native executable binary.
pub fn compile_source_to_binary(
    file_name: &str,
    source: &str,
    out_bin: &Path,
) -> Result<(), Diagnostic> {
    compile_source_to_binary_with_opt(file_name, source, out_bin, OptLevel::O0)
}

/// Compiles Vyak source code directly into a native executable binary at `opt`.
pub fn compile_source_to_binary_with_opt(
    file_name: &str,
    source: &str,
    out_bin: &Path,
    opt: OptLevel,
) -> Result<(), Diagnostic> {
    let mut sm = vyak_span::SourceMap::new();
    let fid = sm.add_file(file_name, source);
    let ast = vyak_parser::resolve_std_imports(vyak_parser::parse_source(fid, source)?, &mut sm)?;
    let hir = vyak_hir::lower_program(&ast)?;
    let mir = vyak_mir::lower_hir_to_mir_with_opt(&hir, opt)?;
    build_native_executable_with_opt(&mir, out_bin, opt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optimized_i64_operations_keep_values_and_first_panic() {
        // [RT-03|P4] [DG-04|P3a] Keep operands dynamic inside the callee.
        let cases = [
            ("hi + 1", "integer overflow in i64 add"),
            ("lo - 1", "integer overflow in i64 sub"),
            ("lo * -1", "integer overflow in i64 mul"),
            ("hi * 2", "integer overflow in i64 mul"),
            ("lo / -1", "integer overflow in i64 div"),
            ("lo % -1", "integer overflow in i64 rem"),
            ("(hi + 1) + (hi / 0)", "integer overflow in i64 add"),
            ("(hi % 0) + (hi + 1)", "division by zero"),
        ];
        let dir = std::env::temp_dir().join(format!("vyak_cl_math_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join(format!("checked{}", std::env::consts::EXE_SUFFIX));
        for (expr, cause) in cases {
            let src = format!(
                "sutra run(hi:karma: i64, lo:karma: i64) -> i64 {{
                    println(((hi - 1) + 1):karana);
                    println((lo * 1):karana);
                    println((lo / 3):karana);
                    println((lo % 3):karana);
                    phala {expr};
                }}
                sutra main() -> i64 {{
                    let max: i64 = 9223372036854775807;
                    phala run(max:karma, (-max - 1):karma);
                }}"
            );
            for opt in [OptLevel::O0, OptLevel::O2, OptLevel::O3] {
                compile_source_to_binary_with_opt("arith.vk", &src, &bin, opt).unwrap();
                let out = Command::new(&bin).output().unwrap();
                assert_eq!(out.status.code(), Some(101), "{expr} at {opt:?}");
                assert_eq!(
                    out.stdout,
                    b"9223372036854775807\n-9223372036854775808\n-3074457345618258602\n-2\n",
                    "{expr} at {opt:?}"
                );
                let error = String::from_utf8(out.stderr).unwrap();
                assert_eq!(error.trim(), format!("panic: {cause}"), "{expr} at {opt:?}");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn scope_free_loops_drop_the_tick_import_only_when_optimized() {
        let src = r#"
            sutra main() -> i64 {
                let i:karta: i64 = 0;
                chakra i < 5 { i = i + 1; }
                phala i;
            }
        "#;
        let ast = vyak_parser::parse_source(vyak_span::FileId(0), src).unwrap();
        let hir = vyak_hir::lower_program(&ast).unwrap();
        for opt in [OptLevel::O0, OptLevel::O2, OptLevel::O3] {
            let mir = vyak_mir::lower_hir_to_mir_with_opt(&hir, opt).unwrap();
            let obj = compile_mir_to_object_with_opt(&mir, opt).unwrap();
            let imports_tick = String::from_utf8_lossy(&obj).contains("vyak_rt_sched_tick");
            assert_eq!(imports_tick, opt == OptLevel::O0, "{opt:?}");
        }
    }

    #[test]
    fn spawned_helper_yields_to_the_next_task_at_the_native_quantum() {
        // The first worker crosses the 2048-tick quantum in a pure helper.
        // Without those ticks it would print before the second worker.
        let src = r#"
            @pure sutra work() -> i64 {
                let i:karta: i64 = 0;
                chakra i < 4096 { i = i + 1; }
                phala i;
            }
            sutra main() -> i64 {
                scope {
                    let first = spawn {
                        let n: i64 = work();
                        println(n:karana);
                        phala n;
                    };
                    let second = spawn {
                        println(7:karana);
                        phala 7;
                    };
                    join(first:karma);
                    join(second:karma);
                }
                phala 0;
            }
        "#;
        let dir = std::env::temp_dir().join(format!("vyak_cl_ticks_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join(format!("worker{}", std::env::consts::EXE_SUFFIX));
        compile_source_to_binary_with_opt("ticks.vk", src, &bin, OptLevel::O3).unwrap();
        let out = Command::new(&bin).output().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(out.status.success(), "{:?}", out.stderr);
        assert_eq!(out.stdout, b"7\n4096\n");
    }

    #[test]
    fn byte_arguments_are_zero_extended_at_c_boundaries() {
        assert_eq!(c_abi_arg(types::I8), AbiParam::new(types::I8).uext());
        for ty in [types::I32, types::I64, types::F64] {
            assert_eq!(c_abi_arg(ty), AbiParam::new(ty));
        }

        let src = r#"
            sutra main() -> i64 {
                let text: str = "alpha";
                let hit: bool = str_contains(text:karana, "ph":karana);
                let miss: bool = str_contains(text:karana, "zz":karana);
                println(hit:karana);
                println(miss:karana);
                phala 0;
            }
        "#;
        let dir = std::env::temp_dir().join(format!("vyak_cl_bool_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("bool_bin");
        for opt in [OptLevel::O0, OptLevel::O2, OptLevel::O3] {
            compile_source_to_binary_with_opt("bool.vk", src, &bin, opt).unwrap();
            let out = Command::new(&bin).output().unwrap();
            assert!(out.status.success(), "{opt:?}: {:?}", out.stderr);
            assert_eq!(out.stdout, b"true\nfalse\n", "{opt:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cranelift_o3_anti_dse_retains_secret_zeroize_and_contract_traps() {
        let src = r#"
            @pure sutra add_one(x:karana: i64) -> i64 { phala x + 1; }
            @requires(a > 0)
            @ensures(result >= 2)
            sutra compute_checked(a:karana: i64) -> i64 {
                let arr: [i64; 3] = [10, 20, 30];
                let @secret tok: str = pqc_kdf("seed-canary":karana, "ctx":karana);
                let @secret pair: [i64; 2] = [7, 9];
                let ok: bool = pqc_ct_eq(tok:karana, tok:karana);
                yadi ok {
                    phala add_one(a:karana) + arr[1];
                }
                let _unused_p0: @secret i64 = pair[0];
                phala arr[0];
            }
            sutra main() -> i64 {
                let @secret key: str = pqc_kdf("main-secret-canary":karana, "ctx":karana);
                let h: str = pqc_sha3_256("public":karana);
                println(h:karana);
                println(compute_checked(5:karana):karana);
                let _unused: bool = pqc_ct_eq(key:karana, key:karana);
                phala 0;
            }
        "#;
        // Build AST -> HIR -> O3 MIR
        let mut sm = vyak_span::SourceMap::new();
        let fid = sm.add_file("cranelift_anti_dse.vk", src);
        let ast =
            vyak_parser::resolve_std_imports(vyak_parser::parse_source(fid, src).unwrap(), &mut sm)
                .unwrap();
        let hir = vyak_hir::lower_program(&ast).unwrap();
        let mir = vyak_mir::lower_hir_to_mir_with_opt(&hir, OptLevel::O3).unwrap();

        let obj = compile_mir_to_object_with_opt(&mir, OptLevel::O3).unwrap();
        let obj_text = String::from_utf8_lossy(&obj);
        assert!(
            obj_text.contains("vyak_rt_zeroize_str"),
            "O3 Cranelift object must keep vyak_rt_zeroize_str Anti-DSE symbol"
        );
        assert!(
            obj_text.contains("vyak_rt_zeroize_words"),
            "O3 Cranelift object must keep vyak_rt_zeroize_words Anti-DSE symbol"
        );
        assert!(
            obj_text.contains("vyak_rt_panic"),
            "O3 Cranelift object must retain unproven @requires/@ensures vyak_rt_panic traps"
        );

        let dir = std::env::temp_dir().join(format!("vyak_cl_anti_dse_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("test_bin");
        build_native_executable_with_opt(&mir, &bin, OptLevel::O3).unwrap();
        let out = std::process::Command::new(&bin).output().unwrap();
        assert!(
            out.status.success(),
            "native O3 binary failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1], "26");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cranelift_deterministic_concurrency_f64_and_deadlock_exit_101() {
        let src = r#"
            @cap(io, clock, rng)
            sutra main() -> i64 {
                let ch1: Chan<i64> = chan<i64>(2);
                let ch2: Chan<i64> = chan<i64>(2);
                let fch: Chan<f64> = chan<f64>(1);
                let r1: i64 = rng_i64();
                let t0: i64 = clock_now_ns();
                scope {
                    let t1 = spawn {
                        let i: i64 = 0;
                        let sum: i64 = 0;
                        chakra i < 40 {
                            sum = sum + i;
                            yadi i % 10 == 0 {
                                yield_task();
                            }
                            i = i + 1;
                        }
                        send(ch1:karana, sum:karma);
                        send(fch:karana, 2.5:karma);
                        phala 1.5;
                    };
                    let t2 = spawn {
                        let v: i64 = recv(ch1:karana);
                        send(ch2:karana, v + 10);
                    };
                    let res: i64 = recv(ch2:karana);
                    let f1: f64 = recv(fch:karana);
                    let f2: f64 = join(t1:karma);
                    join(t2:karma);
                    println(res:karana);
                    println((f1 + f2):karana);
                }
                let t1: i64 = clock_now_ns();
                yadi t1 >= t0 && (r1 == r1) {
                    println("ok");
                }
                phala 0;
            }
        "#;
        let dir = std::env::temp_dir().join(format!("vyak_cl_conc_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("conc_bin");
        compile_source_to_binary_with_opt("conc.vk", src, &bin, OptLevel::O3).unwrap();
        let out = std::process::Command::new(&bin).output().unwrap();
        assert!(
            out.status.success(),
            "native concurrency binary failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines, vec!["790", "4.0", "ok"]);

        // Deadlock binary must trap synchronously with exit 101 and E_CONC03_DEADLOCK
        let deadlock_src = r#"
            sutra main() -> i64 {
                let ch: Chan<i64> = chan<i64>(1);
                scope {
                    let t = spawn {
                        let _v: i64 = recv(ch:karana);
                    };
                    let _w: i64 = recv(ch:karana);
                    join(t:karma);
                }
                phala 0;
            }
        "#;
        let dl_bin = dir.join("deadlock_bin");
        compile_source_to_binary("dl.vk", deadlock_src, &dl_bin).unwrap();
        let dl_out = std::process::Command::new(&dl_bin).output().unwrap();
        assert_eq!(dl_out.status.code(), Some(101));
        let stderr = String::from_utf8_lossy(&dl_out.stderr);
        assert!(
            stderr.contains("E_CONC03_DEADLOCK"),
            "expected E_CONC03_DEADLOCK in stderr, got: {stderr}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
