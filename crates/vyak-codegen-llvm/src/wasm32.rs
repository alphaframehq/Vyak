use crate::wasm32_kem::*;
use crate::wasm32_pqc::*;
use std::collections::{BTreeMap, BTreeSet};
use vyak_hir::{BuiltinKind, ConstVal, SutraId, Ty};
use vyak_mir::{MirBlock, MirExpr, MirExprKind, MirProgram, MirStmt, MirSutra};
use vyak_parser::ast::{BinaryOp, UnaryOp};
use vyak_span::{pqc, Diagnostic};

// Import indices (0..7)
const FN_FD_WRITE: u32 = 0;
pub(crate) const FN_PROC_EXIT: u32 = 1;
const FN_PATH_OPEN: u32 = 2;
const FN_FD_READ: u32 = 3;
const FN_FD_CLOSE: u32 = 4;
const FN_PATH_UNLINK_FILE: u32 = 5;
const FN_PATH_CREATE_DIR: u32 = 6;

// Defined runtime helper indices (7..41)
const FN_PRINT_STR: u32 = 7;
const FN_PRINT_I64: u32 = 8;
pub(crate) const FN_ALLOC: u32 = 9;
const FN_STR_CONCAT: u32 = 10;
pub(crate) const FN_VEC_NEW: u32 = 11;
pub(crate) const FN_VEC_PUSH: u32 = 12;
const FN_VEC_GET: u32 = 13;
const FN_VEC_SET: u32 = 14;
const FN_PRINT_F64: u32 = 15;
const FN_FILE_EXISTS: u32 = 16;
const FN_WRITE_FILE: u32 = 17;
const FN_READ_FILE: u32 = 18;
const FN_DELETE_FILE: u32 = 19;
const FN_CREATE_DIR: u32 = 20;
pub(crate) const FN_JSON_QUOTE: u32 = 21;
pub(crate) const FN_JSON_SKIP_WS: u32 = 22;
pub(crate) const FN_JSON_PARSE_VAL: u32 = 23;
pub(crate) const FN_JSON_VALIDATE: u32 = 24;
const FN_JSON_LOOKUP: u32 = 25;
pub(crate) const FN_PQC_CT_EQ: u32 = 26;
pub(crate) const FN_KECCAK_F1600: u32 = 27;
pub(crate) const FN_KECCAK_SPONGE: u32 = 28;
pub(crate) const FN_TO_HEX: u32 = 29;
pub(crate) const FN_FROM_HEX: u32 = 30;
const FN_PQC_SHA3_256: u32 = 31;
const FN_PQC_KDF: u32 = 32;
pub(crate) const FN_PQC_AEAD_SUBKEY: u32 = 33;
const FN_PQC_AEAD_SEAL: u32 = 34;
pub(crate) const FN_PQC_AEAD_VERIFY: u32 = 35;
const FN_PQC_AEAD_OPEN: u32 = 36;
const FN_STR_CONTAINS: u32 = 37;
const FN_STR_TRIM: u32 = 38;
const FN_STR_SPLIT: u32 = 39;
const FN_PARSE_I64: u32 = 40;
pub(crate) const FN_I64_TO_STR: u32 = 41;
const FN_PQC_HMAC_SHA3_256: u32 = 42;
const FN_STR_SLICE: u32 = 43;
const FN_STR_INDEX_OF: u32 = 44;
const FN_BYTES_GET: u32 = 45;
const FN_PQC_AEAD_SEAL_AD: u32 = 46;
pub(crate) const FN_PQC_AEAD_VERIFY_AD: u32 = 47;
const FN_PQC_AEAD_OPEN_AD: u32 = 48;
const FN_BYTES_FROM_HEX: u32 = 49;
const FN_BYTES_TO_STR: u32 = 50;
const FN_STR_STARTS_WITH: u32 = 51;
const FN_STR_ENDS_WITH: u32 = 52;
const FN_STR_REPLACE: u32 = 53;
const FN_JSON_SET: u32 = 54;
const FN_VEC_POP: u32 = 55;
pub(crate) const FN_FORS_NODE: u32 = 56;
pub(crate) const FN_FORS_TREE: u32 = 57;
const FN_PQC_SIGN_PK: u32 = 58;
const FN_PQC_SIGN_SK: u32 = 59;
const FN_PQC_SIGN: u32 = 60;
const FN_PQC_SIGN_VERIFY: u32 = 61;
const FN_F64_TO_STR: u32 = 62;
pub(crate) const FN_KEM_POLY_MAC: u32 = 63;
pub(crate) const FN_KEM_SAMPLE_POLY: u32 = 64;
pub(crate) const FN_KEM_ENC_DEC_12: u32 = 65;
pub(crate) const FN_KEM_ENCRYPT_DET: u32 = 66;
pub(crate) const FN_KEM_KEYPAIR: u32 = 67;
const FN_PQC_KEM_PK: u32 = 68;
const FN_PQC_KEM_SK: u32 = 69;
const FN_PQC_KEM_ENCAPS: u32 = 70;
const FN_PQC_KEM_CT: u32 = 71;
const FN_PQC_KEM_SS: u32 = 72;
const FN_PQC_KEM_DECAPS: u32 = 73;
const FN_I64_CHECKED_ADD: u32 = 74;
const FN_I64_CHECKED_SUB: u32 = 75;
const FN_I64_CHECKED_MUL: u32 = 76;
const FN_I64_CHECKED_DIV: u32 = 77;
const FN_I64_CHECKED_REM: u32 = 78;
const BASE_USER_FN_IDX: u32 = 79;

const BASE_TYPE_COUNT: u32 = 25;

/// Emits a valid WebAssembly Preview 1 (`wasm32-wasip1`) binary module (`.wasm`)
/// exporting `memory` and `_start`, importing `wasi_snapshot_preview1` stdio, process, and fs ops.
pub fn emit_wasm32_wasip1(mir: &MirProgram) -> Result<Vec<u8>, Diagnostic> {
    emit_wasm32_with_opts(mir, false)
}

/// Emits an irreversible `--sealed` `wasm32-wasip1` binary module with control-flow
/// flattening (`br_table` state dispatcher) and automatic secret zeroization.
pub fn emit_wasm32_sealed(mir: &MirProgram) -> Result<Vec<u8>, Diagnostic> {
    emit_wasm32_with_opts(mir, true)
}

/// Emits a `wasm32-wasip1` binary module with optional `--sealed` control-flow flattening.
pub fn emit_wasm32_with_opts(mir: &MirProgram, sealed: bool) -> Result<Vec<u8>, Diagnostic> {
    let mut emitter = WasmEmitter {
        mir,
        sealed,
        data_bytes: Vec::new(),
        data_base: 1024,
        str_pool: BTreeMap::new(),
        fn_indices: BTreeMap::new(),
        table_slots: BTreeMap::new(),
        extra_types: Vec::new(),
        extra_imports: Vec::new(),
        extra_import_slots: BTreeMap::new(),
        extra_named_slots: BTreeMap::new(),
        base_extra_type_idx: BASE_TYPE_COUNT + mir.sutras.len() as u32,
        error: None,
    };
    emitter.build_module()
}

fn reachable_sutras(mir: &MirProgram, entry: SutraId) -> BTreeSet<SutraId> {
    let mut visited = BTreeSet::new();
    let mut stack = vec![entry];
    let map: BTreeMap<SutraId, &MirSutra> = mir.sutras.iter().map(|s| (s.id, s)).collect();
    while let Some(id) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        if let Some(s) = map.get(&id) {
            collect_block_calls(&s.body, &mut stack);
        }
    }
    visited
}

fn collect_block_calls(blk: &MirBlock, out: &mut Vec<SutraId>) {
    for node in &blk.nodes {
        collect_stmt_calls(&node.stmt, out);
    }
}

fn collect_stmt_calls(stmt: &MirStmt, out: &mut Vec<SutraId>) {
    match stmt {
        MirStmt::Let { init, .. } => collect_expr_calls(init, out),
        MirStmt::Assign { target, value, .. } => {
            collect_expr_calls(target, out);
            collect_expr_calls(value, out);
        }
        MirStmt::Phala { value: Some(v), .. }
        | MirStmt::Expr { expr: v, .. }
        | MirStmt::Assert { cond: v, .. } => collect_expr_calls(v, out),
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
        MirExprKind::MakeClosure { fn_id, .. } | MirExprKind::Spawn { fn_id, .. } => {
            out.push(*fn_id)
        }
        MirExprKind::CallClosure { callee, args } => {
            collect_expr_calls(callee, out);
            for a in args {
                collect_expr_calls(&a.expr, out);
            }
        }
        MirExprKind::CallExtern { args, .. } | MirExprKind::CallBuiltin { args, .. } => {
            for a in args {
                collect_expr_calls(&a.expr, out);
            }
        }
        MirExprKind::ConstructVariant { args, .. } | MirExprKind::ArrayLit(args) => {
            for e in args {
                collect_expr_calls(e, out);
            }
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, e) in fields {
                collect_expr_calls(e, out);
            }
        }
        MirExprKind::RoleTagged { expr: e, .. }
        | MirExprKind::VariantTag(e)
        | MirExprKind::VariantField { expr: e, .. }
        | MirExprKind::FieldAccess { base: e, .. }
        | MirExprKind::Unary { expr: e, .. }
        | MirExprKind::Cast { expr: e, .. } => collect_expr_calls(e, out),
        MirExprKind::Index { base, index } => {
            collect_expr_calls(base, out);
            collect_expr_calls(index, out);
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            collect_expr_calls(lhs, out);
            collect_expr_calls(rhs, out);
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

struct ExtraWasmImport {
    module: String,
    name: String,
    type_idx: u32,
}

struct WasmEmitter<'a> {
    mir: &'a MirProgram,
    sealed: bool,
    data_bytes: Vec<u8>,
    data_base: u32,
    str_pool: BTreeMap<Vec<u8>, (u32, u32)>,
    fn_indices: BTreeMap<SutraId, u32>,
    table_slots: BTreeMap<SutraId, u32>,
    extra_types: Vec<(Vec<u8>, Vec<u8>)>,
    extra_imports: Vec<ExtraWasmImport>,
    extra_import_slots: BTreeMap<usize, u32>,
    extra_named_slots: BTreeMap<(&'static str, &'static str), u32>,
    base_extra_type_idx: u32,
    error: Option<Diagnostic>,
}

impl<'a> WasmEmitter<'a> {
    fn intern_bytes(&mut self, bytes: &[u8]) -> (u32, u32) {
        if let Some(&entry) = self.str_pool.get(bytes) {
            return entry;
        }
        let ptr = self.data_base + self.data_bytes.len() as u32;
        let len = bytes.len() as u32;
        self.data_bytes.extend_from_slice(bytes);
        self.str_pool.insert(bytes.to_vec(), (ptr, len));
        (ptr, len)
    }

    fn intern_extra_type(&mut self, params: Vec<u8>, results: Vec<u8>) -> u32 {
        if let Some(pos) = self
            .extra_types
            .iter()
            .position(|(p, r)| p == &params && r == &results)
        {
            return self.base_extra_type_idx + pos as u32;
        }
        let idx = self.base_extra_type_idx + self.extra_types.len() as u32;
        self.extra_types.push((params, results));
        idx
    }

    fn ensure_host_import(
        &mut self,
        module: &'static str,
        name: &'static str,
        params: Vec<u8>,
        results: Vec<u8>,
    ) -> u32 {
        if let Some(&slot) = self.extra_named_slots.get(&(module, name)) {
            return u32::MAX - slot;
        }
        let tidx = self.intern_extra_type(params, results);
        let slot = self.extra_imports.len() as u32;
        self.extra_imports.push(ExtraWasmImport {
            module: module.to_string(),
            name: name.to_string(),
            type_idx: tidx,
        });
        self.extra_named_slots.insert((module, name), slot);
        u32::MAX - slot
    }

    fn build_module(&mut self) -> Result<Vec<u8>, Diagnostic> {
        let mut main_sutra: Option<(SutraId, u32, Ty)> = None;
        for (i, s) in self.mir.sutras.iter().enumerate() {
            let idx = BASE_USER_FN_IDX + i as u32;
            self.fn_indices.insert(s.id, idx);
            self.table_slots.insert(s.id, i as u32);
            if s.name == "main" && !s.is_closure_fn {
                main_sutra = Some((s.id, idx, s.ret_ty.clone()));
            }
        }
        let Some((main_id, main_idx, main_ret_ty)) = main_sutra else {
            return Err(Diagnostic::error(
                "E_WASM_NO_MAIN",
                "missing `sutra main` for wasm32-wasip1 target",
                None,
            ));
        };
        let start_fn_idx = BASE_USER_FN_IDX + self.mir.sutras.len() as u32;

        // Pre-intern standard WASI strings before compiling user code
        let (nl_ptr, nl_len) = self.intern_bytes(b"\n");
        let (true_ptr, true_len) = self.intern_bytes(b"true");
        let (false_ptr, false_len) = self.intern_bytes(b"false");
        let (nan_ptr, nan_len) = self.intern_bytes(b"NaN");
        let (inf_ptr, inf_len) = self.intern_bytes(b"inf");
        let (ninf_ptr, ninf_len) = self.intern_bytes(b"-inf");
        let (zero_f_ptr, zero_f_len) = self.intern_bytes(b"0.0");

        let mut pqc_tbl = Vec::with_capacity(256);
        let rc_vals: [u64; 24] = [
            0x0000_0000_0000_0001,
            0x0000_0000_0000_8082,
            0x8000_0000_0000_808a,
            0x8000_0000_8000_8000,
            0x0000_0000_0000_808b,
            0x0000_0000_8000_0001,
            0x8000_0000_8000_8081,
            0x8000_0000_0000_8009,
            0x0000_0000_0000_008a,
            0x0000_0000_0000_0088,
            0x0000_0000_8000_8009,
            0x0000_0000_8000_000a,
            0x0000_0000_8000_808b,
            0x8000_0000_0000_008b,
            0x8000_0000_0000_8089,
            0x8000_0000_0000_8003,
            0x8000_0000_0000_8002,
            0x8000_0000_0000_0080,
            0x0000_0000_0000_800a,
            0x8000_0000_8000_000a,
            0x8000_0000_8000_8081,
            0x8000_0000_0000_8080,
            0x0000_0000_8000_0001,
            0x8000_0000_8000_8008,
        ];
        for rc in rc_vals {
            pqc_tbl.extend_from_slice(&rc.to_le_bytes());
        }
        pqc_tbl.extend_from_slice(&[
            1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20,
            44,
        ]);
        pqc_tbl.extend_from_slice(&[
            10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
        ]);
        pqc_tbl.extend_from_slice(b"0123456789abcdef");
        pqc_tbl.extend_from_slice(b"VYAK-PQC-KDF-v1\0"); // offset 256..272
        pqc_tbl.extend_from_slice(b"VYAK-AEAD-ENC\0"); // offset 272..286
        pqc_tbl.extend_from_slice(b"VYAK-AEAD-MAC\0"); // offset 286..300
        pqc_tbl.extend_from_slice(b"VYAK-FORS-LEAF"); // offset 300..314
        pqc_tbl.extend_from_slice(b"VYAK-FORS-PUB"); // offset 314..327
        pqc_tbl.extend_from_slice(b"VYAK-FORS-NODE"); // offset 327..341
        pqc_tbl.extend_from_slice(b"VYAK-FORS-ROOT"); // offset 341..355
        pqc_tbl.extend_from_slice(b"VYAK-FORS-MSG"); // offset 355..368
        let (pqc_tbl_ptr, _) = self.intern_bytes(&pqc_tbl);

        let reachable = reachable_sutras(self.mir, main_id);
        let mut used_externs = BTreeSet::new();
        for s in &self.mir.sutras {
            if reachable.contains(&s.id) {
                collect_block_externs(&s.body, &mut used_externs);
            }
        }
        for ext_id in used_externs {
            if let Some(ex) = self.mir.extern_sutras.get(ext_id) {
                if !matches!(
                    ex.name.as_str(),
                    "abs" | "labs" | "fabs" | "sqrt" | "ceil" | "floor" | "round"
                ) {
                    let ps: Vec<u8> = ex.params.iter().map(|p| wasm_ty(&p.ty)).collect();
                    let rt = vec![wasm_ty(&ex.ret_ty)];
                    let tidx = self.intern_extra_type(ps, rt);
                    let module = if ex.abi == "C" {
                        "env".to_string()
                    } else {
                        ex.abi.clone()
                    };
                    let slot = self.extra_imports.len() as u32;
                    self.extra_import_slots.insert(ext_id, slot);
                    self.extra_imports.push(ExtraWasmImport {
                        module,
                        name: ex.name.clone(),
                        type_idx: tidx,
                    });
                }
            }
        }

        let mut user_bodies = Vec::with_capacity(self.mir.sutras.len());
        for s in &self.mir.sutras {
            let is_reach = reachable.contains(&s.id);
            user_bodies.push(
                self.compile_sutra(s, nl_ptr, nl_len, true_ptr, true_len, false_ptr, false_len),
            );
            if !is_reach {
                self.error = None;
            } else if let Some(err) = self.error.take() {
                return Err(err);
            }
        }

        let zero = self.intern_bytes(b"division by zero\n");
        let add_overflow = self.intern_bytes(b"integer overflow in i64 add\n");
        let sub_overflow = self.intern_bytes(b"integer overflow in i64 sub\n");
        let mul_overflow = self.intern_bytes(b"integer overflow in i64 mul\n");
        let div_overflow = self.intern_bytes(b"integer overflow in i64 div\n");
        let rem_overflow = self.intern_bytes(b"integer overflow in i64 rem\n");
        let heap_base = ((self.data_base + self.data_bytes.len() as u32 + 7) & !7).max(4096);

        let helper_bodies = vec![
            emit_print_str_helper(),
            emit_print_i64_helper(),
            emit_alloc_helper(),
            emit_str_concat_helper(),
            emit_vec_new_helper(),
            emit_vec_push_helper(),
            emit_vec_get_helper(),
            emit_vec_set_helper(),
            emit_print_f64_helper((nl_ptr, nl_len)),
            emit_file_exists_helper(),
            emit_write_file_helper(),
            emit_read_file_helper(),
            emit_delete_file_helper(),
            emit_create_dir_helper(),
            emit_json_quote_helper(),
            emit_json_skip_ws_helper(),
            emit_json_parse_val_helper(),
            emit_json_validate_helper(),
            emit_json_lookup_helper(),
            emit_pqc_ct_eq_helper(),
            emit_keccak_f1600_helper(pqc_tbl_ptr),
            emit_keccak_sponge_helper(),
            emit_to_hex_helper(pqc_tbl_ptr + 240),
            emit_from_hex_helper(),
            emit_pqc_sha3_256_helper(),
            emit_pqc_kdf_helper(pqc_tbl_ptr + 256),
            emit_pqc_aead_subkey_helper(pqc_tbl_ptr + 272, pqc_tbl_ptr + 286),
            emit_pqc_aead_seal_helper(false),
            emit_pqc_aead_verify_helper(false),
            emit_pqc_aead_open_helper(false),
            emit_str_contains_helper(),
            emit_str_trim_helper(),
            emit_str_split_helper(),
            emit_parse_i64_helper(),
            emit_i64_to_str_helper(),
            emit_pqc_hmac_sha3_256_helper(),
            emit_str_slice_helper(),
            emit_str_index_of_helper(),
            emit_bytes_get_helper(),
            emit_pqc_aead_seal_helper(true),
            emit_pqc_aead_verify_helper(true),
            emit_pqc_aead_open_helper(true),
            emit_bytes_from_hex_helper(),
            emit_bytes_to_str_helper(),
            emit_str_prefix_suffix_helper(false),
            emit_str_prefix_suffix_helper(true),
            emit_str_replace_helper(),
            emit_json_set_helper(),
            emit_vec_pop_helper(),
            emit_fors_node_helper(pqc_tbl_ptr + 327),
            emit_fors_tree_helper(pqc_tbl_ptr + 300, pqc_tbl_ptr + 314),
            emit_pqc_sign_pk_helper(pqc_tbl_ptr + 341),
            emit_pqc_sign_sk_helper(),
            emit_pqc_sign_helper(pqc_tbl_ptr + 300, pqc_tbl_ptr + 355),
            emit_pqc_sign_verify_helper(pqc_tbl_ptr + 314, pqc_tbl_ptr + 341, pqc_tbl_ptr + 355),
            emit_f64_to_str_helper(
                (nan_ptr, nan_len),
                (inf_ptr, inf_len),
                (ninf_ptr, ninf_len),
                (zero_f_ptr, zero_f_len),
            ),
            emit_kem_poly_mac_helper(),
            emit_kem_sample_poly_helper(),
            emit_kem_enc_dec_12_helper(),
            emit_kem_encrypt_det_helper(),
            emit_kem_keypair_helper(),
            emit_pqc_kem_key_helper(false),
            emit_pqc_kem_key_helper(true),
            emit_pqc_kem_encaps_helper(),
            emit_pqc_kem_split_helper(false),
            emit_pqc_kem_split_helper(true),
            emit_pqc_kem_decaps_helper(),
            emit_i64_checked_op_helper(0, add_overflow, zero),
            emit_i64_checked_op_helper(1, sub_overflow, zero),
            emit_i64_checked_op_helper(2, mul_overflow, zero),
            emit_i64_checked_op_helper(3, div_overflow, zero),
            emit_i64_checked_op_helper(4, rem_overflow, zero),
        ];
        let start_body = emit_start_wrapper(main_idx, &main_ret_ty);

        let mut wasm = Vec::new();
        wasm.extend_from_slice(b"\0asm\x01\x00\x00\x00");

        // Section 1: Type
        // 0..19 fixed types (14 helpers + 4 imports + _start)
        let fixed_types: Vec<(&[u8], &[u8])> = vec![
            (&[0x7f, 0x7f, 0x7f, 0x7f], &[0x7f]), // 0: fd_write / fd_read
            (&[0x7f], &[]),                       // 1: proc_exit
            (&[0x7f, 0x7f], &[]),                 // 2: __wasi_print_str
            (&[0x7e, 0x7f], &[]),                 // 3: __wasi_print_i64
            (&[0x7f], &[0x7f]),                   // 4: __wasi_alloc / fd_close
            (&[0x7e, 0x7e], &[0x7e]),             // 5: __wasi_str_concat / vec_get
            (&[0x7e], &[0x7e]),                   // 6: vec_new / file_exists / read_file
            (&[0x7e, 0x7e], &[]),                 // 7: vec_push
            (&[0x7e, 0x7e, 0x7e], &[]),           // 8: vec_set
            (&[0x7c, 0x7f], &[]),                 // 9: __wasi_print_f64
            (&[], &[]),                           // 10: _start
            (
                &[0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f],
                &[0x7f],
            ), // 11: path_open
            (&[0x7f, 0x7f, 0x7f], &[0x7f]),       // 12: path_unlink_file / path_create_directory
            (&[0x7e, 0x7e, 0x7f], &[]),           // 13: write_file
            (&[0x7e], &[]),                       // 14: delete_file / create_dir
            (&[0x7f, 0x7f], &[0x7f]),             // 15: json_skip_ws / json_parse_val
            (&[0x7e, 0x7e, 0x7f], &[0x7e]),       // 16: json_lookup / aead_subkey
            (&[0x7e, 0x7e, 0x7e], &[0x7e]),       // 17: aead_seal / aead_verify / aead_open
            (&[0x7f, 0x7f, 0x7f, 0x7f, 0x7f], &[0x7f]), // 18: keccak_sponge
            (&[0x7e, 0x7e, 0x7e, 0x7e], &[0x7e]), // 19: aead_seal_ad / aead_verify_ad / aead_open_ad
            (&[0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f], &[]), // 20: fors_node
            (&[0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f], &[]), // 21: fors_tree
            (&[0x7c], &[0x7e]),                   // 22: f64_to_str
            (&[0x7f, 0x7f, 0x7f], &[]),           // 23: kem_poly_mac / kem_enc_dec_12
            (&[0x7f, 0x7f, 0x7f, 0x7f], &[]),     // 24: kem_encrypt_det / kem_keypair
        ];
        debug_assert_eq!(fixed_types.len() as u32, BASE_TYPE_COUNT);

        let mut types_sec = Vec::new();
        let total_types = BASE_TYPE_COUNT as usize + self.mir.sutras.len() + self.extra_types.len();
        write_uleb(&mut types_sec, total_types as u32);
        for (ps, rt) in &fixed_types {
            write_func_type(&mut types_sec, ps, rt);
        }
        for s in &self.mir.sutras {
            let ps: Vec<u8> = s.params.iter().map(|p| wasm_ty(&p.ty)).collect();
            let rt = [wasm_ty(&s.ret_ty)];
            write_func_type(&mut types_sec, &ps, &rt);
        }
        for (ps, rt) in &self.extra_types {
            write_func_type(&mut types_sec, ps, rt);
        }
        write_section(&mut wasm, 1, &types_sec);

        // Section 2: Import (7 WASI functions + external WIT/Wasm imports)
        let imports: [(&str, u32); 7] = [
            ("fd_write", 0),
            ("proc_exit", 1),
            ("path_open", 11),
            ("fd_read", 0),
            ("fd_close", 4),
            ("path_unlink_file", 12),
            ("path_create_directory", 12),
        ];
        let imp_shift = self.extra_imports.len() as u32;
        let mut imp_sec = Vec::new();
        write_uleb(&mut imp_sec, imports.len() as u32 + imp_shift);
        for (name, tidx) in imports {
            write_str(&mut imp_sec, "wasi_snapshot_preview1");
            write_str(&mut imp_sec, name);
            imp_sec.push(0x00);
            write_uleb(&mut imp_sec, tidx);
        }
        for ex in &self.extra_imports {
            write_str(&mut imp_sec, &ex.module);
            write_str(&mut imp_sec, &ex.name);
            imp_sec.push(0x00);
            write_uleb(&mut imp_sec, ex.type_idx);
        }
        write_section(&mut wasm, 2, &imp_sec);

        // Section 3: Function
        let helper_type_indices: [u32; 72] = [
            2,  // print_str
            3,  // print_i64
            4,  // alloc
            5,  // str_concat
            6,  // vec_new
            7,  // vec_push
            5,  // vec_get
            8,  // vec_set
            9,  // print_f64
            6,  // file_exists
            13, // write_file
            6,  // read_file
            14, // delete_file
            14, // create_dir
            6,  // json_quote
            15, // json_skip_ws
            15, // json_parse_val
            6,  // json_validate
            16, // json_lookup
            5,  // pqc_ct_eq
            4,  // keccak_f1600
            18, // keccak_sponge
            6,  // to_hex
            6,  // from_hex
            6,  // pqc_sha3_256
            5,  // pqc_kdf
            16, // pqc_aead_subkey
            17, // pqc_aead_seal
            17, // pqc_aead_verify
            17, // pqc_aead_open
            5,  // str_contains
            6,  // str_trim
            5,  // str_split
            6,  // parse_i64
            6,  // i64_to_str
            5,  // pqc_hmac_sha3_256
            17, // str_slice
            5,  // str_index_of
            5,  // bytes_get
            19, // pqc_aead_seal_ad
            19, // pqc_aead_verify_ad
            19, // pqc_aead_open_ad
            6,  // bytes_from_hex
            6,  // bytes_to_str
            5,  // str_starts_with
            5,  // str_ends_with
            17, // str_replace
            17, // json_set
            6,  // vec_pop
            20, // fors_node
            21, // fors_tree
            6,  // pqc_sign_pk
            6,  // pqc_sign_sk
            5,  // pqc_sign
            17, // pqc_sign_verify
            22, // f64_to_str
            23, // kem_poly_mac
            21, // kem_sample_poly
            23, // kem_enc_dec_12
            24, // kem_encrypt_det
            24, // kem_keypair
            6,  // pqc_kem_pk
            6,  // pqc_kem_sk
            5,  // pqc_kem_encaps
            6,  // pqc_kem_ct
            6,  // pqc_kem_ss
            5,  // pqc_kem_decaps
            5,  // i64_checked_add
            5,  // i64_checked_sub
            5,  // i64_checked_mul
            5,  // i64_checked_div
            5,  // i64_checked_rem
        ];
        let mut fn_sec = Vec::new();
        let def_count = helper_type_indices.len() + self.mir.sutras.len() + 2;
        write_uleb(&mut fn_sec, def_count as u32);
        for &t in &helper_type_indices {
            write_uleb(&mut fn_sec, t);
        }
        for i in 0..self.mir.sutras.len() {
            write_uleb(&mut fn_sec, BASE_TYPE_COUNT + i as u32);
        }
        write_uleb(&mut fn_sec, 10); // _start
        write_uleb(&mut fn_sec, 0); // cabi_realloc: (i32, i32, i32, i32) -> i32
        write_section(&mut wasm, 3, &fn_sec);

        // Section 4: Table
        if !self.mir.sutras.is_empty() {
            let mut tbl_sec = Vec::new();
            write_uleb(&mut tbl_sec, 1);
            tbl_sec.push(0x70);
            tbl_sec.push(0x00);
            write_uleb(&mut tbl_sec, self.mir.sutras.len() as u32);
            write_section(&mut wasm, 4, &tbl_sec);
        }

        // Section 5: Memory
        let mut mem_sec = Vec::new();
        write_uleb(&mut mem_sec, 1);
        mem_sec.push(0x00);
        write_uleb(&mut mem_sec, 1);
        write_section(&mut wasm, 5, &mem_sec);

        // Section 6: Global
        // Global 0: mutable bump heap cursor
        // Global 1: immutable static heap_base boundary for safe heap memory.fill zeroization
        let mut glob_sec = Vec::new();
        write_uleb(&mut glob_sec, 2);
        glob_sec.push(0x7f);
        glob_sec.push(0x01);
        glob_sec.push(0x41);
        write_sleb(&mut glob_sec, heap_base as i64);
        glob_sec.push(0x0b);
        glob_sec.push(0x7f);
        glob_sec.push(0x00);
        glob_sec.push(0x41);
        write_sleb(&mut glob_sec, heap_base as i64);
        glob_sec.push(0x0b);
        write_section(&mut wasm, 6, &glob_sec);

        // Section 7: Export
        let cabi_realloc_fn_idx = start_fn_idx + 1;
        let mut exp_sec = Vec::new();
        write_uleb(&mut exp_sec, 3);
        write_str(&mut exp_sec, "memory");
        exp_sec.push(0x02);
        write_uleb(&mut exp_sec, 0);
        write_str(&mut exp_sec, "_start");
        exp_sec.push(0x00);
        write_uleb(&mut exp_sec, start_fn_idx + imp_shift);
        write_str(&mut exp_sec, "cabi_realloc");
        exp_sec.push(0x00);
        write_uleb(&mut exp_sec, cabi_realloc_fn_idx + imp_shift);
        write_section(&mut wasm, 7, &exp_sec);

        // Section 9: Element
        if !self.mir.sutras.is_empty() {
            let mut elem_sec = Vec::new();
            write_uleb(&mut elem_sec, 1);
            write_uleb(&mut elem_sec, 0);
            elem_sec.push(0x41);
            write_sleb(&mut elem_sec, 0);
            elem_sec.push(0x0b);
            write_uleb(&mut elem_sec, self.mir.sutras.len() as u32);
            for i in 0..self.mir.sutras.len() {
                write_uleb(&mut elem_sec, BASE_USER_FN_IDX + imp_shift + i as u32);
            }
            write_section(&mut wasm, 9, &elem_sec);
        }

        // Section 10: Code
        let cabi_realloc_body = vec![0x00, 0x20, 0x03, 0x10, FN_ALLOC as u8, 0x0b];
        let mut code_sec = Vec::new();
        write_uleb(&mut code_sec, def_count as u32);
        for body in &helper_bodies {
            let b = relocate_if_needed(body, imp_shift);
            write_bytes_vec(&mut code_sec, &b);
        }
        for body in &user_bodies {
            let b = relocate_if_needed(body, imp_shift);
            write_bytes_vec(&mut code_sec, &b);
        }
        let sbody = relocate_if_needed(&start_body, imp_shift);
        write_bytes_vec(&mut code_sec, &sbody);
        let rbody = relocate_if_needed(&cabi_realloc_body, imp_shift);
        write_bytes_vec(&mut code_sec, &rbody);
        write_section(&mut wasm, 10, &code_sec);

        // Section 11: Data
        if !self.data_bytes.is_empty() {
            let mut data_sec = Vec::new();
            write_uleb(&mut data_sec, 1);
            data_sec.push(0x00);
            data_sec.push(0x41);
            write_sleb(&mut data_sec, self.data_base as i64);
            data_sec.push(0x0b);
            write_bytes_vec(&mut data_sec, &self.data_bytes);
            write_section(&mut wasm, 11, &data_sec);
        }

        Ok(wasm)
    }

    #[allow(clippy::too_many_arguments)]
    fn compile_sutra(
        &mut self,
        s: &MirSutra,
        nl_ptr: u32,
        nl_len: u32,
        true_ptr: u32,
        true_len: u32,
        false_ptr: u32,
        false_len: u32,
    ) -> Vec<u8> {
        let mut locals: BTreeMap<String, (u32, u8)> = BTreeMap::new();
        let mut next_local = s.params.len() as u32;
        for (i, p) in s.params.iter().enumerate() {
            locals.insert(p.name.clone(), (i as u32, wasm_ty(&p.ty)));
        }

        let mut secret_map: BTreeMap<String, Ty> = BTreeMap::new();
        for p in &s.params {
            if p.is_secret {
                secret_map.insert(p.name.clone(), p.ty.clone());
            }
        }
        for l in &s.locals {
            if l.is_secret {
                secret_map.insert(l.name.clone(), l.ty.clone());
            }
        }
        let secret_vars: Vec<(String, Ty)> = secret_map.into_iter().collect();

        let sealed = self.sealed;
        let mut extra_locals: Vec<u8> = Vec::new();
        let mut code = Vec::new();
        let mut wc = WasmFnCtx {
            emitter: self,
            locals: &mut locals,
            next_local: &mut next_local,
            extra_locals: &mut extra_locals,
            code: &mut code,
            nl_ptr,
            nl_len,
            true_ptr,
            true_len,
            false_ptr,
            false_len,
            ret_ty: s.ret_ty.clone(),
            is_closure_fn: s.is_closure_fn,
            captured_names: s.captured_roles.iter().map(|(n, _, _)| n.clone()).collect(),
            secret_vars: secret_vars.clone(),
            conc_scopes: Vec::new(),
        };
        for l in &s.locals {
            wc.get_or_alloc_local(&l.name, wasm_ty(&l.ty));
        }
        for (name, ty) in &secret_vars {
            wc.get_or_alloc_local(name, wasm_ty(ty));
        }
        if sealed {
            wc.emit_sealed_body(&s.body, s.id, &s.name);
        } else {
            wc.emit_block(&s.body);
        }
        wc.emit_zeroize_secrets(None, None);
        if s.ret_ty == Ty::F64 {
            wc.code.push(0x44);
            wc.code.extend_from_slice(&0.0f64.to_le_bytes());
        } else {
            wc.code.push(0x42);
            write_sleb(wc.code, 0);
        }
        wc.code.push(0x0b);

        let mut body = Vec::new();
        write_uleb(&mut body, extra_locals.len() as u32);
        for t in &extra_locals {
            write_uleb(&mut body, 1);
            body.push(*t);
        }
        body.extend_from_slice(&code);
        body
    }
}

struct WasmFnCtx<'a, 'b> {
    emitter: &'a mut WasmEmitter<'b>,
    locals: &'a mut BTreeMap<String, (u32, u8)>,
    next_local: &'a mut u32,
    extra_locals: &'a mut Vec<u8>,
    code: &'a mut Vec<u8>,
    nl_ptr: u32,
    nl_len: u32,
    true_ptr: u32,
    true_len: u32,
    false_ptr: u32,
    false_len: u32,
    ret_ty: Ty,
    is_closure_fn: bool,
    captured_names: Vec<String>,
    secret_vars: Vec<(String, Ty)>,
    conc_scopes: Vec<u32>,
}

impl<'a, 'b> WasmFnCtx<'a, 'b> {
    fn get_or_alloc_local(&mut self, name: &str, wt: u8) -> u32 {
        if let Some(&(idx, _)) = self.locals.get(name) {
            return idx;
        }
        let idx = *self.next_local;
        *self.next_local += 1;
        self.extra_locals.push(wt);
        self.locals.insert(name.to_string(), (idx, wt));
        idx
    }

    fn fresh_local(&mut self, wt: u8) -> u32 {
        let idx = *self.next_local;
        *self.next_local += 1;
        self.extra_locals.push(wt);
        idx
    }

    fn emit_zeroize_secrets(&mut self, exclude_var: Option<&str>, ret_tmp: Option<u32>) {
        let vars = self.secret_vars.clone();
        for (name, ty) in vars {
            if exclude_var == Some(name.as_str()) {
                continue;
            }
            let Some(&(lidx, wt)) = self.locals.get(&name) else {
                continue;
            };
            match &ty {
                Ty::Str | Ty::Bytes => {
                    let ptr_l = self.fresh_local(0x7f);
                    let len_l = self.fresh_local(0x7f);
                    // ptr = (local >> 32) as i32
                    self.code.push(0x20);
                    write_uleb(self.code, lidx);
                    self.code.extend_from_slice(&[0x42, 0x20, 0x88, 0xa7, 0x21]);
                    write_uleb(self.code, ptr_l);
                    // len = local as i32
                    self.code.push(0x20);
                    write_uleb(self.code, lidx);
                    self.code.extend_from_slice(&[0xa7, 0x21]);
                    write_uleb(self.code, len_l);
                    // Only wipe heap allocations (ptr >=u Global 1 (heap_base))
                    self.code.push(0x20);
                    write_uleb(self.code, ptr_l);
                    self.code.extend_from_slice(&[0x23, 0x01, 0x4f]); // ptr >=u Global[1]
                    self.code.push(0x20);
                    write_uleb(self.code, len_l);
                    self.code.extend_from_slice(&[0x41, 0x00, 0x4b, 0x71]); // len >u 0 && ...
                    if let Some(rt) = ret_tmp {
                        if matches!(self.ret_ty, Ty::Str | Ty::Bytes) {
                            let ret_ptr_l = self.fresh_local(0x7f);
                            self.code.push(0x20);
                            write_uleb(self.code, rt);
                            self.code.extend_from_slice(&[0x42, 0x20, 0x88, 0xa7, 0x21]);
                            write_uleb(self.code, ret_ptr_l);
                            self.code.push(0x20);
                            write_uleb(self.code, ptr_l);
                            self.code.push(0x20);
                            write_uleb(self.code, ret_ptr_l);
                            self.code.extend_from_slice(&[0x47, 0x71]); // ptr_l != ret_ptr_l && ...
                        }
                    }
                    self.code.extend_from_slice(&[0x04, 0x40]); // if
                    self.code.push(0x20);
                    write_uleb(self.code, ptr_l);
                    self.code.extend_from_slice(&[0x41, 0x00]);
                    self.code.push(0x20);
                    write_uleb(self.code, len_l);
                    self.code.extend_from_slice(&[0xfc, 0x0b, 0x00, 0x0b]); // memory.fill 0; end
                }
                Ty::Gana(gid) => {
                    let size = (self.emitter.mir.ganas[gid.0].fields.len().max(1) * 8) as i32;
                    let ptr_l = self.fresh_local(0x7f);
                    self.code.push(0x20);
                    write_uleb(self.code, lidx);
                    self.code.extend_from_slice(&[0xa7, 0x21]);
                    write_uleb(self.code, ptr_l);
                    self.code.push(0x20);
                    write_uleb(self.code, ptr_l);
                    self.code.extend_from_slice(&[0x23, 0x01, 0x4f]);
                    if let Some(rt) = ret_tmp {
                        if matches!(self.ret_ty, Ty::Gana(_)) {
                            let ret_ptr_l = self.fresh_local(0x7f);
                            self.code.push(0x20);
                            write_uleb(self.code, rt);
                            self.code.extend_from_slice(&[0xa7, 0x21]);
                            write_uleb(self.code, ret_ptr_l);
                            self.code.push(0x20);
                            write_uleb(self.code, ptr_l);
                            self.code.push(0x20);
                            write_uleb(self.code, ret_ptr_l);
                            self.code.extend_from_slice(&[0x47, 0x71]);
                        }
                    }
                    self.code.extend_from_slice(&[0x04, 0x40]);
                    self.code.push(0x20);
                    write_uleb(self.code, ptr_l);
                    self.code.extend_from_slice(&[0x41, 0x00, 0x41]);
                    write_sleb(self.code, i64::from(size));
                    self.code.extend_from_slice(&[0xfc, 0x0b, 0x00, 0x0b]);
                }
                Ty::Array(_, arr_len) => {
                    let size = ((*arr_len).max(1) * 8) as i32;
                    let ptr_l = self.fresh_local(0x7f);
                    self.code.push(0x20);
                    write_uleb(self.code, lidx);
                    self.code.extend_from_slice(&[0xa7, 0x21]);
                    write_uleb(self.code, ptr_l);
                    self.code.push(0x20);
                    write_uleb(self.code, ptr_l);
                    self.code.extend_from_slice(&[0x23, 0x01, 0x4f]);
                    if let Some(rt) = ret_tmp {
                        if matches!(self.ret_ty, Ty::Array(_, _)) {
                            let ret_ptr_l = self.fresh_local(0x7f);
                            self.code.push(0x20);
                            write_uleb(self.code, rt);
                            self.code.extend_from_slice(&[0xa7, 0x21]);
                            write_uleb(self.code, ret_ptr_l);
                            self.code.push(0x20);
                            write_uleb(self.code, ptr_l);
                            self.code.push(0x20);
                            write_uleb(self.code, ret_ptr_l);
                            self.code.extend_from_slice(&[0x47, 0x71]);
                        }
                    }
                    self.code.extend_from_slice(&[0x04, 0x40]);
                    self.code.push(0x20);
                    write_uleb(self.code, ptr_l);
                    self.code.extend_from_slice(&[0x41, 0x00, 0x41]);
                    write_sleb(self.code, i64::from(size));
                    self.code.extend_from_slice(&[0xfc, 0x0b, 0x00, 0x0b]);
                }
                _ => {}
            }
            if wt == 0x7c {
                self.code.push(0x44);
                wc_f64(self.code, 0.0);
            } else {
                self.code.push(0x42);
                write_sleb(self.code, 0);
            }
            self.code.push(0x21);
            write_uleb(self.code, lidx);
        }
    }

    fn emit_phala_with_zeroize(&mut self, value: Option<&MirExpr>) {
        let ret_tmp = self.fresh_local(wasm_ty(&self.ret_ty));
        let exclude = value.and_then(extract_ret_var_name);
        if let Some(v) = value {
            self.emit_expr(v);
        } else if self.ret_ty == Ty::F64 {
            self.code.push(0x44);
            wc_f64(self.code, 0.0);
        } else {
            self.code.push(0x42);
            write_sleb(self.code, 0);
        }
        self.code.push(0x21);
        write_uleb(self.code, ret_tmp);
        let scopes = self.conc_scopes.clone();
        if !scopes.is_empty() {
            let exit_fn =
                self.emitter
                    .ensure_host_import("vyak_conc", "scope_exit", vec![0x7e], vec![]);
            for sid_l in scopes.into_iter().rev() {
                self.code.push(0x20);
                write_uleb(self.code, sid_l);
                self.code.push(0x10);
                write_uleb(self.code, exit_fn);
            }
        }
        self.emit_zeroize_secrets(exclude, Some(ret_tmp));
        self.code.push(0x20);
        write_uleb(self.code, ret_tmp);
        self.code.push(0x0f);
    }

    fn emit_sealed_body(&mut self, blk: &MirBlock, sutra_id: SutraId, sutra_name: &str) {
        let mut cfg: Vec<SealedCfgBlock<'_>> = Vec::new();
        let done_id = cfg.len();
        cfg.push(SealedCfgBlock {
            stmts: Vec::new(),
            term: SealedCfgTerm::Return(None),
            sched_tick: false,
        });
        let entry = lower_mir_block_to_cfg(blk, done_id, &mut cfg);
        for b in &cfg {
            for stmt in &b.stmts {
                if let MirStmt::Let { name, ty, .. } = stmt {
                    self.get_or_alloc_local(name, wasm_ty(ty));
                }
            }
        }
        let n = cfg.len();

        // Deterministic seeded state permutation via SHA3-256
        let seed_tag = format!("VYAK-SEALED-CFF-{}-{sutra_name}", sutra_id.0);
        let mut order: Vec<usize> = (0..n).collect();
        let mut seed = pqc::sha3_256_bytes(seed_tag.as_bytes());
        for i in (1..n).rev() {
            seed = pqc::sha3_256_bytes(&seed);
            let rnd = u64::from_le_bytes(seed[0..8].try_into().expect("8B"));
            let j = (rnd as usize) % (i + 1);
            order.swap(i, j);
        }
        let mut perm = vec![0usize; n];
        for (phys_idx, &orig_idx) in order.iter().enumerate() {
            perm[orig_idx] = phys_idx;
        }

        let state_l = self.fresh_local(0x7f);
        self.code.push(0x41);
        write_sleb(self.code, perm[entry] as i64);
        self.code.push(0x21);
        write_uleb(self.code, state_l);

        // loop $dispatch
        self.code.extend_from_slice(&[0x03, 0x40]);
        for _ in 0..n {
            self.code.extend_from_slice(&[0x02, 0x40]); // block $case_k
        }
        self.code.extend_from_slice(&[0x02, 0x40]); // block $default

        self.code.push(0x20);
        write_uleb(self.code, state_l);
        self.code.push(0x0e); // br_table
        write_uleb(self.code, n as u32);
        for k in 0..n {
            write_uleb(self.code, (k + 1) as u32);
        }
        write_uleb(self.code, 0); // default -> $default
        self.code.push(0x0b); // end $default
        self.code.push(0x00); // unreachable

        for (k, &orig_idx) in order.iter().enumerate() {
            self.code.push(0x0b); // end $case_k
            if cfg[orig_idx].sched_tick {
                let tick_fn =
                    self.emitter
                        .ensure_host_import("vyak_conc", "sched_tick", vec![], vec![]);
                self.code.push(0x10);
                write_uleb(self.code, tick_fn);
            }
            let stmts: Vec<_> = cfg[orig_idx].stmts.clone();
            let term = cfg[orig_idx].term.clone();
            for stmt in stmts {
                self.emit_stmt(stmt);
            }
            let loop_depth = (n - 1 - k) as u32;
            match term {
                SealedCfgTerm::Jump(next) => {
                    self.code.push(0x41);
                    write_sleb(self.code, perm[next] as i64);
                    self.code.push(0x21);
                    write_uleb(self.code, state_l);
                    self.code.push(0x0c);
                    write_uleb(self.code, loop_depth);
                }
                SealedCfgTerm::Branch {
                    cond,
                    then_state,
                    else_state,
                } => {
                    self.code.push(0x41);
                    write_sleb(self.code, perm[then_state] as i64);
                    self.code.push(0x41);
                    write_sleb(self.code, perm[else_state] as i64);
                    self.emit_expr(cond);
                    self.code.extend_from_slice(&[0x42, 0x00, 0x52, 0x1b]); // select
                    self.code.push(0x21);
                    write_uleb(self.code, state_l);
                    self.code.push(0x0c);
                    write_uleb(self.code, loop_depth);
                }
                SealedCfgTerm::Return(val_opt) => {
                    self.emit_phala_with_zeroize(val_opt);
                }
            }
        }
        self.code.push(0x0b); // end $dispatch
    }

    fn emit_block(&mut self, blk: &MirBlock) {
        let order: Vec<usize> = if blk.dag.topo_order.len() == blk.nodes.len() {
            blk.dag.topo_order.clone()
        } else {
            (0..blk.nodes.len()).collect()
        };
        for idx in order {
            self.emit_stmt(&blk.nodes[idx].stmt);
        }
    }

    fn emit_stmt(&mut self, stmt: &MirStmt) {
        match stmt {
            MirStmt::Let { name, ty, init, .. } => {
                self.emit_expr(init);
                let l = self.get_or_alloc_local(name, wasm_ty(ty));
                self.code.push(0x21);
                write_uleb(self.code, l);
            }
            MirStmt::Assign { target, value, .. } => {
                self.emit_assign(target, value);
            }
            MirStmt::Phala { value, .. } => {
                self.emit_phala_with_zeroize(value.as_ref());
            }
            MirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                ..
            } => {
                self.emit_expr(cond);
                self.code.push(0x42);
                write_sleb(self.code, 0);
                self.code.push(0x52);
                self.code.push(0x04);
                self.code.push(0x40);
                self.emit_block(then_blk);
                if let Some(eb) = else_blk {
                    self.code.push(0x05);
                    self.emit_block(eb);
                }
                self.code.push(0x0b);
            }
            MirStmt::Chakra { cond, body, .. } => {
                let tick_fn =
                    self.emitter
                        .ensure_host_import("vyak_conc", "sched_tick", vec![], vec![]);
                self.code.push(0x02);
                self.code.push(0x40);
                self.code.push(0x03);
                self.code.push(0x40);
                self.code.push(0x10);
                write_uleb(self.code, tick_fn);
                self.emit_expr(cond);
                self.code.push(0x50);
                self.code.push(0x0d);
                write_uleb(self.code, 1);
                self.emit_block(body);
                self.code.push(0x0c);
                write_uleb(self.code, 0);
                self.code.push(0x0b);
                self.code.push(0x0b);
            }
            MirStmt::Expr { expr, .. } => {
                self.emit_expr(expr);
                self.code.push(0x1a);
            }
            MirStmt::Assert { cond, message, .. } => {
                self.emit_expr(cond);
                // Trap if cond == 0: write message to stderr (fd=2) and exit(101)
                self.code.extend_from_slice(&[0x50, 0x04, 0x40]);
                let mut msg = message.clone();
                msg.push('\n');
                let diagnostic = self.emitter.intern_bytes(msg.as_bytes());
                emit_panic(self.code, diagnostic);
                self.code.push(0x0b);
            }
            MirStmt::Scope { body, .. } => {
                let enter_fn =
                    self.emitter
                        .ensure_host_import("vyak_conc", "scope_enter", vec![], vec![0x7e]);
                let sid_l = self.fresh_local(0x7e);
                self.code.push(0x10);
                write_uleb(self.code, enter_fn);
                self.code.push(0x21);
                write_uleb(self.code, sid_l);
                self.conc_scopes.push(sid_l);
                self.emit_block(body);
                self.conc_scopes.pop();
                let exit_fn =
                    self.emitter
                        .ensure_host_import("vyak_conc", "scope_exit", vec![0x7e], vec![]);
                self.code.push(0x20);
                write_uleb(self.code, sid_l);
                self.code.push(0x10);
                write_uleb(self.code, exit_fn);
            }
        }
    }

    fn emit_assign(&mut self, target: &MirExpr, value: &MirExpr) {
        match &target.kind {
            MirExprKind::Var(name) => {
                self.emit_expr(value);
                let l = self.get_or_alloc_local(name, wasm_ty(&value.ty));
                self.code.push(0x21);
                write_uleb(self.code, l);
            }
            MirExprKind::RoleTagged { expr: inner, .. } => self.emit_assign(inner, value),
            MirExprKind::FieldAccess { base, field } => {
                let fidx = if let Ty::Gana(gid) = &base.ty {
                    self.emitter.mir.ganas[gid.0]
                        .fields
                        .iter()
                        .position(|(n, _)| n == field)
                        .unwrap_or(0)
                } else {
                    0
                };
                self.emit_expr(base);
                self.code.push(0xa7); // i32.wrap_i64
                self.emit_expr(value);
                if value.ty == Ty::F64 {
                    self.code.push(0xbd);
                }
                self.code.push(0x37); // i64.store
                self.code.push(0x03);
                write_uleb(self.code, (fidx * 8) as u32);
            }
            MirExprKind::Index { base, index } => {
                if matches!(base.ty, Ty::Vec(_)) {
                    self.emit_expr(base);
                    self.emit_expr(index);
                    self.emit_expr(value);
                    if value.ty == Ty::F64 {
                        self.code.push(0xbd);
                    }
                    self.code.push(0x10);
                    write_uleb(self.code, FN_VEC_SET);
                } else {
                    self.emit_expr(base);
                    if let (Ty::Array(_, len), MirExprKind::Int(k)) = (&base.ty, &index.kind) {
                        if *k >= 0 && (*k as usize) < *len {
                            if let Some(byte_off) =
                                k.checked_mul(8).and_then(|b| i32::try_from(b).ok())
                            {
                                self.code.push(0xa7);
                                self.emit_expr(value);
                                if value.ty == Ty::F64 {
                                    self.code.push(0xbd);
                                }
                                self.code.push(0x37);
                                self.code.push(0x03);
                                write_uleb(self.code, byte_off as u32);
                                return;
                            }
                        }
                    }
                    let base_l = self.fresh_local(0x7f);
                    self.code.push(0xa7);
                    self.code.push(0x21);
                    write_uleb(self.code, base_l);

                    self.emit_expr(index);
                    let idx_l = self.fresh_local(0x7e);
                    self.code.push(0x21);
                    write_uleb(self.code, idx_l);

                    if let Ty::Array(_, len) = &base.ty {
                        self.code.push(0x20);
                        write_uleb(self.code, idx_l);
                        self.code.push(0x42);
                        write_sleb(self.code, 0);
                        self.code.push(0x53);
                        self.code.push(0x20);
                        write_uleb(self.code, idx_l);
                        self.code.push(0x42);
                        write_sleb(self.code, *len as i64);
                        self.code.push(0x59);
                        self.code.push(0x72);
                        self.code.push(0x04);
                        self.code.push(0x40);
                        self.code.push(0x41);
                        write_sleb(self.code, 101);
                        self.code.push(0x10);
                        write_uleb(self.code, FN_PROC_EXIT);
                        self.code.push(0x0b);
                    }

                    // addr = base_l + i32.wrap_i64(idx_l) * 8
                    self.code.push(0x20);
                    write_uleb(self.code, base_l);
                    self.code.push(0x20);
                    write_uleb(self.code, idx_l);
                    self.code.push(0xa7);
                    self.code.push(0x41);
                    write_sleb(self.code, 8);
                    self.code.push(0x6c);
                    self.code.push(0x6a);

                    self.emit_expr(value);
                    if value.ty == Ty::F64 {
                        self.code.push(0xbd);
                    }
                    self.code.push(0x37); // i64.store offset=0
                    self.code.push(0x03);
                    write_uleb(self.code, 0);
                }
            }
            _ => {
                self.emit_expr(value);
                self.code.push(0x1a);
            }
        }
    }

    fn emit_store_slot(&mut self, ptr_local: u32, byte_offset: u32, val_expr: &MirExpr) {
        self.code.push(0x20);
        write_uleb(self.code, ptr_local);
        self.emit_expr(val_expr);
        if val_expr.ty == Ty::F64 {
            self.code.push(0xbd);
        }
        self.code.push(0x37);
        self.code.push(0x03);
        write_uleb(self.code, byte_offset);
    }

    fn emit_expr(&mut self, expr: &MirExpr) {
        match &expr.kind {
            MirExprKind::Int(v) => {
                self.code.push(0x42);
                write_sleb(self.code, *v);
            }
            MirExprKind::Float(v) => {
                self.code.push(0x44);
                wc_f64(self.code, *v);
            }
            MirExprKind::Bool(b) => {
                self.code.push(0x42);
                write_sleb(self.code, i64::from(*b));
            }
            MirExprKind::Unit => {
                self.code.push(0x42);
                write_sleb(self.code, 0);
            }
            MirExprKind::Str(s) => {
                let (ptr, len) = self.emitter.intern_bytes(s.as_bytes());
                let packed = ((ptr as i64) << 32) | (len as i64);
                self.code.push(0x42);
                write_sleb(self.code, packed);
            }
            MirExprKind::Bytes(b) => {
                let (ptr, len) = self.emitter.intern_bytes(b);
                let packed = ((ptr as i64) << 32) | (len as i64);
                self.code.push(0x42);
                write_sleb(self.code, packed);
            }
            MirExprKind::Var(name) => {
                if let Some(&(idx, _)) = self.locals.get(name) {
                    self.code.push(0x20);
                    write_uleb(self.code, idx);
                } else {
                    if self.is_closure_fn {
                        if let Some(cap_idx) = self.captured_names.iter().position(|n| n == name) {
                            if let Some(&(env_idx, _)) = self.locals.get("__env") {
                                self.code.push(0x20);
                                write_uleb(self.code, env_idx);
                                self.code.push(0xa7);
                                self.code.push(0x29);
                                self.code.push(0x03);
                                write_uleb(self.code, (cap_idx * 8) as u32);
                                if expr.ty == Ty::F64 {
                                    self.code.push(0xbf);
                                }
                                return;
                            }
                        }
                    }
                    if let Some(val) = self
                        .emitter
                        .mir
                        .consts
                        .iter()
                        .find(|c| &c.name == name)
                        .map(|c| c.value.clone())
                    {
                        match val {
                            ConstVal::Int(v) => {
                                self.code.push(0x42);
                                write_sleb(self.code, v);
                            }
                            ConstVal::Float(v) => {
                                self.code.push(0x44);
                                wc_f64(self.code, v);
                            }
                            ConstVal::Bool(b) => {
                                self.code.push(0x42);
                                write_sleb(self.code, i64::from(b));
                            }
                            ConstVal::Str(s) => {
                                let (ptr, len) = self.emitter.intern_bytes(s.as_bytes());
                                let packed = ((ptr as i64) << 32) | (len as i64);
                                self.code.push(0x42);
                                write_sleb(self.code, packed);
                            }
                        }
                    } else {
                        self.code.push(0x42);
                        write_sleb(self.code, 0);
                    }
                }
            }
            MirExprKind::RoleTagged { expr: inner, .. } => self.emit_expr(inner),
            MirExprKind::CallSutra { sutra_id, args } => {
                for a in args {
                    self.emit_expr(&a.expr);
                }
                let fidx = self.emitter.fn_indices[sutra_id];
                self.code.push(0x10);
                write_uleb(self.code, fidx);
            }
            MirExprKind::CallExtern {
                extern_id,
                name,
                args,
            } => {
                for a in args {
                    self.emit_expr(&a.expr);
                }
                match name.as_str() {
                    "abs" | "labs" => {
                        let tmp = self.fresh_local(0x7e);
                        self.code.push(0x21);
                        write_uleb(self.code, tmp);
                        self.code.push(0x20);
                        write_uleb(self.code, tmp);
                        self.code.push(0x42);
                        write_sleb(self.code, 0);
                        self.code.push(0x53);
                        self.code.push(0x04);
                        self.code.push(0x7e);
                        self.code.push(0x42);
                        write_sleb(self.code, 0);
                        self.code.push(0x20);
                        write_uleb(self.code, tmp);
                        self.code.push(0x7d);
                        self.code.push(0x05);
                        self.code.push(0x20);
                        write_uleb(self.code, tmp);
                        self.code.push(0x0b);
                    }
                    "fabs" => self.code.push(0x99),
                    "sqrt" => self.code.push(0x9f),
                    "ceil" => self.code.push(0x9b),
                    "floor" => self.code.push(0x9c),
                    "round" => self.code.push(0x9e),
                    _ => {
                        if let Some(&slot) = self.emitter.extra_import_slots.get(extern_id) {
                            self.code.push(0x10);
                            write_uleb(self.code, u32::MAX - slot);
                        } else {
                            if self.emitter.error.is_none() {
                                self.emitter.error = Some(Diagnostic::error(
                                    "E_WASM_UNSUPPORTED",
                                    format!("unlinked extern `{name}` on wasm32-wasip1"),
                                    Some(expr.span),
                                ));
                            }
                            for _ in args {
                                self.code.push(0x1a);
                            }
                            if expr.ty == Ty::F64 {
                                self.code.push(0x44);
                                wc_f64(self.code, 0.0);
                            } else {
                                self.code.push(0x42);
                                write_sleb(self.code, 0);
                            }
                        }
                    }
                }
            }
            MirExprKind::CallBuiltin { builtin, args } => {
                self.emit_builtin(*builtin, args, &expr.ty);
            }
            MirExprKind::MakeClosure {
                fn_id, captures, ..
            } => {
                let env_sz = (captures.len().max(1) * 8) as i64;
                self.code.push(0x41);
                write_sleb(self.code, env_sz);
                self.code.push(0x10);
                write_uleb(self.code, FN_ALLOC);
                let env_ptr = self.fresh_local(0x7f);
                self.code.push(0x21);
                write_uleb(self.code, env_ptr);

                for (cap_idx, (cname, _, cty)) in captures.iter().enumerate() {
                    self.code.push(0x20);
                    write_uleb(self.code, env_ptr);
                    if let Some(&(lidx, _)) = self.locals.get(cname) {
                        self.code.push(0x20);
                        write_uleb(self.code, lidx);
                    } else {
                        self.code.push(0x42);
                        write_sleb(self.code, 0);
                    }
                    if *cty == Ty::F64 {
                        self.code.push(0xbd);
                    }
                    self.code.push(0x37);
                    self.code.push(0x03);
                    write_uleb(self.code, (cap_idx * 8) as u32);
                }

                self.code.push(0x41);
                write_sleb(self.code, 16);
                self.code.push(0x10);
                write_uleb(self.code, FN_ALLOC);
                let cl_ptr = self.fresh_local(0x7f);
                self.code.push(0x21);
                write_uleb(self.code, cl_ptr);

                let slot = self.emitter.table_slots[fn_id];
                self.code.push(0x20);
                write_uleb(self.code, cl_ptr);
                self.code.push(0x42);
                write_sleb(self.code, i64::from(slot));
                self.code.push(0x37);
                self.code.push(0x03);
                write_uleb(self.code, 0);

                self.code.push(0x20);
                write_uleb(self.code, cl_ptr);
                self.code.push(0x20);
                write_uleb(self.code, env_ptr);
                self.code.push(0xad);
                self.code.push(0x37);
                self.code.push(0x03);
                write_uleb(self.code, 8);

                self.code.push(0x20);
                write_uleb(self.code, cl_ptr);
                self.code.push(0xad);
            }
            MirExprKind::CallClosure { callee, args } => {
                self.emit_expr(callee);
                self.code.push(0xa7);
                let cl_ptr = self.fresh_local(0x7f);
                self.code.push(0x21);
                write_uleb(self.code, cl_ptr);

                self.code.push(0x20);
                write_uleb(self.code, cl_ptr);
                self.code.push(0x29);
                self.code.push(0x03);
                write_uleb(self.code, 8);

                let mut params_ty = vec![0x7e];
                for a in args {
                    params_ty.push(wasm_ty(&a.expr.ty));
                    self.emit_expr(&a.expr);
                }
                let type_idx = self
                    .emitter
                    .intern_extra_type(params_ty, vec![wasm_ty(&expr.ty)]);

                self.code.push(0x20);
                write_uleb(self.code, cl_ptr);
                self.code.push(0x29);
                self.code.push(0x03);
                write_uleb(self.code, 0);
                self.code.push(0xa7);

                self.code.push(0x11);
                write_uleb(self.code, type_idx);
                write_uleb(self.code, 0);
            }
            MirExprKind::Spawn {
                fn_id, captures, ..
            } => {
                let env_sz = (captures.len().max(1) * 8) as i64;
                self.code.push(0x41);
                write_sleb(self.code, env_sz);
                self.code.push(0x10);
                write_uleb(self.code, FN_ALLOC);
                let env_ptr = self.fresh_local(0x7f);
                self.code.push(0x21);
                write_uleb(self.code, env_ptr);

                for (cap_idx, (cname, _, cty)) in captures.iter().enumerate() {
                    self.code.push(0x20);
                    write_uleb(self.code, env_ptr);
                    if let Some(&(lidx, _)) = self.locals.get(cname) {
                        self.code.push(0x20);
                        write_uleb(self.code, lidx);
                    } else {
                        self.code.push(0x42);
                        write_sleb(self.code, 0);
                    }
                    if *cty == Ty::F64 {
                        self.code.push(0xbd);
                    }
                    self.code.push(0x37);
                    self.code.push(0x03);
                    write_uleb(self.code, (cap_idx * 8) as u32);
                }

                if let Some(&sid_l) = self.conc_scopes.last() {
                    self.code.push(0x20);
                    write_uleb(self.code, sid_l);
                } else {
                    self.code.push(0x42);
                    write_sleb(self.code, 0);
                }
                let slot = self.emitter.table_slots[fn_id];
                self.code.push(0x42);
                write_sleb(self.code, i64::from(slot));
                self.code.push(0x20);
                write_uleb(self.code, env_ptr);
                self.code.push(0xad); // i64.extend_i32_u
                let spawn_fn = self.emitter.ensure_host_import(
                    "vyak_conc",
                    "spawn",
                    vec![0x7e, 0x7e, 0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, spawn_fn);
            }
            MirExprKind::ConstructVariant {
                variant_idx, args, ..
            } => {
                let sz = ((args.len() + 1) * 8) as i64;
                self.code.push(0x41);
                write_sleb(self.code, sz);
                self.code.push(0x10);
                write_uleb(self.code, FN_ALLOC);
                let ptr_l = self.fresh_local(0x7f);
                self.code.push(0x21);
                write_uleb(self.code, ptr_l);

                self.code.push(0x20);
                write_uleb(self.code, ptr_l);
                self.code.push(0x42);
                write_sleb(self.code, *variant_idx as i64);
                self.code.push(0x37);
                self.code.push(0x03);
                write_uleb(self.code, 0);

                for (i, a) in args.iter().enumerate() {
                    self.emit_store_slot(ptr_l, ((i + 1) * 8) as u32, a);
                }
                self.code.push(0x20);
                write_uleb(self.code, ptr_l);
                self.code.push(0xad);
            }
            MirExprKind::VariantTag(inner) => {
                self.emit_expr(inner);
                self.code.push(0xa7);
                self.code.push(0x29);
                self.code.push(0x03);
                write_uleb(self.code, 0);
            }
            MirExprKind::VariantField {
                expr: inner,
                field_idx,
            } => {
                self.emit_expr(inner);
                self.code.push(0xa7);
                self.code.push(0x29);
                self.code.push(0x03);
                write_uleb(self.code, ((*field_idx + 1) * 8) as u32);
                if expr.ty == Ty::F64 {
                    self.code.push(0xbf);
                }
            }
            MirExprKind::StructLit { gana, fields } => {
                let schema = self.emitter.mir.ganas[gana.0].fields.clone();
                let sz = (schema.len().max(1) * 8) as i64;
                self.code.push(0x41);
                write_sleb(self.code, sz);
                self.code.push(0x10);
                write_uleb(self.code, FN_ALLOC);
                let ptr_l = self.fresh_local(0x7f);
                self.code.push(0x21);
                write_uleb(self.code, ptr_l);

                for (fname, fexpr) in fields {
                    let fidx = schema.iter().position(|(n, _)| n == fname).unwrap_or(0);
                    self.emit_store_slot(ptr_l, (fidx * 8) as u32, fexpr);
                }
                self.code.push(0x20);
                write_uleb(self.code, ptr_l);
                self.code.push(0xad);
            }
            MirExprKind::FieldAccess { base, field } => {
                let fidx = if let Ty::Gana(gid) = &base.ty {
                    self.emitter.mir.ganas[gid.0]
                        .fields
                        .iter()
                        .position(|(n, _)| n == field)
                        .unwrap_or(0)
                } else {
                    0
                };
                self.emit_expr(base);
                self.code.push(0xa7);
                self.code.push(0x29);
                self.code.push(0x03);
                write_uleb(self.code, (fidx * 8) as u32);
                if expr.ty == Ty::F64 {
                    self.code.push(0xbf);
                }
            }
            MirExprKind::ArrayLit(elems) => {
                let sz = (elems.len().max(1) * 8) as i64;
                self.code.push(0x41);
                write_sleb(self.code, sz);
                self.code.push(0x10);
                write_uleb(self.code, FN_ALLOC);
                let ptr_l = self.fresh_local(0x7f);
                self.code.push(0x21);
                write_uleb(self.code, ptr_l);

                for (i, el) in elems.iter().enumerate() {
                    self.emit_store_slot(ptr_l, (i * 8) as u32, el);
                }
                self.code.push(0x20);
                write_uleb(self.code, ptr_l);
                self.code.push(0xad);
            }
            MirExprKind::Index { base, index } => {
                if !matches!(base.ty, Ty::Vec(_)) {
                    if let (Ty::Array(_, len), MirExprKind::Int(k)) = (&base.ty, &index.kind) {
                        if *k >= 0 && (*k as usize) < *len {
                            if let Some(byte_off) =
                                k.checked_mul(8).and_then(|b| i32::try_from(b).ok())
                            {
                                self.emit_expr(base);
                                self.code.push(0xa7);
                                self.code.push(0x29);
                                self.code.push(0x03);
                                write_uleb(self.code, byte_off as u32);
                                if expr.ty == Ty::F64 {
                                    self.code.push(0xbf);
                                }
                                return;
                            }
                        }
                    }
                }
                self.emit_expr(base);
                self.emit_expr(index);
                if matches!(base.ty, Ty::Vec(_)) {
                    self.code.push(0x10);
                    write_uleb(self.code, FN_VEC_GET);
                } else {
                    let idx_l = self.fresh_local(0x7e);
                    self.code.push(0x21);
                    write_uleb(self.code, idx_l);
                    let base_l = self.fresh_local(0x7f);
                    self.code.push(0xa7);
                    self.code.push(0x21);
                    write_uleb(self.code, base_l);

                    if let Ty::Array(_, len) = &base.ty {
                        self.code.push(0x20);
                        write_uleb(self.code, idx_l);
                        self.code.push(0x42);
                        write_sleb(self.code, 0);
                        self.code.push(0x53);
                        self.code.push(0x20);
                        write_uleb(self.code, idx_l);
                        self.code.push(0x42);
                        write_sleb(self.code, *len as i64);
                        self.code.push(0x59);
                        self.code.push(0x72);
                        self.code.push(0x04);
                        self.code.push(0x40);
                        self.code.push(0x41);
                        write_sleb(self.code, 101);
                        self.code.push(0x10);
                        write_uleb(self.code, FN_PROC_EXIT);
                        self.code.push(0x0b);
                    }

                    self.code.push(0x20);
                    write_uleb(self.code, base_l);
                    self.code.push(0x20);
                    write_uleb(self.code, idx_l);
                    self.code.push(0xa7);
                    self.code.push(0x41);
                    write_sleb(self.code, 8);
                    self.code.push(0x6c);
                    self.code.push(0x6a);
                    self.code.push(0x29);
                    self.code.push(0x03);
                    write_uleb(self.code, 0);
                }
                if expr.ty == Ty::F64 {
                    self.code.push(0xbf);
                }
            }
            MirExprKind::Unary { op, expr: inner } => {
                self.emit_expr(inner);
                match op {
                    UnaryOp::Neg => {
                        if expr.ty == Ty::F64 {
                            self.code.push(0x9a);
                        } else {
                            let tmp = self.get_or_alloc_local("__neg_tmp", 0x7e);
                            self.code.push(0x21);
                            write_uleb(self.code, tmp);
                            self.code.push(0x42);
                            write_sleb(self.code, 0);
                            self.code.push(0x20);
                            write_uleb(self.code, tmp);
                            self.code.push(0x7d);
                        }
                    }
                    UnaryOp::Not => {
                        self.code.push(0x42);
                        write_sleb(self.code, 1);
                        self.code.push(0x85);
                    }
                }
            }
            MirExprKind::Binary { op, lhs, rhs } => {
                self.emit_expr(lhs);
                self.emit_expr(rhs);
                if matches!(lhs.ty, Ty::Str | Ty::Bytes)
                    && matches!(op, BinaryOp::Eq | BinaryOp::Neq)
                {
                    self.code.push(0x10);
                    write_uleb(self.code, FN_PQC_CT_EQ);
                    if *op == BinaryOp::Neq {
                        self.code.push(0x42);
                        write_sleb(self.code, 1);
                        self.code.push(0x85);
                    }
                } else if lhs.ty == Ty::F64 {
                    match op {
                        BinaryOp::Add => self.code.push(0xa0),
                        BinaryOp::Sub => self.code.push(0xa1),
                        BinaryOp::Mul => self.code.push(0xa2),
                        BinaryOp::Div => self.code.push(0xa3),
                        BinaryOp::Eq => self.code.push(0x61),
                        BinaryOp::Neq => self.code.push(0x62),
                        BinaryOp::Lt => self.code.push(0x63),
                        BinaryOp::Gt => self.code.push(0x64),
                        BinaryOp::Le => self.code.push(0x65),
                        BinaryOp::Ge => self.code.push(0x66),
                        _ => {
                            if self.emitter.error.is_none() {
                                self.emitter.error = Some(Diagnostic::error(
                                    "E_WASM_UNSUPPORTED",
                                    format!("unsupported f64 binary op `{op:?}` on wasm32-wasip1"),
                                    None,
                                ));
                            }
                            self.code.push(0x1a);
                            self.code.push(0x1a);
                            self.code.push(0x44);
                            self.code.extend_from_slice(&0.0f64.to_le_bytes());
                        }
                    }
                    if matches!(
                        op,
                        BinaryOp::Eq
                            | BinaryOp::Neq
                            | BinaryOp::Lt
                            | BinaryOp::Le
                            | BinaryOp::Gt
                            | BinaryOp::Ge
                    ) {
                        self.code.push(0xac);
                    }
                } else if !matches!(lhs.ty, Ty::U64 | Ty::U32)
                    && matches!(
                        op,
                        BinaryOp::Add
                            | BinaryOp::Sub
                            | BinaryOp::Mul
                            | BinaryOp::Div
                            | BinaryOp::Rem
                    )
                {
                    let fidx = match op {
                        BinaryOp::Add => FN_I64_CHECKED_ADD,
                        BinaryOp::Sub => FN_I64_CHECKED_SUB,
                        BinaryOp::Mul => FN_I64_CHECKED_MUL,
                        BinaryOp::Div => FN_I64_CHECKED_DIV,
                        _ => FN_I64_CHECKED_REM,
                    };
                    self.code.push(0x10);
                    write_uleb(self.code, fidx);
                } else {
                    let opc = match op {
                        BinaryOp::Add => 0x7c,
                        BinaryOp::Sub => 0x7d,
                        BinaryOp::Mul => 0x7e,
                        BinaryOp::Div => 0x7f,
                        BinaryOp::Rem => 0x81,
                        BinaryOp::And => 0x83,
                        BinaryOp::Or => 0x84,
                        BinaryOp::Eq => 0x51,
                        BinaryOp::Neq => 0x52,
                        BinaryOp::Lt => 0x53,
                        BinaryOp::Gt => 0x55,
                        BinaryOp::Le => 0x57,
                        BinaryOp::Ge => 0x59,
                    };
                    self.code.push(opc);
                    if matches!(
                        op,
                        BinaryOp::Eq
                            | BinaryOp::Neq
                            | BinaryOp::Lt
                            | BinaryOp::Le
                            | BinaryOp::Gt
                            | BinaryOp::Ge
                    ) {
                        self.code.push(0xac);
                    }
                }
            }
            MirExprKind::Cast {
                expr: inner,
                target_ty,
            } => {
                self.emit_expr(inner);
                match (&inner.ty, target_ty) {
                    (Ty::F64, Ty::F64) => {}
                    (Ty::F64, _) => self.code.push(0xb0),
                    (_, Ty::F64) => self.code.push(0xb9),
                    _ => {}
                }
            }
        }
    }

    fn emit_builtin(&mut self, builtin: BuiltinKind, args: &[vyak_mir::MirCallArg], ret_ty: &Ty) {
        match builtin {
            BuiltinKind::Print | BuiltinKind::Println => {
                let nl = i32::from(builtin == BuiltinKind::Println);
                match &args[0].expr.ty {
                    Ty::Str => {
                        if let MirExprKind::Str(s) = &args[0].expr.kind {
                            let (ptr, len) = self.emitter.intern_bytes(s.as_bytes());
                            self.code.push(0x41);
                            write_sleb(self.code, ptr as i64);
                            self.code.push(0x41);
                            write_sleb(self.code, len as i64);
                            self.code.push(0x10);
                            write_uleb(self.code, FN_PRINT_STR);
                        } else {
                            self.emit_expr(&args[0].expr);
                            let tmp = self.get_or_alloc_local("__str_tmp", 0x7e);
                            self.code.push(0x21);
                            write_uleb(self.code, tmp);
                            self.code.push(0x20);
                            write_uleb(self.code, tmp);
                            self.code.push(0x42);
                            write_sleb(self.code, 32);
                            self.code.push(0x88);
                            self.code.push(0xa7);
                            self.code.push(0x20);
                            write_uleb(self.code, tmp);
                            self.code.push(0xa7);
                            self.code.push(0x10);
                            write_uleb(self.code, FN_PRINT_STR);
                        }
                    }
                    Ty::Bool => {
                        self.emit_expr(&args[0].expr);
                        self.code.push(0x42);
                        write_sleb(self.code, 0);
                        self.code.push(0x52);
                        self.code.push(0x04);
                        self.code.push(0x40);
                        self.code.push(0x41);
                        write_sleb(self.code, self.true_ptr as i64);
                        self.code.push(0x41);
                        write_sleb(self.code, self.true_len as i64);
                        self.code.push(0x10);
                        write_uleb(self.code, FN_PRINT_STR);
                        self.code.push(0x05);
                        self.code.push(0x41);
                        write_sleb(self.code, self.false_ptr as i64);
                        self.code.push(0x41);
                        write_sleb(self.code, self.false_len as i64);
                        self.code.push(0x10);
                        write_uleb(self.code, FN_PRINT_STR);
                        self.code.push(0x0b);
                    }
                    Ty::F64 => {
                        self.emit_expr(&args[0].expr);
                        self.code.push(0x41);
                        write_sleb(self.code, nl as i64);
                        self.code.push(0x10);
                        write_uleb(self.code, FN_PRINT_F64);
                    }
                    _ => {
                        self.emit_expr(&args[0].expr);
                        self.code.push(0x41);
                        write_sleb(self.code, nl as i64);
                        self.code.push(0x10);
                        write_uleb(self.code, FN_PRINT_I64);
                    }
                }
                if nl != 0 && matches!(args[0].expr.ty, Ty::Str | Ty::Bool) {
                    self.code.push(0x41);
                    write_sleb(self.code, self.nl_ptr as i64);
                    self.code.push(0x41);
                    write_sleb(self.code, self.nl_len as i64);
                    self.code.push(0x10);
                    write_uleb(self.code, FN_PRINT_STR);
                }
                self.code.push(0x42);
                write_sleb(self.code, 0);
            }
            BuiltinKind::ReadFile => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_READ_FILE);
            }
            BuiltinKind::WriteFile => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x41);
                write_sleb(self.code, 0); // truncate
                self.code.push(0x10);
                write_uleb(self.code, FN_WRITE_FILE);
                self.code.push(0x42);
                write_sleb(self.code, 0);
            }
            BuiltinKind::AppendFile => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x41);
                write_sleb(self.code, 1); // append
                self.code.push(0x10);
                write_uleb(self.code, FN_WRITE_FILE);
                self.code.push(0x42);
                write_sleb(self.code, 0);
            }
            BuiltinKind::FileExists => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_FILE_EXISTS);
            }
            BuiltinKind::DeleteFile => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_DELETE_FILE);
                self.code.push(0x42);
                write_sleb(self.code, 0);
            }
            BuiltinKind::CreateDir => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_CREATE_DIR);
                self.code.push(0x42);
                write_sleb(self.code, 0);
            }
            BuiltinKind::StrLen => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x42);
                write_sleb(self.code, 0xffff_ffff);
                self.code.push(0x83);
            }
            BuiltinKind::StrConcat => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_STR_CONCAT);
            }
            BuiltinKind::StrContains => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_STR_CONTAINS);
            }
            BuiltinKind::StrStartsWith => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_STR_STARTS_WITH);
            }
            BuiltinKind::StrEndsWith => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_STR_ENDS_WITH);
            }
            BuiltinKind::StrReplace => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_STR_REPLACE);
            }
            BuiltinKind::StrTrim => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_STR_TRIM);
            }
            BuiltinKind::StrSplit => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_STR_SPLIT);
            }
            BuiltinKind::ParseI64 => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PARSE_I64);
            }
            BuiltinKind::I64ToStr => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_I64_TO_STR);
            }
            BuiltinKind::StrSlice => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_STR_SLICE);
            }
            BuiltinKind::StrIndexOf => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_STR_INDEX_OF);
            }
            BuiltinKind::BytesFromStr => {
                self.emit_expr(&args[0].expr);
            }
            BuiltinKind::BytesToStr => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_BYTES_TO_STR);
            }
            BuiltinKind::BytesToHex => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_TO_HEX);
            }
            BuiltinKind::BytesFromHex => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_BYTES_FROM_HEX);
            }
            BuiltinKind::BytesLen => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x42);
                write_sleb(self.code, 0xffff_ffff);
                self.code.push(0x83);
            }
            BuiltinKind::BytesGet => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_BYTES_GET);
            }
            BuiltinKind::F64ToStr => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_F64_TO_STR);
            }
            BuiltinKind::VecNew => {
                self.code.push(0x42);
                write_sleb(self.code, 8);
                self.code.push(0x10);
                write_uleb(self.code, FN_VEC_NEW);
            }
            BuiltinKind::VecWithCapacity => {
                self.emit_expr(&args[0].expr);
                let cap_l = self.fresh_local(0x7e);
                self.code.push(0x22);
                write_uleb(self.code, cap_l);
                self.code.extend_from_slice(&[0x42, 0x00, 0x53, 0x04, 0x40]);
                self.code.push(0x41);
                write_sleb(self.code, 101);
                self.code.push(0x10);
                write_uleb(self.code, FN_PROC_EXIT);
                self.code.push(0x0b);
                self.code.push(0x20);
                write_uleb(self.code, cap_l);
                self.code.push(0x10);
                write_uleb(self.code, FN_VEC_NEW);
            }
            BuiltinKind::VecPush => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                if args[1].expr.ty == Ty::F64 {
                    self.code.push(0xbd);
                }
                self.code.push(0x10);
                write_uleb(self.code, FN_VEC_PUSH);
                self.code.push(0x42);
                write_sleb(self.code, 0);
            }
            BuiltinKind::VecPop => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_VEC_POP);
                if *ret_ty == Ty::F64 {
                    self.code.push(0xbf);
                }
            }
            BuiltinKind::VecClear => {
                self.emit_expr(&args[0].expr);
                self.code.push(0xa7);
                self.code.push(0x42);
                write_sleb(self.code, 0);
                self.code.push(0x37);
                self.code.push(0x03);
                write_uleb(self.code, 0);
                self.code.push(0x42);
                write_sleb(self.code, 0);
            }
            BuiltinKind::VecLen => {
                self.emit_expr(&args[0].expr);
                self.code.push(0xa7);
                self.code.push(0x29);
                self.code.push(0x03);
                write_uleb(self.code, 0);
            }
            BuiltinKind::VecGet => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_VEC_GET);
                if *ret_ty == Ty::F64 {
                    self.code.push(0xbf);
                }
            }
            BuiltinKind::Panic => {
                self.code.push(0x41);
                write_sleb(self.code, 101);
                self.code.push(0x10);
                write_uleb(self.code, FN_PROC_EXIT);
                self.code.push(0x42);
                write_sleb(self.code, 0);
            }
            BuiltinKind::JsonValidate => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_JSON_VALIDATE);
            }
            BuiltinKind::JsonHas => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x41);
                write_sleb(self.code, 0);
                self.code.push(0x10);
                write_uleb(self.code, FN_JSON_LOOKUP);
            }
            BuiltinKind::JsonGet => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x41);
                write_sleb(self.code, 1);
                self.code.push(0x10);
                write_uleb(self.code, FN_JSON_LOOKUP);
            }
            BuiltinKind::JsonSet => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_JSON_SET);
            }
            BuiltinKind::JsonQuote => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_JSON_QUOTE);
            }
            BuiltinKind::PqcCtEq => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_CT_EQ);
            }
            BuiltinKind::PqcSha3_256 => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_SHA3_256);
            }
            BuiltinKind::PqcKdf => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_KDF);
            }
            BuiltinKind::PqcAeadSeal => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_AEAD_SEAL);
            }
            BuiltinKind::PqcAeadVerify => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_AEAD_VERIFY);
            }
            BuiltinKind::PqcAeadOpen => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_AEAD_OPEN);
            }
            BuiltinKind::PqcAeadSealAd => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                self.emit_expr(&args[3].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_AEAD_SEAL_AD);
            }
            BuiltinKind::PqcAeadVerifyAd => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                self.emit_expr(&args[3].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_AEAD_VERIFY_AD);
            }
            BuiltinKind::PqcAeadOpenAd => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                self.emit_expr(&args[3].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_AEAD_OPEN_AD);
            }
            BuiltinKind::PqcHmacSha3_256 => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_HMAC_SHA3_256);
            }
            BuiltinKind::PqcSignPk => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_SIGN_PK);
            }
            BuiltinKind::PqcSignSk => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_SIGN_SK);
            }
            BuiltinKind::PqcSign => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_SIGN);
            }
            BuiltinKind::PqcSignVerify => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_SIGN_VERIFY);
            }
            BuiltinKind::PqcKemPk => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_KEM_PK);
            }
            BuiltinKind::PqcKemSk => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_KEM_SK);
            }
            BuiltinKind::PqcKemEncaps => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_KEM_ENCAPS);
            }
            BuiltinKind::PqcKemCt => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_KEM_CT);
            }
            BuiltinKind::PqcKemSs => {
                self.emit_expr(&args[0].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_KEM_SS);
            }
            BuiltinKind::PqcKemDecaps => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.code.push(0x10);
                write_uleb(self.code, FN_PQC_KEM_DECAPS);
            }
            BuiltinKind::ChanNew => {
                self.emit_expr(&args[0].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_conc",
                    "chan_new",
                    vec![0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::ChanSend => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                if args[1].expr.ty == Ty::F64 {
                    self.code.push(0xbd);
                }
                let f = self.emitter.ensure_host_import(
                    "vyak_conc",
                    "chan_send",
                    vec![0x7e, 0x7e],
                    vec![],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
                self.code.push(0x42);
                write_sleb(self.code, 0);
            }
            BuiltinKind::ChanRecv => {
                self.emit_expr(&args[0].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_conc",
                    "chan_recv",
                    vec![0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
                if *ret_ty == Ty::F64 {
                    self.code.push(0xbf);
                }
            }
            BuiltinKind::TaskJoin => {
                self.emit_expr(&args[0].expr);
                let f =
                    self.emitter
                        .ensure_host_import("vyak_conc", "join", vec![0x7e], vec![0x7e]);
                self.code.push(0x10);
                write_uleb(self.code, f);
                if *ret_ty == Ty::F64 {
                    self.code.push(0xbf);
                }
            }
            BuiltinKind::YieldTask => {
                let f = self
                    .emitter
                    .ensure_host_import("vyak_conc", "yield_task", vec![], vec![]);
                self.code.push(0x10);
                write_uleb(self.code, f);
                self.code.push(0x42);
                write_sleb(self.code, 0);
            }
            BuiltinKind::ClockNowNs => {
                let f = self.emitter.ensure_host_import(
                    "wasi_snapshot_preview1",
                    "clock_time_get",
                    vec![0x7f, 0x7e, 0x7f],
                    vec![0x7f],
                );
                self.code.push(0x41);
                write_sleb(self.code, 0);
                self.code.push(0x42);
                write_sleb(self.code, 0);
                self.code.push(0x41);
                write_sleb(self.code, 0);
                self.code.push(0x10);
                write_uleb(self.code, f);
                self.code.push(0x1a);
                self.code.push(0x41);
                write_sleb(self.code, 0);
                self.code.extend_from_slice(&[0x29, 0x03, 0x00]);
            }
            BuiltinKind::RngI64 => {
                let f = self.emitter.ensure_host_import(
                    "wasi_snapshot_preview1",
                    "random_get",
                    vec![0x7f, 0x7f],
                    vec![0x7f],
                );
                self.code.push(0x41);
                write_sleb(self.code, 0);
                self.code.push(0x41);
                write_sleb(self.code, 8);
                self.code.push(0x10);
                write_uleb(self.code, f);
                self.code.push(0x1a);
                self.code.push(0x41);
                write_sleb(self.code, 0);
                self.code.extend_from_slice(&[0x29, 0x03, 0x00]);
            }
            BuiltinKind::JsonParseRaw => {
                self.emit_expr(&args[0].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "json_parse_raw",
                    vec![0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::JsonFieldRaw => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "json_field_raw",
                    vec![0x7e, 0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::JsonSerializeMap => {
                self.emit_expr(&args[0].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "json_serialize_map",
                    vec![0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::HttpRequest => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                self.emit_expr(&args[3].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_http",
                    "request",
                    vec![0x7e, 0x7e, 0x7e, 0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::PqcSha3_512 => {
                self.emit_expr(&args[0].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "pqc_sha3_512",
                    vec![0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::PqcHybridPk => {
                self.emit_expr(&args[0].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "pqc_hybrid_pk",
                    vec![0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::PqcHybridSk => {
                self.emit_expr(&args[0].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "pqc_hybrid_sk",
                    vec![0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::PqcHybridSign => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "pqc_hybrid_sign",
                    vec![0x7e, 0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::PqcHybridVerify => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "pqc_hybrid_verify",
                    vec![0x7e, 0x7e, 0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::MapNew => {
                self.emit_expr(&args[0].expr);
                let f =
                    self.emitter
                        .ensure_host_import("vyak_std", "map_new", vec![0x7e], vec![0x7e]);
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::MapInsert => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                if args[2].expr.ty == Ty::F64 {
                    self.code.push(0xbd);
                }
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "map_insert",
                    vec![0x7e, 0x7e, 0x7e],
                    vec![],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
                self.code.push(0x42);
                write_sleb(self.code, 0);
            }
            BuiltinKind::MapGet => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "map_get",
                    vec![0x7e, 0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
                if *ret_ty == Ty::F64 {
                    self.code.push(0xbf);
                }
            }
            BuiltinKind::MapGetOr => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                self.emit_expr(&args[2].expr);
                if args[2].expr.ty == Ty::F64 {
                    self.code.push(0xbd);
                }
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "map_get_or",
                    vec![0x7e, 0x7e, 0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
                if *ret_ty == Ty::F64 {
                    self.code.push(0xbf);
                }
            }
            BuiltinKind::MapRemove => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "map_remove",
                    vec![0x7e, 0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::MapContains => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "map_contains",
                    vec![0x7e, 0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::MapLen => {
                self.emit_expr(&args[0].expr);
                let f =
                    self.emitter
                        .ensure_host_import("vyak_std", "map_len", vec![0x7e], vec![0x7e]);
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::MapKeys => {
                self.emit_expr(&args[0].expr);
                let f =
                    self.emitter
                        .ensure_host_import("vyak_std", "map_keys", vec![0x7e], vec![0x7e]);
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::MapValues => {
                self.emit_expr(&args[0].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "map_values",
                    vec![0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::SetNew => {
                self.emit_expr(&args[0].expr);
                let f =
                    self.emitter
                        .ensure_host_import("vyak_std", "set_new", vec![0x7e], vec![0x7e]);
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::SetInsert => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "set_insert",
                    vec![0x7e, 0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::SetRemove => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "set_remove",
                    vec![0x7e, 0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::SetContains => {
                self.emit_expr(&args[0].expr);
                self.emit_expr(&args[1].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "set_contains",
                    vec![0x7e, 0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::SetLen => {
                self.emit_expr(&args[0].expr);
                let f =
                    self.emitter
                        .ensure_host_import("vyak_std", "set_len", vec![0x7e], vec![0x7e]);
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
            BuiltinKind::SetValues => {
                self.emit_expr(&args[0].expr);
                let f = self.emitter.ensure_host_import(
                    "vyak_std",
                    "set_values",
                    vec![0x7e],
                    vec![0x7e],
                );
                self.code.push(0x10);
                write_uleb(self.code, f);
            }
        }
    }
}

fn emit_pqc_ct_eq_helper() -> Vec<u8> {
    // params: 0:a(i64), 1:b(i64); locals: 2:la(i32), 3:lb(i32), 4:pa(i32), 5:pb(i32),
    //         6:i(i32), 7:acc(i32), 8:max_len(i32) -> i64
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 7);
    b.push(0x7f);
    // la = wrap(a), lb = wrap(b)
    b.extend_from_slice(&[0x20, 0x00, 0xa7, 0x21, 0x02]);
    b.extend_from_slice(&[0x20, 0x01, 0xa7, 0x21, 0x03]);
    // pa = wrap(a >> 32), pb = wrap(b >> 32)
    b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xa7, 0x21, 0x04]);
    b.extend_from_slice(&[0x20, 0x01, 0x42, 0x20, 0x88, 0xa7, 0x21, 0x05]);
    // acc = la ^ lb
    b.extend_from_slice(&[0x20, 0x02, 0x20, 0x03, 0x73, 0x21, 0x07]);
    // max_len = select(la, lb, la >=u lb)
    b.extend_from_slice(&[
        0x20, 0x02, 0x20, 0x03, 0x20, 0x02, 0x20, 0x03, 0x4f, 0x1b, 0x21, 0x08,
    ]);
    // i = 0
    b.extend_from_slice(&[0x41, 0x00, 0x21, 0x06]);
    // block { loop {
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    // br_if 1 if i >=u max_len
    b.extend_from_slice(&[0x20, 0x06, 0x20, 0x08, 0x4f, 0x0d, 0x01]);
    // xa = if i <u la { load8_u(pa + i) } else { 0 }
    b.extend_from_slice(&[0x20, 0x06, 0x20, 0x02, 0x49, 0x04, 0x7f]);
    b.extend_from_slice(&[0x20, 0x04, 0x20, 0x06, 0x6a, 0x2d, 0x00, 0x00]);
    b.extend_from_slice(&[0x05, 0x41, 0x00, 0x0b]);
    // xb = if i <u lb { load8_u(pb + i) } else { 0 }
    b.extend_from_slice(&[0x20, 0x06, 0x20, 0x03, 0x49, 0x04, 0x7f]);
    b.extend_from_slice(&[0x20, 0x05, 0x20, 0x06, 0x6a, 0x2d, 0x00, 0x00]);
    b.extend_from_slice(&[0x05, 0x41, 0x00, 0x0b]);
    // acc |= (xa ^ xb)
    b.extend_from_slice(&[0x73, 0x20, 0x07, 0x72, 0x21, 0x07]);
    // i += 1; br 0
    b.extend_from_slice(&[0x20, 0x06, 0x41, 0x01, 0x6a, 0x21, 0x06, 0x0c, 0x00]);
    // end loop, end block
    b.extend_from_slice(&[0x0b, 0x0b]);
    // return i64.extend_i32_u(acc == 0)
    b.extend_from_slice(&[0x20, 0x07, 0x45, 0xad, 0x0b]);
    b
}

// Share the WASI stderr path for assertions and checked arithmetic. Scratch
// memory reserves bytes 0..8 for the iovec and 8..12 for the written count.
pub(crate) fn emit_panic(b: &mut Vec<u8>, (ptr, len): (u32, u32)) {
    c_i32(b, 0);
    c_i32(b, i64::from(ptr));
    b.extend_from_slice(&[0x36, 0x02, 0x00]);
    c_i32(b, 4);
    c_i32(b, i64::from(len));
    b.extend_from_slice(&[0x36, 0x02, 0x00]);
    c_i32(b, 2);
    c_i32(b, 0);
    c_i32(b, 1);
    c_i32(b, 8);
    call(b, FN_FD_WRITE);
    b.push(0x1a); // drop errno
    c_i32(b, i64::from(vyak_span::primitives::PANIC_EXIT_CODE));
    call(b, FN_PROC_EXIT);
    b.push(0x00); // unreachable
}

fn emit_print_str_helper() -> Vec<u8> {
    let mut b = vec![0x00];
    b.extend_from_slice(&[0x41, 0x00, 0x20, 0x00, 0x36, 0x02, 0x00]);
    b.extend_from_slice(&[0x41, 0x04, 0x20, 0x01, 0x36, 0x02, 0x00]);
    b.extend_from_slice(&[0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x08]);
    b.extend_from_slice(&[0x10, FN_FD_WRITE as u8, 0x1a, 0x0b]);
    b
}

fn emit_print_i64_helper() -> Vec<u8> {
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 4);
    b.push(0x7f);
    b.push(0x41);
    write_sleb(&mut b, 96);
    b.extend_from_slice(&[0x21, 0x02]);
    b.extend_from_slice(&[0x20, 0x01, 0x04, 0x40]);
    b.extend_from_slice(&[0x20, 0x02, 0x41, 0x01, 0x6b, 0x21, 0x02]);
    b.extend_from_slice(&[0x20, 0x02, 0x41, 0x0a, 0x3a, 0x00, 0x00]);
    b.push(0x0b);
    b.extend_from_slice(&[0x20, 0x00, 0x42, 0x00, 0x53, 0x04, 0x40]);
    b.extend_from_slice(&[0x41, 0x01, 0x21, 0x03]);
    b.extend_from_slice(&[0x42, 0x00, 0x20, 0x00, 0x7d, 0x21, 0x00]);
    b.push(0x0b);
    b.extend_from_slice(&[0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0x02, 0x41, 0x01, 0x6b, 0x21, 0x02]);
    b.extend_from_slice(&[
        0x20, 0x00, 0x42, 0x0a, 0x81, 0xa7, 0x41, 0x30, 0x6a, 0x21, 0x04,
    ]);
    b.extend_from_slice(&[0x20, 0x02, 0x20, 0x04, 0x3a, 0x00, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x42, 0x0a, 0x7f, 0x21, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x42, 0x00, 0x52, 0x0d, 0x00, 0x0b]);
    b.extend_from_slice(&[0x20, 0x03, 0x04, 0x40]);
    b.extend_from_slice(&[0x20, 0x02, 0x41, 0x01, 0x6b, 0x21, 0x02]);
    b.extend_from_slice(&[0x20, 0x02, 0x41, 0x2d, 0x3a, 0x00, 0x00, 0x0b]);
    b.push(0x41);
    write_sleb(&mut b, 96);
    b.extend_from_slice(&[0x20, 0x02, 0x6b, 0x21, 0x05]);
    b.extend_from_slice(&[0x20, 0x02, 0x20, 0x05, 0x10, FN_PRINT_STR as u8, 0x0b]);
    b
}

fn emit_alloc_helper() -> Vec<u8> {
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 4);
    b.push(0x7f);
    b.extend_from_slice(&[0x20, 0x00, 0x41, 0x07, 0x6a, 0x41, 0x78, 0x71, 0x21, 0x00]);
    b.extend_from_slice(&[
        0x20, 0x00, 0x41, 0x08, 0x48, 0x04, 0x40, 0x41, 0x08, 0x21, 0x00, 0x0b,
    ]);
    b.extend_from_slice(&[0x23, 0x00, 0x21, 0x01]);
    b.extend_from_slice(&[0x20, 0x01, 0x20, 0x00, 0x6a, 0x21, 0x02]);
    b.extend_from_slice(&[0x3f, 0x00, 0x41]);
    write_sleb(&mut b, 65536);
    b.extend_from_slice(&[0x6c, 0x21, 0x03]);
    b.extend_from_slice(&[0x20, 0x02, 0x20, 0x03, 0x4b, 0x04, 0x40]);
    b.extend_from_slice(&[0x20, 0x02, 0x20, 0x03, 0x6b, 0x41]);
    write_sleb(&mut b, 65535);
    b.push(0x6a);
    b.push(0x41);
    write_sleb(&mut b, 65536);
    b.extend_from_slice(&[0x6e, 0x21, 0x04]);
    b.extend_from_slice(&[
        0x20,
        0x04,
        0x40,
        0x00,
        0x41,
        0x7f,
        0x46,
        0x04,
        0x40,
        0x41,
        0x65,
        0x10,
        FN_PROC_EXIT as u8,
        0x0b,
    ]);
    b.push(0x0b);
    b.extend_from_slice(&[0x20, 0x02, 0x24, 0x00, 0x20, 0x01, 0x0b]);
    b
}

fn emit_str_concat_helper() -> Vec<u8> {
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 6);
    b.push(0x7f);
    b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xa7, 0x21, 0x02]);
    b.extend_from_slice(&[0x20, 0x00, 0xa7, 0x21, 0x03]);
    b.extend_from_slice(&[0x20, 0x01, 0x42, 0x20, 0x88, 0xa7, 0x21, 0x04]);
    b.extend_from_slice(&[0x20, 0x01, 0xa7, 0x21, 0x05]);
    b.extend_from_slice(&[
        0x20,
        0x03,
        0x20,
        0x05,
        0x6a,
        0x10,
        FN_ALLOC as u8,
        0x21,
        0x06,
    ]);
    b.extend_from_slice(&[0x41, 0x00, 0x21, 0x07]);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0x07, 0x20, 0x03, 0x4f, 0x0d, 0x01]);
    b.extend_from_slice(&[
        0x20, 0x06, 0x20, 0x07, 0x6a, 0x20, 0x02, 0x20, 0x07, 0x6a, 0x2d, 0x00, 0x00, 0x3a, 0x00,
        0x00,
    ]);
    b.extend_from_slice(&[
        0x20, 0x07, 0x41, 0x01, 0x6a, 0x21, 0x07, 0x0c, 0x00, 0x0b, 0x0b,
    ]);
    b.extend_from_slice(&[0x41, 0x00, 0x21, 0x07]);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0x07, 0x20, 0x05, 0x4f, 0x0d, 0x01]);
    b.extend_from_slice(&[
        0x20, 0x06, 0x20, 0x03, 0x6a, 0x20, 0x07, 0x6a, 0x20, 0x04, 0x20, 0x07, 0x6a, 0x2d, 0x00,
        0x00, 0x3a, 0x00, 0x00,
    ]);
    b.extend_from_slice(&[
        0x20, 0x07, 0x41, 0x01, 0x6a, 0x21, 0x07, 0x0c, 0x00, 0x0b, 0x0b,
    ]);
    b.extend_from_slice(&[
        0x20, 0x06, 0xad, 0x42, 0x20, 0x86, 0x20, 0x03, 0x20, 0x05, 0x6a, 0xad, 0x84, 0x0b,
    ]);
    b
}

fn emit_vec_new_helper() -> Vec<u8> {
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 3);
    b.push(0x7f);
    b.extend_from_slice(&[0x20, 0x00, 0xa7, 0x21, 0x03]);
    b.extend_from_slice(&[
        0x20, 0x03, 0x41, 0x08, 0x48, 0x04, 0x40, 0x41, 0x08, 0x21, 0x03, 0x0b,
    ]);
    b.extend_from_slice(&[
        0x20,
        0x03,
        0x41,
        0x08,
        0x6c,
        0x10,
        FN_ALLOC as u8,
        0x21,
        0x02,
    ]);
    b.extend_from_slice(&[0x41, 0x18, 0x10, FN_ALLOC as u8, 0x21, 0x01]);
    b.extend_from_slice(&[0x20, 0x01, 0x42, 0x00, 0x37, 0x03, 0x00]);
    b.extend_from_slice(&[0x20, 0x01, 0x20, 0x03, 0xad, 0x37, 0x03, 0x08]);
    b.extend_from_slice(&[0x20, 0x01, 0x20, 0x02, 0xad, 0x37, 0x03, 0x10]);
    b.extend_from_slice(&[0x20, 0x01, 0xad, 0x0b]);
    b
}

fn emit_vec_push_helper() -> Vec<u8> {
    let mut b = Vec::new();
    write_uleb(&mut b, 2);
    write_uleb(&mut b, 4);
    b.push(0x7f);
    write_uleb(&mut b, 3);
    b.push(0x7e);

    b.extend_from_slice(&[0x20, 0x00, 0xa7, 0x21, 0x02]);
    b.extend_from_slice(&[0x20, 0x02, 0x29, 0x03, 0x00, 0x21, 0x06]);
    b.extend_from_slice(&[0x20, 0x02, 0x29, 0x03, 0x08, 0x21, 0x07]);
    b.extend_from_slice(&[0x20, 0x02, 0x29, 0x03, 0x10, 0xa7, 0x21, 0x03]);
    b.extend_from_slice(&[0x20, 0x06, 0x20, 0x07, 0x59, 0x04, 0x40]);
    b.extend_from_slice(&[0x20, 0x07, 0x42, 0x02, 0x7e, 0x21, 0x08]);
    b.extend_from_slice(&[
        0x20,
        0x08,
        0xa7,
        0x41,
        0x08,
        0x6c,
        0x10,
        FN_ALLOC as u8,
        0x21,
        0x04,
    ]);
    b.extend_from_slice(&[0x41, 0x00, 0x21, 0x05]);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0x05, 0x20, 0x06, 0xa7, 0x4f, 0x0d, 0x01]);
    b.extend_from_slice(&[
        0x20, 0x04, 0x20, 0x05, 0x41, 0x08, 0x6c, 0x6a, 0x20, 0x03, 0x20, 0x05, 0x41, 0x08, 0x6c,
        0x6a, 0x29, 0x03, 0x00, 0x37, 0x03, 0x00,
    ]);
    b.extend_from_slice(&[
        0x20, 0x05, 0x41, 0x01, 0x6a, 0x21, 0x05, 0x0c, 0x00, 0x0b, 0x0b,
    ]);
    b.extend_from_slice(&[0x20, 0x02, 0x20, 0x08, 0x37, 0x03, 0x08]);
    b.extend_from_slice(&[0x20, 0x02, 0x20, 0x04, 0xad, 0x37, 0x03, 0x10]);
    b.extend_from_slice(&[0x20, 0x04, 0x21, 0x03, 0x0b]);
    b.extend_from_slice(&[
        0x20, 0x03, 0x20, 0x06, 0xa7, 0x41, 0x08, 0x6c, 0x6a, 0x20, 0x01, 0x37, 0x03, 0x00,
    ]);
    b.extend_from_slice(&[
        0x20, 0x02, 0x20, 0x06, 0x42, 0x01, 0x7c, 0x37, 0x03, 0x00, 0x0b,
    ]);
    b
}

fn emit_vec_get_helper() -> Vec<u8> {
    let mut b = Vec::new();
    write_uleb(&mut b, 2);
    write_uleb(&mut b, 2);
    b.push(0x7f);
    write_uleb(&mut b, 1);
    b.push(0x7e);

    b.extend_from_slice(&[0x20, 0x00, 0xa7, 0x21, 0x02]);
    b.extend_from_slice(&[0x20, 0x02, 0x29, 0x03, 0x00, 0x21, 0x04]);
    b.extend_from_slice(&[0x20, 0x01, 0x42, 0x00, 0x53]);
    b.extend_from_slice(&[0x20, 0x01, 0x20, 0x04, 0x59, 0x72, 0x04, 0x40]);
    b.push(0x41);
    write_sleb(&mut b, 101);
    b.extend_from_slice(&[0x10, FN_PROC_EXIT as u8, 0x0b]);
    b.extend_from_slice(&[0x20, 0x02, 0x29, 0x03, 0x10, 0xa7, 0x21, 0x03]);
    b.extend_from_slice(&[
        0x20, 0x03, 0x20, 0x01, 0xa7, 0x41, 0x08, 0x6c, 0x6a, 0x29, 0x03, 0x00, 0x0b,
    ]);
    b
}

fn emit_vec_set_helper() -> Vec<u8> {
    // (vec: i64 [0], idx: i64 [1], val: i64 [2]) -> ()
    // extra i32: [3]=hdr, [4]=data; extra i64: [5]=len
    let mut b = Vec::new();
    write_uleb(&mut b, 2);
    write_uleb(&mut b, 2);
    b.push(0x7f);
    write_uleb(&mut b, 1);
    b.push(0x7e);

    b.extend_from_slice(&[0x20, 0x00, 0xa7, 0x21, 0x03]);
    b.extend_from_slice(&[0x20, 0x03, 0x29, 0x03, 0x00, 0x21, 0x05]);
    b.extend_from_slice(&[0x20, 0x01, 0x42, 0x00, 0x53]);
    b.extend_from_slice(&[0x20, 0x01, 0x20, 0x05, 0x59, 0x72, 0x04, 0x40]);
    b.push(0x41);
    write_sleb(&mut b, 101);
    b.extend_from_slice(&[0x10, FN_PROC_EXIT as u8, 0x0b]);
    b.extend_from_slice(&[0x20, 0x03, 0x29, 0x03, 0x10, 0xa7, 0x21, 0x04]);
    b.extend_from_slice(&[
        0x20, 0x04, 0x20, 0x01, 0xa7, 0x41, 0x08, 0x6c, 0x6a, 0x20, 0x02, 0x37, 0x03, 0x00, 0x0b,
    ]);
    b
}

fn emit_file_exists_helper() -> Vec<u8> {
    // (path_packed: i64 [0]) -> i64; extra i32: [1]=ptr, [2]=len, [3]=err
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 3);
    b.push(0x7f);
    b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xa7, 0x21, 0x01]);
    b.extend_from_slice(&[0x20, 0x00, 0xa7, 0x21, 0x02]);
    // path_open(dirfd=3, dirflags=1, ptr, len, oflags=0, rights_base=2, rights_inh=0, fdflags=0, opened_ptr=128)
    b.extend_from_slice(&[0x41, 0x03, 0x41, 0x01, 0x20, 0x01, 0x20, 0x02, 0x41, 0x00]);
    b.extend_from_slice(&[0x42, 0x02, 0x42, 0x00, 0x41, 0x00, 0x41]);
    write_sleb(&mut b, 128);
    b.extend_from_slice(&[0x10, FN_PATH_OPEN as u8, 0x21, 0x03]);
    b.extend_from_slice(&[0x20, 0x03, 0x45, 0x04, 0x7e]); // i32.eqz -> if i64
    b.push(0x41);
    write_sleb(&mut b, 128);
    b.extend_from_slice(&[0x28, 0x02, 0x00, 0x10, FN_FD_CLOSE as u8, 0x1a]);
    b.extend_from_slice(&[0x42, 0x01, 0x05, 0x42, 0x00, 0x0b, 0x0b]);
    b
}

fn emit_write_file_helper() -> Vec<u8> {
    // (path: i64 [0], data: i64 [1], append: i32 [2]) -> ()
    // extra i32: [3]=pptr, [4]=plen, [5]=dptr, [6]=dlen, [7]=oflags, [8]=fdflags, [9]=fd
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 7);
    b.push(0x7f);
    b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xa7, 0x21, 0x03]);
    b.extend_from_slice(&[0x20, 0x00, 0xa7, 0x21, 0x04]);
    b.extend_from_slice(&[0x20, 0x01, 0x42, 0x20, 0x88, 0xa7, 0x21, 0x05]);
    b.extend_from_slice(&[0x20, 0x01, 0xa7, 0x21, 0x06]);
    // oflags: append!=0 ? 1 (CREAT) : 9 (CREAT|TRUNC); fdflags: append!=0 ? 1 (APPEND) : 0
    b.extend_from_slice(&[
        0x20, 0x02, 0x04, 0x40, 0x41, 0x01, 0x21, 0x07, 0x41, 0x01, 0x21, 0x08, 0x05, 0x41, 0x09,
        0x21, 0x07, 0x41, 0x00, 0x21, 0x08, 0x0b,
    ]);
    b.extend_from_slice(&[0x41, 0x03, 0x41, 0x01, 0x20, 0x03, 0x20, 0x04, 0x20, 0x07]);
    b.push(0x42);
    write_sleb(&mut b, 64); // FD_WRITE
    b.extend_from_slice(&[0x42, 0x00, 0x20, 0x08, 0x41]);
    write_sleb(&mut b, 128);
    b.extend_from_slice(&[0x10, FN_PATH_OPEN as u8, 0x04, 0x40]); // != 0 error
    b.push(0x0f);
    b.push(0x0b);
    b.push(0x41);
    write_sleb(&mut b, 128);
    b.extend_from_slice(&[0x28, 0x02, 0x00, 0x21, 0x09]);
    b.extend_from_slice(&[0x41, 0x00, 0x20, 0x05, 0x36, 0x02, 0x00]);
    b.extend_from_slice(&[0x41, 0x04, 0x20, 0x06, 0x36, 0x02, 0x00]);
    b.extend_from_slice(&[0x20, 0x09, 0x41, 0x00, 0x41, 0x01, 0x41, 0x08]);
    b.extend_from_slice(&[0x10, FN_FD_WRITE as u8, 0x1a]);
    b.extend_from_slice(&[0x20, 0x09, 0x10, FN_FD_CLOSE as u8, 0x1a, 0x0b]);
    b
}

fn emit_read_file_helper() -> Vec<u8> {
    // (path: i64 [0]) -> i64
    // extra i32: [1]=pptr, [2]=plen, [3]=fd, [4]=buf, [5]=nread
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 5);
    b.push(0x7f);
    b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xa7, 0x21, 0x01]);
    b.extend_from_slice(&[0x20, 0x00, 0xa7, 0x21, 0x02]);
    b.extend_from_slice(&[0x41, 0x03, 0x41, 0x01, 0x20, 0x01, 0x20, 0x02, 0x41, 0x00]);
    b.extend_from_slice(&[0x42, 0x02, 0x42, 0x00, 0x41, 0x00, 0x41]);
    write_sleb(&mut b, 128);
    b.extend_from_slice(&[0x10, FN_PATH_OPEN as u8, 0x04, 0x40]);
    b.extend_from_slice(&[0x42, 0x00, 0x0f, 0x0b]);
    b.push(0x41);
    write_sleb(&mut b, 128);
    b.extend_from_slice(&[0x28, 0x02, 0x00, 0x21, 0x03]);
    b.push(0x41);
    write_sleb(&mut b, 65536);
    b.extend_from_slice(&[0x10, FN_ALLOC as u8, 0x21, 0x04]);
    b.extend_from_slice(&[0x41, 0x00, 0x20, 0x04, 0x36, 0x02, 0x00]);
    b.push(0x41);
    write_sleb(&mut b, 65536);
    b.extend_from_slice(&[0x41, 0x04, 0x36, 0x02, 0x00]); // mem[4] = 65536 (wait order: addr, val!)
                                                          // Fix store arg order: addr=4, val=65536 -> overwrite those last 9 bytes cleanly!
    b.truncate(b.len() - 9);
    b.push(0x41);
    b.push(0x04);
    b.push(0x41);
    write_sleb(&mut b, 65536);
    b.extend_from_slice(&[0x36, 0x02, 0x00]);
    b.extend_from_slice(&[0x20, 0x03, 0x41, 0x00, 0x41, 0x01, 0x41]);
    write_sleb(&mut b, 132);
    b.extend_from_slice(&[0x10, FN_FD_READ as u8, 0x1a]);
    b.push(0x41);
    write_sleb(&mut b, 132);
    b.extend_from_slice(&[0x28, 0x02, 0x00, 0x21, 0x05]);
    b.extend_from_slice(&[0x20, 0x03, 0x10, FN_FD_CLOSE as u8, 0x1a]);
    b.extend_from_slice(&[
        0x20, 0x04, 0xad, 0x42, 0x20, 0x86, 0x20, 0x05, 0xad, 0x84, 0x0b,
    ]);
    b
}

fn emit_delete_file_helper() -> Vec<u8> {
    let mut b = vec![0x00];
    b.extend_from_slice(&[
        0x41, 0x03, 0x20, 0x00, 0x42, 0x20, 0x88, 0xa7, 0x20, 0x00, 0xa7,
    ]);
    b.extend_from_slice(&[0x10, FN_PATH_UNLINK_FILE as u8, 0x1a, 0x0b]);
    b
}

fn emit_create_dir_helper() -> Vec<u8> {
    let mut b = vec![0x00];
    b.extend_from_slice(&[
        0x41, 0x03, 0x20, 0x00, 0x42, 0x20, 0x88, 0xa7, 0x20, 0x00, 0xa7,
    ]);
    b.extend_from_slice(&[0x10, FN_PATH_CREATE_DIR as u8, 0x1a, 0x0b]);
    b
}

fn push_i32(b: &mut Vec<u8>, v: i64) {
    b.push(0x41);
    write_sleb(b, v);
}

fn push_load8_u(b: &mut Vec<u8>) {
    b.extend_from_slice(&[0x2d, 0x00, 0x00]);
}

fn push_store8(b: &mut Vec<u8>) {
    b.extend_from_slice(&[0x3a, 0x00, 0x00]);
}

fn emit_json_quote_helper() -> Vec<u8> {
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 6);
    b.push(0x7f);
    b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xa7, 0x21, 0x01]);
    b.extend_from_slice(&[0x20, 0x00, 0xa7, 0x21, 0x02]);
    b.extend_from_slice(&[0x20, 0x02, 0x41, 0x02, 0x6c, 0x41, 0x02, 0x6a, 0x10]);
    write_uleb(&mut b, FN_ALLOC);
    b.extend_from_slice(&[0x21, 0x03]);
    b.extend_from_slice(&[0x20, 0x03, 0x41, 0x22]);
    push_store8(&mut b);
    b.extend_from_slice(&[0x41, 0x01, 0x21, 0x05, 0x41, 0x00, 0x21, 0x04]);

    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0x04, 0x20, 0x02, 0x4f, 0x0d, 0x01]);
    b.extend_from_slice(&[0x20, 0x01, 0x20, 0x04, 0x6a]);
    push_load8_u(&mut b);
    b.extend_from_slice(&[0x21, 0x06]);
    for (needle, esc) in [(34i64, 34i64), (92, 92), (10, 110), (13, 114), (9, 116)] {
        b.extend_from_slice(&[0x20, 0x06]);
        push_i32(&mut b, needle);
        b.extend_from_slice(&[0x46, 0x04, 0x40]);
        b.extend_from_slice(&[0x20, 0x03, 0x20, 0x05, 0x6a]);
        push_i32(&mut b, 92);
        push_store8(&mut b);
        b.extend_from_slice(&[0x20, 0x03, 0x20, 0x05, 0x41, 0x01, 0x6a, 0x6a]);
        push_i32(&mut b, esc);
        push_store8(&mut b);
        b.extend_from_slice(&[0x20, 0x05, 0x41, 0x02, 0x6a, 0x21, 0x05]);
        b.extend_from_slice(&[0x20, 0x04, 0x41, 0x01, 0x6a, 0x21, 0x04, 0x0c, 0x01, 0x0b]);
    }
    b.extend_from_slice(&[0x20, 0x03, 0x20, 0x05, 0x6a, 0x20, 0x06]);
    push_store8(&mut b);
    b.extend_from_slice(&[0x20, 0x05, 0x41, 0x01, 0x6a, 0x21, 0x05]);
    b.extend_from_slice(&[
        0x20, 0x04, 0x41, 0x01, 0x6a, 0x21, 0x04, 0x0c, 0x00, 0x0b, 0x0b,
    ]);

    b.extend_from_slice(&[0x20, 0x03, 0x20, 0x05, 0x6a]);
    push_i32(&mut b, 34);
    push_store8(&mut b);
    b.extend_from_slice(&[0x20, 0x05, 0x41, 0x01, 0x6a, 0x21, 0x05]);
    b.extend_from_slice(&[
        0x20, 0x03, 0xad, 0x42, 0x20, 0x86, 0x20, 0x05, 0xad, 0x84, 0x0b,
    ]);
    b
}

fn emit_json_skip_ws_helper() -> Vec<u8> {
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 1);
    b.push(0x7f);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x0d, 0x01]);
    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    b.extend_from_slice(&[0x21, 0x02]);
    b.extend_from_slice(&[0x20, 0x02, 0x41, 0x20, 0x46]);
    b.extend_from_slice(&[0x20, 0x02, 0x41, 0x09, 0x46, 0x72]);
    b.extend_from_slice(&[0x20, 0x02, 0x41, 0x0a, 0x46, 0x72]);
    b.extend_from_slice(&[0x20, 0x02, 0x41, 0x0d, 0x46, 0x72]);
    b.extend_from_slice(&[0x45, 0x0d, 0x01]);
    b.extend_from_slice(&[
        0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b,
    ]);
    b.extend_from_slice(&[0x20, 0x00, 0x0b]);
    b
}

fn push_check_lit(b: &mut Vec<u8>, bytes: &[u8]) {
    b.extend_from_slice(&[0x20, 0x00]);
    push_i32(b, bytes.len() as i64);
    b.extend_from_slice(&[0x6a, 0x20, 0x01, 0x4b, 0x04, 0x40]);
    push_i32(b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    for (i, &ch) in bytes.iter().enumerate() {
        b.extend_from_slice(&[0x20, 0x00]);
        if i > 0 {
            push_i32(b, i as i64);
            b.push(0x6a);
        }
        push_load8_u(b);
        push_i32(b, i64::from(ch));
        b.extend_from_slice(&[0x47, 0x04, 0x40]);
        push_i32(b, -1);
        b.extend_from_slice(&[0x0f, 0x0b]);
    }
    b.extend_from_slice(&[0x20, 0x00]);
    push_i32(b, bytes.len() as i64);
    b.extend_from_slice(&[0x6a, 0x0f]);
}

fn emit_json_parse_val_helper() -> Vec<u8> {
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 1);
    b.push(0x7f);

    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x21, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);

    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    b.extend_from_slice(&[0x21, 0x02]);

    // String
    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, 34);
    b.extend_from_slice(&[0x46, 0x04, 0x40]);
    b.extend_from_slice(&[0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00]);
    b.extend_from_slice(&[0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    b.extend_from_slice(&[0x21, 0x02]);
    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, 32);
    b.extend_from_slice(&[0x49, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, 34);
    b.extend_from_slice(&[0x46, 0x04, 0x40, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x0f, 0x0b]);
    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, 92);
    b.extend_from_slice(&[
        0x46, 0x04, 0x40, 0x20, 0x00, 0x41, 0x02, 0x6a, 0x21, 0x00, 0x05,
    ]);
    b.extend_from_slice(&[0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x0b]);
    b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    // Literals
    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, b't' as i64);
    b.extend_from_slice(&[0x46, 0x04, 0x40]);
    push_check_lit(&mut b, b"true");
    b.push(0x0b);

    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, b'f' as i64);
    b.extend_from_slice(&[0x46, 0x04, 0x40]);
    push_check_lit(&mut b, b"false");
    b.push(0x0b);

    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, b'n' as i64);
    b.extend_from_slice(&[0x46, 0x04, 0x40]);
    push_check_lit(&mut b, b"null");
    b.push(0x0b);

    // Array
    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, b'[' as i64);
    b.extend_from_slice(&[0x46, 0x04, 0x40]);
    b.extend_from_slice(&[0x20, 0x00, 0x41, 0x01, 0x6a, 0x20, 0x01, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x21, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    push_i32(&mut b, b']' as i64);
    b.extend_from_slice(&[0x46, 0x04, 0x40, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x0f, 0x0b]);
    b.extend_from_slice(&[0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x10]);
    write_uleb(&mut b, FN_JSON_PARSE_VAL);
    b.extend_from_slice(&[0x21, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x41, 0x00, 0x48, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x21, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    b.extend_from_slice(&[0x21, 0x02]);
    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, b']' as i64);
    b.extend_from_slice(&[0x46, 0x04, 0x40, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x0f, 0x0b]);
    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, b',' as i64);
    b.extend_from_slice(&[0x47, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.extend_from_slice(&[
        0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b,
    ]);

    // Object
    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, b'{' as i64);
    b.extend_from_slice(&[0x46, 0x04, 0x40]);
    b.extend_from_slice(&[0x20, 0x00, 0x41, 0x01, 0x6a, 0x20, 0x01, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x21, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    push_i32(&mut b, b'}' as i64);
    b.extend_from_slice(&[0x46, 0x04, 0x40, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x0f, 0x0b]);
    b.extend_from_slice(&[0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x21, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    push_i32(&mut b, 34);
    b.extend_from_slice(&[0x47, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x10]);
    write_uleb(&mut b, FN_JSON_PARSE_VAL);
    b.extend_from_slice(&[0x21, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x41, 0x00, 0x48, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x21, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    push_i32(&mut b, b':' as i64);
    b.extend_from_slice(&[0x47, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.extend_from_slice(&[0x20, 0x00, 0x41, 0x01, 0x6a, 0x20, 0x01, 0x10]);
    write_uleb(&mut b, FN_JSON_PARSE_VAL);
    b.extend_from_slice(&[0x21, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x41, 0x00, 0x48, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x21, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    b.extend_from_slice(&[0x21, 0x02]);
    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, b'}' as i64);
    b.extend_from_slice(&[0x46, 0x04, 0x40, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x0f, 0x0b]);
    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, b',' as i64);
    b.extend_from_slice(&[0x47, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.extend_from_slice(&[
        0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b,
    ]);

    // Number
    b.extend_from_slice(&[0x20, 0x02]);
    push_i32(&mut b, b'-' as i64);
    b.extend_from_slice(&[
        0x46, 0x04, 0x40, 0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x0b,
    ]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    b.extend_from_slice(&[0x21, 0x02]);
    b.extend_from_slice(&[0x20, 0x02, 0x41, 0x30, 0x49]);
    b.extend_from_slice(&[0x20, 0x02, 0x41, 0x39, 0x4b, 0x72, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x0d, 0x01]);
    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    b.extend_from_slice(&[0x21, 0x02]);
    b.extend_from_slice(&[
        0x20, 0x02, 0x41, 0x30, 0x49, 0x20, 0x02, 0x41, 0x39, 0x4b, 0x72, 0x0d, 0x01,
    ]);
    b.extend_from_slice(&[
        0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b,
    ]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40]);
    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    push_i32(&mut b, b'.' as i64);
    b.extend_from_slice(&[0x46, 0x04, 0x40]);
    b.extend_from_slice(&[0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    b.extend_from_slice(&[0x21, 0x02]);
    b.extend_from_slice(&[
        0x20, 0x02, 0x41, 0x30, 0x49, 0x20, 0x02, 0x41, 0x39, 0x4b, 0x72, 0x04, 0x40,
    ]);
    push_i32(&mut b, -1);
    b.extend_from_slice(&[0x0f, 0x0b]);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0x00, 0x20, 0x01, 0x4f, 0x0d, 0x01]);
    b.push(0x20);
    b.push(0x00);
    push_load8_u(&mut b);
    b.extend_from_slice(&[0x21, 0x02]);
    b.extend_from_slice(&[
        0x20, 0x02, 0x41, 0x30, 0x49, 0x20, 0x02, 0x41, 0x39, 0x4b, 0x72, 0x0d, 0x01,
    ]);
    b.extend_from_slice(&[
        0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00, 0x0c, 0x00, 0x0b, 0x0b, 0x0b, 0x0b,
    ]);
    b.extend_from_slice(&[0x20, 0x00, 0x0b]);
    b
}

fn emit_json_validate_helper() -> Vec<u8> {
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 2);
    b.push(0x7f);
    b.extend_from_slice(&[
        0x20, 0x00, 0x42, 0x20, 0x88, 0xa7, 0x20, 0x00, 0xa7, 0x6a, 0x21, 0x01,
    ]);
    b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xa7, 0x20, 0x01, 0x10]);
    write_uleb(&mut b, FN_JSON_PARSE_VAL);
    b.extend_from_slice(&[0x21, 0x02]);
    b.extend_from_slice(&[
        0x20, 0x02, 0x41, 0x00, 0x48, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b,
    ]);
    b.extend_from_slice(&[0x20, 0x02, 0x20, 0x01, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x20, 0x01, 0x46, 0xad, 0x0b]);
    b
}

fn emit_json_lookup_helper() -> Vec<u8> {
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 10);
    b.push(0x7f);

    b.extend_from_slice(&[0x20, 0x00, 0x10]);
    write_uleb(&mut b, FN_JSON_VALIDATE);
    b.extend_from_slice(&[0x50, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b]);

    b.extend_from_slice(&[0x20, 0x00, 0x42, 0x20, 0x88, 0xa7, 0x21, 0x03]);
    b.extend_from_slice(&[0x20, 0x03, 0x20, 0x00, 0xa7, 0x6a, 0x21, 0x04]);
    b.extend_from_slice(&[0x20, 0x01, 0x42, 0x20, 0x88, 0xa7, 0x21, 0x05]);
    b.extend_from_slice(&[0x20, 0x01, 0xa7, 0x21, 0x06]);

    b.extend_from_slice(&[0x20, 0x03, 0x20, 0x04, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x21, 0x03]);
    b.extend_from_slice(&[
        0x20, 0x03, 0x20, 0x04, 0x4f, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b,
    ]);
    b.push(0x20);
    b.push(0x03);
    push_load8_u(&mut b);
    push_i32(&mut b, b'{' as i64);
    b.extend_from_slice(&[0x47, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b]);

    b.extend_from_slice(&[0x20, 0x03, 0x41, 0x01, 0x6a, 0x20, 0x04, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x21, 0x03]);
    b.extend_from_slice(&[
        0x20, 0x03, 0x20, 0x04, 0x4f, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b,
    ]);
    b.push(0x20);
    b.push(0x03);
    push_load8_u(&mut b);
    push_i32(&mut b, b'}' as i64);
    b.extend_from_slice(&[0x46, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b]);

    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0x03, 0x20, 0x04, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x21, 0x03]);
    b.extend_from_slice(&[0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x07]);
    b.extend_from_slice(&[0x20, 0x03, 0x20, 0x04, 0x10]);
    write_uleb(&mut b, FN_JSON_PARSE_VAL);
    b.extend_from_slice(&[0x21, 0x03]);
    b.extend_from_slice(&[0x20, 0x03, 0x41, 0x01, 0x6b, 0x20, 0x07, 0x6b, 0x21, 0x08]);
    b.extend_from_slice(&[0x20, 0x03, 0x20, 0x04, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x41, 0x01, 0x6a, 0x20, 0x04, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x21, 0x09]);
    b.extend_from_slice(&[0x20, 0x09, 0x20, 0x04, 0x10]);
    write_uleb(&mut b, FN_JSON_PARSE_VAL);
    b.extend_from_slice(&[0x21, 0x0a]);

    b.extend_from_slice(&[0x20, 0x08, 0x20, 0x06, 0x46, 0x04, 0x40]);
    b.extend_from_slice(&[0x41, 0x01, 0x21, 0x0c, 0x41, 0x00, 0x21, 0x0b]);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0x0b, 0x20, 0x06, 0x4f, 0x0d, 0x01]);
    b.extend_from_slice(&[0x20, 0x07, 0x20, 0x0b, 0x6a]);
    push_load8_u(&mut b);
    b.extend_from_slice(&[0x20, 0x05, 0x20, 0x0b, 0x6a]);
    push_load8_u(&mut b);
    b.extend_from_slice(&[0x47, 0x04, 0x40, 0x41, 0x00, 0x21, 0x0c, 0x0c, 0x02, 0x0b]);
    b.extend_from_slice(&[
        0x20, 0x0b, 0x41, 0x01, 0x6a, 0x21, 0x0b, 0x0c, 0x00, 0x0b, 0x0b,
    ]);
    b.extend_from_slice(&[0x20, 0x0c, 0x04, 0x40]);
    b.extend_from_slice(&[0x20, 0x02, 0x45, 0x04, 0x40, 0x42, 0x01, 0x0f, 0x0b]);
    b.push(0x20);
    b.push(0x09);
    push_load8_u(&mut b);
    push_i32(&mut b, 34);
    b.extend_from_slice(&[0x46, 0x04, 0x40]);
    b.extend_from_slice(&[
        0x20, 0x09, 0x41, 0x01, 0x6a, 0xad, 0x42, 0x20, 0x86, 0x20, 0x0a, 0x20, 0x09, 0x6b, 0x41,
        0x02, 0x6b, 0xad, 0x84, 0x0f, 0x05,
    ]);
    b.extend_from_slice(&[
        0x20, 0x09, 0xad, 0x42, 0x20, 0x86, 0x20, 0x0a, 0x20, 0x09, 0x6b, 0xad, 0x84, 0x0f, 0x0b,
    ]);
    b.push(0x0b);
    b.push(0x0b);

    b.extend_from_slice(&[0x20, 0x0a, 0x20, 0x04, 0x10]);
    write_uleb(&mut b, FN_JSON_SKIP_WS);
    b.extend_from_slice(&[0x21, 0x03]);
    b.extend_from_slice(&[0x20, 0x03, 0x20, 0x04, 0x4f, 0x0d, 0x01]);
    b.push(0x20);
    b.push(0x03);
    push_load8_u(&mut b);
    push_i32(&mut b, b',' as i64);
    b.extend_from_slice(&[0x47, 0x0d, 0x01]);
    b.extend_from_slice(&[
        0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03, 0x0c, 0x00, 0x0b, 0x0b,
    ]);

    b.extend_from_slice(&[0x42, 0x00, 0x0b]);
    b
}

fn emit_print_f64_helper(nl: (u32, u32)) -> Vec<u8> {
    // 0:val(f64), 1:nl(i32) -> ()
    // 2:packed(i64)
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 1);
    b.push(0x7e);

    b.extend_from_slice(&[0x20, 0x00, 0x10]);
    write_uleb(&mut b, FN_F64_TO_STR);
    b.extend_from_slice(&[0x22, 0x02]);
    b.extend_from_slice(&[0x42, 0x20, 0x88, 0xa7]);
    b.extend_from_slice(&[0x20, 0x02, 0xa7]);
    b.push(0x10);
    write_uleb(&mut b, FN_PRINT_STR);

    b.extend_from_slice(&[0x20, 0x01, 0x04, 0x40]);
    b.push(0x41);
    write_sleb(&mut b, nl.0 as i64);
    b.push(0x41);
    write_sleb(&mut b, nl.1 as i64);
    b.push(0x10);
    write_uleb(&mut b, FN_PRINT_STR);
    b.extend_from_slice(&[0x0b, 0x0b]);
    b
}

fn wc_f64(out: &mut Vec<u8>, v: f64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn emit_start_wrapper(main_idx: u32, ret_ty: &Ty) -> Vec<u8> {
    let mut b = vec![0x00];
    b.push(0x10);
    write_uleb(&mut b, main_idx);
    if matches!(ret_ty, Ty::I64 | Ty::I32 | Ty::U64 | Ty::U32) {
        b.push(0xa7);
        b.push(0x41);
        write_sleb(&mut b, 0xff);
        b.push(0x71);
        b.push(0x10);
        write_uleb(&mut b, FN_PROC_EXIT);
    } else {
        b.push(0x1a);
        b.extend_from_slice(&[0x41, 0x00, 0x10, FN_PROC_EXIT as u8]);
    }
    b.push(0x0b);
    b
}

fn wasm_ty(ty: &Ty) -> u8 {
    match ty {
        Ty::F64 => 0x7c,
        _ => 0x7e,
    }
}

fn write_func_type(out: &mut Vec<u8>, params: &[u8], results: &[u8]) {
    out.push(0x60);
    write_uleb(out, params.len() as u32);
    out.extend_from_slice(params);
    write_uleb(out, results.len() as u32);
    out.extend_from_slice(results);
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    write_uleb(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn write_bytes_vec(out: &mut Vec<u8>, bytes: &[u8]) {
    write_uleb(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

fn write_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    write_uleb(out, payload.len() as u32);
    out.extend_from_slice(payload);
}

pub(crate) fn write_uleb(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

pub(crate) fn write_sleb(out: &mut Vec<u8>, mut val: i64) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        if !done {
            byte |= 0x80;
        }
        out.push(byte);
        if done {
            break;
        }
    }
}

fn collect_block_externs(blk: &MirBlock, out: &mut BTreeSet<usize>) {
    for node in &blk.nodes {
        collect_stmt_externs(&node.stmt, out);
    }
}

fn collect_stmt_externs(stmt: &MirStmt, out: &mut BTreeSet<usize>) {
    match stmt {
        MirStmt::Let { init, .. } => collect_expr_externs(init, out),
        MirStmt::Assign { target, value, .. } => {
            collect_expr_externs(target, out);
            collect_expr_externs(value, out);
        }
        MirStmt::Phala { value: Some(v), .. }
        | MirStmt::Expr { expr: v, .. }
        | MirStmt::Assert { cond: v, .. } => collect_expr_externs(v, out),
        MirStmt::Phala { value: None, .. } => {}
        MirStmt::Yadi {
            cond,
            then_blk,
            else_blk,
            ..
        } => {
            collect_expr_externs(cond, out);
            collect_block_externs(then_blk, out);
            if let Some(eb) = else_blk {
                collect_block_externs(eb, out);
            }
        }
        MirStmt::Chakra { cond, body, .. } => {
            collect_expr_externs(cond, out);
            collect_block_externs(body, out);
        }
        MirStmt::Scope { body, .. } => collect_block_externs(body, out),
    }
}

fn collect_expr_externs(expr: &MirExpr, out: &mut BTreeSet<usize>) {
    match &expr.kind {
        MirExprKind::CallExtern {
            extern_id, args, ..
        } => {
            out.insert(*extern_id);
            for a in args {
                collect_expr_externs(&a.expr, out);
            }
        }
        MirExprKind::CallSutra { args, .. } | MirExprKind::CallBuiltin { args, .. } => {
            for a in args {
                collect_expr_externs(&a.expr, out);
            }
        }
        MirExprKind::CallClosure { callee, args } => {
            collect_expr_externs(callee, out);
            for a in args {
                collect_expr_externs(&a.expr, out);
            }
        }
        MirExprKind::ConstructVariant { args, .. } | MirExprKind::ArrayLit(args) => {
            for e in args {
                collect_expr_externs(e, out);
            }
        }
        MirExprKind::StructLit { fields, .. } => {
            for (_, e) in fields {
                collect_expr_externs(e, out);
            }
        }
        MirExprKind::RoleTagged { expr: e, .. }
        | MirExprKind::VariantTag(e)
        | MirExprKind::VariantField { expr: e, .. }
        | MirExprKind::FieldAccess { base: e, .. }
        | MirExprKind::Unary { expr: e, .. }
        | MirExprKind::Cast { expr: e, .. } => collect_expr_externs(e, out),
        MirExprKind::Index { base, index } => {
            collect_expr_externs(base, out);
            collect_expr_externs(index, out);
        }
        MirExprKind::Binary { lhs, rhs, .. } => {
            collect_expr_externs(lhs, out);
            collect_expr_externs(rhs, out);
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

fn relocate_if_needed(body: &[u8], imp_shift: u32) -> Vec<u8> {
    if imp_shift == 0 {
        return body.to_vec();
    }
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(body.len() + 8);
    let read_uleb_slice = |b: &[u8], p: &mut usize| -> u32 {
        let mut val = 0u32;
        let mut shift = 0u32;
        loop {
            let byte = b[*p];
            *p += 1;
            val |= u32::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return val;
            }
            shift += 7;
        }
    };
    let copy_leb = |b: &[u8], p: &mut usize, dst: &mut Vec<u8>| -> u32 {
        let start = *p;
        let val = read_uleb_slice(b, p);
        dst.extend_from_slice(&b[start..*p]);
        val
    };

    let lg_cnt = copy_leb(body, &mut pos, &mut out);
    for _ in 0..lg_cnt {
        copy_leb(body, &mut pos, &mut out);
        out.push(body[pos]);
        pos += 1;
    }

    let mut depth = 1usize;
    while pos < body.len() && depth > 0 {
        let op = body[pos];
        pos += 1;
        out.push(op);
        match op {
            0x02..=0x04 => {
                out.push(body[pos]);
                pos += 1;
                depth += 1;
            }
            0x0b => depth -= 1,
            0x10 => {
                let raw_idx = read_uleb_slice(body, &mut pos);
                let new_idx = if raw_idx >= 0x8000_0000 {
                    7 + (u32::MAX - raw_idx)
                } else if raw_idx >= 7 {
                    raw_idx + imp_shift
                } else {
                    raw_idx
                };
                write_uleb(&mut out, new_idx);
            }
            0x0c | 0x0d | 0x20..=0x24 => {
                copy_leb(body, &mut pos, &mut out);
            }
            0x0e => {
                let cnt = copy_leb(body, &mut pos, &mut out);
                for _ in 0..=cnt {
                    copy_leb(body, &mut pos, &mut out);
                }
            }
            0x11 => {
                copy_leb(body, &mut pos, &mut out);
                out.push(body[pos]);
                pos += 1;
            }
            0x28..=0x3e => {
                copy_leb(body, &mut pos, &mut out);
                copy_leb(body, &mut pos, &mut out);
            }
            0x3f | 0x40 => {
                out.push(body[pos]);
                pos += 1;
            }
            0x41 | 0x42 => {
                while body[pos] & 0x80 != 0 {
                    out.push(body[pos]);
                    pos += 1;
                }
                out.push(body[pos]);
                pos += 1;
            }
            0x43 => {
                out.extend_from_slice(&body[pos..pos + 4]);
                pos += 4;
            }
            0x44 => {
                out.extend_from_slice(&body[pos..pos + 8]);
                pos += 8;
            }
            0xfc => {
                let sub = copy_leb(body, &mut pos, &mut out);
                if sub == 0x0b {
                    out.push(body[pos]);
                    pos += 1;
                }
            }
            _ => {}
        }
    }
    if pos < body.len() {
        out.extend_from_slice(&body[pos..]);
    }
    out
}

#[derive(Clone)]
enum SealedCfgTerm<'a> {
    Jump(usize),
    Branch {
        cond: &'a MirExpr,
        then_state: usize,
        else_state: usize,
    },
    Return(Option<&'a MirExpr>),
}

#[derive(Clone)]
struct SealedCfgBlock<'a> {
    stmts: Vec<&'a MirStmt>,
    term: SealedCfgTerm<'a>,
    sched_tick: bool,
}

fn extract_ret_var_name(expr: &MirExpr) -> Option<&str> {
    match &expr.kind {
        MirExprKind::Var(n) => Some(n.as_str()),
        MirExprKind::RoleTagged { expr: inner, .. } => extract_ret_var_name(inner),
        _ => None,
    }
}

fn flush_linear_cfg<'a>(
    pending_rev: &mut Vec<&'a MirStmt>,
    cont: usize,
    cfg: &mut Vec<SealedCfgBlock<'a>>,
) -> usize {
    if pending_rev.is_empty() {
        return cont;
    }
    let mut stmts = std::mem::take(pending_rev);
    stmts.reverse();
    let idx = cfg.len();
    cfg.push(SealedCfgBlock {
        stmts,
        term: SealedCfgTerm::Jump(cont),
        sched_tick: false,
    });
    idx
}

fn lower_mir_block_to_cfg<'a>(
    blk: &'a MirBlock,
    cont_state: usize,
    cfg: &mut Vec<SealedCfgBlock<'a>>,
) -> usize {
    let order: Vec<usize> = if blk.dag.topo_order.len() == blk.nodes.len() {
        blk.dag.topo_order.clone()
    } else {
        (0..blk.nodes.len()).collect()
    };
    let mut cont = cont_state;
    let mut pending_rev: Vec<&'a MirStmt> = Vec::new();
    for &idx in order.iter().rev() {
        let stmt = &blk.nodes[idx].stmt;
        match stmt {
            MirStmt::Let { .. }
            | MirStmt::Assign { .. }
            | MirStmt::Expr { .. }
            | MirStmt::Assert { .. }
            | MirStmt::Scope { .. } => {
                pending_rev.push(stmt);
                if pending_rev.len() >= 2 {
                    cont = flush_linear_cfg(&mut pending_rev, cont, cfg);
                }
            }
            MirStmt::Phala { value, .. } => {
                pending_rev.clear();
                let id = cfg.len();
                cfg.push(SealedCfgBlock {
                    stmts: Vec::new(),
                    term: SealedCfgTerm::Return(value.as_ref()),
                    sched_tick: false,
                });
                cont = id;
            }
            MirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                ..
            } => {
                cont = flush_linear_cfg(&mut pending_rev, cont, cfg);
                let then_s = lower_mir_block_to_cfg(then_blk, cont, cfg);
                let else_s = if let Some(eb) = else_blk {
                    lower_mir_block_to_cfg(eb, cont, cfg)
                } else {
                    cont
                };
                let id = cfg.len();
                cfg.push(SealedCfgBlock {
                    stmts: Vec::new(),
                    term: SealedCfgTerm::Branch {
                        cond,
                        then_state: then_s,
                        else_state: else_s,
                    },
                    sched_tick: false,
                });
                cont = id;
            }
            MirStmt::Chakra { cond, body, .. } => {
                cont = flush_linear_cfg(&mut pending_rev, cont, cfg);
                let hdr = cfg.len();
                cfg.push(SealedCfgBlock {
                    stmts: Vec::new(),
                    term: SealedCfgTerm::Jump(cont),
                    sched_tick: true,
                });
                let body_s = lower_mir_block_to_cfg(body, hdr, cfg);
                cfg[hdr].term = SealedCfgTerm::Branch {
                    cond,
                    then_state: body_s,
                    else_state: cont,
                };
                cont = hdr;
            }
        }
    }
    flush_linear_cfg(&mut pending_rev, cont, cfg)
}

#[cfg(test)]
mod tests {
    use crate::{compile_source_to_wasm32_with_opt, execute_wasm32_wasip1, validate_wasm32_module};
    use vyak_mir::OptLevel;

    #[test]
    fn checked_i64_traps_report_the_first_cause() {
        // [RT-03|P4] [DG-04|P3a]
        let cases = [
            ("hi + 1", "integer overflow in i64 add"),
            ("lo - 1", "integer overflow in i64 sub"),
            ("hi * 2", "integer overflow in i64 mul"),
            ("lo * -1", "integer overflow in i64 mul"),
            ("lo / -1", "integer overflow in i64 div"),
            ("lo % -1", "integer overflow in i64 rem"),
            ("10 / 0", "division by zero"),
            ("10 % 0", "division by zero"),
            ("(10 / 0) + (hi + 1)", "division by zero"),
        ];
        for (expr, cause) in cases {
            let src = format!(
                "sutra main() -> i64 {{
                    let hi: i64 = 9223372036854775807;
                    let lo: i64 = -hi - 1;
                    phala {expr};
                }}"
            );
            for opt in [OptLevel::O0, OptLevel::O2, OptLevel::O3] {
                let wasm = compile_source_to_wasm32_with_opt("trap.vk", &src, opt).unwrap();
                validate_wasm32_module(&wasm).unwrap();
                let out = execute_wasm32_wasip1(&wasm).unwrap();
                assert_eq!(out.exit_code, 101, "{expr} at {opt:?}");
                assert!(out.stdout.is_empty());
                assert_eq!(out.stderr, format!("{cause}\n"), "{expr} at {opt:?}");
            }
        }
    }
}
