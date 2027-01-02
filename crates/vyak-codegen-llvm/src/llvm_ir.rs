use std::collections::{BTreeSet, HashMap};
use vyak_hir::{BuiltinKind, ConstVal, SutraId, Ty};
use vyak_mir::{MirBlock, MirExpr, MirExprKind, MirProgram, MirStmt, MirSutra, OptLevel};
use vyak_parser::ast::{BinaryOp, UnaryOp};

fn extract_ret_var_name(expr: &MirExpr) -> Option<&str> {
    match &expr.kind {
        MirExprKind::Var(n) => Some(n.as_str()),
        MirExprKind::RoleTagged { expr: inner, .. } => extract_ret_var_name(inner),
        _ => None,
    }
}

fn ll_ty(ty: &Ty) -> &'static str {
    match ty {
        Ty::F64 => "double",
        _ => "i64",
    }
}

fn c_ll_ty(ty: &Ty) -> &'static str {
    match ty {
        Ty::I32 | Ty::U32 => "i32",
        Ty::F64 => "double",
        Ty::Bool => "i8",
        Ty::Unit => "void",
        _ => "i64",
    }
}

/// Emits valid textual LLVM IR (`.ll`) for `mir` targeting `target_triple`.
pub fn emit_llvm_ir(mir: &MirProgram, target_triple: &str) -> String {
    emit_llvm_ir_with_opt(mir, target_triple, OptLevel::O0)
}

/// Emits valid textual LLVM IR (`.ll`) for `mir` targeting `target_triple` at `opt`.
pub fn emit_llvm_ir_with_opt(mir: &MirProgram, target_triple: &str, opt: OptLevel) -> String {
    let ctx = LlvmEmitter {
        mir,
        target_triple,
        opt,
        needs_sched_ticks: mir.needs_native_sched_ticks(opt),
        globals: Vec::new(),
        str_pool: HashMap::new(),
        fn_names: HashMap::new(),
        body_out: String::new(),
    };
    ctx.emit_all()
}

struct LlvmEmitter<'a> {
    mir: &'a MirProgram,
    target_triple: &'a str,
    opt: OptLevel,
    needs_sched_ticks: bool,
    globals: Vec<String>,
    str_pool: HashMap<Vec<u8>, (String, usize)>,
    fn_names: HashMap<SutraId, String>,
    body_out: String,
}

impl<'a> LlvmEmitter<'a> {
    fn emit_all(mut self) -> String {
        for (i, s) in self.mir.sutras.iter().enumerate() {
            let sym = if s.name == "main" && !s.is_closure_fn {
                "@__vyak_user_main".to_string()
            } else {
                format!("@__vyak_fn_{}_{}", i, s.id.0)
            };
            self.fn_names.insert(s.id, sym);
        }

        let mut user_main: Option<(String, Ty)> = None;
        for s in &self.mir.sutras {
            if s.name == "main" && !s.is_closure_fn {
                user_main = Some((self.fn_names[&s.id].clone(), s.ret_ty.clone()));
            }
            self.emit_sutra(s);
        }

        let mut out = String::new();
        let opt_tag = match self.opt {
            OptLevel::O0 => "O0",
            OptLevel::O2 => "O2",
            OptLevel::O3 => "O3",
        };
        out.push_str(&format!(
            "; ModuleID = 'vyak_module'\n; vyak-opt-level: {opt_tag}\ntarget triple = \"{}\"\n\n",
            self.target_triple
        ));
        out.push_str(
            "declare ptr @vyak_rt_alloc(i64, i64)\n\
             declare i64 @vyak_rt_region_enter()\n\
             declare void @vyak_rt_region_exit(i64)\n\
             declare void @vyak_rt_panic(ptr, i64)\n\
             declare void @vyak_rt_zeroize_buf(i64, i64)\n\
             declare void @vyak_rt_zeroize_words(i64, i64)\n\
             declare void @vyak_rt_zeroize_str(i64)\n\
             declare void @vyak_rt_zeroize_scalar(i64)\n\
             declare void @vyak_rt_print_i64(i64, i8)\n\
             declare void @vyak_rt_print_u64(i64, i8)\n\
             declare void @vyak_rt_print_f64(double, i8)\n\
             declare void @vyak_rt_print_bool(i8, i8)\n\
             declare void @vyak_rt_print_str(i64, i8)\n\
             declare i64 @vyak_rt_str_from_parts(ptr, i64)\n\
             declare i64 @vyak_rt_str_len(i64)\n\
             declare i8 @vyak_rt_str_eq(i64, i64)\n\
             declare i64 @vyak_rt_str_concat(i64, i64)\n\
             declare i8 @vyak_rt_str_contains(i64, i64)\n\
             declare i8 @vyak_rt_str_starts_with(i64, i64)\n\
             declare i8 @vyak_rt_str_ends_with(i64, i64)\n\
             declare i64 @vyak_rt_str_replace(i64, i64, i64)\n\
             declare i64 @vyak_rt_str_trim(i64)\n\
             declare i64 @vyak_rt_str_split(i64, i64)\n\
             declare i64 @vyak_rt_parse_i64(i64)\n\
             declare i64 @vyak_rt_i64_to_str(i64)\n\
             declare i64 @vyak_rt_f64_to_str(double)\n\
             declare i64 @vyak_rt_str_slice(i64, i64, i64)\n\
             declare i64 @vyak_rt_str_index_of(i64, i64)\n\
             declare i64 @vyak_rt_bytes_from_str(i64)\n\
             declare i64 @vyak_rt_bytes_to_str(i64)\n\
             declare i64 @vyak_rt_bytes_to_hex(i64)\n\
             declare i64 @vyak_rt_bytes_from_hex(i64)\n\
             declare i64 @vyak_rt_bytes_len(i64)\n\
             declare i64 @vyak_rt_bytes_get(i64, i64)\n\
             declare i64 @vyak_rt_pqc_hmac_sha3_256(i64, i64)\n\
             declare i64 @vyak_rt_read_file(i64)\n\
             declare void @vyak_rt_write_file(i64, i64)\n\
             declare i8 @vyak_rt_file_exists(i64)\n\
             declare void @vyak_rt_append_file(i64, i64)\n\
             declare void @vyak_rt_delete_file(i64)\n\
             declare void @vyak_rt_create_dir(i64)\n\
             declare i8 @vyak_rt_json_validate(i64)\n\
             declare i8 @vyak_rt_json_has(i64, i64)\n\
             declare i64 @vyak_rt_json_get(i64, i64)\n\
             declare i64 @vyak_rt_json_set(i64, i64, i64)\n\
             declare i64 @vyak_rt_json_quote(i64)\n\
             declare i64 @vyak_rt_pqc_sha3_256(i64)\n\
             declare i8 @vyak_rt_pqc_ct_eq(i64, i64)\n\
             declare i64 @vyak_rt_pqc_kem_pk(i64)\n\
             declare i64 @vyak_rt_pqc_kem_sk(i64)\n\
             declare i64 @vyak_rt_pqc_kem_encaps(i64, i64)\n\
             declare i64 @vyak_rt_pqc_kem_ct(i64)\n\
             declare i64 @vyak_rt_pqc_kem_ss(i64)\n\
             declare i64 @vyak_rt_pqc_kem_decaps(i64, i64)\n\
             declare i64 @vyak_rt_pqc_sign_pk(i64)\n\
             declare i64 @vyak_rt_pqc_sign_sk(i64)\n\
             declare i64 @vyak_rt_pqc_sign(i64, i64)\n\
             declare i8 @vyak_rt_pqc_sign_verify(i64, i64, i64)\n\
             declare i64 @vyak_rt_pqc_kdf(i64, i64)\n\
             declare i64 @vyak_rt_pqc_aead_seal(i64, i64, i64)\n\
             declare i8 @vyak_rt_pqc_aead_verify(i64, i64, i64)\n\
             declare i64 @vyak_rt_pqc_aead_open(i64, i64, i64)\n\
             declare i64 @vyak_rt_pqc_aead_seal_ad(i64, i64, i64, i64)\n\
             declare i8 @vyak_rt_pqc_aead_verify_ad(i64, i64, i64, i64)\n\
             declare i64 @vyak_rt_pqc_aead_open_ad(i64, i64, i64, i64)\n\
             declare i64 @vyak_rt_vec_new(i64)\n\
             declare void @vyak_rt_vec_push(i64, i64)\n\
             declare i64 @vyak_rt_vec_pop(i64)\n\
             declare void @vyak_rt_vec_clear(i64)\n\
             declare i64 @vyak_rt_vec_len(i64)\n\
             declare i64 @vyak_rt_vec_get(i64, i64)\n\
             declare void @vyak_rt_vec_set(i64, i64, i64)\n\
             declare void @vyak_rt_bounds_check(i64, i64)\n\
             declare i64 @vyak_rt_checked_add_i64(i64, i64)\n\
             declare i64 @vyak_rt_checked_sub_i64(i64, i64)\n\
             declare i64 @vyak_rt_checked_mul_i64(i64, i64)\n\
             declare i64 @vyak_rt_checked_div_i64(i64, i64)\n\
             declare i64 @vyak_rt_checked_rem_i64(i64, i64)\n\
             declare i64 @vyak_rt_checked_neg_i64(i64)\n\
             declare i64 @vyak_rt_scope_enter()\n\
             declare void @vyak_rt_scope_exit(i64)\n\
             declare i64 @vyak_rt_spawn(i64, i64, i64)\n\
             declare i64 @vyak_rt_join(i64)\n\
             declare void @vyak_rt_yield()\n\
             declare void @vyak_rt_sched_tick()\n\
             declare i64 @vyak_rt_chan_new(i64)\n\
             declare void @vyak_rt_chan_send(i64, i64)\n\
             declare i64 @vyak_rt_chan_recv(i64)\n\
             declare i64 @vyak_rt_clock_now_ns()\n\
             declare i64 @vyak_rt_rng_i64()\n\
             declare i64 @vyak_rt_json_parse_raw(i64)\n\
             declare i64 @vyak_rt_json_field_raw(i64, i64)\n\
             declare i64 @vyak_rt_json_serialize_map(i64)\n\
             declare i64 @vyak_rt_http_request(i64, i64, i64, i64)\n\
             declare i64 @vyak_rt_pqc_sha3_512(i64)\n\
             declare i64 @vyak_rt_pqc_hybrid_pk(i64)\n\
             declare i64 @vyak_rt_pqc_hybrid_sk(i64)\n\
             declare i64 @vyak_rt_pqc_hybrid_sign(i64, i64)\n\
             declare i8 @vyak_rt_pqc_hybrid_verify(i64, i64, i64)\n\
             declare i64 @vyak_rt_map_new(i64)\n\
             declare void @vyak_rt_map_insert(i64, i64, i64)\n\
             declare i64 @vyak_rt_map_get(i64, i64)\n\
             declare i64 @vyak_rt_map_get_or(i64, i64, i64)\n\
             declare i8 @vyak_rt_map_remove(i64, i64)\n\
             declare i8 @vyak_rt_map_contains(i64, i64)\n\
             declare i64 @vyak_rt_map_len(i64)\n\
             declare i64 @vyak_rt_map_keys(i64)\n\
             declare i64 @vyak_rt_map_values(i64)\n\
             declare i64 @vyak_rt_set_new(i64)\n\
             declare i8 @vyak_rt_set_insert(i64, i64)\n\
             declare i8 @vyak_rt_set_remove(i64, i64)\n\
             declare i8 @vyak_rt_set_contains(i64, i64)\n\
             declare i64 @vyak_rt_set_len(i64)\n\
             declare i64 @vyak_rt_set_values(i64)\n",
        );
        for ex in &self.mir.extern_sutras {
            let ps: Vec<&str> = ex.params.iter().map(|p| c_ll_ty(&p.ty)).collect();
            out.push_str(&format!(
                "declare {} @{}({})\n",
                c_ll_ty(&ex.ret_ty),
                ex.name,
                ps.join(", ")
            ));
        }
        out.push('\n');
        for g in &self.globals {
            out.push_str(g);
            out.push('\n');
        }
        if !self.globals.is_empty() {
            out.push('\n');
        }
        out.push_str(&self.body_out);

        if let Some((um_name, um_ret)) = user_main {
            let entry_sym = if self.target_triple.contains("wasm32-wasi") {
                "@_start"
            } else {
                "@main"
            };
            let attr_suffix = if self.opt != OptLevel::O0 { " #0" } else { "" };
            out.push_str(&format!(
                "define i32 {entry_sym}(){attr_suffix} {{\nentry:\n"
            ));
            out.push_str("  %mark = call i64 @vyak_rt_region_enter()\n");
            out.push_str(&format!("  %ret = call {} {um_name}()\n", ll_ty(&um_ret)));
            out.push_str("  call void @vyak_rt_region_exit(i64 %mark)\n");
            if matches!(um_ret, Ty::I64 | Ty::I32 | Ty::U64 | Ty::U32) {
                out.push_str("  %masked = and i64 %ret, 255\n");
                out.push_str("  %code = trunc i64 %masked to i32\n");
                out.push_str("  ret i32 %code\n}\n");
            } else {
                out.push_str("  ret i32 0\n}\n");
            }
        }
        if self.opt != OptLevel::O0 {
            out.push_str("\nattributes #0 = { nounwind }\n");
        }
        out
    }

    fn intern_bytes(&mut self, bytes: &[u8]) -> (String, usize) {
        let len = bytes.len();
        if let Some(existing) = self.str_pool.get(bytes) {
            return existing.clone();
        }
        let sym = format!("@.str.{}", self.globals.len());
        let mut esc = String::new();
        let payload = if bytes.is_empty() { &[0u8][..] } else { bytes };
        for &b in payload {
            if b.is_ascii_graphic() && b != b'"' && b != b'\\' {
                esc.push(b as char);
            } else {
                esc.push_str(&format!("\\{b:02X}"));
            }
        }
        self.globals.push(format!(
            "{sym} = private unnamed_addr constant [{} x i8] c\"{esc}\"",
            payload.len()
        ));
        self.str_pool.insert(bytes.to_vec(), (sym.clone(), len));
        (sym, len)
    }

    fn emit_sutra(&mut self, s: &MirSutra) {
        let fname = self.fn_names[&s.id].clone();
        let params: Vec<String> = s
            .params
            .iter()
            .enumerate()
            .map(|(i, p)| format!("{} %arg{i}", ll_ty(&p.ty)))
            .collect();
        let attr_suffix = if self.opt != OptLevel::O0 { " #0" } else { "" };
        self.body_out.push_str(&format!(
            "define {} {fname}({}){attr_suffix} {{\nentry:\n",
            ll_ty(&s.ret_ty),
            params.join(", ")
        ));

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

        let entry_start = self.body_out.len();
        let mut fc = FnLlvm {
            emitter: self,
            slots: HashMap::new(),
            entry_allocas: String::new(),
            next_reg: 0,
            next_lbl: 0,
            terminated: false,
            ret_ty: s.ret_ty.clone(),
            is_closure_fn: s.is_closure_fn,
            captured_names: s.captured_roles.iter().map(|(n, _, _)| n.clone()).collect(),
            secret_vars: secret_vars.clone(),
            conc_scopes: Vec::new(),
        };
        for (i, p) in s.params.iter().enumerate() {
            let slot = fc.alloc_slot(&p.name, ll_ty(&p.ty));
            fc.line(&format!("store {} %arg{i}, ptr {slot}", ll_ty(&p.ty)));
        }
        for (name, ty, _) in &secret_vars {
            if !param_names.contains(name) {
                let llt = ll_ty(ty);
                let slot = fc.alloc_slot(name, llt);
                let zero = if *ty == Ty::F64 { "0.0" } else { "0" };
                fc.line(&format!("store {llt} {zero}, ptr {slot}"));
            }
        }
        fc.emit_block(&s.body);
        if !fc.terminated {
            fc.emit_zeroize_secrets(None, None);
            let zero = if s.ret_ty == Ty::F64 { "0.0" } else { "0" };
            fc.line(&format!("ret {} {zero}", ll_ty(&s.ret_ty)));
        }
        let entry_allocas = fc.entry_allocas;
        self.body_out.insert_str(entry_start, &entry_allocas);
        self.body_out.push_str("}\n\n");
        if s.is_closure_fn && s.ret_ty == Ty::F64 {
            let tname = format!("@__vyak_spawn_f64_thunk_{}", s.id.0);
            self.body_out.push_str(&format!(
                "define i64 {tname}(i64 %arg0){attr_suffix} {{\nentry:\n  %fv = call double {fname}(i64 %arg0)\n  %w = bitcast double %fv to i64\n  ret i64 %w\n}}\n\n"
            ));
        }
    }
}

struct FnLlvm<'a, 'b> {
    emitter: &'a mut LlvmEmitter<'b>,
    slots: HashMap<String, (String, &'static str)>,
    entry_allocas: String,
    next_reg: usize,
    next_lbl: usize,
    terminated: bool,
    ret_ty: Ty,
    is_closure_fn: bool,
    captured_names: Vec<String>,
    secret_vars: Vec<(String, Ty, bool)>,
    conc_scopes: Vec<String>,
}

impl<'a, 'b> FnLlvm<'a, 'b> {
    fn emit_guarded_zeroize_call(
        &mut self,
        val: &str,
        exclude_ret: Option<&str>,
        ty: &Ty,
        call_stmt: String,
    ) {
        let need_cmp = matches!(
            (&self.ret_ty, ty),
            (Ty::Str | Ty::Bytes, Ty::Str | Ty::Bytes)
                | (Ty::Array(_, _), Ty::Array(_, _))
                | (Ty::Gana(_), Ty::Gana(_))
        );
        if need_cmp {
            if let Some(rv) = exclude_ret {
                let cmp = self.reg();
                let wipe_l = self.lbl("wipe");
                let skip_l = self.lbl("skip_wipe");
                self.line(&format!("{cmp} = icmp ne i64 {val}, {rv}"));
                self.line(&format!("br i1 {cmp}, label %{wipe_l}, label %{skip_l}"));
                self.emitter.body_out.push_str(&format!("{wipe_l}:\n"));
                self.line(&call_stmt);
                self.line(&format!("br label %{skip_l}"));
                self.emitter.body_out.push_str(&format!("{skip_l}:\n"));
                return;
            }
        }
        self.line(&call_stmt);
    }

    fn emit_zeroize_secrets(&mut self, exclude_var: Option<&str>, exclude_ret: Option<&str>) {
        if self.secret_vars.is_empty() {
            return;
        }
        let secrets = self.secret_vars.clone();
        for (name, ty, wipe_heap) in secrets {
            if exclude_var == Some(name.as_str()) {
                continue;
            }
            let Some((slot, llt)) = self.slots.get(&name).cloned() else {
                continue;
            };
            let val = self.reg();
            self.line(&format!("{val} = load {llt}, ptr {slot}"));
            if wipe_heap {
                match &ty {
                    Ty::Str | Ty::Bytes => {
                        self.emit_guarded_zeroize_call(
                            &val,
                            exclude_ret,
                            &ty,
                            format!("call void @vyak_rt_zeroize_str(i64 {val})"),
                        );
                    }
                    Ty::Array(_, len) => {
                        self.emit_guarded_zeroize_call(
                            &val,
                            exclude_ret,
                            &ty,
                            format!("call void @vyak_rt_zeroize_words(i64 {val}, i64 {len})"),
                        );
                    }
                    Ty::Gana(gid) => {
                        let count = self
                            .emitter
                            .mir
                            .ganas
                            .iter()
                            .find(|g| g.id == *gid)
                            .map(|g| g.fields.len())
                            .unwrap_or(0);
                        self.emit_guarded_zeroize_call(
                            &val,
                            exclude_ret,
                            &ty,
                            format!("call void @vyak_rt_zeroize_words(i64 {val}, i64 {count})"),
                        );
                    }
                    Ty::F64 => {
                        let bits = self.reg();
                        self.line(&format!("{bits} = bitcast double {val} to i64"));
                        self.line(&format!("call void @vyak_rt_zeroize_scalar(i64 {bits})"));
                    }
                    _ => {
                        self.line(&format!("call void @vyak_rt_zeroize_scalar(i64 {val})"));
                    }
                }
            } else {
                let bits = if ty == Ty::F64 {
                    let b = self.reg();
                    self.line(&format!("{b} = bitcast double {val} to i64"));
                    b
                } else {
                    val
                };
                self.line(&format!("call void @vyak_rt_zeroize_scalar(i64 {bits})"));
            }
            let zero = if ty == Ty::F64 { "0.0" } else { "0" };
            self.line(&format!("store volatile {llt} {zero}, ptr {slot}"));
        }
    }
    fn reg(&mut self) -> String {
        let r = format!("%r{}", self.next_reg);
        self.next_reg += 1;
        r
    }

    fn lbl(&mut self, prefix: &str) -> String {
        let l = format!("{prefix}_{}", self.next_lbl);
        self.next_lbl += 1;
        l
    }

    fn line(&mut self, s: &str) {
        self.emitter.body_out.push_str("  ");
        self.emitter.body_out.push_str(s);
        self.emitter.body_out.push('\n');
    }

    fn alloc_slot(&mut self, name: &str, ty: &'static str) -> String {
        if let Some((slot, _)) = self.slots.get(name) {
            return slot.clone();
        }
        let slot = format!("%slot_{}", self.next_reg);
        self.next_reg += 1;
        // Match arms can reuse a binding name. Its address must dominate both
        // arms, while initialization stays on the path that binds the value.
        self.entry_allocas
            .push_str(&format!("  {slot} = alloca {ty}\n"));
        self.slots.insert(name.to_string(), (slot.clone(), ty));
        slot
    }

    fn emit_block(&mut self, blk: &MirBlock) {
        let order: Vec<usize> = if blk.dag.topo_order.len() == blk.nodes.len() {
            blk.dag.topo_order.clone()
        } else {
            (0..blk.nodes.len()).collect()
        };
        for idx in order {
            if self.terminated {
                break;
            }
            self.emit_stmt(&blk.nodes[idx].stmt);
        }
    }

    fn emit_stmt(&mut self, stmt: &MirStmt) {
        match stmt {
            MirStmt::Let { name, ty, init, .. } => {
                let val = self.emit_expr(init);
                let llt = ll_ty(ty);
                let slot = self.alloc_slot(name, llt);
                self.line(&format!("store {llt} {val}, ptr {slot}"));
            }
            MirStmt::Assign { target, value, .. } => {
                let val = self.emit_expr(value);
                self.emit_assign(target, &val, &value.ty);
            }
            MirStmt::Phala { value, .. } => {
                let rv = match value {
                    Some(v) => self.emit_expr(v),
                    None => {
                        if self.ret_ty == Ty::F64 {
                            "0.0".to_string()
                        } else {
                            "0".to_string()
                        }
                    }
                };
                let exclude_var = value
                    .as_ref()
                    .and_then(extract_ret_var_name)
                    .map(str::to_string);
                let scopes = self.conc_scopes.clone();
                for sid in scopes.into_iter().rev() {
                    self.line(&format!("call void @vyak_rt_scope_exit(i64 {sid})"));
                }
                self.emit_zeroize_secrets(exclude_var.as_deref(), Some(&rv));
                self.line(&format!("ret {} {rv}", ll_ty(&self.ret_ty)));
                self.terminated = true;
            }
            MirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                ..
            } => {
                let c = self.emit_expr(cond);
                let b = self.reg();
                self.line(&format!("{b} = icmp ne i64 {c}, 0"));
                let then_l = self.lbl("then");
                let else_l = self.lbl("else");
                let merge_l = self.lbl("merge");
                self.line(&format!("br i1 {b}, label %{then_l}, label %{else_l}"));

                self.emitter.body_out.push_str(&format!("{then_l}:\n"));
                self.terminated = false;
                self.emit_block(then_blk);
                let t_term = self.terminated;
                if !t_term {
                    self.line(&format!("br label %{merge_l}"));
                }

                self.emitter.body_out.push_str(&format!("{else_l}:\n"));
                self.terminated = false;
                if let Some(eb) = else_blk {
                    self.emit_block(eb);
                }
                let e_term = self.terminated;
                if !e_term {
                    self.line(&format!("br label %{merge_l}"));
                }

                self.emitter.body_out.push_str(&format!("{merge_l}:\n"));
                self.terminated = t_term && e_term;
            }
            MirStmt::Chakra { cond, body, .. } => {
                let hdr_l = self.lbl("loop_hdr");
                let body_l = self.lbl("loop_body");
                let exit_l = self.lbl("loop_exit");
                self.line(&format!("br label %{hdr_l}"));
                self.emitter.body_out.push_str(&format!("{hdr_l}:\n"));
                if self.emitter.needs_sched_ticks {
                    self.line("call void @vyak_rt_sched_tick()");
                }
                let c = self.emit_expr(cond);
                let b = self.reg();
                self.line(&format!("{b} = icmp ne i64 {c}, 0"));
                self.line(&format!("br i1 {b}, label %{body_l}, label %{exit_l}"));
                self.emitter.body_out.push_str(&format!("{body_l}:\n"));
                self.terminated = false;
                self.emit_block(body);
                if !self.terminated {
                    self.line(&format!("br label %{hdr_l}"));
                }
                self.emitter.body_out.push_str(&format!("{exit_l}:\n"));
                self.terminated = false;
            }
            MirStmt::Expr { expr, .. } => {
                let _ = self.emit_expr(expr);
            }
            MirStmt::Assert { cond, message, .. } => {
                let c = self.emit_expr(cond);
                let b = self.reg();
                self.line(&format!("{b} = icmp ne i64 {c}, 0"));
                let ok_l = self.lbl("assert_ok");
                let fail_l = self.lbl("assert_fail");
                self.line(&format!("br i1 {b}, label %{ok_l}, label %{fail_l}"));
                self.emitter.body_out.push_str(&format!("{fail_l}:\n"));
                let (sym, len) = self.emitter.intern_bytes(message.as_bytes());
                self.line(&format!("call void @vyak_rt_panic(ptr {sym}, i64 {len})"));
                self.line("unreachable");
                self.emitter.body_out.push_str(&format!("{ok_l}:\n"));
            }
            MirStmt::Scope { body, .. } => {
                let sid = self.reg();
                self.line(&format!("{sid} = call i64 @vyak_rt_scope_enter()"));
                self.conc_scopes.push(sid.clone());
                self.emit_block(body);
                self.conc_scopes.pop();
                if !self.terminated {
                    self.line(&format!("call void @vyak_rt_scope_exit(i64 {sid})"));
                }
            }
        }
    }

    fn emit_expr(&mut self, expr: &MirExpr) -> String {
        match &expr.kind {
            MirExprKind::Int(v) => v.to_string(),
            MirExprKind::Float(v) => {
                if v.is_nan() {
                    "0x7FF8000000000000".to_string()
                } else if *v == f64::INFINITY {
                    "0x7FF0000000000000".to_string()
                } else if *v == f64::NEG_INFINITY {
                    "0xFFF0000000000000".to_string()
                } else {
                    format!("{v:?}")
                }
            }
            MirExprKind::Bool(b) => i64::from(*b).to_string(),
            MirExprKind::Unit => "0".to_string(),
            MirExprKind::Str(s) => {
                let (sym, len) = self.emitter.intern_bytes(s.as_bytes());
                let dst = self.reg();
                self.line(&format!(
                    "{dst} = call i64 @vyak_rt_str_from_parts(ptr {sym}, i64 {len})"
                ));
                dst
            }
            MirExprKind::Bytes(b) => {
                let (sym, len) = self.emitter.intern_bytes(b);
                let dst = self.reg();
                self.line(&format!(
                    "{dst} = call i64 @vyak_rt_str_from_parts(ptr {sym}, i64 {len})"
                ));
                dst
            }
            MirExprKind::Var(name) => {
                if let Some((slot, llt)) = self.slots.get(name).cloned() {
                    let dst = self.reg();
                    self.line(&format!("{dst} = load {llt}, ptr {slot}"));
                    return dst;
                }
                if self.is_closure_fn {
                    if let Some(cap_idx) = self.captured_names.iter().position(|n| n == name) {
                        if let Some((env_slot, _)) = self.slots.get("__env").cloned() {
                            let env_i64 = self.reg();
                            self.line(&format!("{env_i64} = load i64, ptr {env_slot}"));
                            let env_ptr = self.reg();
                            self.line(&format!("{env_ptr} = inttoptr i64 {env_i64} to ptr"));
                            let gep = self.reg();
                            self.line(&format!(
                                "{gep} = getelementptr inbounds i64, ptr {env_ptr}, i64 {cap_idx}"
                            ));
                            let raw = self.reg();
                            self.line(&format!("{raw} = load i64, ptr {gep}"));
                            if expr.ty == Ty::F64 {
                                let bc = self.reg();
                                self.line(&format!("{bc} = bitcast i64 {raw} to double"));
                                return bc;
                            }
                            return raw;
                        }
                    }
                }
                for c in &self.emitter.mir.consts {
                    if &c.name == name {
                        return match &c.value {
                            ConstVal::Int(i) => i.to_string(),
                            ConstVal::Float(f) => format!("{f:?}"),
                            ConstVal::Bool(b) => i64::from(*b).to_string(),
                            ConstVal::Str(s) => {
                                let (sym, len) = self.emitter.intern_bytes(s.as_bytes());
                                let dst = self.reg();
                                self.line(&format!(
                                    "{dst} = call i64 @vyak_rt_str_from_parts(ptr {sym}, i64 {len})"
                                ));
                                dst
                            }
                        };
                    }
                }
                "0".to_string()
            }
            MirExprKind::RoleTagged { expr: inner, .. } => self.emit_expr(inner),
            MirExprKind::CallSutra { sutra_id, args } => {
                let fname = self.emitter.fn_names[sutra_id].clone();
                let arg_s: Vec<String> = args
                    .iter()
                    .map(|a| format!("{} {}", ll_ty(&a.expr.ty), self.emit_expr(&a.expr)))
                    .collect();
                let dst = self.reg();
                self.line(&format!(
                    "{dst} = call {} {fname}({})",
                    ll_ty(&expr.ty),
                    arg_s.join(", ")
                ));
                dst
            }
            MirExprKind::CallExtern { name, args, .. } => {
                let mut arg_s = Vec::with_capacity(args.len());
                for a in args {
                    let v = self.emit_expr(&a.expr);
                    let ct = c_ll_ty(&a.expr.ty);
                    let converted = match a.expr.ty {
                        Ty::I32 | Ty::U32 => {
                            let tr = self.reg();
                            self.line(&format!("{tr} = trunc i64 {v} to i32"));
                            tr
                        }
                        Ty::Bool => {
                            let tr = self.reg();
                            self.line(&format!("{tr} = trunc i64 {v} to i8"));
                            tr
                        }
                        _ => v,
                    };
                    arg_s.push(format!("{ct} {converted}"));
                }
                let rct = c_ll_ty(&expr.ty);
                if expr.ty == Ty::Unit {
                    self.line(&format!("call void @{name}({})", arg_s.join(", ")));
                    "0".to_string()
                } else {
                    let r = self.reg();
                    self.line(&format!("{r} = call {rct} @{name}({})", arg_s.join(", ")));
                    match expr.ty {
                        Ty::I32 => {
                            let ext = self.reg();
                            self.line(&format!("{ext} = sext i32 {r} to i64"));
                            ext
                        }
                        Ty::U32 => {
                            let ext = self.reg();
                            self.line(&format!("{ext} = zext i32 {r} to i64"));
                            ext
                        }
                        Ty::Bool => {
                            let ext = self.reg();
                            self.line(&format!("{ext} = zext i8 {r} to i64"));
                            ext
                        }
                        _ => r,
                    }
                }
            }
            MirExprKind::CallBuiltin { builtin, args } => {
                self.emit_builtin(*builtin, args, &expr.ty)
            }
            MirExprKind::MakeClosure {
                fn_id, captures, ..
            } => {
                let env_sz = captures.len().max(1) * 8;
                let env_ptr = self.reg();
                self.line(&format!(
                    "{env_ptr} = call ptr @vyak_rt_alloc(i64 {env_sz}, i64 8)"
                ));
                for (cap_idx, (cname, _, cty)) in captures.iter().enumerate() {
                    let val = if let Some((slot, llt)) = self.slots.get(cname).cloned() {
                        let r = self.reg();
                        self.line(&format!("{r} = load {llt}, ptr {slot}"));
                        r
                    } else {
                        "0".to_string()
                    };
                    let as_i64 = if *cty == Ty::F64 {
                        let bc = self.reg();
                        self.line(&format!("{bc} = bitcast double {val} to i64"));
                        bc
                    } else {
                        val
                    };
                    let gep = self.reg();
                    self.line(&format!(
                        "{gep} = getelementptr inbounds i64, ptr {env_ptr}, i64 {cap_idx}"
                    ));
                    self.line(&format!("store i64 {as_i64}, ptr {gep}"));
                }
                let env_i64 = self.reg();
                self.line(&format!("{env_i64} = ptrtoint ptr {env_ptr} to i64"));

                let cl_ptr = self.reg();
                self.line(&format!(
                    "{cl_ptr} = call ptr @vyak_rt_alloc(i64 16, i64 8)"
                ));
                let fn_sym = self.emitter.fn_names[fn_id].clone();
                let fn_i64 = self.reg();
                self.line(&format!("{fn_i64} = ptrtoint ptr {fn_sym} to i64"));
                self.line(&format!("store i64 {fn_i64}, ptr {cl_ptr}"));
                let gep_env = self.reg();
                self.line(&format!(
                    "{gep_env} = getelementptr inbounds i64, ptr {cl_ptr}, i64 1"
                ));
                self.line(&format!("store i64 {env_i64}, ptr {gep_env}"));
                let cl_i64 = self.reg();
                self.line(&format!("{cl_i64} = ptrtoint ptr {cl_ptr} to i64"));
                cl_i64
            }
            MirExprKind::Spawn {
                fn_id, captures, ..
            } => {
                let env_sz = captures.len().max(1) * 8;
                let env_ptr = self.reg();
                self.line(&format!(
                    "{env_ptr} = call ptr @vyak_rt_alloc(i64 {env_sz}, i64 8)"
                ));
                for (cap_idx, (cname, _, cty)) in captures.iter().enumerate() {
                    let val = if let Some((slot, llt)) = self.slots.get(cname).cloned() {
                        let r = self.reg();
                        self.line(&format!("{r} = load {llt}, ptr {slot}"));
                        r
                    } else {
                        "0".to_string()
                    };
                    let as_i64 = if *cty == Ty::F64 {
                        let bc = self.reg();
                        self.line(&format!("{bc} = bitcast double {val} to i64"));
                        bc
                    } else {
                        val
                    };
                    let gep = self.reg();
                    self.line(&format!(
                        "{gep} = getelementptr inbounds i64, ptr {env_ptr}, i64 {cap_idx}"
                    ));
                    self.line(&format!("store i64 {as_i64}, ptr {gep}"));
                }
                let env_i64 = self.reg();
                self.line(&format!("{env_i64} = ptrtoint ptr {env_ptr} to i64"));
                let is_f64_ret = self
                    .emitter
                    .mir
                    .sutras
                    .iter()
                    .find(|s| s.id == *fn_id)
                    .is_some_and(|s| s.ret_ty == Ty::F64);
                let target_sym = if is_f64_ret {
                    format!("@__vyak_spawn_f64_thunk_{}", fn_id.0)
                } else {
                    self.emitter.fn_names[fn_id].clone()
                };
                let fn_i64 = self.reg();
                self.line(&format!("{fn_i64} = ptrtoint ptr {target_sym} to i64"));
                let sid = self
                    .conc_scopes
                    .last()
                    .cloned()
                    .unwrap_or_else(|| "0".to_string());
                let tid = self.reg();
                self.line(&format!(
                    "{tid} = call i64 @vyak_rt_spawn(i64 {sid}, i64 {fn_i64}, i64 {env_i64})"
                ));
                tid
            }
            MirExprKind::CallClosure { callee, args } => {
                let cl_i64 = self.emit_expr(callee);
                let cl_ptr = self.reg();
                self.line(&format!("{cl_ptr} = inttoptr i64 {cl_i64} to ptr"));
                let fn_i64 = self.reg();
                self.line(&format!("{fn_i64} = load i64, ptr {cl_ptr}"));
                let fn_ptr = self.reg();
                self.line(&format!("{fn_ptr} = inttoptr i64 {fn_i64} to ptr"));
                let gep_env = self.reg();
                self.line(&format!(
                    "{gep_env} = getelementptr inbounds i64, ptr {cl_ptr}, i64 1"
                ));
                let env_i64 = self.reg();
                self.line(&format!("{env_i64} = load i64, ptr {gep_env}"));

                let mut arg_s = vec![format!("i64 {env_i64}")];
                for a in args {
                    let av = self.emit_expr(&a.expr);
                    arg_s.push(format!("{} {av}", ll_ty(&a.expr.ty)));
                }
                let dst = self.reg();
                self.line(&format!(
                    "{dst} = call {} {fn_ptr}({})",
                    ll_ty(&expr.ty),
                    arg_s.join(", ")
                ));
                dst
            }
            MirExprKind::ConstructVariant {
                variant_idx, args, ..
            } => {
                let byte_size = (args.len() + 1) * 8;
                let base_ptr = self.reg();
                self.line(&format!(
                    "{base_ptr} = call ptr @vyak_rt_alloc(i64 {byte_size}, i64 8)"
                ));
                self.line(&format!("store i64 {variant_idx}, ptr {base_ptr}"));
                for (i, a) in args.iter().enumerate() {
                    let raw = self.emit_expr(a);
                    let as_i64 = if a.ty == Ty::F64 {
                        let bc = self.reg();
                        self.line(&format!("{bc} = bitcast double {raw} to i64"));
                        bc
                    } else {
                        raw
                    };
                    let slot_idx = i + 1;
                    let gep = self.reg();
                    self.line(&format!(
                        "{gep} = getelementptr inbounds i64, ptr {base_ptr}, i64 {slot_idx}"
                    ));
                    self.line(&format!("store i64 {as_i64}, ptr {gep}"));
                }
                let out = self.reg();
                self.line(&format!("{out} = ptrtoint ptr {base_ptr} to i64"));
                out
            }
            MirExprKind::Unary { op, expr: inner } => {
                let iv = self.emit_expr(inner);
                let dst = self.reg();
                match op {
                    UnaryOp::Neg => {
                        if expr.ty == Ty::F64 {
                            self.line(&format!("{dst} = fneg double {iv}"));
                        } else {
                            self.line(&format!(
                                "{dst} = call i64 @vyak_rt_checked_neg_i64(i64 {iv})"
                            ));
                        }
                    }
                    UnaryOp::Not => {
                        self.line(&format!("{dst} = xor i64 {iv}, 1"));
                    }
                }
                dst
            }
            MirExprKind::Binary { op, lhs, rhs } => {
                let lv = self.emit_expr(lhs);
                let rv = self.emit_expr(rhs);
                let dst = self.reg();
                if lhs.ty == Ty::Str {
                    if matches!(op, BinaryOp::Eq | BinaryOp::Neq) {
                        let b = self.reg();
                        self.line(&format!(
                            "{b} = call i8 @vyak_rt_str_eq(i64 {lv}, i64 {rv})"
                        ));
                        let ext = self.reg();
                        self.line(&format!("{ext} = zext i8 {b} to i64"));
                        if *op == BinaryOp::Neq {
                            self.line(&format!("{dst} = xor i64 {ext}, 1"));
                            return dst;
                        }
                        return ext;
                    }
                    self.line(&format!("{dst} = add i64 0, 0"));
                } else if lhs.ty == Ty::F64 {
                    let op_s = match op {
                        BinaryOp::Add => "fadd",
                        BinaryOp::Sub => "fsub",
                        BinaryOp::Mul => "fmul",
                        BinaryOp::Div => "fdiv",
                        BinaryOp::Rem => "frem",
                        _ => {
                            let pred = match op {
                                BinaryOp::Eq => "oeq",
                                BinaryOp::Neq => "one",
                                BinaryOp::Lt => "olt",
                                BinaryOp::Le => "ole",
                                BinaryOp::Gt => "ogt",
                                BinaryOp::Ge => "oge",
                                _ => "oeq",
                            };
                            let b = self.reg();
                            self.line(&format!("{b} = fcmp {pred} double {lv}, {rv}"));
                            self.line(&format!("{dst} = zext i1 {b} to i64"));
                            return dst;
                        }
                    };
                    self.line(&format!("{dst} = {op_s} double {lv}, {rv}"));
                } else {
                    match op {
                        BinaryOp::Add => self.line(&format!(
                            "{dst} = call i64 @vyak_rt_checked_add_i64(i64 {lv}, i64 {rv})"
                        )),
                        BinaryOp::Sub => self.line(&format!(
                            "{dst} = call i64 @vyak_rt_checked_sub_i64(i64 {lv}, i64 {rv})"
                        )),
                        BinaryOp::Mul => self.line(&format!(
                            "{dst} = call i64 @vyak_rt_checked_mul_i64(i64 {lv}, i64 {rv})"
                        )),
                        BinaryOp::Div => self.line(&format!(
                            "{dst} = call i64 @vyak_rt_checked_div_i64(i64 {lv}, i64 {rv})"
                        )),
                        BinaryOp::Rem => self.line(&format!(
                            "{dst} = call i64 @vyak_rt_checked_rem_i64(i64 {lv}, i64 {rv})"
                        )),
                        BinaryOp::And => self.line(&format!("{dst} = and i64 {lv}, {rv}")),
                        BinaryOp::Or => self.line(&format!("{dst} = or i64 {lv}, {rv}")),
                        _ => {
                            let pred = match op {
                                BinaryOp::Eq => "eq",
                                BinaryOp::Neq => "ne",
                                BinaryOp::Lt => "slt",
                                BinaryOp::Le => "sle",
                                BinaryOp::Gt => "sgt",
                                BinaryOp::Ge => "sge",
                                _ => "eq",
                            };
                            let b = self.reg();
                            self.line(&format!("{b} = icmp {pred} i64 {lv}, {rv}"));
                            self.line(&format!("{dst} = zext i1 {b} to i64"));
                        }
                    }
                }
                dst
            }
            MirExprKind::Cast {
                expr: inner,
                target_ty,
            } => {
                let iv = self.emit_expr(inner);
                let dst = self.reg();
                match (&inner.ty, target_ty) {
                    (Ty::F64, Ty::F64) => iv,
                    (Ty::F64, _) => {
                        self.line(&format!("{dst} = fptosi double {iv} to i64"));
                        dst
                    }
                    (_, Ty::F64) => {
                        self.line(&format!("{dst} = sitofp i64 {iv} to double"));
                        dst
                    }
                    _ => iv,
                }
            }
            MirExprKind::VariantTag(inner) => {
                let base_i64 = self.emit_expr(inner);
                let base_ptr = self.reg();
                self.line(&format!("{base_ptr} = inttoptr i64 {base_i64} to ptr"));
                let tag = self.reg();
                self.line(&format!("{tag} = load i64, ptr {base_ptr}"));
                tag
            }
            MirExprKind::VariantField {
                expr: inner,
                field_idx,
            } => {
                let base_i64 = self.emit_expr(inner);
                let base_ptr = self.reg();
                self.line(&format!("{base_ptr} = inttoptr i64 {base_i64} to ptr"));
                let slot = field_idx + 1;
                let gep = self.reg();
                self.line(&format!(
                    "{gep} = getelementptr inbounds i64, ptr {base_ptr}, i64 {slot}"
                ));
                let raw = self.reg();
                self.line(&format!("{raw} = load i64, ptr {gep}"));
                if expr.ty == Ty::F64 {
                    let bc = self.reg();
                    self.line(&format!("{bc} = bitcast i64 {raw} to double"));
                    bc
                } else {
                    raw
                }
            }
            MirExprKind::StructLit { gana, fields } => {
                let count = self.emitter.mir.ganas[gana.0].fields.len().max(1);
                let byte_size = count * 8;
                let base_ptr = self.reg();
                self.line(&format!(
                    "{base_ptr} = call ptr @vyak_rt_alloc(i64 {byte_size}, i64 8)"
                ));
                let schema = self.emitter.mir.ganas[gana.0].fields.clone();
                for (fname, fexpr) in fields {
                    let fidx = schema.iter().position(|(n, _)| n == fname).unwrap_or(0);
                    let raw = self.emit_expr(fexpr);
                    let as_i64 = if fexpr.ty == Ty::F64 {
                        let bc = self.reg();
                        self.line(&format!("{bc} = bitcast double {raw} to i64"));
                        bc
                    } else {
                        raw
                    };
                    let gep = self.reg();
                    self.line(&format!(
                        "{gep} = getelementptr inbounds i64, ptr {base_ptr}, i64 {fidx}"
                    ));
                    self.line(&format!("store i64 {as_i64}, ptr {gep}"));
                }
                let out = self.reg();
                self.line(&format!("{out} = ptrtoint ptr {base_ptr} to i64"));
                out
            }
            MirExprKind::FieldAccess { base, field } => {
                let base_i64 = self.emit_expr(base);
                let fidx = if let Ty::Gana(gid) = &base.ty {
                    self.emitter.mir.ganas[gid.0]
                        .fields
                        .iter()
                        .position(|(n, _)| n == field)
                        .unwrap_or(0)
                } else {
                    0
                };
                let base_ptr = self.reg();
                self.line(&format!("{base_ptr} = inttoptr i64 {base_i64} to ptr"));
                let gep = self.reg();
                self.line(&format!(
                    "{gep} = getelementptr inbounds i64, ptr {base_ptr}, i64 {fidx}"
                ));
                let loaded = self.reg();
                self.line(&format!("{loaded} = load i64, ptr {gep}"));
                if expr.ty == Ty::F64 {
                    let bc = self.reg();
                    self.line(&format!("{bc} = bitcast i64 {loaded} to double"));
                    bc
                } else {
                    loaded
                }
            }
            MirExprKind::ArrayLit(elems) => {
                let count = elems.len().max(1);
                let byte_size = count * 8;
                let base_ptr = self.reg();
                self.line(&format!(
                    "{base_ptr} = call ptr @vyak_rt_alloc(i64 {byte_size}, i64 8)"
                ));
                for (i, el) in elems.iter().enumerate() {
                    let raw = self.emit_expr(el);
                    let as_i64 = if el.ty == Ty::F64 {
                        let bc = self.reg();
                        self.line(&format!("{bc} = bitcast double {raw} to i64"));
                        bc
                    } else {
                        raw
                    };
                    let gep = self.reg();
                    self.line(&format!(
                        "{gep} = getelementptr inbounds i64, ptr {base_ptr}, i64 {i}"
                    ));
                    self.line(&format!("store i64 {as_i64}, ptr {gep}"));
                }
                let out = self.reg();
                self.line(&format!("{out} = ptrtoint ptr {base_ptr} to i64"));
                out
            }
            MirExprKind::Index { base, index } => {
                let base_val = self.emit_expr(base);
                let idx_val = self.emit_expr(index);
                if matches!(base.ty, Ty::Vec(_)) {
                    let dst = self.reg();
                    self.line(&format!(
                        "{dst} = call i64 @vyak_rt_vec_get(i64 {base_val}, i64 {idx_val})"
                    ));
                    if expr.ty == Ty::F64 {
                        let bc = self.reg();
                        self.line(&format!("{bc} = bitcast i64 {dst} to double"));
                        bc
                    } else {
                        dst
                    }
                } else {
                    if let Ty::Array(_, len) = &base.ty {
                        let static_ok = self.emitter.opt != OptLevel::O0
                            && matches!(
                                &index.kind,
                                MirExprKind::Int(k) if *k >= 0 && (*k as usize) < *len
                            );
                        if !static_ok {
                            self.line(&format!(
                                "call void @vyak_rt_bounds_check(i64 {idx_val}, i64 {len})"
                            ));
                        }
                    }
                    let base_ptr = self.reg();
                    self.line(&format!("{base_ptr} = inttoptr i64 {base_val} to ptr"));
                    let gep = self.reg();
                    self.line(&format!(
                        "{gep} = getelementptr inbounds i64, ptr {base_ptr}, i64 {idx_val}"
                    ));
                    let loaded = self.reg();
                    self.line(&format!("{loaded} = load i64, ptr {gep}"));
                    if expr.ty == Ty::F64 {
                        let bc = self.reg();
                        self.line(&format!("{bc} = bitcast i64 {loaded} to double"));
                        bc
                    } else {
                        loaded
                    }
                }
            }
        }
    }

    fn emit_assign(&mut self, target: &MirExpr, val: &str, val_ty: &Ty) {
        match &target.kind {
            MirExprKind::Var(name) => {
                let llt = ll_ty(val_ty);
                let slot = self.alloc_slot(name, llt);
                self.line(&format!("store {llt} {val}, ptr {slot}"));
            }
            MirExprKind::RoleTagged { expr: inner, .. } => self.emit_assign(inner, val, val_ty),
            MirExprKind::FieldAccess { base, field } => {
                let base_i64 = self.emit_expr(base);
                let fidx = if let Ty::Gana(gid) = &base.ty {
                    self.emitter.mir.ganas[gid.0]
                        .fields
                        .iter()
                        .position(|(n, _)| n == field)
                        .unwrap_or(0)
                } else {
                    0
                };
                let base_ptr = self.reg();
                self.line(&format!("{base_ptr} = inttoptr i64 {base_i64} to ptr"));
                let gep = self.reg();
                self.line(&format!(
                    "{gep} = getelementptr inbounds i64, ptr {base_ptr}, i64 {fidx}"
                ));
                let as_i64 = if *val_ty == Ty::F64 {
                    let bc = self.reg();
                    self.line(&format!("{bc} = bitcast double {val} to i64"));
                    bc
                } else {
                    val.to_string()
                };
                self.line(&format!("store i64 {as_i64}, ptr {gep}"));
            }
            MirExprKind::Index { base, index } => {
                let base_i64 = self.emit_expr(base);
                let idx_val = self.emit_expr(index);
                let as_i64 = if *val_ty == Ty::F64 {
                    let bc = self.reg();
                    self.line(&format!("{bc} = bitcast double {val} to i64"));
                    bc
                } else {
                    val.to_string()
                };
                if matches!(base.ty, Ty::Vec(_)) {
                    self.line(&format!(
                        "call void @vyak_rt_vec_set(i64 {base_i64}, i64 {idx_val}, i64 {as_i64})"
                    ));
                } else {
                    if let Ty::Array(_, len) = &base.ty {
                        let static_ok = self.emitter.opt != OptLevel::O0
                            && matches!(
                                &index.kind,
                                MirExprKind::Int(k) if *k >= 0 && (*k as usize) < *len
                            );
                        if !static_ok {
                            self.line(&format!(
                                "call void @vyak_rt_bounds_check(i64 {idx_val}, i64 {len})"
                            ));
                        }
                    }
                    let base_ptr = self.reg();
                    self.line(&format!("{base_ptr} = inttoptr i64 {base_i64} to ptr"));
                    let gep = self.reg();
                    self.line(&format!(
                        "{gep} = getelementptr inbounds i64, ptr {base_ptr}, i64 {idx_val}"
                    ));
                    self.line(&format!("store i64 {as_i64}, ptr {gep}"));
                }
            }
            _ => {}
        }
    }

    fn emit_builtin(
        &mut self,
        builtin: BuiltinKind,
        args: &[vyak_mir::MirCallArg],
        ret_ty: &Ty,
    ) -> String {
        match builtin {
            BuiltinKind::Print | BuiltinKind::Println => {
                let nl = i64::from(builtin == BuiltinKind::Println);
                let v = self.emit_expr(&args[0].expr);
                match &args[0].expr.ty {
                    Ty::F64 => self.line(&format!(
                        "call void @vyak_rt_print_f64(double {v}, i8 {nl})"
                    )),
                    Ty::Bool => {
                        let b8 = self.reg();
                        self.line(&format!("{b8} = trunc i64 {v} to i8"));
                        self.line(&format!("call void @vyak_rt_print_bool(i8 {b8}, i8 {nl})"));
                    }
                    Ty::Str => {
                        self.line(&format!("call void @vyak_rt_print_str(i64 {v}, i8 {nl})"))
                    }
                    _ => self.line(&format!("call void @vyak_rt_print_i64(i64 {v}, i8 {nl})")),
                }
                "0".to_string()
            }
            BuiltinKind::ReadFile => {
                let p = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_read_file(i64 {p})"));
                r
            }
            BuiltinKind::WriteFile => {
                let p = self.emit_expr(&args[0].expr);
                let c = self.emit_expr(&args[1].expr);
                self.line(&format!("call void @vyak_rt_write_file(i64 {p}, i64 {c})"));
                "0".to_string()
            }
            BuiltinKind::FileExists => {
                let p = self.emit_expr(&args[0].expr);
                let b = self.reg();
                self.line(&format!("{b} = call i8 @vyak_rt_file_exists(i64 {p})"));
                let r = self.reg();
                self.line(&format!("{r} = zext i8 {b} to i64"));
                r
            }
            BuiltinKind::AppendFile => {
                let p = self.emit_expr(&args[0].expr);
                let c = self.emit_expr(&args[1].expr);
                self.line(&format!("call void @vyak_rt_append_file(i64 {p}, i64 {c})"));
                "0".to_string()
            }
            BuiltinKind::DeleteFile => {
                let p = self.emit_expr(&args[0].expr);
                self.line(&format!("call void @vyak_rt_delete_file(i64 {p})"));
                "0".to_string()
            }
            BuiltinKind::CreateDir => {
                let p = self.emit_expr(&args[0].expr);
                self.line(&format!("call void @vyak_rt_create_dir(i64 {p})"));
                "0".to_string()
            }
            BuiltinKind::JsonValidate => {
                let s = self.emit_expr(&args[0].expr);
                let b = self.reg();
                self.line(&format!("{b} = call i8 @vyak_rt_json_validate(i64 {s})"));
                let r = self.reg();
                self.line(&format!("{r} = zext i8 {b} to i64"));
                r
            }
            BuiltinKind::JsonHas => {
                let s = self.emit_expr(&args[0].expr);
                let k = self.emit_expr(&args[1].expr);
                let b = self.reg();
                self.line(&format!(
                    "{b} = call i8 @vyak_rt_json_has(i64 {s}, i64 {k})"
                ));
                let r = self.reg();
                self.line(&format!("{r} = zext i8 {b} to i64"));
                r
            }
            BuiltinKind::JsonGet => {
                let s = self.emit_expr(&args[0].expr);
                let k = self.emit_expr(&args[1].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @vyak_rt_json_get(i64 {s}, i64 {k})"
                ));
                r
            }
            BuiltinKind::JsonSet => {
                let s = self.emit_expr(&args[0].expr);
                let k = self.emit_expr(&args[1].expr);
                let v = self.emit_expr(&args[2].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @vyak_rt_json_set(i64 {s}, i64 {k}, i64 {v})"
                ));
                r
            }
            BuiltinKind::JsonQuote => {
                let s = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_json_quote(i64 {s})"));
                r
            }
            BuiltinKind::PqcSha3_256
            | BuiltinKind::PqcKemPk
            | BuiltinKind::PqcKemSk
            | BuiltinKind::PqcKemCt
            | BuiltinKind::PqcKemSs
            | BuiltinKind::PqcSignPk
            | BuiltinKind::PqcSignSk => {
                let fname = match builtin {
                    BuiltinKind::PqcSha3_256 => "vyak_rt_pqc_sha3_256",
                    BuiltinKind::PqcKemPk => "vyak_rt_pqc_kem_pk",
                    BuiltinKind::PqcKemSk => "vyak_rt_pqc_kem_sk",
                    BuiltinKind::PqcKemCt => "vyak_rt_pqc_kem_ct",
                    BuiltinKind::PqcKemSs => "vyak_rt_pqc_kem_ss",
                    BuiltinKind::PqcSignPk => "vyak_rt_pqc_sign_pk",
                    _ => "vyak_rt_pqc_sign_sk",
                };
                let a0 = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @{fname}(i64 {a0})"));
                r
            }
            BuiltinKind::PqcKemEncaps
            | BuiltinKind::PqcKemDecaps
            | BuiltinKind::PqcSign
            | BuiltinKind::PqcKdf
            | BuiltinKind::PqcHmacSha3_256 => {
                let fname = match builtin {
                    BuiltinKind::PqcKemEncaps => "vyak_rt_pqc_kem_encaps",
                    BuiltinKind::PqcKemDecaps => "vyak_rt_pqc_kem_decaps",
                    BuiltinKind::PqcSign => "vyak_rt_pqc_sign",
                    BuiltinKind::PqcKdf => "vyak_rt_pqc_kdf",
                    _ => "vyak_rt_pqc_hmac_sha3_256",
                };
                let a0 = self.emit_expr(&args[0].expr);
                let a1 = self.emit_expr(&args[1].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @{fname}(i64 {a0}, i64 {a1})"));
                r
            }
            BuiltinKind::PqcCtEq => {
                let a0 = self.emit_expr(&args[0].expr);
                let a1 = self.emit_expr(&args[1].expr);
                let b8 = self.reg();
                let r = self.reg();
                self.line(&format!(
                    "{b8} = call i8 @vyak_rt_pqc_ct_eq(i64 {a0}, i64 {a1})"
                ));
                self.line(&format!("{r} = zext i8 {b8} to i64"));
                r
            }
            BuiltinKind::PqcSignVerify | BuiltinKind::PqcAeadVerify => {
                let fname = if builtin == BuiltinKind::PqcSignVerify {
                    "vyak_rt_pqc_sign_verify"
                } else {
                    "vyak_rt_pqc_aead_verify"
                };
                let a0 = self.emit_expr(&args[0].expr);
                let a1 = self.emit_expr(&args[1].expr);
                let a2 = self.emit_expr(&args[2].expr);
                let b8 = self.reg();
                let r = self.reg();
                self.line(&format!(
                    "{b8} = call i8 @{fname}(i64 {a0}, i64 {a1}, i64 {a2})"
                ));
                self.line(&format!("{r} = zext i8 {b8} to i64"));
                r
            }
            BuiltinKind::PqcAeadSeal | BuiltinKind::PqcAeadOpen => {
                let fname = if builtin == BuiltinKind::PqcAeadSeal {
                    "vyak_rt_pqc_aead_seal"
                } else {
                    "vyak_rt_pqc_aead_open"
                };
                let a0 = self.emit_expr(&args[0].expr);
                let a1 = self.emit_expr(&args[1].expr);
                let a2 = self.emit_expr(&args[2].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @{fname}(i64 {a0}, i64 {a1}, i64 {a2})"
                ));
                r
            }
            BuiltinKind::PqcAeadVerifyAd => {
                let a0 = self.emit_expr(&args[0].expr);
                let a1 = self.emit_expr(&args[1].expr);
                let a2 = self.emit_expr(&args[2].expr);
                let a3 = self.emit_expr(&args[3].expr);
                let b8 = self.reg();
                let r = self.reg();
                self.line(&format!(
                    "{b8} = call i8 @vyak_rt_pqc_aead_verify_ad(i64 {a0}, i64 {a1}, i64 {a2}, i64 {a3})"
                ));
                self.line(&format!("{r} = zext i8 {b8} to i64"));
                r
            }
            BuiltinKind::PqcAeadSealAd | BuiltinKind::PqcAeadOpenAd => {
                let fname = if builtin == BuiltinKind::PqcAeadSealAd {
                    "vyak_rt_pqc_aead_seal_ad"
                } else {
                    "vyak_rt_pqc_aead_open_ad"
                };
                let a0 = self.emit_expr(&args[0].expr);
                let a1 = self.emit_expr(&args[1].expr);
                let a2 = self.emit_expr(&args[2].expr);
                let a3 = self.emit_expr(&args[3].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @{fname}(i64 {a0}, i64 {a1}, i64 {a2}, i64 {a3})"
                ));
                r
            }
            BuiltinKind::VecNew => {
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_vec_new(i64 8)"));
                r
            }
            BuiltinKind::VecWithCapacity => {
                let cap = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_vec_new(i64 {cap})"));
                r
            }
            BuiltinKind::VecPush => {
                let v = self.emit_expr(&args[0].expr);
                let raw = self.emit_expr(&args[1].expr);
                let elem = if args[1].expr.ty == Ty::F64 {
                    let bc = self.reg();
                    self.line(&format!("{bc} = bitcast double {raw} to i64"));
                    bc
                } else {
                    raw
                };
                self.line(&format!("call void @vyak_rt_vec_push(i64 {v}, i64 {elem})"));
                "0".to_string()
            }
            BuiltinKind::VecPop => {
                let v = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_vec_pop(i64 {v})"));
                if *ret_ty == Ty::F64 {
                    let bc = self.reg();
                    self.line(&format!("{bc} = bitcast i64 {r} to double"));
                    bc
                } else {
                    r
                }
            }
            BuiltinKind::VecClear => {
                let v = self.emit_expr(&args[0].expr);
                self.line(&format!("call void @vyak_rt_vec_clear(i64 {v})"));
                "0".to_string()
            }
            BuiltinKind::VecLen => {
                let v = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_vec_len(i64 {v})"));
                r
            }
            BuiltinKind::VecGet => {
                let v = self.emit_expr(&args[0].expr);
                let idx = self.emit_expr(&args[1].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @vyak_rt_vec_get(i64 {v}, i64 {idx})"
                ));
                if *ret_ty == Ty::F64 {
                    let bc = self.reg();
                    self.line(&format!("{bc} = bitcast i64 {r} to double"));
                    bc
                } else {
                    r
                }
            }
            BuiltinKind::StrLen => {
                let s = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_str_len(i64 {s})"));
                r
            }
            BuiltinKind::StrConcat => {
                let a = self.emit_expr(&args[0].expr);
                let b = self.emit_expr(&args[1].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @vyak_rt_str_concat(i64 {a}, i64 {b})"
                ));
                r
            }
            BuiltinKind::StrContains | BuiltinKind::StrStartsWith | BuiltinKind::StrEndsWith => {
                let fname = match builtin {
                    BuiltinKind::StrContains => "vyak_rt_str_contains",
                    BuiltinKind::StrStartsWith => "vyak_rt_str_starts_with",
                    _ => "vyak_rt_str_ends_with",
                };
                let a = self.emit_expr(&args[0].expr);
                let b = self.emit_expr(&args[1].expr);
                let b8 = self.reg();
                let r = self.reg();
                self.line(&format!("{b8} = call i8 @{fname}(i64 {a}, i64 {b})"));
                self.line(&format!("{r} = zext i8 {b8} to i64"));
                r
            }
            BuiltinKind::StrReplace => {
                let s = self.emit_expr(&args[0].expr);
                let f = self.emit_expr(&args[1].expr);
                let t = self.emit_expr(&args[2].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @vyak_rt_str_replace(i64 {s}, i64 {f}, i64 {t})"
                ));
                r
            }
            BuiltinKind::StrTrim => {
                let s = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_str_trim(i64 {s})"));
                r
            }
            BuiltinKind::StrSplit => {
                let a = self.emit_expr(&args[0].expr);
                let b = self.emit_expr(&args[1].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @vyak_rt_str_split(i64 {a}, i64 {b})"
                ));
                r
            }
            BuiltinKind::ParseI64 => {
                let s = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_parse_i64(i64 {s})"));
                r
            }
            BuiltinKind::I64ToStr => {
                let n = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_i64_to_str(i64 {n})"));
                r
            }
            BuiltinKind::F64ToStr => {
                let f = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_f64_to_str(double {f})"));
                r
            }
            BuiltinKind::StrSlice => {
                let s = self.emit_expr(&args[0].expr);
                let st = self.emit_expr(&args[1].expr);
                let en = self.emit_expr(&args[2].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @vyak_rt_str_slice(i64 {s}, i64 {st}, i64 {en})"
                ));
                r
            }
            BuiltinKind::StrIndexOf => {
                let a = self.emit_expr(&args[0].expr);
                let b = self.emit_expr(&args[1].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @vyak_rt_str_index_of(i64 {a}, i64 {b})"
                ));
                r
            }
            BuiltinKind::BytesFromStr => {
                let s = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_bytes_from_str(i64 {s})"));
                r
            }
            BuiltinKind::BytesToStr => {
                let b = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_bytes_to_str(i64 {b})"));
                r
            }
            BuiltinKind::BytesToHex => {
                let b = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_bytes_to_hex(i64 {b})"));
                r
            }
            BuiltinKind::BytesFromHex => {
                let h = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_bytes_from_hex(i64 {h})"));
                r
            }
            BuiltinKind::BytesLen => {
                let b = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_bytes_len(i64 {b})"));
                r
            }
            BuiltinKind::BytesGet => {
                let b = self.emit_expr(&args[0].expr);
                let i = self.emit_expr(&args[1].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @vyak_rt_bytes_get(i64 {b}, i64 {i})"
                ));
                r
            }
            BuiltinKind::Panic => {
                let msg = args
                    .first()
                    .and_then(|a| match &a.expr.kind {
                        MirExprKind::Str(s) => Some(s.as_bytes()),
                        _ => None,
                    })
                    .unwrap_or(b"panic");
                let (sym, len) = self.emitter.intern_bytes(msg);
                self.line(&format!("call void @vyak_rt_panic(ptr {sym}, i64 {len})"));
                "0".to_string()
            }
            BuiltinKind::ChanNew => {
                let cap = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_chan_new(i64 {cap})"));
                r
            }
            BuiltinKind::ChanSend => {
                let ch = self.emit_expr(&args[0].expr);
                let v = self.emit_expr(&args[1].expr);
                let w = if args[1].expr.ty == Ty::F64 {
                    let bc = self.reg();
                    self.line(&format!("{bc} = bitcast double {v} to i64"));
                    bc
                } else {
                    v
                };
                self.line(&format!("call void @vyak_rt_chan_send(i64 {ch}, i64 {w})"));
                "0".to_string()
            }
            BuiltinKind::ChanRecv => {
                let ch = self.emit_expr(&args[0].expr);
                let w = self.reg();
                self.line(&format!("{w} = call i64 @vyak_rt_chan_recv(i64 {ch})"));
                if *ret_ty == Ty::F64 {
                    let f = self.reg();
                    self.line(&format!("{f} = bitcast i64 {w} to double"));
                    f
                } else {
                    w
                }
            }
            BuiltinKind::TaskJoin => {
                let t = self.emit_expr(&args[0].expr);
                let w = self.reg();
                self.line(&format!("{w} = call i64 @vyak_rt_join(i64 {t})"));
                if *ret_ty == Ty::F64 {
                    let f = self.reg();
                    self.line(&format!("{f} = bitcast i64 {w} to double"));
                    f
                } else {
                    w
                }
            }
            BuiltinKind::YieldTask => {
                self.line("call void @vyak_rt_yield()");
                "0".to_string()
            }
            BuiltinKind::ClockNowNs => {
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_clock_now_ns()"));
                r
            }
            BuiltinKind::RngI64 => {
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_rng_i64()"));
                r
            }
            BuiltinKind::JsonParseRaw => {
                let s = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_json_parse_raw(i64 {s})"));
                r
            }
            BuiltinKind::JsonFieldRaw => {
                let s = self.emit_expr(&args[0].expr);
                let k = self.emit_expr(&args[1].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @vyak_rt_json_field_raw(i64 {s}, i64 {k})"
                ));
                r
            }
            BuiltinKind::JsonSerializeMap => {
                let m = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @vyak_rt_json_serialize_map(i64 {m})"
                ));
                r
            }
            BuiltinKind::HttpRequest => {
                let a0 = self.emit_expr(&args[0].expr);
                let a1 = self.emit_expr(&args[1].expr);
                let a2 = self.emit_expr(&args[2].expr);
                let a3 = self.emit_expr(&args[3].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @vyak_rt_http_request(i64 {a0}, i64 {a1}, i64 {a2}, i64 {a3})"
                ));
                r
            }
            BuiltinKind::PqcSha3_512 => {
                let s = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_pqc_sha3_512(i64 {s})"));
                r
            }
            BuiltinKind::PqcHybridPk => {
                let s = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_pqc_hybrid_pk(i64 {s})"));
                r
            }
            BuiltinKind::PqcHybridSk => {
                let s = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_pqc_hybrid_sk(i64 {s})"));
                r
            }
            BuiltinKind::PqcHybridSign => {
                let sk = self.emit_expr(&args[0].expr);
                let msg = self.emit_expr(&args[1].expr);
                let r = self.reg();
                self.line(&format!(
                    "{r} = call i64 @vyak_rt_pqc_hybrid_sign(i64 {sk}, i64 {msg})"
                ));
                r
            }
            BuiltinKind::PqcHybridVerify => {
                let a0 = self.emit_expr(&args[0].expr);
                let a1 = self.emit_expr(&args[1].expr);
                let a2 = self.emit_expr(&args[2].expr);
                let b8 = self.reg();
                let r = self.reg();
                self.line(&format!(
                    "{b8} = call i8 @vyak_rt_pqc_hybrid_verify(i64 {a0}, i64 {a1}, i64 {a2})"
                ));
                self.line(&format!("{r} = zext i8 {b8} to i64"));
                r
            }
            BuiltinKind::MapNew => {
                let kind = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_map_new(i64 {kind})"));
                r
            }
            BuiltinKind::MapInsert => {
                let m = self.emit_expr(&args[0].expr);
                let k = self.emit_expr(&args[1].expr);
                let v = self.emit_expr(&args[2].expr);
                let vw = if args[2].expr.ty == Ty::F64 {
                    let bc = self.reg();
                    self.line(&format!("{bc} = bitcast double {v} to i64"));
                    bc
                } else {
                    v
                };
                self.line(&format!(
                    "call void @vyak_rt_map_insert(i64 {m}, i64 {k}, i64 {vw})"
                ));
                "0".to_string()
            }
            BuiltinKind::MapGet => {
                let m = self.emit_expr(&args[0].expr);
                let k = self.emit_expr(&args[1].expr);
                let w = self.reg();
                self.line(&format!(
                    "{w} = call i64 @vyak_rt_map_get(i64 {m}, i64 {k})"
                ));
                if *ret_ty == Ty::F64 {
                    let f = self.reg();
                    self.line(&format!("{f} = bitcast i64 {w} to double"));
                    f
                } else {
                    w
                }
            }
            BuiltinKind::MapGetOr => {
                let m = self.emit_expr(&args[0].expr);
                let k = self.emit_expr(&args[1].expr);
                let fb = self.emit_expr(&args[2].expr);
                let fbw = if args[2].expr.ty == Ty::F64 {
                    let bc = self.reg();
                    self.line(&format!("{bc} = bitcast double {fb} to i64"));
                    bc
                } else {
                    fb
                };
                let w = self.reg();
                self.line(&format!(
                    "{w} = call i64 @vyak_rt_map_get_or(i64 {m}, i64 {k}, i64 {fbw})"
                ));
                if *ret_ty == Ty::F64 {
                    let f = self.reg();
                    self.line(&format!("{f} = bitcast i64 {w} to double"));
                    f
                } else {
                    w
                }
            }
            BuiltinKind::MapRemove => {
                let m = self.emit_expr(&args[0].expr);
                let k = self.emit_expr(&args[1].expr);
                let b8 = self.reg();
                let r = self.reg();
                self.line(&format!(
                    "{b8} = call i8 @vyak_rt_map_remove(i64 {m}, i64 {k})"
                ));
                self.line(&format!("{r} = zext i8 {b8} to i64"));
                r
            }
            BuiltinKind::MapContains => {
                let m = self.emit_expr(&args[0].expr);
                let k = self.emit_expr(&args[1].expr);
                let b8 = self.reg();
                let r = self.reg();
                self.line(&format!(
                    "{b8} = call i8 @vyak_rt_map_contains(i64 {m}, i64 {k})"
                ));
                self.line(&format!("{r} = zext i8 {b8} to i64"));
                r
            }
            BuiltinKind::MapLen => {
                let m = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_map_len(i64 {m})"));
                r
            }
            BuiltinKind::MapKeys => {
                let m = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_map_keys(i64 {m})"));
                r
            }
            BuiltinKind::MapValues => {
                let m = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_map_values(i64 {m})"));
                r
            }
            BuiltinKind::SetNew => {
                let kind = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_set_new(i64 {kind})"));
                r
            }
            BuiltinKind::SetInsert => {
                let s = self.emit_expr(&args[0].expr);
                let e = self.emit_expr(&args[1].expr);
                let b8 = self.reg();
                let r = self.reg();
                self.line(&format!(
                    "{b8} = call i8 @vyak_rt_set_insert(i64 {s}, i64 {e})"
                ));
                self.line(&format!("{r} = zext i8 {b8} to i64"));
                r
            }
            BuiltinKind::SetRemove => {
                let s = self.emit_expr(&args[0].expr);
                let e = self.emit_expr(&args[1].expr);
                let b8 = self.reg();
                let r = self.reg();
                self.line(&format!(
                    "{b8} = call i8 @vyak_rt_set_remove(i64 {s}, i64 {e})"
                ));
                self.line(&format!("{r} = zext i8 {b8} to i64"));
                r
            }
            BuiltinKind::SetContains => {
                let s = self.emit_expr(&args[0].expr);
                let e = self.emit_expr(&args[1].expr);
                let b8 = self.reg();
                let r = self.reg();
                self.line(&format!(
                    "{b8} = call i8 @vyak_rt_set_contains(i64 {s}, i64 {e})"
                ));
                self.line(&format!("{r} = zext i8 {b8} to i64"));
                r
            }
            BuiltinKind::SetLen => {
                let s = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_set_len(i64 {s})"));
                r
            }
            BuiltinKind::SetValues => {
                let s = self.emit_expr(&args[0].expr);
                let r = self.reg();
                self.line(&format!("{r} = call i64 @vyak_rt_set_values(i64 {s})"));
                r
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{compile_source_to_llvm_ir, compile_source_to_llvm_ir_with_opt};
    use vyak_mir::OptLevel;

    #[test]
    fn native_ticks_depend_on_the_whole_program() {
        let serial = r#"
            sutra main() -> i64 {
                let i:karta: i64 = 0;
                chakra i < 5 { i = i + 1; }
                phala i;
            }
        "#;
        let foreign = format!(r#"extern "C" sutra labs(x:karma: i64) -> i64; {serial}"#);
        let nested = r#"
            @pure sutra worker() -> i64 {
                let i:karta: i64 = 0;
                chakra i < 5 { i = i + 1; }
                phala i;
            }
            sutra main() -> i64 {
                let n:karta: i64 = 0;
                chakra n < 2 {
                    yadi n == 0 {
                        println(n:karana);
                    } anyatha {
                        scope {
                            let t = spawn { phala worker(); };
                            join(t:karma);
                        }
                    }
                    n = n + 1;
                }
                phala 0;
            }
        "#;
        let ticks = |src: &str, opt| {
            let target = "x86_64-unknown-linux-gnu";
            let ir = compile_source_to_llvm_ir_with_opt("ticks.vk", src, target, opt).unwrap();
            ir.matches("call void @vyak_rt_sched_tick()").count()
        };
        assert_eq!(ticks(serial, OptLevel::O0), 1);
        for opt in [OptLevel::O2, OptLevel::O3] {
            assert_eq!(ticks(serial, opt), 0);
            assert_eq!(ticks(&foreign, opt), 1);
            assert_eq!(ticks(nested, opt), 2);
        }
    }

    #[test]
    fn match_arm_slots_dominate_both_branches_at_o0() {
        let src = r#"
            pratyahara Choice { Left(i64), Right(i64) }
            sutra main() -> i64 {
                let item: Choice = Choice::Right(42);
                let value: i64 = match item {
                    Choice::Left(n) => n + 1,
                    Choice::Right(n) => n,
                };
                phala value;
            }
        "#;
        let ir = compile_source_to_llvm_ir("arms.vk", src, "x86_64-unknown-linux-gnu").unwrap();
        let (entry, arms) = ir.split_once("br i1 ").expect("expected a match branch");
        assert!(entry.contains(" = alloca i64"));
        assert!(!arms.contains(" = alloca "), "branch-local slot in {ir}");
    }
}
