use std::collections::{BTreeSet, HashMap};
use vyak_hir::{BuiltinKind, ConstVal, GanaId, PratyaharaId, SutraId, Ty};
use vyak_mir::{MirBlock, MirExpr, MirExprKind, MirProgram, MirStmt, MirSutra};
use vyak_parser::ast::{BinaryOp, UnaryOp};
use vyak_span::Diagnostic;

pub type Reg = u32;

#[derive(Debug, Clone)]
pub enum Instr {
    LoadInt(Reg, i64, Ty),
    LoadFloat(Reg, f64),
    LoadBool(Reg, bool),
    LoadStr(Reg, String),
    LoadBytes(Reg, Vec<u8>),
    LoadUnit(Reg),
    Move(Reg, Reg),
    MakeGana(Reg, GanaId, Vec<(String, Reg)>),
    MakeVariant(Reg, PratyaharaId, usize, Vec<Reg>),
    VariantTag(Reg, Reg),
    VariantField(Reg, Reg, usize),
    MakeArray(Reg, Vec<Reg>),
    MakeClosure(Reg, usize, Vec<(String, Reg)>),
    GetField(Reg, Reg, String),
    SetField(Reg, String, Reg),
    GetIndex(Reg, Reg, Reg),
    SetIndex(Reg, Reg, Reg),
    Unary(Reg, UnaryOp, Ty, Reg),
    Binary(Reg, BinaryOp, Ty, Reg, Reg),
    Cast(Reg, Ty, Ty, Reg),
    Jump(usize),
    JumpIfFalse(Reg, usize),
    JumpIfTrue(Reg, usize),
    CallFn(Reg, usize, Vec<Reg>),
    CallExtern(Reg, String, Vec<Reg>),
    CallClosure(Reg, Reg, Vec<Reg>),
    CallBuiltin(Reg, BuiltinKind, Vec<Reg>),
    Assert(Reg, String),
    Return(Reg),
    ScopeEnter(Reg),
    ScopeExit(Reg),
    Spawn(Reg, Reg, usize, Vec<(String, Reg)>),
    SchedTick,
}

#[derive(Debug, Clone)]
pub struct BytecodeFn {
    pub name: String,
    pub param_count: usize,
    pub num_regs: usize,
    pub ret_ty: Ty,
    pub secret_regs: BTreeSet<Reg>,
    pub code: Vec<Instr>,
}

#[derive(Debug, Clone)]
pub struct BytecodeModule {
    pub functions: Vec<BytecodeFn>,
    pub main_idx: Option<usize>,
}

pub fn compile_mir(mir: &MirProgram) -> Result<BytecodeModule, Diagnostic> {
    let mut fn_index_by_id: HashMap<SutraId, usize> = HashMap::new();
    for (idx, s) in mir.sutras.iter().enumerate() {
        fn_index_by_id.insert(s.id, idx);
    }

    let mut consts: HashMap<String, (Ty, ConstVal)> = HashMap::new();
    for c in &mir.consts {
        consts.insert(c.name.clone(), (c.ty.clone(), c.value.clone()));
    }

    let mut functions = Vec::with_capacity(mir.sutras.len());
    let mut main_idx = None;

    for (idx, s) in mir.sutras.iter().enumerate() {
        if s.name == "main" && !s.is_closure_fn {
            main_idx = Some(idx);
        }
        functions.push(compile_sutra(s, &fn_index_by_id, &consts)?);
    }

    Ok(BytecodeModule {
        functions,
        main_idx,
    })
}

struct FnCompiler<'a> {
    fn_index_by_id: &'a HashMap<SutraId, usize>,
    consts: &'a HashMap<String, (Ty, ConstVal)>,
    regs: HashMap<String, Reg>,
    next_reg: Reg,
    code: Vec<Instr>,
    is_closure_fn: bool,
    captured_names: Vec<String>,
    conc_scopes: Vec<Reg>,
    secret_regs: BTreeSet<Reg>,
}

impl<'a> FnCompiler<'a> {
    fn alloc_reg(&mut self) -> Reg {
        let r = self.next_reg;
        self.next_reg += 1;
        r
    }

    fn get_or_alloc_var(&mut self, name: &str) -> Reg {
        if let Some(&r) = self.regs.get(name) {
            r
        } else {
            let r = self.alloc_reg();
            self.regs.insert(name.to_string(), r);
            r
        }
    }

    fn compile_block(&mut self, block: &MirBlock) -> Result<(), Diagnostic> {
        for node in &block.nodes {
            self.compile_stmt(&node.stmt)?;
        }
        Ok(())
    }

    fn compile_stmt(&mut self, stmt: &MirStmt) -> Result<(), Diagnostic> {
        match stmt {
            MirStmt::Let {
                name,
                init,
                is_secret,
                ..
            } => {
                let val_reg = self.compile_expr(init)?;
                let dst = self.get_or_alloc_var(name);
                if *is_secret {
                    self.secret_regs.insert(dst);
                }
                if dst != val_reg {
                    self.code.push(Instr::Move(dst, val_reg));
                }
            }
            MirStmt::Assign { target, value, .. } => {
                let val_reg = self.compile_expr(value)?;
                self.compile_assign(target, val_reg)?;
            }
            MirStmt::Phala { value, .. } => {
                let r = match value {
                    Some(v) => self.compile_expr(v)?,
                    None => {
                        let u = self.alloc_reg();
                        self.code.push(Instr::LoadUnit(u));
                        u
                    }
                };
                let scopes = self.conc_scopes.clone();
                for sid in scopes.into_iter().rev() {
                    self.code.push(Instr::ScopeExit(sid));
                }
                self.code.push(Instr::Return(r));
            }
            MirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                ..
            } => {
                let cond_reg = self.compile_expr(cond)?;
                let j_false_idx = self.code.len();
                self.code.push(Instr::JumpIfFalse(cond_reg, 0));
                self.compile_block(then_blk)?;
                if let Some(eb) = else_blk {
                    let j_end_idx = self.code.len();
                    self.code.push(Instr::Jump(0));
                    let else_start = self.code.len();
                    self.code[j_false_idx] = Instr::JumpIfFalse(cond_reg, else_start);
                    self.compile_block(eb)?;
                    let end_ip = self.code.len();
                    self.code[j_end_idx] = Instr::Jump(end_ip);
                } else {
                    let end_ip = self.code.len();
                    self.code[j_false_idx] = Instr::JumpIfFalse(cond_reg, end_ip);
                }
            }
            MirStmt::Chakra { cond, body, .. } => {
                let loop_start = self.code.len();
                self.code.push(Instr::SchedTick);
                let cond_reg = self.compile_expr(cond)?;
                let j_exit_idx = self.code.len();
                self.code.push(Instr::JumpIfFalse(cond_reg, 0));
                self.compile_block(body)?;
                self.code.push(Instr::Jump(loop_start));
                let loop_end = self.code.len();
                self.code[j_exit_idx] = Instr::JumpIfFalse(cond_reg, loop_end);
            }
            MirStmt::Expr { expr, .. } => {
                let _ = self.compile_expr(expr)?;
            }
            MirStmt::Assert { cond, message, .. } => {
                let cr = self.compile_expr(cond)?;
                self.code.push(Instr::Assert(cr, message.clone()));
            }
            MirStmt::Scope { body, .. } => {
                let sreg = self.alloc_reg();
                self.code.push(Instr::ScopeEnter(sreg));
                self.conc_scopes.push(sreg);
                self.compile_block(body)?;
                self.conc_scopes.pop();
                self.code.push(Instr::ScopeExit(sreg));
            }
        }
        Ok(())
    }

    fn compile_assign(&mut self, target: &MirExpr, val_reg: Reg) -> Result<(), Diagnostic> {
        match &target.kind {
            MirExprKind::Var(name) => {
                let dst = self.get_or_alloc_var(name);
                self.code.push(Instr::Move(dst, val_reg));
                Ok(())
            }
            MirExprKind::RoleTagged { expr: inner, .. } => self.compile_assign(inner, val_reg),
            MirExprKind::FieldAccess { base, field } => {
                let base_reg = self.compile_expr(base)?;
                self.code
                    .push(Instr::SetField(base_reg, field.clone(), val_reg));
                Ok(())
            }
            MirExprKind::Index { base, index } => {
                let base_reg = self.compile_expr(base)?;
                let idx_reg = self.compile_expr(index)?;
                self.code.push(Instr::SetIndex(base_reg, idx_reg, val_reg));
                Ok(())
            }
            _ => Err(Diagnostic::error(
                "E_VM_COMPILE",
                "invalid assignment target in VM compiler",
                Some(target.span),
            )),
        }
    }

    fn compile_expr(&mut self, expr: &MirExpr) -> Result<Reg, Diagnostic> {
        match &expr.kind {
            MirExprKind::Int(v) => {
                let r = self.alloc_reg();
                self.code.push(Instr::LoadInt(r, *v, expr.ty.clone()));
                Ok(r)
            }
            MirExprKind::Float(v) => {
                let r = self.alloc_reg();
                self.code.push(Instr::LoadFloat(r, *v));
                Ok(r)
            }
            MirExprKind::Bool(b) => {
                let r = self.alloc_reg();
                self.code.push(Instr::LoadBool(r, *b));
                Ok(r)
            }
            MirExprKind::Str(s) => {
                let r = self.alloc_reg();
                self.code.push(Instr::LoadStr(r, s.clone()));
                Ok(r)
            }
            MirExprKind::Bytes(b) => {
                let r = self.alloc_reg();
                self.code.push(Instr::LoadBytes(r, b.clone()));
                Ok(r)
            }
            MirExprKind::Unit => {
                let r = self.alloc_reg();
                self.code.push(Instr::LoadUnit(r));
                Ok(r)
            }
            MirExprKind::Var(name) => {
                if let Some(&r) = self.regs.get(name) {
                    return Ok(r);
                }
                if self.is_closure_fn && self.captured_names.iter().any(|c| c == name) {
                    // Captured variable lives inside `__env` parameter at reg 0
                    let r = self.alloc_reg();
                    self.code.push(Instr::GetField(r, 0, name.clone()));
                    return Ok(r);
                }
                if let Some((ty, cv)) = self.consts.get(name) {
                    let r = self.alloc_reg();
                    match cv {
                        ConstVal::Int(i) => self.code.push(Instr::LoadInt(r, *i, ty.clone())),
                        ConstVal::Float(f) => self.code.push(Instr::LoadFloat(r, *f)),
                        ConstVal::Bool(b) => self.code.push(Instr::LoadBool(r, *b)),
                        ConstVal::Str(s) => self.code.push(Instr::LoadStr(r, s.clone())),
                    }
                    return Ok(r);
                }
                Err(Diagnostic::error(
                    "E_VM_COMPILE",
                    format!("unbound local `{name}` in VM compiler"),
                    Some(expr.span),
                ))
            }
            MirExprKind::RoleTagged { expr: inner, .. } => self.compile_expr(inner),
            MirExprKind::CallSutra { sutra_id, args } => {
                let fn_idx = self.fn_index_by_id.get(sutra_id).copied().ok_or_else(|| {
                    Diagnostic::error("E_VM_COMPILE", "unknown sutra target", Some(expr.span))
                })?;
                let mut arg_regs = Vec::with_capacity(args.len());
                for a in args {
                    arg_regs.push(self.compile_expr(&a.expr)?);
                }
                let dst = self.alloc_reg();
                self.code.push(Instr::CallFn(dst, fn_idx, arg_regs));
                Ok(dst)
            }
            MirExprKind::CallExtern { name, args, .. } => {
                let mut arg_regs = Vec::with_capacity(args.len());
                for a in args {
                    arg_regs.push(self.compile_expr(&a.expr)?);
                }
                let dst = self.alloc_reg();
                self.code
                    .push(Instr::CallExtern(dst, name.clone(), arg_regs));
                Ok(dst)
            }
            MirExprKind::CallBuiltin { builtin, args } => {
                let mut arg_regs = Vec::with_capacity(args.len());
                for a in args {
                    arg_regs.push(self.compile_expr(&a.expr)?);
                }
                let dst = self.alloc_reg();
                self.code.push(Instr::CallBuiltin(dst, *builtin, arg_regs));
                Ok(dst)
            }
            MirExprKind::CallClosure { callee, args } => {
                let closure_reg = self.compile_expr(callee)?;
                let mut arg_regs = Vec::with_capacity(args.len());
                for a in args {
                    arg_regs.push(self.compile_expr(&a.expr)?);
                }
                let dst = self.alloc_reg();
                self.code
                    .push(Instr::CallClosure(dst, closure_reg, arg_regs));
                Ok(dst)
            }
            MirExprKind::MakeClosure {
                fn_id, captures, ..
            } => {
                let fn_idx = self.fn_index_by_id.get(fn_id).copied().ok_or_else(|| {
                    Diagnostic::error("E_VM_COMPILE", "unknown closure target", Some(expr.span))
                })?;
                let mut cap_regs = Vec::with_capacity(captures.len());
                for (cname, _, _) in captures {
                    let cr = self.get_or_alloc_var(cname);
                    cap_regs.push((cname.clone(), cr));
                }
                let dst = self.alloc_reg();
                self.code.push(Instr::MakeClosure(dst, fn_idx, cap_regs));
                Ok(dst)
            }
            MirExprKind::Spawn {
                fn_id, captures, ..
            } => {
                let fn_idx = self.fn_index_by_id.get(fn_id).copied().ok_or_else(|| {
                    Diagnostic::error("E_VM_COMPILE", "unknown spawn target", Some(expr.span))
                })?;
                let mut cap_regs = Vec::with_capacity(captures.len());
                for (cname, _, _) in captures {
                    let cr = self.get_or_alloc_var(cname);
                    cap_regs.push((cname.clone(), cr));
                }
                let sreg = self.conc_scopes.last().copied().unwrap_or_else(|| {
                    let z = self.alloc_reg();
                    self.code.push(Instr::LoadInt(z, 0, Ty::I64));
                    z
                });
                let dst = self.alloc_reg();
                self.code.push(Instr::Spawn(dst, sreg, fn_idx, cap_regs));
                Ok(dst)
            }
            MirExprKind::ConstructVariant {
                pratyahara,
                variant_idx,
                args,
            } => {
                let mut arg_regs = Vec::with_capacity(args.len());
                for a in args {
                    arg_regs.push(self.compile_expr(a)?);
                }
                let dst = self.alloc_reg();
                self.code
                    .push(Instr::MakeVariant(dst, *pratyahara, *variant_idx, arg_regs));
                Ok(dst)
            }
            MirExprKind::VariantTag(inner) => {
                let vr = self.compile_expr(inner)?;
                let dst = self.alloc_reg();
                self.code.push(Instr::VariantTag(dst, vr));
                Ok(dst)
            }
            MirExprKind::VariantField {
                expr: inner,
                field_idx,
            } => {
                let vr = self.compile_expr(inner)?;
                let dst = self.alloc_reg();
                self.code.push(Instr::VariantField(dst, vr, *field_idx));
                Ok(dst)
            }
            MirExprKind::StructLit { gana, fields } => {
                let mut field_regs = Vec::with_capacity(fields.len());
                for (fname, fexpr) in fields {
                    field_regs.push((fname.clone(), self.compile_expr(fexpr)?));
                }
                let dst = self.alloc_reg();
                self.code.push(Instr::MakeGana(dst, *gana, field_regs));
                Ok(dst)
            }
            MirExprKind::ArrayLit(elems) => {
                let mut elem_regs = Vec::with_capacity(elems.len());
                for el in elems {
                    elem_regs.push(self.compile_expr(el)?);
                }
                let dst = self.alloc_reg();
                self.code.push(Instr::MakeArray(dst, elem_regs));
                Ok(dst)
            }
            MirExprKind::FieldAccess { base, field } => {
                let base_reg = self.compile_expr(base)?;
                let dst = self.alloc_reg();
                self.code
                    .push(Instr::GetField(dst, base_reg, field.clone()));
                Ok(dst)
            }
            MirExprKind::Index { base, index } => {
                let base_reg = self.compile_expr(base)?;
                let idx_reg = self.compile_expr(index)?;
                let dst = self.alloc_reg();
                self.code.push(Instr::GetIndex(dst, base_reg, idx_reg));
                Ok(dst)
            }
            MirExprKind::Unary { op, expr: inner } => {
                let ir = self.compile_expr(inner)?;
                let dst = self.alloc_reg();
                self.code.push(Instr::Unary(dst, *op, expr.ty.clone(), ir));
                Ok(dst)
            }
            MirExprKind::Binary { op, lhs, rhs } => match op {
                BinaryOp::And => {
                    let lr = self.compile_expr(lhs)?;
                    let dst = self.alloc_reg();
                    self.code.push(Instr::Move(dst, lr));
                    let j_false = self.code.len();
                    self.code.push(Instr::JumpIfFalse(dst, 0));
                    let rr = self.compile_expr(rhs)?;
                    self.code.push(Instr::Move(dst, rr));
                    let end_ip = self.code.len();
                    self.code[j_false] = Instr::JumpIfFalse(dst, end_ip);
                    Ok(dst)
                }
                BinaryOp::Or => {
                    let lr = self.compile_expr(lhs)?;
                    let dst = self.alloc_reg();
                    self.code.push(Instr::Move(dst, lr));
                    let j_true = self.code.len();
                    self.code.push(Instr::JumpIfTrue(dst, 0));
                    let rr = self.compile_expr(rhs)?;
                    self.code.push(Instr::Move(dst, rr));
                    let end_ip = self.code.len();
                    self.code[j_true] = Instr::JumpIfTrue(dst, end_ip);
                    Ok(dst)
                }
                _ => {
                    let lr = self.compile_expr(lhs)?;
                    let rr = self.compile_expr(rhs)?;
                    let dst = self.alloc_reg();
                    self.code
                        .push(Instr::Binary(dst, *op, lhs.ty.clone(), lr, rr));
                    Ok(dst)
                }
            },
            MirExprKind::Cast {
                expr: inner,
                target_ty,
            } => {
                let ir = self.compile_expr(inner)?;
                let dst = self.alloc_reg();
                self.code
                    .push(Instr::Cast(dst, inner.ty.clone(), target_ty.clone(), ir));
                Ok(dst)
            }
        }
    }
}

fn compile_sutra(
    s: &MirSutra,
    fn_index_by_id: &HashMap<SutraId, usize>,
    consts: &HashMap<String, (Ty, ConstVal)>,
) -> Result<BytecodeFn, Diagnostic> {
    let mut compiler = FnCompiler {
        fn_index_by_id,
        consts,
        regs: HashMap::new(),
        next_reg: s.params.len() as Reg,
        code: Vec::new(),
        is_closure_fn: s.is_closure_fn,
        captured_names: s.captured_roles.iter().map(|(n, _, _)| n.clone()).collect(),
        conc_scopes: Vec::new(),
        secret_regs: BTreeSet::new(),
    };

    for (idx, p) in s.params.iter().enumerate() {
        compiler.regs.insert(p.name.clone(), idx as Reg);
        if p.is_secret {
            compiler.secret_regs.insert(idx as Reg);
        }
    }

    compiler.compile_block(&s.body)?;
    // Implicit unit return at end of block
    let ret_r = compiler.alloc_reg();
    compiler.code.push(Instr::LoadUnit(ret_r));
    compiler.code.push(Instr::Return(ret_r));

    Ok(BytecodeFn {
        name: s.name.clone(),
        param_count: s.params.len(),
        num_regs: compiler.next_reg as usize,
        ret_ty: s.ret_ty.clone(),
        secret_regs: compiler.secret_regs,
        code: compiler.code,
    })
}
