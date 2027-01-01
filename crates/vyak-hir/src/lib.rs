#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use vyak_lexer::{IntSuffix, PrimType, Vibhakti};
use vyak_parser::ast::{self, BinaryOp, UnaryOp};
use vyak_span::{Diagnostic, Span};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SutraId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GanaId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PratyaharaId(pub usize);

/// Bitmask representation for `pratyahara` unions and trait sets (`[TY-03|P2]`).
/// Up to 64 members encode as a single `u64`; > 64 members spill deterministically
/// to a sorted `[u64; N]` bitset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bitmask {
    Inline(u64),
    Spilled(Vec<u64>),
}

impl Bitmask {
    pub fn from_indices(total_members: usize, indices: &[usize]) -> Self {
        if total_members <= 64 {
            let mut mask = 0u64;
            for &idx in indices {
                if idx < 64 {
                    mask |= 1u64 << idx;
                }
            }
            Bitmask::Inline(mask)
        } else {
            let words = total_members.div_ceil(64);
            let mut bits = vec![0u64; words];
            for &idx in indices {
                let w = idx / 64;
                let b = idx % 64;
                if w < bits.len() {
                    bits[w] |= 1u64 << b;
                }
            }
            Bitmask::Spilled(bits)
        }
    }

    pub fn is_subset_of(&self, sup: &Self) -> bool {
        match (self, sup) {
            (Bitmask::Inline(a), Bitmask::Inline(b)) => (a & b) == *a,
            (Bitmask::Spilled(a), Bitmask::Spilled(b)) => {
                if a.len() > b.len() {
                    return a
                        .iter()
                        .enumerate()
                        .all(|(i, &w)| (w & b.get(i).copied().unwrap_or(0)) == w);
                }
                a.iter().zip(b.iter()).all(|(&aw, &bw)| (aw & bw) == aw)
            }
            (Bitmask::Inline(a), Bitmask::Spilled(b)) => {
                let bw = b.first().copied().unwrap_or(0);
                (*a & bw) == *a
            }
            (Bitmask::Spilled(a), Bitmask::Inline(b)) => {
                let first_ok =
                    a.first().copied().unwrap_or(0) & *b == a.first().copied().unwrap_or(0);
                first_ok && a.iter().skip(1).all(|&w| w == 0)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Ty {
    I32,
    I64,
    U32,
    U64,
    F64,
    Bool,
    Str,
    Bytes,
    Unit,
    Gana(GanaId),
    Pratyahara(PratyaharaId),
    PratyaharaVariant(PratyaharaId, usize),
    Array(Box<Ty>, usize),
    Vec(Box<Ty>),
    Map(Box<Ty>, Box<Ty>),
    Set(Box<Ty>),
    Sutra(Vec<Ty>, Box<Ty>),
    Chan(Box<Ty>),
    Task(Box<Ty>),
    Wildcard,
}

impl Ty {
    pub fn is_copy(&self) -> bool {
        matches!(
            self,
            Ty::I32 | Ty::I64 | Ty::U32 | Ty::U64 | Ty::F64 | Ty::Bool | Ty::Unit | Ty::Chan(_)
        )
    }

    pub fn is_int(&self) -> bool {
        matches!(self, Ty::I32 | Ty::I64 | Ty::U32 | Ty::U64)
    }

    pub fn is_numeric(&self) -> bool {
        self.is_int() || matches!(self, Ty::F64)
    }

    pub fn is_map_key(&self) -> bool {
        matches!(
            self,
            Ty::I32 | Ty::I64 | Ty::U32 | Ty::U64 | Ty::Bool | Ty::Str | Ty::Bytes
        )
    }

    pub fn map_key_kind(&self) -> i64 {
        match self {
            Ty::Str | Ty::Bytes => 2,
            Ty::U32 | Ty::U64 | Ty::Bool => 1,
            _ => 0,
        }
    }

    pub fn contains_task(&self) -> bool {
        match self {
            Ty::Task(_) => true,
            Ty::Array(inner, _) | Ty::Vec(inner) | Ty::Chan(inner) | Ty::Set(inner) => {
                inner.contains_task()
            }
            Ty::Map(k, v) => k.contains_task() || v.contains_task(),
            Ty::Sutra(ps, ret) => ps.iter().any(|p| p.contains_task()) || ret.contains_task(),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ConstVal {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct HirProgram {
    pub ganas: Vec<HirGana>,
    pub pratyaharas: Vec<HirPratyahara>,
    pub refinements: Vec<HirRefinement>,
    pub consts: Vec<HirConst>,
    pub extern_sutras: Vec<HirExternSutra>,
    pub sutras: Vec<HirSutra>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HirRefinement {
    pub id: usize,
    pub name: String,
    pub base_ty: Ty,
    pub parent_id: Option<usize>,
    pub is_secret: bool,
    pub predicate: HirExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HirExternSutra {
    pub id: usize,
    pub abi: String,
    pub name: String,
    pub params: Vec<HirParam>,
    pub ret_ty: Ty,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HirGana {
    pub id: GanaId,
    pub name: String,
    pub fields: Vec<(String, Ty)>,
    pub field_ref_ids: Vec<(String, Option<usize>)>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HirPratyahara {
    pub id: PratyaharaId,
    pub name: String,
    pub bitmask: Bitmask,
    pub variants: Vec<HirVariant>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HirVariant {
    pub name: String,
    pub bit_idx: usize,
    pub fields: Vec<Ty>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HirConst {
    pub name: String,
    pub ty: Ty,
    pub ref_id: Option<usize>,
    pub value: ConstVal,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HirSutra {
    pub id: SutraId,
    pub name: String,
    pub is_apavada: bool,
    pub priority: Option<i64>,
    pub decl_order: usize,
    pub pratishedha_passed: bool,
    pub effects: Option<Vec<String>>,
    pub params: Vec<HirParam>,
    pub ret_ty: Ty,
    pub ret_ref_id: Option<usize>,
    pub ret_is_secret: bool,
    pub requires: Vec<HirExpr>,
    pub ensures: Vec<HirExpr>,
    pub body: HirBlock,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HirParam {
    pub is_anuvritti: bool,
    pub is_secret: bool,
    pub name: String,
    pub role: Vibhakti,
    pub ty: Ty,
    pub ref_id: Option<usize>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HirBlock {
    pub stmts: Vec<HirStmt>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum HirStmt {
    Let {
        is_anuvritti: bool,
        is_secret: bool,
        name: String,
        role: Option<Vibhakti>,
        ty: Ty,
        ref_id: Option<usize>,
        init: HirExpr,
        span: Span,
    },
    Assign {
        target: HirExpr,
        target_ref_id: Option<usize>,
        value: HirExpr,
        span: Span,
    },
    Phala {
        value: Option<HirExpr>,
        span: Span,
    },
    Yadi {
        cond: HirExpr,
        then_blk: HirBlock,
        else_blk: Option<HirBlock>,
        span: Span,
    },
    Chakra {
        cond: HirExpr,
        body: HirBlock,
        span: Span,
    },
    Expr {
        expr: HirExpr,
        span: Span,
    },
    Scope {
        body: HirBlock,
        span: Span,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct HirExpr {
    pub kind: HirExprKind,
    pub ty: Ty,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HirCallArg {
    pub expr: HirExpr,
    pub role: Vibhakti,
    pub is_implicit_temp: bool,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinKind {
    Print,
    Println,
    ReadFile,
    WriteFile,
    FileExists,
    AppendFile,
    DeleteFile,
    CreateDir,
    JsonValidate,
    JsonHas,
    JsonGet,
    JsonSet,
    JsonQuote,
    JsonParseRaw,
    JsonFieldRaw,
    JsonSerializeMap,
    HttpRequest,
    PqcSha3_256,
    PqcSha3_512,
    PqcCtEq,
    PqcKemPk,
    PqcKemSk,
    PqcKemEncaps,
    PqcKemCt,
    PqcKemSs,
    PqcKemDecaps,
    PqcSignPk,
    PqcSignSk,
    PqcSign,
    PqcSignVerify,
    PqcHybridPk,
    PqcHybridSk,
    PqcHybridSign,
    PqcHybridVerify,
    PqcKdf,
    PqcAeadSeal,
    PqcAeadVerify,
    PqcAeadOpen,
    PqcAeadSealAd,
    PqcAeadVerifyAd,
    PqcAeadOpenAd,
    PqcHmacSha3_256,
    VecNew,
    VecWithCapacity,
    VecPush,
    VecPop,
    VecClear,
    VecLen,
    VecGet,
    MapNew,
    MapInsert,
    MapGet,
    MapGetOr,
    MapRemove,
    MapContains,
    MapLen,
    MapKeys,
    MapValues,
    SetNew,
    SetInsert,
    SetRemove,
    SetContains,
    SetLen,
    SetValues,
    StrLen,
    StrConcat,
    StrContains,
    StrStartsWith,
    StrEndsWith,
    StrReplace,
    StrTrim,
    StrSplit,
    StrSlice,
    StrIndexOf,
    ParseI64,
    I64ToStr,
    F64ToStr,
    BytesFromStr,
    BytesToStr,
    BytesToHex,
    BytesFromHex,
    BytesLen,
    BytesGet,
    Panic,
    ChanNew,
    ChanSend,
    ChanRecv,
    TaskJoin,
    YieldTask,
    ClockNowNs,
    RngI64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum HirExprKind {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
    Unit,
    Var(String),
    RoleTagged {
        expr: Box<HirExpr>,
        role: Vibhakti,
    },
    CallSutra {
        sutra_id: SutraId,
        args: Vec<HirCallArg>,
    },
    CallExtern {
        extern_id: usize,
        name: String,
        args: Vec<HirCallArg>,
    },
    CallBuiltin {
        builtin: BuiltinKind,
        args: Vec<HirCallArg>,
    },
    CallValue {
        callee: Box<HirExpr>,
        args: Vec<HirCallArg>,
    },
    ConstructVariant {
        pratyahara: PratyaharaId,
        variant_idx: usize,
        args: Vec<HirExpr>,
    },
    StructLit {
        gana: GanaId,
        fields: Vec<(String, HirExpr)>,
    },
    ArrayLit(Vec<HirExpr>),
    FieldAccess {
        base: Box<HirExpr>,
        field: String,
    },
    Index {
        base: Box<HirExpr>,
        index: Box<HirExpr>,
    },
    Unary {
        op: UnaryOp,
        expr: Box<HirExpr>,
    },
    Binary {
        op: BinaryOp,
        lhs: Box<HirExpr>,
        rhs: Box<HirExpr>,
    },
    Cast {
        expr: Box<HirExpr>,
        target_ty: Ty,
    },
    Closure {
        params: Vec<(String, Vibhakti, Ty)>,
        ret_ty: Ty,
        body: HirBlock,
    },
    Match {
        scrutinee: Box<HirExpr>,
        arms: Vec<HirMatchArm>,
    },
    Spawn {
        closure: Box<HirExpr>,
        captures: Vec<(String, Ty)>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct HirMatchArm {
    pub pattern: HirMatchPattern,
    pub stmts: Vec<HirStmt>,
    pub value: Option<HirExpr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum HirMatchPattern {
    Variant {
        variant_idx: usize,
        bindings: Vec<(String, Ty)>,
        span: Span,
    },
    Int(i64, Span),
    Bool(bool, Span),
    Wildcard(Span),
}

#[derive(Clone)]
struct SutraSig {
    id: SutraId,
    name: String,
    is_apavada: bool,
    priority: Option<i64>,
    decl_order: usize,
    pratishedha_passed: bool,
    effects: Option<Vec<String>>,
    params: Vec<HirParam>,
    ret_ty: Ty,
    ret_ref_id: Option<usize>,
    ret_is_secret: bool,
}

#[derive(Clone)]
struct AnuvrittiBinding {
    name: String,
    ty: Ty,
}

#[derive(Default)]
struct MonoState {
    extra_ganas: Vec<HirGana>,
    instantiated_ganas: HashMap<(String, Vec<Ty>), GanaId>,
    gana_rev_args: HashMap<GanaId, (String, Vec<Ty>)>,
    extra_pratyaharas: Vec<HirPratyahara>,
    instantiated_pratyaharas: HashMap<(String, Vec<Ty>), PratyaharaId>,
    pratyahara_rev_args: HashMap<PratyaharaId, (String, Vec<Ty>)>,
    extra_sigs: Vec<SutraSig>,
    instantiated_sutras: HashMap<(String, Vec<Ty>), SutraId>,
    pending_sutras: VecDeque<(SutraId, ast::SutraDecl, HashMap<String, Ty>)>,
}

struct Lowerer {
    ganas: Vec<HirGana>,
    gana_by_name: HashMap<String, GanaId>,
    generic_ganas: HashMap<String, ast::GanaDecl>,
    pratyaharas: Vec<HirPratyahara>,
    pratyahara_by_name: HashMap<String, PratyaharaId>,
    generic_pratyaharas: HashMap<String, ast::PratyaharaDecl>,
    refinements: Vec<HirRefinement>,
    refinement_by_name: HashMap<String, usize>,
    consts: Vec<HirConst>,
    const_by_name: HashMap<String, (Ty, ConstVal)>,
    sutra_sigs: Vec<SutraSig>,
    sutras_by_name: HashMap<String, Vec<SutraId>>,
    generic_sutras: HashMap<String, Vec<ast::SutraDecl>>,
    extern_sutras: Vec<HirExternSutra>,
    extern_by_name: HashMap<String, usize>,
    mono: RefCell<MonoState>,
}

/// Lowers AST to typed HIR and checks `[TY-01|P2]`..`[TY-04|P2]`.
pub fn lower_program(program: &ast::Program) -> Result<HirProgram, Diagnostic> {
    let mut lowerer = Lowerer {
        ganas: Vec::new(),
        gana_by_name: HashMap::new(),
        generic_ganas: HashMap::new(),
        pratyaharas: Vec::new(),
        pratyahara_by_name: HashMap::new(),
        generic_pratyaharas: HashMap::new(),
        refinements: Vec::new(),
        refinement_by_name: HashMap::new(),
        consts: Vec::new(),
        const_by_name: HashMap::new(),
        sutra_sigs: Vec::new(),
        sutras_by_name: HashMap::new(),
        generic_sutras: HashMap::new(),
        extern_sutras: Vec::new(),
        extern_by_name: HashMap::new(),
        mono: RefCell::new(MonoState::default()),
    };

    // Pass 1: register type declarations (gana, pratyahara)
    for item in &program.items {
        match item {
            ast::Item::Import(imp) => {
                return Err(Diagnostic::error(
                    "E_IMPORT_UNRESOLVED",
                    format!(
                        "unresolved `import \"{}\";` (use module loader / `vk` CLI)",
                        imp.path
                    ),
                    Some(imp.span),
                ));
            }
            ast::Item::Gana(g) => {
                if lowerer.gana_by_name.contains_key(&g.name)
                    || lowerer.generic_ganas.contains_key(&g.name)
                {
                    return Err(Diagnostic::error(
                        "E_TY01_DUPLICATE_TYPE",
                        format!("duplicate gana `{}`", g.name),
                        Some(g.span),
                    ));
                }
                if g.type_params.is_empty() {
                    let id = GanaId(lowerer.ganas.len());
                    lowerer.gana_by_name.insert(g.name.clone(), id);
                    lowerer.ganas.push(HirGana {
                        id,
                        name: g.name.clone(),
                        fields: Vec::new(),
                        field_ref_ids: Vec::new(),
                        span: g.span,
                    });
                } else {
                    lowerer.generic_ganas.insert(g.name.clone(), g.clone());
                }
            }
            ast::Item::Pratyahara(p) => {
                if lowerer.pratyahara_by_name.contains_key(&p.name)
                    || lowerer.generic_pratyaharas.contains_key(&p.name)
                    || lowerer.gana_by_name.contains_key(&p.name)
                    || lowerer.generic_ganas.contains_key(&p.name)
                {
                    return Err(Diagnostic::error(
                        "E_TY01_DUPLICATE_TYPE",
                        format!("duplicate pratyahara `{}`", p.name),
                        Some(p.span),
                    ));
                }
                if p.type_params.is_empty() {
                    let id = PratyaharaId(lowerer.pratyaharas.len());
                    lowerer.pratyahara_by_name.insert(p.name.clone(), id);
                    let indices: Vec<usize> = (0..p.variants.len()).collect();
                    let bitmask = Bitmask::from_indices(p.variants.len(), &indices);
                    lowerer.pratyaharas.push(HirPratyahara {
                        id,
                        name: p.name.clone(),
                        bitmask,
                        variants: Vec::new(),
                        span: p.span,
                    });
                } else {
                    lowerer
                        .generic_pratyaharas
                        .insert(p.name.clone(), p.clone());
                }
            }
            _ => {}
        }
    }

    // Pass 1b: register refinement type aliases (`type Name = Base where Pred`)
    let mut refinement_asts = Vec::new();
    for item in &program.items {
        if let ast::Item::TypeAlias(ta) = item {
            if lowerer.gana_by_name.contains_key(&ta.name)
                || lowerer.generic_ganas.contains_key(&ta.name)
                || lowerer.pratyahara_by_name.contains_key(&ta.name)
                || lowerer.generic_pratyaharas.contains_key(&ta.name)
                || lowerer.refinement_by_name.contains_key(&ta.name)
            {
                return Err(Diagnostic::error(
                    "E_TY01_DUPLICATE_TYPE",
                    format!("duplicate type `{}`", ta.name),
                    Some(ta.span),
                ));
            }
            let (base_ty, is_secret, parent_id) =
                lowerer.resolve_type_full(&ta.base_ty, &HashMap::new())?;
            let rid = lowerer.refinements.len();
            lowerer.refinement_by_name.insert(ta.name.clone(), rid);
            lowerer.refinements.push(HirRefinement {
                id: rid,
                name: ta.name.clone(),
                base_ty: base_ty.clone(),
                parent_id,
                is_secret,
                predicate: HirExpr {
                    kind: HirExprKind::Bool(true),
                    ty: Ty::Bool,
                    span: ta.predicate.span,
                },
                span: ta.span,
            });
            refinement_asts.push((rid, ta, base_ty));
        }
    }

    // Pass 2: resolve gana fields, pratyahara variant payloads, and top-level consts
    for item in &program.items {
        match item {
            ast::Item::Gana(g) if g.type_params.is_empty() => {
                let id = lowerer.gana_by_name[&g.name];
                let mut fields = Vec::with_capacity(g.fields.len());
                let mut field_ref_ids = Vec::with_capacity(g.fields.len());
                for f in &g.fields {
                    let (ty, _, ref_id) = lowerer.resolve_type_full(&f.ty, &HashMap::new())?;
                    fields.push((f.name.clone(), ty));
                    field_ref_ids.push((f.name.clone(), ref_id));
                }
                lowerer.ganas[id.0].fields = fields;
                lowerer.ganas[id.0].field_ref_ids = field_ref_ids;
            }
            ast::Item::Gana(_) => {}
            ast::Item::Pratyahara(p) if p.type_params.is_empty() => {
                let id = lowerer.pratyahara_by_name[&p.name];
                let mut variants = Vec::with_capacity(p.variants.len());
                for (idx, v) in p.variants.iter().enumerate() {
                    let mut fields = Vec::with_capacity(v.fields.len());
                    for ft in &v.fields {
                        fields.push(lowerer.resolve_type(ft)?);
                    }
                    variants.push(HirVariant {
                        name: v.name.clone(),
                        bit_idx: idx,
                        fields,
                        span: v.span,
                    });
                }
                lowerer.pratyaharas[id.0].variants = variants;
            }
            ast::Item::Pratyahara(_) => {}
            ast::Item::Const(c) => {
                let (ty, _, ref_id) = lowerer.resolve_type_full(&c.ty, &HashMap::new())?;
                let val = lowerer.eval_const(&c.value, &HashMap::new())?;
                lowerer
                    .const_by_name
                    .insert(c.name.clone(), (ty.clone(), val.clone()));
                lowerer.consts.push(HirConst {
                    name: c.name.clone(),
                    ty,
                    ref_id,
                    value: val,
                    span: c.span,
                });
            }
            _ => {}
        }
    }

    // Pass 3: collect sutra signatures (including pratishedha evaluation)
    let mut decl_order = 0usize;
    let mut sutra_asts = Vec::new();
    for item in &program.items {
        if let ast::Item::Sutra(s) = item {
            if !s.type_params.is_empty() {
                lowerer
                    .generic_sutras
                    .entry(s.name.clone())
                    .or_default()
                    .push(s.clone());
                continue;
            }
            let id = SutraId(lowerer.sutra_sigs.len());
            let mut params = Vec::with_capacity(s.params.len());
            let mut anuvritti_names = Vec::new();
            for p in &s.params {
                if p.is_anuvritti {
                    if anuvritti_names.contains(&p.name) {
                        return Err(Diagnostic::error(
                            "E_TY02_ANUVRITTI",
                            format!(
                                "duplicate @anuvritti parameter `{}` in `{}`",
                                p.name, s.name
                            ),
                            Some(p.span),
                        ));
                    }
                    anuvritti_names.push(p.name.clone());
                }
                let (ty, ty_secret, ref_id) = lowerer.resolve_type_full(&p.ty, &HashMap::new())?;
                let default_role = if ty.is_copy() {
                    Vibhakti::Karma
                } else {
                    Vibhakti::Karana
                };
                params.push(HirParam {
                    is_anuvritti: p.is_anuvritti,
                    is_secret: p.is_secret || ty_secret,
                    name: p.name.clone(),
                    role: p.role.unwrap_or(default_role),
                    ty,
                    ref_id,
                    span: p.span,
                });
            }
            let (ret_ty, ret_is_secret, ret_ref_id) =
                lowerer.resolve_type_full(&s.ret_ty, &HashMap::new())?;

            let pratishedha_passed = if let Some(guard) = &s.pratishedha {
                let mut local_consts = HashMap::new();
                local_consts.insert(
                    "is_apavada".to_string(),
                    (Ty::Bool, ConstVal::Bool(s.is_apavada)),
                );
                match lowerer.eval_const(guard, &local_consts) {
                    Ok(ConstVal::Bool(b)) => b,
                    Ok(_) => {
                        return Err(Diagnostic::error(
                            "E_TY04_NON_CONST_GUARD",
                            "pratishedha guard must evaluate to bool",
                            Some(guard.span),
                        ))
                    }
                    Err(e) => {
                        return Err(Diagnostic::error(
                            "E_TY04_NON_CONST_GUARD",
                            format!(
                                "pratishedha guard must be compile-time const-evaluable: {}",
                                e.message
                            ),
                            Some(guard.span),
                        ))
                    }
                }
            } else {
                true
            };

            let effects = match &s.effects {
                Some(list) => {
                    for cap in list {
                        if !matches!(
                            cap.as_str(),
                            "io" | "fs" | "net" | "clock" | "rng" | "state"
                        ) {
                            return Err(Diagnostic::error(
                                "E_EF02_UNKNOWN_CAPABILITY",
                                format!(
                                    "unknown capability `{cap}` in `@cap(...)` on `{}` (expected io, fs, net, clock, rng, state)",
                                    s.name
                                ),
                                Some(s.span),
                            ));
                        }
                    }
                    Some(list.clone())
                }
                None => None,
            };

            let sig = SutraSig {
                id,
                name: s.name.clone(),
                is_apavada: s.is_apavada,
                priority: s.priority,
                decl_order,
                pratishedha_passed,
                effects,
                params,
                ret_ty,
                ret_ref_id,
                ret_is_secret,
            };
            decl_order += 1;
            lowerer.sutra_sigs.push(sig);
            lowerer
                .sutras_by_name
                .entry(s.name.clone())
                .or_default()
                .push(id);
            sutra_asts.push((id, s));
        } else if let ast::Item::ExternSutra(ex) = item {
            let is_wit = ex.abi == "wit" || ex.abi.starts_with("wit:");
            if ex.abi != "C" && !is_wit {
                return Err(Diagnostic::error(
                    "E_TY01_EXTERN_ABI",
                    format!(
                        "unsupported extern ABI `{}`; expected \"C\" or \"wit\"",
                        ex.abi
                    ),
                    Some(ex.span),
                ));
            }
            let mut params = Vec::with_capacity(ex.params.len());
            for p in &ex.params {
                let ty = lowerer.resolve_type(&p.ty)?;
                let valid = if is_wit {
                    ty.is_copy() || matches!(ty, Ty::Str | Ty::Bytes)
                } else {
                    ty.is_copy()
                };
                if !valid {
                    return Err(Diagnostic::error(
                        "E_TY01_EXTERN_TYPE",
                        format!(
                            "extern \"{}\" parameter `{}` must be a supported ABI type",
                            ex.abi, p.name
                        ),
                        Some(p.span),
                    ));
                }
                params.push(HirParam {
                    is_anuvritti: false,
                    is_secret: false,
                    name: p.name.clone(),
                    role: p.role.unwrap_or(Vibhakti::Karma),
                    ty,
                    ref_id: None,
                    span: p.span,
                });
            }
            let ret_ty = lowerer.resolve_type(&ex.ret_ty)?;
            let ret_valid = if is_wit {
                ret_ty.is_copy() || matches!(ret_ty, Ty::Str | Ty::Bytes)
            } else {
                ret_ty.is_copy()
            };
            if !ret_valid {
                return Err(Diagnostic::error(
                    "E_TY01_EXTERN_TYPE",
                    format!(
                        "extern \"{}\" return type must be a supported ABI type",
                        ex.abi
                    ),
                    Some(ex.ret_ty.span),
                ));
            }
            let eid = lowerer.extern_sutras.len();
            lowerer.extern_by_name.insert(ex.name.clone(), eid);
            lowerer.extern_sutras.push(HirExternSutra {
                id: eid,
                abi: ex.abi.clone(),
                name: ex.name.clone(),
                params,
                ret_ty,
                span: ex.span,
            });
        }
    }

    // Pass 3.5: type-check refinement predicates (`self: base_ty -> bool`)
    for (rid, ta, base_ty) in refinement_asts {
        let mut pctx = FnCheckCtx::new(&lowerer, Ty::Bool);
        pctx.push_var("self".to_string(), base_ty);
        pctx.push_var_ref("self".to_string(), None);
        let pred_hir = pctx.check_expr(&ta.predicate, Some(&Ty::Bool))?;
        if pred_hir.ty != Ty::Bool {
            return Err(Diagnostic::error(
                "E_TY01_TYPE_MISMATCH",
                format!(
                    "refinement predicate for `{}` must have type bool, found {:?}",
                    ta.name, pred_hir.ty
                ),
                Some(ta.predicate.span),
            ));
        }
        lowerer.refinements[rid].predicate = pred_hir;
    }

    // Pass 4: type-check each sutra body & drain monomorphized generic instantiations
    let mut hir_sutras = Vec::with_capacity(sutra_asts.len());
    for (id, s_ast) in sutra_asts {
        let sig = lowerer.sutra_sigs[id.0].clone();
        let mut ctx = FnCheckCtx::new(&lowerer, sig.ret_ty.clone());
        for p in &sig.params {
            ctx.push_var(p.name.clone(), p.ty.clone());
            ctx.push_var_ref(p.name.clone(), p.ref_id);
            if p.is_anuvritti {
                ctx.push_anuvritti(p.name.clone(), p.ty.clone(), p.span)?;
            }
        }
        let mut req_hirs = Vec::with_capacity(s_ast.requires.len());
        for req in &s_ast.requires {
            let h = ctx.check_expr(req, Some(&Ty::Bool))?;
            if h.ty != Ty::Bool {
                return Err(Diagnostic::error(
                    "E_TY01_TYPE_MISMATCH",
                    format!("@requires contract must evaluate to bool, found {:?}", h.ty),
                    Some(req.span),
                ));
            }
            req_hirs.push(h);
        }
        let mut ens_hirs = Vec::with_capacity(s_ast.ensures.len());
        if !s_ast.ensures.is_empty() {
            ctx.push_scope();
            ctx.push_var("result".to_string(), sig.ret_ty.clone());
            ctx.push_var_ref("result".to_string(), sig.ret_ref_id);
            for ens in &s_ast.ensures {
                let h = ctx.check_expr(ens, Some(&Ty::Bool))?;
                if h.ty != Ty::Bool {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("@ensures contract must evaluate to bool, found {:?}", h.ty),
                        Some(ens.span),
                    ));
                }
                ens_hirs.push(h);
            }
            ctx.pop_scope();
        }
        let body = ctx.check_block(&s_ast.body)?;
        hir_sutras.push(HirSutra {
            id,
            name: sig.name,
            is_apavada: sig.is_apavada,
            priority: sig.priority,
            decl_order: sig.decl_order,
            pratishedha_passed: sig.pratishedha_passed,
            effects: sig.effects,
            params: sig.params,
            ret_ty: sig.ret_ty,
            ret_ref_id: sig.ret_ref_id,
            ret_is_secret: sig.ret_is_secret,
            requires: req_hirs,
            ensures: ens_hirs,
            body,
            span: s_ast.span,
        });
    }

    while let Some((gid, s_ast, ty_env)) = {
        let mut m = lowerer.mono.borrow_mut();
        m.pending_sutras.pop_front()
    } {
        let sig = lowerer.get_sutra_sig(gid);
        let mut ctx = FnCheckCtx::new_with_env(&lowerer, sig.ret_ty.clone(), ty_env);
        for p in &sig.params {
            ctx.push_var(p.name.clone(), p.ty.clone());
            ctx.push_var_ref(p.name.clone(), p.ref_id);
            if p.is_anuvritti {
                ctx.push_anuvritti(p.name.clone(), p.ty.clone(), p.span)?;
            }
        }
        let mut req_hirs = Vec::with_capacity(s_ast.requires.len());
        for req in &s_ast.requires {
            let h = ctx.check_expr(req, Some(&Ty::Bool))?;
            if h.ty != Ty::Bool {
                return Err(Diagnostic::error(
                    "E_TY01_TYPE_MISMATCH",
                    format!("@requires contract must evaluate to bool, found {:?}", h.ty),
                    Some(req.span),
                ));
            }
            req_hirs.push(h);
        }
        let mut ens_hirs = Vec::with_capacity(s_ast.ensures.len());
        if !s_ast.ensures.is_empty() {
            ctx.push_scope();
            ctx.push_var("result".to_string(), sig.ret_ty.clone());
            ctx.push_var_ref("result".to_string(), sig.ret_ref_id);
            for ens in &s_ast.ensures {
                let h = ctx.check_expr(ens, Some(&Ty::Bool))?;
                if h.ty != Ty::Bool {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("@ensures contract must evaluate to bool, found {:?}", h.ty),
                        Some(ens.span),
                    ));
                }
                ens_hirs.push(h);
            }
            ctx.pop_scope();
        }
        let body = ctx.check_block(&s_ast.body)?;
        hir_sutras.push(HirSutra {
            id: gid,
            name: sig.name,
            is_apavada: sig.is_apavada,
            priority: sig.priority,
            decl_order: sig.decl_order,
            pratishedha_passed: sig.pratishedha_passed,
            effects: sig.effects,
            params: sig.params,
            ret_ty: sig.ret_ty,
            ret_ref_id: sig.ret_ref_id,
            ret_is_secret: sig.ret_is_secret,
            requires: req_hirs,
            ensures: ens_hirs,
            body,
            span: s_ast.span,
        });
    }

    let extra_ganas = std::mem::take(&mut lowerer.mono.borrow_mut().extra_ganas);
    lowerer.ganas.extend(extra_ganas);
    let extra_prats = std::mem::take(&mut lowerer.mono.borrow_mut().extra_pratyaharas);
    lowerer.pratyaharas.extend(extra_prats);

    Ok(HirProgram {
        ganas: lowerer.ganas,
        pratyaharas: lowerer.pratyaharas,
        refinements: lowerer.refinements,
        consts: lowerer.consts,
        extern_sutras: lowerer.extern_sutras,
        sutras: hir_sutras,
    })
}

impl Lowerer {
    fn get_gana(&self, gid: GanaId) -> HirGana {
        if gid.0 < self.ganas.len() {
            self.ganas[gid.0].clone()
        } else {
            let m = self.mono.borrow();
            m.extra_ganas[gid.0 - self.ganas.len()].clone()
        }
    }

    fn get_pratyahara(&self, pid: PratyaharaId) -> HirPratyahara {
        if pid.0 < self.pratyaharas.len() {
            self.pratyaharas[pid.0].clone()
        } else {
            let m = self.mono.borrow();
            m.extra_pratyaharas[pid.0 - self.pratyaharas.len()].clone()
        }
    }

    fn get_sutra_sig(&self, sid: SutraId) -> SutraSig {
        if sid.0 < self.sutra_sigs.len() {
            self.sutra_sigs[sid.0].clone()
        } else {
            let m = self.mono.borrow();
            m.extra_sigs[sid.0 - self.sutra_sigs.len()].clone()
        }
    }

    fn resolve_type(&self, te: &ast::TypeExpr) -> Result<Ty, Diagnostic> {
        self.resolve_type_with(te, &HashMap::new())
    }

    fn resolve_type_full(
        &self,
        te: &ast::TypeExpr,
        ty_env: &HashMap<String, Ty>,
    ) -> Result<(Ty, bool, Option<usize>), Diagnostic> {
        match &te.kind {
            ast::TypeKind::Secret(inner) => {
                let (ty, _, ref_id) = self.resolve_type_full(inner, ty_env)?;
                Ok((ty, true, ref_id))
            }
            ast::TypeKind::Named(n) => {
                if let Some(&rid) = self.refinement_by_name.get(n) {
                    let r = &self.refinements[rid];
                    return Ok((r.base_ty.clone(), r.is_secret, Some(rid)));
                }
                Ok((self.resolve_type_with(te, ty_env)?, false, None))
            }
            _ => Ok((self.resolve_type_with(te, ty_env)?, false, None)),
        }
    }

    fn resolve_type_with(
        &self,
        te: &ast::TypeExpr,
        ty_env: &HashMap<String, Ty>,
    ) -> Result<Ty, Diagnostic> {
        match &te.kind {
            ast::TypeKind::Prim(p) => Ok(match p {
                PrimType::I32 => Ty::I32,
                PrimType::I64 => Ty::I64,
                PrimType::U32 => Ty::U32,
                PrimType::U64 => Ty::U64,
                PrimType::F64 => Ty::F64,
                PrimType::Bool => Ty::Bool,
                PrimType::Str => Ty::Str,
                PrimType::Bytes => Ty::Bytes,
                PrimType::Unit => Ty::Unit,
            }),
            ast::TypeKind::Named(n) => {
                if let Some(bound) = ty_env.get(n) {
                    Ok(bound.clone())
                } else if let Some(&rid) = self.refinement_by_name.get(n) {
                    Ok(self.refinements[rid].base_ty.clone())
                } else if let Some(&gid) = self.gana_by_name.get(n) {
                    Ok(Ty::Gana(gid))
                } else if let Some(&pid) = self.pratyahara_by_name.get(n) {
                    Ok(Ty::Pratyahara(pid))
                } else {
                    Err(Diagnostic::error(
                        "E_TY01_UNKNOWN_TYPE",
                        format!("unknown type `{n}`"),
                        Some(te.span),
                    ))
                }
            }
            ast::TypeKind::Generic { name, args } => {
                if name == "Chan" {
                    if args.len() != 1 {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_ARITY",
                            format!("`Chan` expects 1 type argument, found {}", args.len()),
                            Some(te.span),
                        ));
                    }
                    let inner = self.resolve_type_with(&args[0], ty_env)?;
                    if inner.contains_task() {
                        return Err(Diagnostic::error(
                            "E_CONC01_TASK_ESCAPE",
                            "cannot store `Task<T>` handles inside `Chan<...>`",
                            Some(te.span),
                        ));
                    }
                    return Ok(Ty::Chan(Box::new(inner)));
                }
                if name == "Map" {
                    if args.len() != 2 {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_ARITY",
                            format!("`Map` expects 2 type arguments, found {}", args.len()),
                            Some(te.span),
                        ));
                    }
                    let k = self.resolve_type_with(&args[0], ty_env)?;
                    let v = self.resolve_type_with(&args[1], ty_env)?;
                    if !matches!(k, Ty::Wildcard) && !k.is_map_key() && ty_env.is_empty() {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("`Map` key type must be scalar int, bool, str, or bytes, found {k:?}"),
                            Some(te.span),
                        ));
                    }
                    if k.contains_task() || v.contains_task() {
                        return Err(Diagnostic::error(
                            "E_CONC01_TASK_ESCAPE",
                            "cannot store `Task<T>` handles inside `Map<...>`",
                            Some(te.span),
                        ));
                    }
                    return Ok(Ty::Map(Box::new(k), Box::new(v)));
                }
                if name == "Set" {
                    if args.len() != 1 {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_ARITY",
                            format!("`Set` expects 1 type argument, found {}", args.len()),
                            Some(te.span),
                        ));
                    }
                    let elem = self.resolve_type_with(&args[0], ty_env)?;
                    if !matches!(elem, Ty::Wildcard) && !elem.is_map_key() && ty_env.is_empty() {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("`Set` element type must be scalar int, bool, str, or bytes, found {elem:?}"),
                            Some(te.span),
                        ));
                    }
                    if elem.contains_task() {
                        return Err(Diagnostic::error(
                            "E_CONC01_TASK_ESCAPE",
                            "cannot store `Task<T>` handles inside `Set<...>`",
                            Some(te.span),
                        ));
                    }
                    return Ok(Ty::Set(Box::new(elem)));
                }
                if name == "Task" {
                    if args.len() != 1 {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_ARITY",
                            format!("`Task` expects 1 type argument, found {}", args.len()),
                            Some(te.span),
                        ));
                    }
                    return Ok(Ty::Task(Box::new(
                        self.resolve_type_with(&args[0], ty_env)?,
                    )));
                }
                let mut resolved_args = Vec::with_capacity(args.len());
                for a in args {
                    resolved_args.push(self.resolve_type_with(a, ty_env)?);
                }
                if self.generic_pratyaharas.contains_key(name) {
                    let pid = self.instantiate_generic_pratyahara(name, &resolved_args, te.span)?;
                    Ok(Ty::Pratyahara(pid))
                } else {
                    let gid = self.instantiate_generic_gana(name, &resolved_args, te.span)?;
                    Ok(Ty::Gana(gid))
                }
            }
            ast::TypeKind::Vec(inner) => {
                Ok(Ty::Vec(Box::new(self.resolve_type_with(inner, ty_env)?)))
            }
            ast::TypeKind::Array(inner, len) => Ok(Ty::Array(
                Box::new(self.resolve_type_with(inner, ty_env)?),
                *len,
            )),
            ast::TypeKind::Sutra(params, ret) => {
                let mut ps = Vec::with_capacity(params.len());
                for p in params {
                    ps.push(self.resolve_type_with(p, ty_env)?);
                }
                Ok(Ty::Sutra(
                    ps,
                    Box::new(self.resolve_type_with(ret, ty_env)?),
                ))
            }
            ast::TypeKind::Secret(inner) => self.resolve_type_with(inner, ty_env),
            ast::TypeKind::Wildcard => Ok(Ty::Wildcard),
        }
    }

    fn instantiate_generic_gana(
        &self,
        name: &str,
        args: &[Ty],
        span: Span,
    ) -> Result<GanaId, Diagnostic> {
        let Some(decl) = self.generic_ganas.get(name).cloned() else {
            return Err(Diagnostic::error(
                "E_TY01_UNKNOWN_TYPE",
                format!("unknown generic gana `{name}`"),
                Some(span),
            ));
        };
        if args.len() != decl.type_params.len() {
            return Err(Diagnostic::error(
                "E_TY01_TYPE_ARITY",
                format!(
                    "generic gana `{name}` expects {} type arguments, found {}",
                    decl.type_params.len(),
                    args.len()
                ),
                Some(span),
            ));
        }
        let key = (name.to_string(), args.to_vec());
        if let Some(&gid) = self.mono.borrow().instantiated_ganas.get(&key) {
            return Ok(gid);
        }
        let mut ty_env = HashMap::new();
        for (tp, arg_ty) in decl.type_params.iter().zip(args.iter()) {
            ty_env.insert(tp.clone(), arg_ty.clone());
        }
        let mut fields = Vec::with_capacity(decl.fields.len());
        let mut field_ref_ids = Vec::with_capacity(decl.fields.len());
        for f in &decl.fields {
            let (ft, _, rid) = self.resolve_type_full(&f.ty, &ty_env)?;
            fields.push((f.name.clone(), ft));
            field_ref_ids.push((f.name.clone(), rid));
        }
        let mut m = self.mono.borrow_mut();
        if let Some(&gid) = m.instantiated_ganas.get(&key) {
            return Ok(gid);
        }
        let gid = GanaId(self.ganas.len() + m.extra_ganas.len());
        m.extra_ganas.push(HirGana {
            id: gid,
            name: format!("{name}__mono_{}", gid.0),
            fields,
            field_ref_ids,
            span: decl.span,
        });
        m.instantiated_ganas.insert(key, gid);
        m.gana_rev_args
            .insert(gid, (name.to_string(), args.to_vec()));
        Ok(gid)
    }

    fn instantiate_generic_pratyahara(
        &self,
        name: &str,
        args: &[Ty],
        span: Span,
    ) -> Result<PratyaharaId, Diagnostic> {
        let Some(decl) = self.generic_pratyaharas.get(name).cloned() else {
            return Err(Diagnostic::error(
                "E_TY01_UNKNOWN_TYPE",
                format!("unknown generic pratyahara `{name}`"),
                Some(span),
            ));
        };
        if args.len() != decl.type_params.len() {
            return Err(Diagnostic::error(
                "E_TY01_TYPE_ARITY",
                format!(
                    "generic pratyahara `{name}` expects {} type arguments, found {}",
                    decl.type_params.len(),
                    args.len()
                ),
                Some(span),
            ));
        }
        let key = (name.to_string(), args.to_vec());
        if let Some(&pid) = self.mono.borrow().instantiated_pratyaharas.get(&key) {
            return Ok(pid);
        }
        let mut ty_env = HashMap::new();
        for (tp, arg_ty) in decl.type_params.iter().zip(args.iter()) {
            ty_env.insert(tp.clone(), arg_ty.clone());
        }
        let mut variants = Vec::with_capacity(decl.variants.len());
        for (idx, v) in decl.variants.iter().enumerate() {
            let mut fields = Vec::with_capacity(v.fields.len());
            for ft in &v.fields {
                fields.push(self.resolve_type_with(ft, &ty_env)?);
            }
            variants.push(HirVariant {
                name: v.name.clone(),
                bit_idx: idx,
                fields,
                span: v.span,
            });
        }
        let mut m = self.mono.borrow_mut();
        if let Some(&pid) = m.instantiated_pratyaharas.get(&key) {
            return Ok(pid);
        }
        let pid = PratyaharaId(self.pratyaharas.len() + m.extra_pratyaharas.len());
        let indices: Vec<usize> = (0..variants.len()).collect();
        let bitmask = Bitmask::from_indices(variants.len(), &indices);
        m.extra_pratyaharas.push(HirPratyahara {
            id: pid,
            name: format!("{name}__mono_{}", pid.0),
            bitmask,
            variants,
            span: decl.span,
        });
        m.instantiated_pratyaharas.insert(key, pid);
        m.pratyahara_rev_args
            .insert(pid, (name.to_string(), args.to_vec()));
        Ok(pid)
    }

    fn instantiate_generic_sutra(
        &self,
        decl: &ast::SutraDecl,
        args: &[Ty],
        span: Span,
    ) -> Result<SutraSig, Diagnostic> {
        if args.len() != decl.type_params.len() {
            return Err(Diagnostic::error(
                "E_TY01_TYPE_ARITY",
                format!(
                    "generic sutra `{}` expects {} type arguments, found {}",
                    decl.name,
                    decl.type_params.len(),
                    args.len()
                ),
                Some(span),
            ));
        }
        let key = (decl.name.clone(), args.to_vec());
        if let Some(&sid) = self.mono.borrow().instantiated_sutras.get(&key) {
            return Ok(self.get_sutra_sig(sid));
        }
        let mut ty_env = HashMap::new();
        for (tp, arg_ty) in decl.type_params.iter().zip(args.iter()) {
            ty_env.insert(tp.clone(), arg_ty.clone());
        }
        let mut params = Vec::with_capacity(decl.params.len());
        for p in &decl.params {
            let (ty, ty_secret, ref_id) = self.resolve_type_full(&p.ty, &ty_env)?;
            let default_role = if ty.is_copy() {
                Vibhakti::Karma
            } else {
                Vibhakti::Karana
            };
            params.push(HirParam {
                is_anuvritti: p.is_anuvritti,
                is_secret: p.is_secret || ty_secret,
                name: p.name.clone(),
                role: p.role.unwrap_or(default_role),
                ty,
                ref_id,
                span: p.span,
            });
        }
        let (ret_ty, ret_is_secret, ret_ref_id) = self.resolve_type_full(&decl.ret_ty, &ty_env)?;
        let mut m = self.mono.borrow_mut();
        if let Some(&sid) = m.instantiated_sutras.get(&key) {
            return Ok(m.extra_sigs[sid.0 - self.sutra_sigs.len()].clone());
        }
        let sid = SutraId(self.sutra_sigs.len() + m.extra_sigs.len());
        let sig = SutraSig {
            id: sid,
            name: format!("{}__mono_{}", decl.name, sid.0),
            is_apavada: decl.is_apavada,
            priority: decl.priority,
            decl_order: sid.0,
            pratishedha_passed: true,
            effects: decl.effects.clone(),
            params,
            ret_ty,
            ret_ref_id,
            ret_is_secret,
        };
        m.instantiated_sutras.insert(key, sid);
        m.extra_sigs.push(sig.clone());
        m.pending_sutras.push_back((sid, decl.clone(), ty_env));
        Ok(sig)
    }

    fn unify_ast_ty(
        &self,
        te: &ast::TypeExpr,
        actual: &Ty,
        type_params: &[String],
        bound: &mut HashMap<String, Ty>,
    ) {
        match (&te.kind, actual) {
            (ast::TypeKind::Named(n), _) if type_params.contains(n) => {
                bound.entry(n.clone()).or_insert_with(|| actual.clone());
            }
            (ast::TypeKind::Secret(inner), _) => {
                self.unify_ast_ty(inner, actual, type_params, bound);
            }
            (ast::TypeKind::Vec(inner), Ty::Vec(actual_inner)) => {
                self.unify_ast_ty(inner, actual_inner, type_params, bound);
            }
            (ast::TypeKind::Array(inner, l1), Ty::Array(actual_inner, l2)) if l1 == l2 => {
                self.unify_ast_ty(inner, actual_inner, type_params, bound);
            }
            (ast::TypeKind::Generic { name, args }, Ty::Chan(actual_inner))
                if name == "Chan" && args.len() == 1 =>
            {
                self.unify_ast_ty(&args[0], actual_inner, type_params, bound);
            }
            (ast::TypeKind::Generic { name, args }, Ty::Task(actual_inner))
                if name == "Task" && args.len() == 1 =>
            {
                self.unify_ast_ty(&args[0], actual_inner, type_params, bound);
            }
            (ast::TypeKind::Generic { name, args }, Ty::Set(actual_inner))
                if name == "Set" && args.len() == 1 =>
            {
                self.unify_ast_ty(&args[0], actual_inner, type_params, bound);
            }
            (ast::TypeKind::Generic { name, args }, Ty::Map(ak, av))
                if name == "Map" && args.len() == 2 =>
            {
                self.unify_ast_ty(&args[0], ak, type_params, bound);
                self.unify_ast_ty(&args[1], av, type_params, bound);
            }
            (ast::TypeKind::Sutra(ps, rt), Ty::Sutra(aps, art)) if ps.len() == aps.len() => {
                for (p, ap) in ps.iter().zip(aps.iter()) {
                    self.unify_ast_ty(p, ap, type_params, bound);
                }
                self.unify_ast_ty(rt, art, type_params, bound);
            }
            (ast::TypeKind::Generic { name, args }, Ty::Gana(gid)) => {
                let rev = self.mono.borrow().gana_rev_args.get(gid).cloned();
                if let Some((gname, gargs)) = rev {
                    if &gname == name && gargs.len() == args.len() {
                        for (a, ga) in args.iter().zip(gargs.iter()) {
                            self.unify_ast_ty(a, ga, type_params, bound);
                        }
                    }
                }
            }
            (
                ast::TypeKind::Generic { name, args },
                Ty::Pratyahara(pid) | Ty::PratyaharaVariant(pid, _),
            ) => {
                let rev = self.mono.borrow().pratyahara_rev_args.get(pid).cloned();
                if let Some((pname, pargs)) = rev {
                    if &pname == name && pargs.len() == args.len() {
                        for (a, pa) in args.iter().zip(pargs.iter()) {
                            self.unify_ast_ty(a, pa, type_params, bound);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn eval_const(
        &self,
        expr: &ast::Expr,
        extra: &HashMap<String, (Ty, ConstVal)>,
    ) -> Result<ConstVal, Diagnostic> {
        match &expr.kind {
            ast::ExprKind::Int(v, _) => Ok(ConstVal::Int(*v)),
            ast::ExprKind::Float(v) => Ok(ConstVal::Float(*v)),
            ast::ExprKind::Bool(b) => Ok(ConstVal::Bool(*b)),
            ast::ExprKind::Str(s) => Ok(ConstVal::Str(s.clone())),
            ast::ExprKind::Ident(name) => {
                if let Some((_, val)) = extra.get(name) {
                    Ok(val.clone())
                } else if let Some((_, val)) = self.const_by_name.get(name) {
                    Ok(val.clone())
                } else {
                    Err(Diagnostic::error(
                        "E_TY04_NON_CONST_GUARD",
                        format!("identifier `{name}` is not a compile-time constant"),
                        Some(expr.span),
                    ))
                }
            }
            ast::ExprKind::Unary { op, expr: inner } => {
                let v = self.eval_const(inner, extra)?;
                match (op, v) {
                    (UnaryOp::Neg, ConstVal::Int(i)) => Ok(ConstVal::Int(-i)),
                    (UnaryOp::Neg, ConstVal::Float(f)) => Ok(ConstVal::Float(-f)),
                    (UnaryOp::Not, ConstVal::Bool(b)) => Ok(ConstVal::Bool(!b)),
                    _ => Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "invalid unary op in const expression",
                        Some(expr.span),
                    )),
                }
            }
            ast::ExprKind::Binary { op, lhs, rhs } => {
                let lv = self.eval_const(lhs, extra)?;
                let rv = self.eval_const(rhs, extra)?;
                match (op, lv, rv) {
                    (BinaryOp::Add, ConstVal::Int(a), ConstVal::Int(b)) => Ok(ConstVal::Int(a + b)),
                    (BinaryOp::Sub, ConstVal::Int(a), ConstVal::Int(b)) => Ok(ConstVal::Int(a - b)),
                    (BinaryOp::Mul, ConstVal::Int(a), ConstVal::Int(b)) => Ok(ConstVal::Int(a * b)),
                    (BinaryOp::Div, ConstVal::Int(a), ConstVal::Int(b)) if b != 0 => {
                        Ok(ConstVal::Int(a / b))
                    }
                    (BinaryOp::Rem, ConstVal::Int(a), ConstVal::Int(b)) if b != 0 => {
                        Ok(ConstVal::Int(a % b))
                    }
                    (BinaryOp::Eq, ConstVal::Int(a), ConstVal::Int(b)) => {
                        Ok(ConstVal::Bool(a == b))
                    }
                    (BinaryOp::Neq, ConstVal::Int(a), ConstVal::Int(b)) => {
                        Ok(ConstVal::Bool(a != b))
                    }
                    (BinaryOp::Lt, ConstVal::Int(a), ConstVal::Int(b)) => Ok(ConstVal::Bool(a < b)),
                    (BinaryOp::Le, ConstVal::Int(a), ConstVal::Int(b)) => {
                        Ok(ConstVal::Bool(a <= b))
                    }
                    (BinaryOp::Gt, ConstVal::Int(a), ConstVal::Int(b)) => Ok(ConstVal::Bool(a > b)),
                    (BinaryOp::Ge, ConstVal::Int(a), ConstVal::Int(b)) => {
                        Ok(ConstVal::Bool(a >= b))
                    }
                    (BinaryOp::Eq, ConstVal::Bool(a), ConstVal::Bool(b)) => {
                        Ok(ConstVal::Bool(a == b))
                    }
                    (BinaryOp::Neq, ConstVal::Bool(a), ConstVal::Bool(b)) => {
                        Ok(ConstVal::Bool(a != b))
                    }
                    (BinaryOp::And, ConstVal::Bool(a), ConstVal::Bool(b)) => {
                        Ok(ConstVal::Bool(a && b))
                    }
                    (BinaryOp::Or, ConstVal::Bool(a), ConstVal::Bool(b)) => {
                        Ok(ConstVal::Bool(a || b))
                    }
                    (BinaryOp::Eq, ConstVal::Str(a), ConstVal::Str(b)) => {
                        Ok(ConstVal::Bool(a == b))
                    }
                    (BinaryOp::Neq, ConstVal::Str(a), ConstVal::Str(b)) => {
                        Ok(ConstVal::Bool(a != b))
                    }
                    _ => Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "invalid binary op in const expression",
                        Some(expr.span),
                    )),
                }
            }
            _ => Err(Diagnostic::error(
                "E_TY04_NON_CONST_GUARD",
                "expression is not compile-time constant",
                Some(expr.span),
            )),
        }
    }

    /// Checks whether `sub` is assignable to `sup` under `[TY-01|P2]` and `[TY-03|P2]`.
    fn is_assignable(&self, sub: &Ty, sup: &Ty) -> bool {
        if sup == &Ty::Wildcard || sub == sup {
            return true;
        }
        match (sub, sup) {
            (Ty::PratyaharaVariant(pid1, idx), Ty::Pratyahara(pid2)) => {
                if pid1 == pid2 {
                    return true;
                }
                let p1 = self.get_pratyahara(*pid1);
                let p2 = self.get_pratyahara(*pid2);
                let v1 = &p1.variants[*idx];
                if let Some(p2_idx) = p2
                    .variants
                    .iter()
                    .position(|v| v.name == v1.name && v.fields == v1.fields)
                {
                    let sub_mask = Bitmask::from_indices(p2.variants.len(), &[p2_idx]);
                    return sub_mask.is_subset_of(&p2.bitmask);
                }
                false
            }
            (Ty::Pratyahara(pid1), Ty::Pratyahara(pid2)) => {
                if pid1 == pid2 {
                    return true;
                }
                let p1 = self.get_pratyahara(*pid1);
                let p2 = self.get_pratyahara(*pid2);
                let mut mapped = Vec::new();
                for v in &p1.variants {
                    if let Some(idx2) = p2
                        .variants
                        .iter()
                        .position(|v2| v2.name == v.name && v2.fields == v.fields)
                    {
                        mapped.push(idx2);
                    } else {
                        return false;
                    }
                }
                let sub_mask = Bitmask::from_indices(p2.variants.len(), &mapped);
                sub_mask.is_subset_of(&p2.bitmask)
            }
            (Ty::Vec(a), Ty::Vec(b)) => self.is_assignable(a, b),
            (Ty::Set(a), Ty::Set(b)) => self.is_assignable(a, b),
            (Ty::Map(k1, v1), Ty::Map(k2, v2)) => {
                self.is_assignable(k1, k2) && self.is_assignable(v1, v2)
            }
            (Ty::Chan(a), Ty::Chan(b)) => self.is_assignable(a, b),
            (Ty::Task(a), Ty::Task(b)) => self.is_assignable(a, b),
            (Ty::Array(a, n1), Ty::Array(b, n2)) => n1 == n2 && self.is_assignable(a, b),
            _ => false,
        }
    }

    fn param_specificity(&self, arg_ty: &Ty, param_ty: &Ty) -> Option<u8> {
        if param_ty == &Ty::Wildcard {
            return Some(1);
        }
        if arg_ty == param_ty {
            return Some(3);
        }
        if self.is_assignable(arg_ty, param_ty) {
            return Some(match param_ty {
                Ty::Pratyahara(_) => 2,
                _ => 3,
            });
        }
        None
    }
}

struct FnCheckCtx<'a> {
    lowerer: &'a Lowerer,
    ret_ty: Ty,
    ty_env: HashMap<String, Ty>,
    scopes: Vec<HashMap<String, Ty>>,
    ref_scopes: Vec<HashMap<String, Option<usize>>>,
    anuvritti_scopes: Vec<Vec<AnuvrittiBinding>>,
    conc_scope_depth: usize,
    var_conc_depth: Vec<HashMap<String, usize>>,
    scope_mutated_vars: Vec<HashSet<String>>,
    infer_ret_mode: bool,
    inferred_ret: Option<Ty>,
}

impl<'a> FnCheckCtx<'a> {
    fn new(lowerer: &'a Lowerer, ret_ty: Ty) -> Self {
        Self::new_with_env(lowerer, ret_ty, HashMap::new())
    }

    fn new_with_env(lowerer: &'a Lowerer, ret_ty: Ty, ty_env: HashMap<String, Ty>) -> Self {
        Self {
            lowerer,
            ret_ty,
            ty_env,
            scopes: vec![HashMap::new()],
            ref_scopes: vec![HashMap::new()],
            anuvritti_scopes: vec![Vec::new()],
            conc_scope_depth: 0,
            var_conc_depth: vec![HashMap::new()],
            scope_mutated_vars: Vec::new(),
            infer_ret_mode: false,
            inferred_ret: None,
        }
    }

    fn resolve_type(&self, te: &ast::TypeExpr) -> Result<Ty, Diagnostic> {
        self.lowerer.resolve_type_with(te, &self.ty_env)
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
        self.ref_scopes.push(HashMap::new());
        self.anuvritti_scopes.push(Vec::new());
        self.var_conc_depth.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
        self.ref_scopes.pop();
        self.anuvritti_scopes.pop();
        self.var_conc_depth.pop();
    }

    fn push_var(&mut self, name: String, ty: Ty) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name.clone(), ty);
        }
        if let Some(dtop) = self.var_conc_depth.last_mut() {
            dtop.insert(name, self.conc_scope_depth);
        }
    }

    fn lookup_var_conc_depth(&self, name: &str) -> Option<usize> {
        for scope in self.var_conc_depth.iter().rev() {
            if let Some(&d) = scope.get(name) {
                return Some(d);
            }
        }
        self.lowerer.const_by_name.get(name).map(|_| 0usize)
    }

    fn push_var_ref(&mut self, name: String, ref_id: Option<usize>) {
        if let Some(top) = self.ref_scopes.last_mut() {
            top.insert(name, ref_id);
        }
    }

    fn lookup_var_ref(&self, name: &str) -> Option<usize> {
        for scope in self.ref_scopes.iter().rev() {
            if let Some(r) = scope.get(name) {
                return *r;
            }
        }
        None
    }

    fn lookup_var(&self, name: &str) -> Option<&Ty> {
        for scope in self.scopes.iter().rev() {
            if let Some(ty) = scope.get(name) {
                return Some(ty);
            }
        }
        self.lowerer.const_by_name.get(name).map(|(t, _)| t)
    }

    fn push_anuvritti(&mut self, name: String, ty: Ty, span: Span) -> Result<(), Diagnostic> {
        // Duplicate @anuvritti binding in the same or enclosing active scope fails E_TY02_ANUVRITTI
        let dup_in_scope = self
            .anuvritti_scopes
            .iter()
            .any(|s| s.iter().any(|b| b.name == name));
        if dup_in_scope {
            return Err(Diagnostic::error(
                "E_TY02_ANUVRITTI",
                format!("duplicate @anuvritti binding `{name}` in lexical context"),
                Some(span),
            ));
        }
        if let Some(top) = self.anuvritti_scopes.last_mut() {
            top.push(AnuvrittiBinding { name, ty });
        }
        Ok(())
    }

    fn lookup_anuvritti(&self, name: &str, span: Span) -> Result<Ty, Diagnostic> {
        let mut found: Vec<&AnuvrittiBinding> = Vec::new();
        for scope in &self.anuvritti_scopes {
            for b in scope {
                if b.name == name {
                    found.push(b);
                }
            }
        }
        match found.len() {
            0 => Err(Diagnostic::error(
                "E_TY02_ANUVRITTI",
                format!("missing @anuvritti lexical binding `{name}`"),
                Some(span),
            )),
            1 => Ok(found[0].ty.clone()),
            _ => Err(Diagnostic::error(
                "E_TY02_ANUVRITTI",
                format!("duplicate @anuvritti lexical binding `{name}`"),
                Some(span),
            )),
        }
    }

    fn check_block(&mut self, blk: &ast::Block) -> Result<HirBlock, Diagnostic> {
        self.push_scope();
        let mut stmts = Vec::with_capacity(blk.stmts.len());
        for s in &blk.stmts {
            stmts.push(self.check_stmt(s)?);
        }
        self.pop_scope();
        Ok(HirBlock {
            stmts,
            span: blk.span,
        })
    }

    fn check_stmt(&mut self, stmt: &ast::Stmt) -> Result<HirStmt, Diagnostic> {
        match stmt {
            ast::Stmt::Let {
                is_anuvritti,
                is_secret,
                name,
                role,
                ty,
                init,
                span,
            } => {
                let (expected_ty, ty_secret, ref_id) = match ty {
                    Some(te) => {
                        let (resolved, sec, rid) =
                            self.lowerer.resolve_type_full(te, &self.ty_env)?;
                        (Some(resolved), sec, rid)
                    }
                    None => (None, false, None),
                };
                let init_hir = self.check_expr(init, expected_ty.as_ref())?;
                let final_ty = match expected_ty {
                    Some(exp) => {
                        if !self.lowerer.is_assignable(&init_hir.ty, &exp) {
                            return Err(Diagnostic::error(
                                "E_TY01_TYPE_MISMATCH",
                                format!(
                                    "cannot assign {:?} to variable `{}` of type {:?}",
                                    init_hir.ty, name, exp
                                ),
                                Some(*span),
                            ));
                        }
                        exp
                    }
                    None => init_hir.ty.clone(),
                };
                self.push_var(name.clone(), final_ty.clone());
                self.push_var_ref(name.clone(), ref_id);
                if *is_anuvritti {
                    self.push_anuvritti(name.clone(), final_ty.clone(), *span)?;
                }
                Ok(HirStmt::Let {
                    is_anuvritti: *is_anuvritti,
                    is_secret: *is_secret || ty_secret,
                    name: name.clone(),
                    role: *role,
                    ty: final_ty,
                    ref_id,
                    init: init_hir,
                    span: *span,
                })
            }
            ast::Stmt::Const(c) => {
                let (ty, _, ref_id) = self.lowerer.resolve_type_full(&c.ty, &self.ty_env)?;
                let init = self.check_expr(&c.value, Some(&ty))?;
                if !self.lowerer.is_assignable(&init.ty, &ty) {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("const `{}` type mismatch", c.name),
                        Some(c.span),
                    ));
                }
                self.push_var(c.name.clone(), ty.clone());
                self.push_var_ref(c.name.clone(), ref_id);
                Ok(HirStmt::Let {
                    is_anuvritti: false,
                    is_secret: false,
                    name: c.name.clone(),
                    role: None,
                    ty,
                    ref_id,
                    init,
                    span: c.span,
                })
            }
            ast::Stmt::Assign {
                target,
                value,
                span,
            } => {
                let target_hir = self.check_expr(target, None)?;
                let target_ref_id = match &target_hir.kind {
                    HirExprKind::Var(v) => self.lookup_var_ref(v),
                    HirExprKind::FieldAccess { base, field } => {
                        if let Ty::Gana(gid) = base.ty {
                            self.lowerer
                                .get_gana(gid)
                                .field_ref_ids
                                .iter()
                                .find(|(n, _)| n == field)
                                .and_then(|(_, rid)| *rid)
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                let value_hir = self.check_expr(value, Some(&target_hir.ty))?;
                if !self.lowerer.is_assignable(&value_hir.ty, &target_hir.ty) {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!(
                            "assignment type mismatch: expected {:?}, found {:?}",
                            target_hir.ty, value_hir.ty
                        ),
                        Some(*span),
                    ));
                }
                if value_hir.ty.contains_task() {
                    let allowed = match &target_hir.kind {
                        HirExprKind::Var(v) => {
                            self.lookup_var_conc_depth(v).unwrap_or(0) == self.conc_scope_depth
                                && self.conc_scope_depth > 0
                        }
                        _ => false,
                    };
                    if !allowed {
                        return Err(Diagnostic::error(
                            "E_CONC01_TASK_ESCAPE",
                            "cannot assign `Task<T>` handle across scope boundary or into aggregate storage",
                            Some(*span),
                        ));
                    }
                }
                Ok(HirStmt::Assign {
                    target: target_hir,
                    target_ref_id,
                    value: value_hir,
                    span: *span,
                })
            }
            ast::Stmt::Phala { value, span } => {
                if self.infer_ret_mode {
                    let val_hir = match value {
                        Some(v) => {
                            let exp_opt = self.inferred_ret.clone();
                            let h = self.check_expr(v, exp_opt.as_ref())?;
                            if h.ty.contains_task() {
                                return Err(Diagnostic::error(
                                    "E_CONC01_TASK_ESCAPE",
                                    "cannot return `Task<T>` handle from task or sutra",
                                    Some(*span),
                                ));
                            }
                            if let Some(exp) = &self.inferred_ret {
                                if !self.lowerer.is_assignable(&h.ty, exp) {
                                    return Err(Diagnostic::error(
                                        "E_TY01_RETURN_MISMATCH",
                                        format!(
                                            "return type mismatch: expected {:?}, found {:?}",
                                            exp, h.ty
                                        ),
                                        Some(*span),
                                    ));
                                }
                            } else {
                                self.inferred_ret = Some(h.ty.clone());
                            }
                            Some(h)
                        }
                        None => {
                            if let Some(exp) = &self.inferred_ret {
                                if *exp != Ty::Unit {
                                    return Err(Diagnostic::error(
                                        "E_TY01_RETURN_MISMATCH",
                                        format!("expected return value of type {exp:?}"),
                                        Some(*span),
                                    ));
                                }
                            } else {
                                self.inferred_ret = Some(Ty::Unit);
                            }
                            None
                        }
                    };
                    return Ok(HirStmt::Phala {
                        value: val_hir,
                        span: *span,
                    });
                }
                let expected = self.ret_ty.clone();
                let val_hir = match value {
                    Some(v) => {
                        let h = self.check_expr(v, Some(&expected))?;
                        if h.ty.contains_task() {
                            return Err(Diagnostic::error(
                                "E_CONC01_TASK_ESCAPE",
                                "cannot return `Task<T>` handle from sutra or closure",
                                Some(*span),
                            ));
                        }
                        if !self.lowerer.is_assignable(&h.ty, &expected) {
                            return Err(Diagnostic::error(
                                "E_TY01_RETURN_MISMATCH",
                                format!(
                                    "return type mismatch: expected {:?}, found {:?}",
                                    expected, h.ty
                                ),
                                Some(*span),
                            ));
                        }
                        Some(h)
                    }
                    None => {
                        if expected != Ty::Unit {
                            return Err(Diagnostic::error(
                                "E_TY01_RETURN_MISMATCH",
                                format!("expected return value of type {expected:?}"),
                                Some(*span),
                            ));
                        }
                        None
                    }
                };
                Ok(HirStmt::Phala {
                    value: val_hir,
                    span: *span,
                })
            }
            ast::Stmt::Yadi {
                cond,
                then_blk,
                else_blk,
                span,
            } => {
                let cond_hir = self.check_expr(cond, Some(&Ty::Bool))?;
                if cond_hir.ty != Ty::Bool {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("`yadi` condition must be bool, found {:?}", cond_hir.ty),
                        Some(cond.span),
                    ));
                }
                let then_hir = self.check_block(then_blk)?;
                let else_hir = match else_blk {
                    Some(eb) => Some(self.check_block(eb)?),
                    None => None,
                };
                Ok(HirStmt::Yadi {
                    cond: cond_hir,
                    then_blk: then_hir,
                    else_blk: else_hir,
                    span: *span,
                })
            }
            ast::Stmt::Chakra { cond, body, span } => {
                let cond_hir = self.check_expr(cond, Some(&Ty::Bool))?;
                if cond_hir.ty != Ty::Bool {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("`chakra` condition must be bool, found {:?}", cond_hir.ty),
                        Some(cond.span),
                    ));
                }
                let body_hir = self.check_block(body)?;
                Ok(HirStmt::Chakra {
                    cond: cond_hir,
                    body: body_hir,
                    span: *span,
                })
            }
            ast::Stmt::Expr { expr, span } => {
                let expr_hir = self.check_expr(expr, None)?;
                Ok(HirStmt::Expr {
                    expr: expr_hir,
                    span: *span,
                })
            }
            ast::Stmt::Scope { body, span } => {
                let mut mutated = self.scope_mutated_vars.last().cloned().unwrap_or_default();
                collect_ast_scope_mutations_block(body, &mut mutated);
                self.scope_mutated_vars.push(mutated);
                self.conc_scope_depth += 1;
                let res = self.check_block(body);
                self.conc_scope_depth -= 1;
                self.scope_mutated_vars.pop();
                let body_hir = res?;
                Ok(HirStmt::Scope {
                    body: body_hir,
                    span: *span,
                })
            }
        }
    }

    fn check_expr(
        &mut self,
        expr: &ast::Expr,
        expected: Option<&Ty>,
    ) -> Result<HirExpr, Diagnostic> {
        match &expr.kind {
            ast::ExprKind::Int(v, suffix) => {
                let ty = match suffix {
                    Some(IntSuffix::I32) => Ty::I32,
                    Some(IntSuffix::I64) => Ty::I64,
                    Some(IntSuffix::U32) => Ty::U32,
                    Some(IntSuffix::U64) => Ty::U64,
                    None => match expected {
                        Some(t) if t.is_int() => t.clone(),
                        _ => Ty::I64,
                    },
                };
                Ok(HirExpr {
                    kind: HirExprKind::Int(*v),
                    ty,
                    span: expr.span,
                })
            }
            ast::ExprKind::Float(v) => Ok(HirExpr {
                kind: HirExprKind::Float(*v),
                ty: Ty::F64,
                span: expr.span,
            }),
            ast::ExprKind::Bool(b) => Ok(HirExpr {
                kind: HirExprKind::Bool(*b),
                ty: Ty::Bool,
                span: expr.span,
            }),
            ast::ExprKind::Str(s) => Ok(HirExpr {
                kind: HirExprKind::Str(s.clone()),
                ty: Ty::Str,
                span: expr.span,
            }),
            ast::ExprKind::Bytes(b) => Ok(HirExpr {
                kind: HirExprKind::Bytes(b.clone()),
                ty: Ty::Bytes,
                span: expr.span,
            }),
            ast::ExprKind::Unit => Ok(HirExpr {
                kind: HirExprKind::Unit,
                ty: Ty::Unit,
                span: expr.span,
            }),
            ast::ExprKind::Ident(name) => {
                let ty = self.lookup_var(name).cloned().ok_or_else(|| {
                    Diagnostic::error(
                        "E_TY01_UNKNOWN_VAR",
                        format!("unbound variable `{name}`"),
                        Some(expr.span),
                    )
                })?;
                Ok(HirExpr {
                    kind: HirExprKind::Var(name.clone()),
                    ty,
                    span: expr.span,
                })
            }
            ast::ExprKind::Path(type_name, variant_name) => self.check_variant_construct(
                type_name,
                None,
                variant_name,
                &[],
                expected,
                expr.span,
            ),
            ast::ExprKind::GenericPath {
                base,
                type_args,
                member,
            } => self.check_variant_construct(
                base,
                Some(type_args),
                member,
                &[],
                expected,
                expr.span,
            ),
            ast::ExprKind::TypeApp { name, .. } => Err(Diagnostic::error(
                "E_TY01_TYPE_APP",
                format!("generic function `{name}` cannot be used as a value without calling it"),
                Some(expr.span),
            )),
            ast::ExprKind::RoleTagged { expr: inner, role } => {
                let inner_hir = self.check_expr(inner, expected)?;
                let ty = inner_hir.ty.clone();
                Ok(HirExpr {
                    kind: HirExprKind::RoleTagged {
                        expr: Box::new(inner_hir),
                        role: *role,
                    },
                    ty,
                    span: expr.span,
                })
            }
            ast::ExprKind::StructLit {
                name,
                type_args,
                fields,
            } => {
                if !type_args.is_empty() || self.lowerer.generic_ganas.contains_key(name) {
                    let decl = self
                        .lowerer
                        .generic_ganas
                        .get(name)
                        .cloned()
                        .ok_or_else(|| {
                            Diagnostic::error(
                                "E_TY01_UNKNOWN_TYPE",
                                format!("unknown generic gana `{name}`"),
                                Some(expr.span),
                            )
                        })?;
                    if fields.len() != decl.fields.len() {
                        return Err(Diagnostic::error(
                            "E_TY01_FIELD_COUNT",
                            format!("gana `{name}` field count mismatch"),
                            Some(expr.span),
                        ));
                    }
                    let mut pre_evaluated: HashMap<String, (HirExpr, Span)> = HashMap::new();
                    let resolved_args: Vec<Ty> = if !type_args.is_empty() {
                        let mut out = Vec::with_capacity(type_args.len());
                        for ta in type_args {
                            out.push(self.resolve_type(ta)?);
                        }
                        out
                    } else {
                        let mut bound = HashMap::new();
                        if let Some(Ty::Gana(exp_gid)) = expected {
                            let rev = self
                                .lowerer
                                .mono
                                .borrow()
                                .gana_rev_args
                                .get(exp_gid)
                                .cloned();
                            if let Some((gname, gargs)) = rev {
                                if &gname == name && gargs.len() == decl.type_params.len() {
                                    for (tp, ga) in decl.type_params.iter().zip(gargs.iter()) {
                                        bound.insert(tp.clone(), ga.clone());
                                    }
                                }
                            }
                        }
                        if bound.len() < decl.type_params.len() {
                            for (fname, fexpr) in fields {
                                let decl_ft = decl
                                    .fields
                                    .iter()
                                    .find(|f| &f.name == fname)
                                    .map(|f| &f.ty)
                                    .ok_or_else(|| {
                                        Diagnostic::error(
                                            "E_TY01_UNKNOWN_FIELD",
                                            format!("unknown field `{fname}` on gana `{name}`"),
                                            Some(expr.span),
                                        )
                                    })?;
                                let fh = self.check_expr(fexpr, None)?;
                                self.lowerer.unify_ast_ty(
                                    decl_ft,
                                    &fh.ty,
                                    &decl.type_params,
                                    &mut bound,
                                );
                                pre_evaluated.insert(fname.clone(), (fh, fexpr.span));
                            }
                        }
                        let mut out = Vec::with_capacity(decl.type_params.len());
                        for tp in &decl.type_params {
                            let t = bound.get(tp).cloned().ok_or_else(|| {
                                Diagnostic::error(
                                    "E_TY01_TYPE_INFER",
                                    format!("cannot infer type parameter `{tp}` for gana `{name}`"),
                                    Some(expr.span),
                                )
                            })?;
                            out.push(t);
                        }
                        out
                    };
                    let gid =
                        self.lowerer
                            .instantiate_generic_gana(name, &resolved_args, expr.span)?;
                    let gana = self.lowerer.get_gana(gid);
                    let mut hir_fields = Vec::with_capacity(fields.len());
                    for (fname, fexpr) in fields {
                        let expected_ft = gana
                            .fields
                            .iter()
                            .find(|(n, _)| n == fname)
                            .map(|(_, t)| t)
                            .ok_or_else(|| {
                                Diagnostic::error(
                                    "E_TY01_UNKNOWN_FIELD",
                                    format!("unknown field `{fname}` on gana `{name}`"),
                                    Some(expr.span),
                                )
                            })?;
                        let fh = match pre_evaluated.remove(fname) {
                            Some((h, _)) => h,
                            None => self.check_expr(fexpr, Some(expected_ft))?,
                        };
                        if !self.lowerer.is_assignable(&fh.ty, expected_ft) {
                            return Err(Diagnostic::error(
                                "E_TY01_TYPE_MISMATCH",
                                format!(
                                    "field `{fname}` expected {:?}, found {:?}",
                                    expected_ft, fh.ty
                                ),
                                Some(fexpr.span),
                            ));
                        }
                        hir_fields.push((fname.clone(), fh));
                    }
                    return Ok(HirExpr {
                        kind: HirExprKind::StructLit {
                            gana: gid,
                            fields: hir_fields,
                        },
                        ty: Ty::Gana(gid),
                        span: expr.span,
                    });
                }

                let gid = self
                    .lowerer
                    .gana_by_name
                    .get(name)
                    .copied()
                    .ok_or_else(|| {
                        Diagnostic::error(
                            "E_TY01_UNKNOWN_TYPE",
                            format!("unknown gana `{name}`"),
                            Some(expr.span),
                        )
                    })?;
                let gana = self.lowerer.get_gana(gid);
                if fields.len() != gana.fields.len() {
                    return Err(Diagnostic::error(
                        "E_TY01_FIELD_COUNT",
                        format!("gana `{name}` field count mismatch"),
                        Some(expr.span),
                    ));
                }
                let mut hir_fields = Vec::with_capacity(fields.len());
                for (fname, fexpr) in fields {
                    let expected_ft = gana
                        .fields
                        .iter()
                        .find(|(n, _)| n == fname)
                        .map(|(_, t)| t)
                        .ok_or_else(|| {
                            Diagnostic::error(
                                "E_TY01_UNKNOWN_FIELD",
                                format!("unknown field `{fname}` on gana `{name}`"),
                                Some(expr.span),
                            )
                        })?;
                    let fh = self.check_expr(fexpr, Some(expected_ft))?;
                    if !self.lowerer.is_assignable(&fh.ty, expected_ft) {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!(
                                "field `{fname}` expected {:?}, found {:?}",
                                expected_ft, fh.ty
                            ),
                            Some(fexpr.span),
                        ));
                    }
                    hir_fields.push((fname.clone(), fh));
                }
                Ok(HirExpr {
                    kind: HirExprKind::StructLit {
                        gana: gid,
                        fields: hir_fields,
                    },
                    ty: Ty::Gana(gid),
                    span: expr.span,
                })
            }
            ast::ExprKind::ArrayLit(elems) => {
                let exp_elem = match expected {
                    Some(Ty::Array(inner, _)) => Some(inner.as_ref()),
                    _ => None,
                };
                if elems.is_empty() {
                    let elem_ty = exp_elem.cloned().unwrap_or(Ty::I64);
                    return Ok(HirExpr {
                        kind: HirExprKind::ArrayLit(Vec::new()),
                        ty: Ty::Array(Box::new(elem_ty), 0),
                        span: expr.span,
                    });
                }
                let first = self.check_expr(&elems[0], exp_elem)?;
                let elem_ty = exp_elem.cloned().unwrap_or_else(|| first.ty.clone());
                let mut hir_elems = vec![first];
                for el in &elems[1..] {
                    let eh = self.check_expr(el, Some(&elem_ty))?;
                    if !self.lowerer.is_assignable(&eh.ty, &elem_ty) {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!(
                                "array element mismatch: expected {:?}, found {:?}",
                                elem_ty, eh.ty
                            ),
                            Some(el.span),
                        ));
                    }
                    hir_elems.push(eh);
                }
                let len = hir_elems.len();
                Ok(HirExpr {
                    kind: HirExprKind::ArrayLit(hir_elems),
                    ty: Ty::Array(Box::new(elem_ty), len),
                    span: expr.span,
                })
            }
            ast::ExprKind::FieldAccess { base, field } => {
                let base_hir = self.check_expr(base, None)?;
                match &base_hir.ty {
                    Ty::Gana(gid) => {
                        let gana = self.lowerer.get_gana(*gid);
                        let fty = gana
                            .fields
                            .iter()
                            .find(|(n, _)| n == field)
                            .map(|(_, t)| t.clone())
                            .ok_or_else(|| {
                                Diagnostic::error(
                                    "E_TY01_UNKNOWN_FIELD",
                                    format!("no field `{field}` on `{}`", gana.name),
                                    Some(expr.span),
                                )
                            })?;
                        Ok(HirExpr {
                            kind: HirExprKind::FieldAccess {
                                base: Box::new(base_hir),
                                field: field.clone(),
                            },
                            ty: fty,
                            span: expr.span,
                        })
                    }
                    other => Err(Diagnostic::error(
                        "E_TY01_FIELD_ACCESS",
                        format!("cannot access field `{field}` on {other:?}"),
                        Some(expr.span),
                    )),
                }
            }
            ast::ExprKind::Index { base, index } => {
                let base_hir = self.check_expr(base, None)?;
                let idx_hir = self.check_expr(index, Some(&Ty::I64))?;
                if !idx_hir.ty.is_int() {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "array index must be an integer",
                        Some(index.span),
                    ));
                }
                let elem_ty = match &base_hir.ty {
                    Ty::Array(inner, _) => inner.as_ref().clone(),
                    Ty::Vec(inner) => inner.as_ref().clone(),
                    Ty::Bytes => Ty::U32,
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_INDEX",
                            format!("cannot index into {other:?}"),
                            Some(expr.span),
                        ))
                    }
                };
                Ok(HirExpr {
                    kind: HirExprKind::Index {
                        base: Box::new(base_hir),
                        index: Box::new(idx_hir),
                    },
                    ty: elem_ty,
                    span: expr.span,
                })
            }
            ast::ExprKind::Unary { op, expr: inner } => {
                let inner_hir = self.check_expr(inner, expected)?;
                match op {
                    UnaryOp::Neg => {
                        if !matches!(inner_hir.ty, Ty::I32 | Ty::I64 | Ty::F64) {
                            return Err(Diagnostic::error(
                                "E_TY01_TYPE_MISMATCH",
                                format!("cannot negate {:?}", inner_hir.ty),
                                Some(expr.span),
                            ));
                        }
                    }
                    UnaryOp::Not => {
                        if inner_hir.ty != Ty::Bool {
                            return Err(Diagnostic::error(
                                "E_TY01_TYPE_MISMATCH",
                                format!("cannot logical-not {:?}", inner_hir.ty),
                                Some(expr.span),
                            ));
                        }
                    }
                }
                let ty = inner_hir.ty.clone();
                Ok(HirExpr {
                    kind: HirExprKind::Unary {
                        op: *op,
                        expr: Box::new(inner_hir),
                    },
                    ty,
                    span: expr.span,
                })
            }
            ast::ExprKind::Binary { op, lhs, rhs } => {
                let expected_side = match op {
                    BinaryOp::Add
                    | BinaryOp::Sub
                    | BinaryOp::Mul
                    | BinaryOp::Div
                    | BinaryOp::Rem => expected,
                    BinaryOp::And | BinaryOp::Or => Some(&Ty::Bool),
                    _ => None,
                };
                // Infer integer literal side from the typed sibling if one side is an unsuffixed int
                let (l_hir, r_hir) = if matches!(lhs.kind, ast::ExprKind::Int(_, None))
                    && !matches!(rhs.kind, ast::ExprKind::Int(_, None))
                {
                    let r = self.check_expr(rhs, expected_side)?;
                    let l = self.check_expr(lhs, Some(&r.ty))?;
                    (l, r)
                } else {
                    let l = self.check_expr(lhs, expected_side)?;
                    let r = self.check_expr(rhs, Some(&l.ty))?;
                    (l, r)
                };

                if l_hir.ty != r_hir.ty {
                    return Err(Diagnostic::error(
                        "E_TY01_NO_IMPLICIT_CAST",
                        format!(
                            "implicit conversion forbidden between {:?} and {:?}; use explicit `as`",
                            l_hir.ty, r_hir.ty
                        ),
                        Some(expr.span),
                    ));
                }

                let res_ty = match op {
                    BinaryOp::Add
                    | BinaryOp::Sub
                    | BinaryOp::Mul
                    | BinaryOp::Div
                    | BinaryOp::Rem => {
                        if !l_hir.ty.is_numeric() {
                            return Err(Diagnostic::error(
                                "E_TY01_TYPE_MISMATCH",
                                format!("arithmetic requires numeric type, found {:?}", l_hir.ty),
                                Some(expr.span),
                            ));
                        }
                        l_hir.ty.clone()
                    }
                    BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                        if !l_hir.ty.is_numeric() {
                            return Err(Diagnostic::error(
                                "E_TY01_TYPE_MISMATCH",
                                format!("comparison requires numeric type, found {:?}", l_hir.ty),
                                Some(expr.span),
                            ));
                        }
                        Ty::Bool
                    }
                    BinaryOp::Eq | BinaryOp::Neq => Ty::Bool,
                    BinaryOp::And | BinaryOp::Or => {
                        if l_hir.ty != Ty::Bool {
                            return Err(Diagnostic::error(
                                "E_TY01_TYPE_MISMATCH",
                                format!("logical op requires bool, found {:?}", l_hir.ty),
                                Some(expr.span),
                            ));
                        }
                        Ty::Bool
                    }
                };
                Ok(HirExpr {
                    kind: HirExprKind::Binary {
                        op: *op,
                        lhs: Box::new(l_hir),
                        rhs: Box::new(r_hir),
                    },
                    ty: res_ty,
                    span: expr.span,
                })
            }
            ast::ExprKind::Cast { expr: inner, ty } => {
                let target_ty = self.resolve_type(ty)?;
                let inner_hir = self.check_expr(inner, None)?;
                let valid = (inner_hir.ty.is_numeric() && target_ty.is_numeric())
                    || (inner_hir.ty == Ty::Bool && target_ty.is_int());
                if !valid {
                    return Err(Diagnostic::error(
                        "E_TY01_INVALID_CAST",
                        format!("cannot cast {:?} as {:?}", inner_hir.ty, target_ty),
                        Some(expr.span),
                    ));
                }
                Ok(HirExpr {
                    kind: HirExprKind::Cast {
                        expr: Box::new(inner_hir),
                        target_ty: target_ty.clone(),
                    },
                    ty: target_ty,
                    span: expr.span,
                })
            }
            ast::ExprKind::Closure {
                params,
                ret_ty,
                body,
            } => {
                let exp_sig = match expected {
                    Some(Ty::Sutra(ps, rt)) => Some((ps.clone(), rt.as_ref().clone())),
                    _ => None,
                };
                let mut resolved_params = Vec::with_capacity(params.len());
                let mut param_tys = Vec::with_capacity(params.len());
                for (i, p) in params.iter().enumerate() {
                    let pty = match &p.ty {
                        Some(t) => self.resolve_type(t)?,
                        None => exp_sig
                            .as_ref()
                            .and_then(|(ps, _)| ps.get(i).cloned())
                            .unwrap_or(Ty::I64),
                    };
                    let role = p.role.unwrap_or_else(|| {
                        if pty.is_copy() {
                            Vibhakti::Karma
                        } else {
                            Vibhakti::Karana
                        }
                    });
                    param_tys.push(pty.clone());
                    resolved_params.push((p.name.clone(), role, pty));
                }
                let ret = match ret_ty {
                    Some(t) => self.resolve_type(t)?,
                    None => exp_sig.map(|(_, r)| r).unwrap_or(Ty::Unit),
                };
                if ret.contains_task() {
                    return Err(Diagnostic::error(
                        "E_CONC01_TASK_ESCAPE",
                        "closure cannot return `Task<T>` handle",
                        Some(expr.span),
                    ));
                }
                let prev_ret = std::mem::replace(&mut self.ret_ty, ret.clone());
                let prev_depth = std::mem::replace(&mut self.conc_scope_depth, 0);
                let prev_infer = std::mem::replace(&mut self.infer_ret_mode, false);
                let prev_inferred = self.inferred_ret.take();
                self.push_scope();
                for (pname, _, pty) in &resolved_params {
                    self.push_var(pname.clone(), pty.clone());
                }
                let body_res = self.check_block(body);
                self.pop_scope();
                self.ret_ty = prev_ret;
                self.conc_scope_depth = prev_depth;
                self.infer_ret_mode = prev_infer;
                self.inferred_ret = prev_inferred;
                let body_hir = body_res?;

                let mut free_bound: HashSet<String> =
                    resolved_params.iter().map(|(n, _, _)| n.clone()).collect();
                let mut free_vars = Vec::new();
                collect_hir_block_free_vars(&body_hir, &mut free_bound, &mut free_vars);
                for (fname, fty) in &free_vars {
                    if fty.contains_task() {
                        return Err(Diagnostic::error(
                            "E_CONC01_TASK_ESCAPE",
                            format!("closure cannot capture `Task<T>` variable `{fname}`"),
                            Some(expr.span),
                        ));
                    }
                }

                Ok(HirExpr {
                    kind: HirExprKind::Closure {
                        params: resolved_params,
                        ret_ty: ret.clone(),
                        body: body_hir,
                    },
                    ty: Ty::Sutra(param_tys, Box::new(ret)),
                    span: expr.span,
                })
            }
            ast::ExprKind::Spawn { body_or_fn, .. } => {
                self.check_spawn(body_or_fn, expected, expr.span)
            }
            ast::ExprKind::Call { callee, args } => {
                self.check_call(callee, args, expected, expr.span)
            }
            ast::ExprKind::Match { scrutinee, arms } => {
                if arms.is_empty() {
                    return Err(Diagnostic::error(
                        "E_TY01_EMPTY_MATCH",
                        "match expression must have at least one arm",
                        Some(expr.span),
                    ));
                }
                let scrut_hir = self.check_expr(scrutinee, None)?;
                let mut hir_arms = Vec::with_capacity(arms.len());
                let mut inferred_ty: Option<Ty> = expected.cloned();

                for arm in arms {
                    self.push_scope();
                    let pat_hir = match &arm.pattern {
                        ast::MatchPattern::Wildcard(sp) => HirMatchPattern::Wildcard(*sp),
                        ast::MatchPattern::Int(v, sp) => {
                            if !scrut_hir.ty.is_int() {
                                self.pop_scope();
                                return Err(Diagnostic::error(
                                    "E_TY01_PATTERN_TYPE",
                                    format!(
                                        "integer pattern requires integer scrutinee, found {:?}",
                                        scrut_hir.ty
                                    ),
                                    Some(*sp),
                                ));
                            }
                            HirMatchPattern::Int(*v, *sp)
                        }
                        ast::MatchPattern::Bool(b, sp) => {
                            if scrut_hir.ty != Ty::Bool {
                                self.pop_scope();
                                return Err(Diagnostic::error(
                                    "E_TY01_PATTERN_TYPE",
                                    format!(
                                        "bool pattern requires bool scrutinee, found {:?}",
                                        scrut_hir.ty
                                    ),
                                    Some(*sp),
                                ));
                            }
                            HirMatchPattern::Bool(*b, *sp)
                        }
                        ast::MatchPattern::Variant {
                            union_name,
                            variant,
                            bindings,
                            span,
                        } => {
                            let pid = match &scrut_hir.ty {
                                Ty::Pratyahara(p) | Ty::PratyaharaVariant(p, _) => *p,
                                other => {
                                    self.pop_scope();
                                    return Err(Diagnostic::error(
                                        "E_TY01_PATTERN_TYPE",
                                        format!("variant pattern requires pratyahara scrutinee, found {other:?}"),
                                        Some(*span),
                                    ));
                                }
                            };
                            let prat = self.lowerer.get_pratyahara(pid);
                            let base_name = self
                                .lowerer
                                .mono
                                .borrow()
                                .pratyahara_rev_args
                                .get(&pid)
                                .map(|(b, _)| b.clone())
                                .unwrap_or_else(|| prat.name.clone());
                            if let Some(uname) = union_name {
                                if uname != &base_name {
                                    self.pop_scope();
                                    return Err(Diagnostic::error(
                                        "E_TY01_PATTERN_TYPE",
                                        format!(
                                            "pattern `{uname}::{variant}` does not match `{base_name}`"
                                        ),
                                        Some(*span),
                                    ));
                                }
                            }
                            let Some((vidx, vdecl)) = prat
                                .variants
                                .iter()
                                .enumerate()
                                .find(|(_, v)| &v.name == variant)
                            else {
                                self.pop_scope();
                                return Err(Diagnostic::error(
                                    "E_TY01_UNKNOWN_VARIANT",
                                    format!(
                                        "unknown variant `{variant}` in pratyahara `{}`",
                                        prat.name
                                    ),
                                    Some(*span),
                                ));
                            };
                            if bindings.len() != vdecl.fields.len() {
                                self.pop_scope();
                                return Err(Diagnostic::error(
                                    "E_TY01_PATTERN_ARITY",
                                    format!(
                                        "variant `{variant}` has {} payload fields, found {} bindings",
                                        vdecl.fields.len(),
                                        bindings.len()
                                    ),
                                    Some(*span),
                                ));
                            }
                            let mut bound_pairs = Vec::with_capacity(bindings.len());
                            for (bname, fty) in bindings.iter().zip(vdecl.fields.iter()) {
                                self.push_var(bname.clone(), fty.clone());
                                bound_pairs.push((bname.clone(), fty.clone()));
                            }
                            HirMatchPattern::Variant {
                                variant_idx: vidx,
                                bindings: bound_pairs,
                                span: *span,
                            }
                        }
                    };

                    let mut arm_stmts = Vec::with_capacity(arm.stmts.len());
                    for st in &arm.stmts {
                        arm_stmts.push(self.check_stmt(st)?);
                    }
                    let arm_val = if let Some(vexpr) = &arm.value {
                        let vh = self.check_expr(vexpr, inferred_ty.as_ref())?;
                        if let Some(exp) = &inferred_ty {
                            if !self.lowerer.is_assignable(&vh.ty, exp) {
                                self.pop_scope();
                                return Err(Diagnostic::error(
                                    "E_TY01_TYPE_MISMATCH",
                                    format!("match arm expected {exp:?}, found {:?}", vh.ty),
                                    Some(vh.span),
                                ));
                            }
                        } else {
                            inferred_ty = Some(vh.ty.clone());
                        }
                        Some(vh)
                    } else {
                        None
                    };
                    self.pop_scope();
                    hir_arms.push(HirMatchArm {
                        pattern: pat_hir,
                        stmts: arm_stmts,
                        value: arm_val,
                        span: arm.span,
                    });
                }

                Ok(HirExpr {
                    kind: HirExprKind::Match {
                        scrutinee: Box::new(scrut_hir),
                        arms: hir_arms,
                    },
                    ty: inferred_ty.unwrap_or(Ty::Unit),
                    span: expr.span,
                })
            }
        }
    }

    fn check_variant_construct(
        &mut self,
        type_name: &str,
        type_args: Option<&[ast::TypeExpr]>,
        variant_name: &str,
        args: &[ast::CallArg],
        expected: Option<&Ty>,
        span: Span,
    ) -> Result<HirExpr, Diagnostic> {
        let mut pre_evaluated: Vec<Option<HirExpr>> = (0..args.len()).map(|_| None).collect();
        let pid = if type_args.is_some() || self.lowerer.generic_pratyaharas.contains_key(type_name)
        {
            let decl = self
                .lowerer
                .generic_pratyaharas
                .get(type_name)
                .cloned()
                .ok_or_else(|| {
                    Diagnostic::error(
                        "E_TY01_UNKNOWN_TYPE",
                        format!("unknown generic pratyahara `{type_name}`"),
                        Some(span),
                    )
                })?;
            let resolved: Vec<Ty> = if let Some(tas) = type_args {
                let mut out = Vec::with_capacity(tas.len());
                for ta in tas {
                    out.push(self.resolve_type(ta)?);
                }
                out
            } else {
                let mut bound = HashMap::new();
                if let Some(Ty::Pratyahara(exp_pid) | Ty::PratyaharaVariant(exp_pid, _)) = expected
                {
                    let rev = self
                        .lowerer
                        .mono
                        .borrow()
                        .pratyahara_rev_args
                        .get(exp_pid)
                        .cloned();
                    if let Some((pname, pargs)) = rev {
                        if pname == type_name && pargs.len() == decl.type_params.len() {
                            for (tp, pa) in decl.type_params.iter().zip(pargs.iter()) {
                                bound.insert(tp.clone(), pa.clone());
                            }
                        }
                    }
                }
                if bound.len() < decl.type_params.len() {
                    if let Some(vdecl) = decl.variants.iter().find(|v| v.name == variant_name) {
                        if vdecl.fields.len() == args.len() {
                            for (idx, (a, ft)) in args.iter().zip(vdecl.fields.iter()).enumerate() {
                                let h = self.check_expr(&a.expr, None)?;
                                self.lowerer
                                    .unify_ast_ty(ft, &h.ty, &decl.type_params, &mut bound);
                                pre_evaluated[idx] = Some(h);
                            }
                        }
                    }
                }
                let mut out = Vec::with_capacity(decl.type_params.len());
                for tp in &decl.type_params {
                    let t = bound.get(tp).cloned().ok_or_else(|| {
                        Diagnostic::error(
                            "E_TY01_TYPE_INFER",
                            format!(
                                "cannot infer type parameter `{tp}` for `{type_name}::{variant_name}`"
                            ),
                            Some(span),
                        )
                    })?;
                    out.push(t);
                }
                out
            };
            self.lowerer
                .instantiate_generic_pratyahara(type_name, &resolved, span)?
        } else {
            self.lowerer
                .pratyahara_by_name
                .get(type_name)
                .copied()
                .ok_or_else(|| {
                    Diagnostic::error(
                        "E_TY01_UNKNOWN_TYPE",
                        format!("unknown pratyahara `{type_name}`"),
                        Some(span),
                    )
                })?
        };
        let p = self.lowerer.get_pratyahara(pid);
        let vidx = p
            .variants
            .iter()
            .position(|v| v.name == variant_name)
            .ok_or_else(|| {
                Diagnostic::error(
                    "E_TY01_UNKNOWN_VARIANT",
                    format!("unknown variant `{type_name}::{variant_name}`"),
                    Some(span),
                )
            })?;
        let expected_fields = &p.variants[vidx].fields;
        if args.len() != expected_fields.len() {
            return Err(Diagnostic::error(
                "E_TY01_ARITY",
                format!(
                    "variant `{type_name}::{variant_name}` expects {} args, found {}",
                    expected_fields.len(),
                    args.len()
                ),
                Some(span),
            ));
        }
        let mut hir_args = Vec::with_capacity(args.len());
        for (idx, (arg, exp_ty)) in args.iter().zip(expected_fields.iter()).enumerate() {
            let h = match pre_evaluated[idx].take() {
                Some(existing) => existing,
                None => self.check_expr(&arg.expr, Some(exp_ty))?,
            };
            if !self.lowerer.is_assignable(&h.ty, exp_ty) {
                return Err(Diagnostic::error(
                    "E_TY01_TYPE_MISMATCH",
                    format!(
                        "variant arg mismatch: expected {:?}, found {:?}",
                        exp_ty, h.ty
                    ),
                    Some(arg.span),
                ));
            }
            hir_args.push(h);
        }
        Ok(HirExpr {
            kind: HirExprKind::ConstructVariant {
                pratyahara: pid,
                variant_idx: vidx,
                args: hir_args,
            },
            ty: Ty::PratyaharaVariant(pid, vidx),
            span,
        })
    }

    fn check_call(
        &mut self,
        callee: &ast::Expr,
        args: &[ast::CallArg],
        expected: Option<&Ty>,
        span: Span,
    ) -> Result<HirExpr, Diagnostic> {
        // Variant constructor call: Shape::Circle(2.0) or Result::<i64, str>::Ok(42)
        if let ast::ExprKind::Path(type_name, variant_name) = &callee.kind {
            return self.check_variant_construct(
                type_name,
                None,
                variant_name,
                args,
                expected,
                span,
            );
        }
        if let ast::ExprKind::GenericPath {
            base,
            type_args,
            member,
        } = &callee.kind
        {
            return self.check_variant_construct(
                base,
                Some(type_args),
                member,
                args,
                expected,
                span,
            );
        }

        // Explicit generic call `name::<T, ...>(...)`
        if let ast::ExprKind::TypeApp { name, type_args } = &callee.kind {
            if name == "chan" {
                if type_args.len() != 1 {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_ARITY",
                        format!("`chan` expects 1 type argument, found {}", type_args.len()),
                        Some(span),
                    ));
                }
                let elem_ty = self.resolve_type(&type_args[0])?;
                if elem_ty.contains_task() {
                    return Err(Diagnostic::error(
                        "E_CONC01_TASK_ESCAPE",
                        "cannot create a channel carrying `Task<T>` handles",
                        Some(span),
                    ));
                }
                if args.len() != 1 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "chan expects 1 integer capacity argument",
                        Some(span),
                    ));
                }
                let cap_hir = self.check_expr(&args[0].expr, Some(&Ty::I64))?;
                if !cap_hir.ty.is_int() {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("chan capacity must be integer, found {:?}", cap_hir.ty),
                        Some(args[0].span),
                    ));
                }
                let (role, is_implicit_temp) = match args[0].role {
                    Some(r) => (r, false),
                    None => (Vibhakti::Karma, true),
                };
                return Ok(HirExpr {
                    kind: HirExprKind::CallBuiltin {
                        builtin: BuiltinKind::ChanNew,
                        args: vec![HirCallArg {
                            expr: cap_hir,
                            role,
                            is_implicit_temp,
                            span: args[0].span,
                        }],
                    },
                    ty: Ty::Chan(Box::new(elem_ty)),
                    span,
                });
            }
            if name == "map_new" {
                if type_args.len() != 2 || !args.is_empty() {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_ARITY",
                        "map_new::<K, V>() expects 2 type arguments and 0 value arguments",
                        Some(span),
                    ));
                }
                let k = self.resolve_type(&type_args[0])?;
                let v = self.resolve_type(&type_args[1])?;
                if !k.is_map_key() {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!(
                            "Map key type must be scalar int, bool, str, or bytes, found {k:?}"
                        ),
                        Some(span),
                    ));
                }
                if v.contains_task() {
                    return Err(Diagnostic::error(
                        "E_CONC01_TASK_ESCAPE",
                        "cannot store `Task<T>` handles inside `Map<...>`",
                        Some(span),
                    ));
                }
                let kind_val = k.map_key_kind();
                return Ok(HirExpr {
                    kind: HirExprKind::CallBuiltin {
                        builtin: BuiltinKind::MapNew,
                        args: vec![HirCallArg {
                            expr: HirExpr {
                                kind: HirExprKind::Int(kind_val),
                                ty: Ty::I64,
                                span,
                            },
                            role: Vibhakti::Karma,
                            is_implicit_temp: true,
                            span,
                        }],
                    },
                    ty: Ty::Map(Box::new(k), Box::new(v)),
                    span,
                });
            }
            if name == "set_new" {
                if type_args.len() != 1 || !args.is_empty() {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_ARITY",
                        "set_new::<T>() expects 1 type argument and 0 value arguments",
                        Some(span),
                    ));
                }
                let elem = self.resolve_type(&type_args[0])?;
                if !elem.is_map_key() {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("Set element type must be scalar int, bool, str, or bytes, found {elem:?}"),
                        Some(span),
                    ));
                }
                let kind_val = elem.map_key_kind();
                return Ok(HirExpr {
                    kind: HirExprKind::CallBuiltin {
                        builtin: BuiltinKind::SetNew,
                        args: vec![HirCallArg {
                            expr: HirExpr {
                                kind: HirExprKind::Int(kind_val),
                                ty: Ty::I64,
                                span,
                            },
                            role: Vibhakti::Karma,
                            is_implicit_temp: true,
                            span,
                        }],
                    },
                    ty: Ty::Set(Box::new(elem)),
                    span,
                });
            }
            let gdecls = self.lowerer.generic_sutras.get(name).ok_or_else(|| {
                Diagnostic::error(
                    "E_TY01_UNKNOWN_SUTRA",
                    format!("unknown generic sutra `{name}`"),
                    Some(span),
                )
            })?;
            let mut resolved_args = Vec::with_capacity(type_args.len());
            for ta in type_args {
                resolved_args.push(self.resolve_type(ta)?);
            }
            let mut cand_ids = Vec::new();
            for d in gdecls {
                if d.type_params.len() == resolved_args.len() {
                    let sig = self
                        .lowerer
                        .instantiate_generic_sutra(d, &resolved_args, span)?;
                    cand_ids.push(sig.id);
                }
            }
            if cand_ids.is_empty() {
                return Err(Diagnostic::error(
                    "E_TY01_TYPE_ARITY",
                    format!(
                        "generic sutra `{name}` does not accept {} type arguments",
                        resolved_args.len()
                    ),
                    Some(span),
                ));
            }
            let mut arg_hirs = Vec::with_capacity(args.len());
            for (idx, a) in args.iter().enumerate() {
                let exp_p = if cand_ids.len() == 1 {
                    self.lowerer
                        .get_sutra_sig(cand_ids[0])
                        .params
                        .get(idx)
                        .map(|p| p.ty.clone())
                } else {
                    None
                };
                let h = self.check_expr(&a.expr, exp_p.as_ref())?;
                let (role, is_implicit_temp) = match a.role {
                    Some(r) => (r, false),
                    None => (Vibhakti::Karma, true), // [GR-04|P1]
                };
                arg_hirs.push(HirCallArg {
                    expr: h,
                    role,
                    is_implicit_temp,
                    span: a.span,
                });
            }
            return self.resolve_paribhasha_call(name, &cand_ids, arg_hirs, span);
        }

        // Named call: generic `len(...)`, builtin, overloaded sutra (Paribhasha dispatch), generic sutra, or local closure variable
        if let ast::ExprKind::Ident(name) = &callee.kind {
            if name == "len"
                && !self.lowerer.sutras_by_name.contains_key("len")
                && !self.lowerer.generic_sutras.contains_key("len")
                && self.lookup_var("len").is_none()
            {
                if args.len() != 1 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "len expects 1 argument (str, bytes, Vec<T>, or [T; N])",
                        Some(span),
                    ));
                }
                let h = self.check_expr(&args[0].expr, None)?;
                let role = args[0].role.unwrap_or(Vibhakti::Karana);
                let is_implicit_temp = args[0].role.is_none();
                let arg_span = args[0].span;
                match &h.ty {
                    Ty::Str => {
                        return Ok(HirExpr {
                            kind: HirExprKind::CallBuiltin {
                                builtin: BuiltinKind::StrLen,
                                args: vec![HirCallArg {
                                    expr: h,
                                    role,
                                    is_implicit_temp,
                                    span: arg_span,
                                }],
                            },
                            ty: Ty::I64,
                            span,
                        });
                    }
                    Ty::Bytes => {
                        return Ok(HirExpr {
                            kind: HirExprKind::CallBuiltin {
                                builtin: BuiltinKind::BytesLen,
                                args: vec![HirCallArg {
                                    expr: h,
                                    role,
                                    is_implicit_temp,
                                    span: arg_span,
                                }],
                            },
                            ty: Ty::I64,
                            span,
                        });
                    }
                    Ty::Vec(_) => {
                        return Ok(HirExpr {
                            kind: HirExprKind::CallBuiltin {
                                builtin: BuiltinKind::VecLen,
                                args: vec![HirCallArg {
                                    expr: h,
                                    role,
                                    is_implicit_temp,
                                    span: arg_span,
                                }],
                            },
                            ty: Ty::I64,
                            span,
                        });
                    }
                    Ty::Map(_, _) => {
                        return Ok(HirExpr {
                            kind: HirExprKind::CallBuiltin {
                                builtin: BuiltinKind::MapLen,
                                args: vec![HirCallArg {
                                    expr: h,
                                    role,
                                    is_implicit_temp,
                                    span: arg_span,
                                }],
                            },
                            ty: Ty::I64,
                            span,
                        });
                    }
                    Ty::Set(_) => {
                        return Ok(HirExpr {
                            kind: HirExprKind::CallBuiltin {
                                builtin: BuiltinKind::SetLen,
                                args: vec![HirCallArg {
                                    expr: h,
                                    role,
                                    is_implicit_temp,
                                    span: arg_span,
                                }],
                            },
                            ty: Ty::I64,
                            span,
                        });
                    }
                    Ty::Array(_, arr_len) => {
                        return Ok(HirExpr {
                            kind: HirExprKind::Int(*arr_len as i64),
                            ty: Ty::I64,
                            span,
                        });
                    }
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("len expects str, bytes, Vec<T>, or [T; N], found {other:?}"),
                            Some(arg_span),
                        ));
                    }
                }
            }

            if let Some(builtin) = match_builtin(name) {
                return self.check_builtin_call(builtin, args, expected, span);
            }

            if let Some(&eid) = self.lowerer.extern_by_name.get(name) {
                let ex = &self.lowerer.extern_sutras[eid];
                if args.len() != ex.params.len() {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        format!(
                            "extern \"{}\" `{name}` expects {} args, found {}",
                            ex.abi,
                            ex.params.len(),
                            args.len()
                        ),
                        Some(span),
                    ));
                }
                let mut hir_args = Vec::with_capacity(args.len());
                for (a, p) in args.iter().zip(ex.params.iter()) {
                    let h = self.check_expr(&a.expr, Some(&p.ty))?;
                    if h.ty != p.ty {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!(
                                "extern \"{}\" `{name}` arg `{}` expected {:?}, found {:?}",
                                ex.abi, p.name, p.ty, h.ty
                            ),
                            Some(a.span),
                        ));
                    }
                    let (role, is_implicit_temp) = match a.role {
                        Some(r) => (r, false),
                        None => (Vibhakti::Karma, true),
                    };
                    hir_args.push(HirCallArg {
                        expr: h,
                        role,
                        is_implicit_temp,
                        span: a.span,
                    });
                }
                return Ok(HirExpr {
                    kind: HirExprKind::CallExtern {
                        extern_id: eid,
                        name: name.clone(),
                        args: hir_args,
                    },
                    ty: ex.ret_ty.clone(),
                    span,
                });
            }

            if let Some(cand_ids) = self.lowerer.sutras_by_name.get(name) {
                let mut arg_hirs = Vec::with_capacity(args.len());
                for a in args {
                    let h = self.check_expr(&a.expr, None)?;
                    let (role, is_implicit_temp) = match a.role {
                        Some(r) => (r, false),
                        None => (Vibhakti::Karma, true), // [GR-04|P1]
                    };
                    arg_hirs.push(HirCallArg {
                        expr: h,
                        role,
                        is_implicit_temp,
                        span: a.span,
                    });
                }

                return self.resolve_paribhasha_call(name, cand_ids, arg_hirs, span);
            }

            if let Some(gdecls) = self.lowerer.generic_sutras.get(name) {
                let mut arg_hirs = Vec::with_capacity(args.len());
                for a in args {
                    let h = self.check_expr(&a.expr, None)?;
                    let (role, is_implicit_temp) = match a.role {
                        Some(r) => (r, false),
                        None => (Vibhakti::Karma, true), // [GR-04|P1]
                    };
                    arg_hirs.push(HirCallArg {
                        expr: h,
                        role,
                        is_implicit_temp,
                        span: a.span,
                    });
                }
                let mut cand_ids = Vec::new();
                for d in gdecls {
                    if d.params.len() != arg_hirs.len() {
                        continue;
                    }
                    let mut bound = HashMap::new();
                    for (p, a) in d.params.iter().zip(arg_hirs.iter()) {
                        self.lowerer
                            .unify_ast_ty(&p.ty, &a.expr.ty, &d.type_params, &mut bound);
                    }
                    if let Some(exp_ty) = expected {
                        self.lowerer
                            .unify_ast_ty(&d.ret_ty, exp_ty, &d.type_params, &mut bound);
                    }
                    if d.type_params.iter().all(|tp| bound.contains_key(tp)) {
                        let resolved: Vec<Ty> =
                            d.type_params.iter().map(|tp| bound[tp].clone()).collect();
                        let sig = self.lowerer.instantiate_generic_sutra(d, &resolved, span)?;
                        cand_ids.push(sig.id);
                    }
                }
                if cand_ids.is_empty() {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_INFER",
                        format!("cannot infer generic type arguments for call `{name}`"),
                        Some(span),
                    ));
                }
                return self.resolve_paribhasha_call(name, &cand_ids, arg_hirs, span);
            }
        }

        // Local closure / sutra value call
        let callee_hir = self.check_expr(callee, None)?;
        let (param_tys, ret_ty) = match &callee_hir.ty {
            Ty::Sutra(ps, rt) => (ps.clone(), rt.as_ref().clone()),
            other => {
                return Err(Diagnostic::error(
                    "E_TY01_NOT_CALLABLE",
                    format!("expression of type {other:?} is not callable"),
                    Some(callee.span),
                ))
            }
        };
        if args.len() != param_tys.len() {
            return Err(Diagnostic::error(
                "E_TY01_ARITY",
                format!("expected {} args, found {}", param_tys.len(), args.len()),
                Some(span),
            ));
        }
        let mut hir_args = Vec::with_capacity(args.len());
        for (a, pty) in args.iter().zip(param_tys.iter()) {
            let h = self.check_expr(&a.expr, Some(pty))?;
            if !self.lowerer.is_assignable(&h.ty, pty) {
                return Err(Diagnostic::error(
                    "E_TY01_TYPE_MISMATCH",
                    format!(
                        "call argument mismatch: expected {:?}, found {:?}",
                        pty, h.ty
                    ),
                    Some(a.span),
                ));
            }
            let (role, is_implicit_temp) = match a.role {
                Some(r) => (r, false),
                None => (Vibhakti::Karma, true),
            };
            hir_args.push(HirCallArg {
                expr: h,
                role,
                is_implicit_temp,
                span: a.span,
            });
        }

        Ok(HirExpr {
            kind: HirExprKind::CallValue {
                callee: Box::new(callee_hir),
                args: hir_args,
            },
            ty: ret_ty,
            span,
        })
    }

    fn check_builtin_call(
        &mut self,
        builtin: BuiltinKind,
        args: &[ast::CallArg],
        expected: Option<&Ty>,
        span: Span,
    ) -> Result<HirExpr, Diagnostic> {
        let mut hir_args = Vec::with_capacity(args.len());
        for a in args {
            let h = self.check_expr(&a.expr, None)?;
            let (role, is_implicit_temp) = match a.role {
                Some(r) => (r, false),
                None => (Vibhakti::Karma, true),
            };
            hir_args.push(HirCallArg {
                expr: h,
                role,
                is_implicit_temp,
                span: a.span,
            });
        }

        let ret_ty = match builtin {
            BuiltinKind::Print | BuiltinKind::Println => {
                if hir_args.len() != 1 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "print/println expects 1 argument",
                        Some(span),
                    ));
                }
                Ty::Unit
            }
            BuiltinKind::ReadFile => {
                if hir_args.len() != 1 || hir_args[0].expr.ty != Ty::Str {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "read_file expects 1 str argument",
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::WriteFile | BuiltinKind::AppendFile => {
                if hir_args.len() != 2
                    || hir_args[0].expr.ty != Ty::Str
                    || hir_args[1].expr.ty != Ty::Str
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "write_file/append_file expects (str, str)",
                        Some(span),
                    ));
                }
                Ty::Unit
            }
            BuiltinKind::FileExists | BuiltinKind::JsonValidate => {
                if hir_args.len() != 1 || hir_args[0].expr.ty != Ty::Str {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "file_exists/json_validate expects 1 str argument",
                        Some(span),
                    ));
                }
                Ty::Bool
            }
            BuiltinKind::DeleteFile | BuiltinKind::CreateDir => {
                if hir_args.len() != 1 || hir_args[0].expr.ty != Ty::Str {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "delete_file/create_dir expects 1 str argument",
                        Some(span),
                    ));
                }
                Ty::Unit
            }
            BuiltinKind::JsonHas | BuiltinKind::PqcCtEq => {
                if hir_args.len() != 2
                    || hir_args[0].expr.ty != Ty::Str
                    || hir_args[1].expr.ty != Ty::Str
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("{builtin:?} expects (str, str)"),
                        Some(span),
                    ));
                }
                Ty::Bool
            }
            BuiltinKind::JsonGet
            | BuiltinKind::JsonFieldRaw
            | BuiltinKind::PqcKemEncaps
            | BuiltinKind::PqcKemDecaps
            | BuiltinKind::PqcSign
            | BuiltinKind::PqcHybridSign
            | BuiltinKind::PqcKdf
            | BuiltinKind::PqcHmacSha3_256 => {
                if hir_args.len() != 2
                    || hir_args[0].expr.ty != Ty::Str
                    || hir_args[1].expr.ty != Ty::Str
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("{builtin:?} expects (str, str)"),
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::JsonSet | BuiltinKind::StrReplace => {
                if hir_args.len() != 3
                    || hir_args[0].expr.ty != Ty::Str
                    || hir_args[1].expr.ty != Ty::Str
                    || hir_args[2].expr.ty != Ty::Str
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("{builtin:?} expects (str, str, str)"),
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::JsonQuote
            | BuiltinKind::JsonParseRaw
            | BuiltinKind::PqcSha3_256
            | BuiltinKind::PqcSha3_512
            | BuiltinKind::PqcKemPk
            | BuiltinKind::PqcKemSk
            | BuiltinKind::PqcKemCt
            | BuiltinKind::PqcKemSs
            | BuiltinKind::PqcSignPk
            | BuiltinKind::PqcSignSk
            | BuiltinKind::PqcHybridPk
            | BuiltinKind::PqcHybridSk => {
                if hir_args.len() != 1 || hir_args[0].expr.ty != Ty::Str {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("{builtin:?} expects 1 str argument"),
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::PqcSignVerify
            | BuiltinKind::PqcHybridVerify
            | BuiltinKind::PqcAeadVerify => {
                if hir_args.len() != 3
                    || hir_args[0].expr.ty != Ty::Str
                    || hir_args[1].expr.ty != Ty::Str
                    || hir_args[2].expr.ty != Ty::Str
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("{builtin:?} expects (str, str, str)"),
                        Some(span),
                    ));
                }
                Ty::Bool
            }
            BuiltinKind::PqcAeadSeal | BuiltinKind::PqcAeadOpen => {
                if hir_args.len() != 3
                    || hir_args[0].expr.ty != Ty::Str
                    || hir_args[1].expr.ty != Ty::Str
                    || hir_args[2].expr.ty != Ty::Str
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("{builtin:?} expects (str, str, str)"),
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::PqcAeadVerifyAd => {
                if hir_args.len() != 4
                    || hir_args[0].expr.ty != Ty::Str
                    || hir_args[1].expr.ty != Ty::Str
                    || hir_args[2].expr.ty != Ty::Str
                    || hir_args[3].expr.ty != Ty::Str
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "pqc_aead_verify_ad expects (str, str, str, str)",
                        Some(span),
                    ));
                }
                Ty::Bool
            }
            BuiltinKind::PqcAeadSealAd | BuiltinKind::PqcAeadOpenAd => {
                if hir_args.len() != 4
                    || hir_args[0].expr.ty != Ty::Str
                    || hir_args[1].expr.ty != Ty::Str
                    || hir_args[2].expr.ty != Ty::Str
                    || hir_args[3].expr.ty != Ty::Str
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("{builtin:?} expects (str, str, str, str)"),
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::VecNew => {
                if !hir_args.is_empty() {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "vec_new takes 0 arguments",
                        Some(span),
                    ));
                }
                match expected {
                    Some(Ty::Vec(inner)) => Ty::Vec(inner.clone()),
                    _ => Ty::Vec(Box::new(Ty::I64)),
                }
            }
            BuiltinKind::VecWithCapacity => {
                if hir_args.len() != 1 || !hir_args[0].expr.ty.is_int() {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "vec_with_capacity expects 1 integer capacity argument",
                        Some(span),
                    ));
                }
                match expected {
                    Some(Ty::Vec(inner)) => Ty::Vec(inner.clone()),
                    _ => Ty::Vec(Box::new(Ty::I64)),
                }
            }
            BuiltinKind::VecPush => {
                if hir_args.len() != 2 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "vec_push expects 2 arguments (vec:karta, item:karma)",
                        Some(span),
                    ));
                }
                match &hir_args[0].expr.ty {
                    Ty::Vec(inner) => {
                        if !self.lowerer.is_assignable(&hir_args[1].expr.ty, inner) {
                            return Err(Diagnostic::error(
                                "E_TY01_TYPE_MISMATCH",
                                format!(
                                    "vec_push item type mismatch: expected {:?}, found {:?}",
                                    inner, hir_args[1].expr.ty
                                ),
                                Some(span),
                            ));
                        }
                    }
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("vec_push first arg must be Vec<T>, found {other:?}"),
                            Some(span),
                        ))
                    }
                }
                Ty::Unit
            }
            BuiltinKind::VecLen => {
                if hir_args.len() != 1 || !matches!(hir_args[0].expr.ty, Ty::Vec(_)) {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "vec_len expects 1 Vec<T> argument",
                        Some(span),
                    ));
                }
                Ty::I64
            }
            BuiltinKind::VecPop => {
                if hir_args.len() != 1 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "vec_pop expects 1 Vec<T> argument",
                        Some(span),
                    ));
                }
                match &hir_args[0].expr.ty {
                    Ty::Vec(inner) => inner.as_ref().clone(),
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("vec_pop expects Vec<T>, found {other:?}"),
                            Some(span),
                        ))
                    }
                }
            }
            BuiltinKind::VecClear => {
                if hir_args.len() != 1 || !matches!(hir_args[0].expr.ty, Ty::Vec(_)) {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "vec_clear expects 1 Vec<T> argument",
                        Some(span),
                    ));
                }
                Ty::Unit
            }
            BuiltinKind::VecGet => {
                if hir_args.len() != 2 || !hir_args[1].expr.ty.is_int() {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "vec_get expects (Vec<T>, integer)",
                        Some(span),
                    ));
                }
                match &hir_args[0].expr.ty {
                    Ty::Vec(inner) => inner.as_ref().clone(),
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("vec_get expects Vec<T>, found {other:?}"),
                            Some(span),
                        ))
                    }
                }
            }
            BuiltinKind::StrLen => {
                if hir_args.len() != 1 || hir_args[0].expr.ty != Ty::Str {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "str_len expects 1 str argument",
                        Some(span),
                    ));
                }
                Ty::I64
            }
            BuiltinKind::StrConcat => {
                if hir_args.len() != 2
                    || hir_args[0].expr.ty != Ty::Str
                    || hir_args[1].expr.ty != Ty::Str
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "str_concat expects (str, str)",
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::StrContains | BuiltinKind::StrStartsWith | BuiltinKind::StrEndsWith => {
                if hir_args.len() != 2
                    || hir_args[0].expr.ty != Ty::Str
                    || hir_args[1].expr.ty != Ty::Str
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("{builtin:?} expects (str, str)"),
                        Some(span),
                    ));
                }
                Ty::Bool
            }
            BuiltinKind::StrTrim => {
                if hir_args.len() != 1 || hir_args[0].expr.ty != Ty::Str {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "str_trim expects 1 str argument",
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::StrSplit => {
                if hir_args.len() != 2
                    || hir_args[0].expr.ty != Ty::Str
                    || hir_args[1].expr.ty != Ty::Str
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "str_split expects (str, str)",
                        Some(span),
                    ));
                }
                Ty::Vec(Box::new(Ty::Str))
            }
            BuiltinKind::ParseI64 => {
                if hir_args.len() != 1 || hir_args[0].expr.ty != Ty::Str {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "parse_i64 expects 1 str argument",
                        Some(span),
                    ));
                }
                Ty::I64
            }
            BuiltinKind::I64ToStr => {
                if hir_args.len() != 1 || !hir_args[0].expr.ty.is_int() {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "i64_to_str expects 1 integer argument",
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::F64ToStr => {
                if hir_args.len() != 1 || hir_args[0].expr.ty != Ty::F64 {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "f64_to_str expects 1 f64 argument",
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::StrSlice => {
                if hir_args.len() != 3
                    || hir_args[0].expr.ty != Ty::Str
                    || !hir_args[1].expr.ty.is_int()
                    || !hir_args[2].expr.ty.is_int()
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "str_slice expects (str, integer, integer)",
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::StrIndexOf => {
                if hir_args.len() != 2
                    || hir_args[0].expr.ty != Ty::Str
                    || hir_args[1].expr.ty != Ty::Str
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "str_index_of expects (str, str)",
                        Some(span),
                    ));
                }
                Ty::I64
            }
            BuiltinKind::BytesFromStr => {
                if hir_args.len() != 1 || hir_args[0].expr.ty != Ty::Str {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "bytes_from_str expects 1 str argument",
                        Some(span),
                    ));
                }
                Ty::Bytes
            }
            BuiltinKind::BytesToStr | BuiltinKind::BytesToHex => {
                if hir_args.len() != 1 || hir_args[0].expr.ty != Ty::Bytes {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("{builtin:?} expects 1 bytes argument"),
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::BytesFromHex => {
                if hir_args.len() != 1 || hir_args[0].expr.ty != Ty::Str {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "bytes_from_hex expects 1 str argument",
                        Some(span),
                    ));
                }
                Ty::Bytes
            }
            BuiltinKind::BytesLen => {
                if hir_args.len() != 1 || hir_args[0].expr.ty != Ty::Bytes {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "bytes_len expects 1 bytes argument",
                        Some(span),
                    ));
                }
                Ty::I64
            }
            BuiltinKind::BytesGet => {
                if hir_args.len() != 2
                    || hir_args[0].expr.ty != Ty::Bytes
                    || !hir_args[1].expr.ty.is_int()
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "bytes_get expects (bytes, integer)",
                        Some(span),
                    ));
                }
                Ty::I64
            }
            BuiltinKind::Panic => {
                if hir_args.len() != 1 || hir_args[0].expr.ty != Ty::Str {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "panic expects 1 str argument",
                        Some(span),
                    ));
                }
                Ty::Unit
            }
            BuiltinKind::ChanNew => {
                if hir_args.len() != 1 || !hir_args[0].expr.ty.is_int() {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "chan expects 1 integer capacity argument",
                        Some(span),
                    ));
                }
                let elem_ty = match expected {
                    Some(Ty::Chan(inner)) => inner.as_ref().clone(),
                    _ => Ty::I64,
                };
                if elem_ty.contains_task() {
                    return Err(Diagnostic::error(
                        "E_CONC01_TASK_ESCAPE",
                        "cannot create a channel carrying `Task<T>` handles",
                        Some(span),
                    ));
                }
                Ty::Chan(Box::new(elem_ty))
            }
            BuiltinKind::ChanSend => {
                if hir_args.len() != 2 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "send expects (Chan<T>, T)",
                        Some(span),
                    ));
                }
                let elem_ty = match &hir_args[0].expr.ty {
                    Ty::Chan(inner) => inner.as_ref().clone(),
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("send expects Chan<T> as first argument, found {other:?}"),
                            Some(hir_args[0].span),
                        ))
                    }
                };
                if elem_ty.contains_task() || hir_args[1].expr.ty.contains_task() {
                    return Err(Diagnostic::error(
                        "E_CONC01_TASK_ESCAPE",
                        "cannot send a `Task<T>` handle across a channel",
                        Some(hir_args[1].span),
                    ));
                }
                if !self.lowerer.is_assignable(&hir_args[1].expr.ty, &elem_ty) {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!(
                            "send payload mismatch: expected {:?}, found {:?}",
                            elem_ty, hir_args[1].expr.ty
                        ),
                        Some(hir_args[1].span),
                    ));
                }
                if matches!(hir_args[0].role, Vibhakti::Karta) {
                    return Err(Diagnostic::error(
                        "E_CONC02_DATA_RACE",
                        "send channel handle should be passed as :karana, not mutable :karta",
                        Some(hir_args[0].span),
                    ));
                }
                if !elem_ty.is_copy()
                    && !hir_args[1].is_implicit_temp
                    && matches!(
                        hir_args[1].role,
                        Vibhakti::Karana | Vibhakti::Apadana | Vibhakti::Karta
                    )
                {
                    return Err(Diagnostic::error(
                        "E_KR04_ROLE_MISMATCH",
                        "sending non-Copy value over channel must transfer ownership (:karma)",
                        Some(hir_args[1].span),
                    ));
                }
                Ty::Unit
            }
            BuiltinKind::ChanRecv => {
                if hir_args.len() != 1 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "recv expects 1 Chan<T> argument",
                        Some(span),
                    ));
                }
                if matches!(hir_args[0].role, Vibhakti::Karta) {
                    return Err(Diagnostic::error(
                        "E_CONC02_DATA_RACE",
                        "recv channel handle should be passed as :karana, not mutable :karta",
                        Some(hir_args[0].span),
                    ));
                }
                match &hir_args[0].expr.ty {
                    Ty::Chan(inner) => inner.as_ref().clone(),
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("recv expects Chan<T>, found {other:?}"),
                            Some(hir_args[0].span),
                        ))
                    }
                }
            }
            BuiltinKind::TaskJoin => {
                if hir_args.len() != 1 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "join expects 1 Task<T> argument",
                        Some(span),
                    ));
                }
                match &hir_args[0].expr.ty {
                    Ty::Task(inner) => inner.as_ref().clone(),
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("join expects Task<T>, found {other:?}"),
                            Some(hir_args[0].span),
                        ))
                    }
                }
            }
            BuiltinKind::YieldTask => {
                if !hir_args.is_empty() {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "yield_task expects 0 arguments",
                        Some(span),
                    ));
                }
                Ty::Unit
            }
            BuiltinKind::JsonSerializeMap => {
                if hir_args.len() != 1
                    || !matches!(&hir_args[0].expr.ty, Ty::Map(k, v) if **k == Ty::Str && **v == Ty::Str)
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "json_serialize_map expects 1 Map<str, str> argument",
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::HttpRequest => {
                if hir_args.len() != 4
                    || hir_args[0].expr.ty != Ty::Str
                    || hir_args[1].expr.ty != Ty::Str
                    || hir_args[2].expr.ty != Ty::Str
                    || hir_args[3].expr.ty != Ty::Str
                {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "http_request_raw expects (str, str, str, str)",
                        Some(span),
                    ));
                }
                Ty::Str
            }
            BuiltinKind::MapNew => {
                if !hir_args.is_empty() {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "map_new takes 0 arguments",
                        Some(span),
                    ));
                }
                let (k, v) = match expected {
                    Some(Ty::Map(k, v)) => (k.as_ref().clone(), v.as_ref().clone()),
                    _ => (Ty::Str, Ty::I64),
                };
                if !k.is_map_key() {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!(
                            "Map key type must be scalar int, bool, str, or bytes, found {k:?}"
                        ),
                        Some(span),
                    ));
                }
                let kind_val = k.map_key_kind();
                hir_args.push(HirCallArg {
                    expr: HirExpr {
                        kind: HirExprKind::Int(kind_val),
                        ty: Ty::I64,
                        span,
                    },
                    role: Vibhakti::Karma,
                    is_implicit_temp: true,
                    span,
                });
                Ty::Map(Box::new(k), Box::new(v))
            }
            BuiltinKind::MapInsert => {
                if hir_args.len() != 3 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "map_insert expects (Map<K, V>, K, V)",
                        Some(span),
                    ));
                }
                match &hir_args[0].expr.ty {
                    Ty::Map(k, v) => {
                        if !self.lowerer.is_assignable(&hir_args[1].expr.ty, k)
                            || !self.lowerer.is_assignable(&hir_args[2].expr.ty, v)
                        {
                            return Err(Diagnostic::error(
                                "E_TY01_TYPE_MISMATCH",
                                format!(
                                    "map_insert type mismatch: expected ({k:?}, {v:?}), found ({:?}, {:?})",
                                    hir_args[1].expr.ty, hir_args[2].expr.ty
                                ),
                                Some(span),
                            ));
                        }
                    }
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("map_insert expects Map<K, V>, found {other:?}"),
                            Some(span),
                        ))
                    }
                }
                Ty::Unit
            }
            BuiltinKind::MapGet => {
                if hir_args.len() != 2 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "map_get expects (Map<K, V>, K)",
                        Some(span),
                    ));
                }
                match &hir_args[0].expr.ty {
                    Ty::Map(k, v) => {
                        if !self.lowerer.is_assignable(&hir_args[1].expr.ty, k) {
                            return Err(Diagnostic::error(
                                "E_TY01_TYPE_MISMATCH",
                                format!(
                                    "map_get key mismatch: expected {k:?}, found {:?}",
                                    hir_args[1].expr.ty
                                ),
                                Some(span),
                            ));
                        }
                        v.as_ref().clone()
                    }
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("map_get expects Map<K, V>, found {other:?}"),
                            Some(span),
                        ))
                    }
                }
            }
            BuiltinKind::MapGetOr => {
                if hir_args.len() != 3 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "map_get_or expects (Map<K, V>, K, V)",
                        Some(span),
                    ));
                }
                match &hir_args[0].expr.ty {
                    Ty::Map(k, v) => {
                        if !self.lowerer.is_assignable(&hir_args[1].expr.ty, k)
                            || !self.lowerer.is_assignable(&hir_args[2].expr.ty, v)
                        {
                            return Err(Diagnostic::error(
                                "E_TY01_TYPE_MISMATCH",
                                "map_get_or key/fallback type mismatch",
                                Some(span),
                            ));
                        }
                        v.as_ref().clone()
                    }
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("map_get_or expects Map<K, V>, found {other:?}"),
                            Some(span),
                        ))
                    }
                }
            }
            BuiltinKind::MapRemove | BuiltinKind::MapContains => {
                if hir_args.len() != 2 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        format!("{builtin:?} expects (Map<K, V>, K)"),
                        Some(span),
                    ));
                }
                match &hir_args[0].expr.ty {
                    Ty::Map(k, _) => {
                        if !self.lowerer.is_assignable(&hir_args[1].expr.ty, k) {
                            return Err(Diagnostic::error(
                                "E_TY01_TYPE_MISMATCH",
                                format!(
                                    "key mismatch: expected {k:?}, found {:?}",
                                    hir_args[1].expr.ty
                                ),
                                Some(span),
                            ));
                        }
                        Ty::Bool
                    }
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("{builtin:?} expects Map<K, V>, found {other:?}"),
                            Some(span),
                        ))
                    }
                }
            }
            BuiltinKind::MapLen => {
                if hir_args.len() != 1 || !matches!(hir_args[0].expr.ty, Ty::Map(_, _)) {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "map_len expects 1 Map<K, V> argument",
                        Some(span),
                    ));
                }
                Ty::I64
            }
            BuiltinKind::MapKeys => {
                if hir_args.len() != 1 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "map_keys expects 1 Map<K, V> argument",
                        Some(span),
                    ));
                }
                match &hir_args[0].expr.ty {
                    Ty::Map(k, _) => Ty::Vec(k.clone()),
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("map_keys expects Map<K, V>, found {other:?}"),
                            Some(span),
                        ))
                    }
                }
            }
            BuiltinKind::MapValues => {
                if hir_args.len() != 1 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "map_values expects 1 Map<K, V> argument",
                        Some(span),
                    ));
                }
                match &hir_args[0].expr.ty {
                    Ty::Map(_, v) => Ty::Vec(v.clone()),
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("map_values expects Map<K, V>, found {other:?}"),
                            Some(span),
                        ))
                    }
                }
            }
            BuiltinKind::SetNew => {
                if !hir_args.is_empty() {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "set_new takes 0 arguments",
                        Some(span),
                    ));
                }
                let elem = match expected {
                    Some(Ty::Set(inner)) => inner.as_ref().clone(),
                    _ => Ty::Str,
                };
                if !elem.is_map_key() {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        format!("Set element type must be scalar int, bool, str, or bytes, found {elem:?}"),
                        Some(span),
                    ));
                }
                let kind_val = elem.map_key_kind();
                hir_args.push(HirCallArg {
                    expr: HirExpr {
                        kind: HirExprKind::Int(kind_val),
                        ty: Ty::I64,
                        span,
                    },
                    role: Vibhakti::Karma,
                    is_implicit_temp: true,
                    span,
                });
                Ty::Set(Box::new(elem))
            }
            BuiltinKind::SetInsert | BuiltinKind::SetRemove | BuiltinKind::SetContains => {
                if hir_args.len() != 2 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        format!("{builtin:?} expects (Set<T>, T)"),
                        Some(span),
                    ));
                }
                match &hir_args[0].expr.ty {
                    Ty::Set(inner) => {
                        if !self.lowerer.is_assignable(&hir_args[1].expr.ty, inner) {
                            return Err(Diagnostic::error(
                                "E_TY01_TYPE_MISMATCH",
                                format!(
                                    "Set element mismatch: expected {inner:?}, found {:?}",
                                    hir_args[1].expr.ty
                                ),
                                Some(span),
                            ));
                        }
                        Ty::Bool
                    }
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("{builtin:?} expects Set<T>, found {other:?}"),
                            Some(span),
                        ))
                    }
                }
            }
            BuiltinKind::SetLen => {
                if hir_args.len() != 1 || !matches!(hir_args[0].expr.ty, Ty::Set(_)) {
                    return Err(Diagnostic::error(
                        "E_TY01_TYPE_MISMATCH",
                        "set_len expects 1 Set<T> argument",
                        Some(span),
                    ));
                }
                Ty::I64
            }
            BuiltinKind::SetValues => {
                if hir_args.len() != 1 {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "set_values expects 1 Set<T> argument",
                        Some(span),
                    ));
                }
                match &hir_args[0].expr.ty {
                    Ty::Set(inner) => Ty::Vec(inner.clone()),
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("set_values expects Set<T>, found {other:?}"),
                            Some(span),
                        ))
                    }
                }
            }
            BuiltinKind::ClockNowNs | BuiltinKind::RngI64 => {
                if !hir_args.is_empty() {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        format!("{builtin:?} expects 0 arguments"),
                        Some(span),
                    ));
                }
                Ty::I64
            }
        };

        Ok(HirExpr {
            kind: HirExprKind::CallBuiltin {
                builtin,
                args: hir_args,
            },
            ty: ret_ty,
            span,
        })
    }

    /// Resolves `[TY-04|P2]` Paribhasha total-order dispatch + `[TY-02|P2]` `@anuvritti` bindings.
    fn resolve_paribhasha_call(
        &self,
        name: &str,
        cand_ids: &[SutraId],
        explicit_args: Vec<HirCallArg>,
        span: Span,
    ) -> Result<HirExpr, Diagnostic> {
        #[derive(Clone)]
        struct Candidate {
            sig: SutraSig,
            spec_score: (u32, u32, u8),
            full_args: Vec<HirCallArg>,
        }

        let mut viable: Vec<Candidate> = Vec::new();
        let mut anuvritti_err: Option<Diagnostic> = None;

        for &cid in cand_ids {
            let sig = self.lowerer.get_sutra_sig(cid);
            // Step 1: pratishedha const guard filter
            if !sig.pratishedha_passed {
                continue;
            }
            let explicit_params: Vec<&HirParam> =
                sig.params.iter().filter(|p| !p.is_anuvritti).collect();
            if explicit_params.len() != explicit_args.len() {
                continue;
            }

            let mut concrete_cnt = 0u32;
            let mut union_cnt = 0u32;
            let mut matched = true;
            for (arg, param) in explicit_args.iter().zip(explicit_params.iter()) {
                match self.lowerer.param_specificity(&arg.expr.ty, &param.ty) {
                    Some(3) => concrete_cnt += 1,
                    Some(2) => union_cnt += 1,
                    Some(_) => {}
                    None => {
                        matched = false;
                        break;
                    }
                }
            }
            if !matched {
                continue;
            }

            // Bind @anuvritti parameters from lexical context ([TY-02|P2])
            let mut full_args = Vec::with_capacity(sig.params.len());
            let mut exp_iter = explicit_args.iter();
            let mut ctx_ok = true;
            for param in &sig.params {
                if param.is_anuvritti {
                    match self.lookup_anuvritti(&param.name, span) {
                        Ok(ctx_ty) => {
                            if !self.lowerer.is_assignable(&ctx_ty, &param.ty) {
                                anuvritti_err = Some(Diagnostic::error(
                                    "E_TY02_ANUVRITTI",
                                    format!(
                                        "@anuvritti `{}` type mismatch: expected {:?}, found {:?}",
                                        param.name, param.ty, ctx_ty
                                    ),
                                    Some(span),
                                ));
                                ctx_ok = false;
                                break;
                            }
                            full_args.push(HirCallArg {
                                expr: HirExpr {
                                    kind: HirExprKind::Var(param.name.clone()),
                                    ty: ctx_ty,
                                    span,
                                },
                                role: param.role,
                                is_implicit_temp: false,
                                span,
                            });
                        }
                        Err(e) => {
                            anuvritti_err = Some(e);
                            ctx_ok = false;
                            break;
                        }
                    }
                } else if let Some(a) = exp_iter.next() {
                    full_args.push(a.clone());
                }
            }
            if !ctx_ok {
                continue;
            }

            let apavada_bit = u8::from(sig.is_apavada);
            viable.push(Candidate {
                sig: sig.clone(),
                spec_score: (concrete_cnt, union_cnt, apavada_bit),
                full_args,
            });
        }

        if viable.is_empty() {
            if let Some(err) = anuvritti_err {
                return Err(err);
            }
            return Err(Diagnostic::error(
                "E_TY04_NO_MATCHING_OVERLOAD",
                format!("no matching `sutra {name}` overload for call arguments"),
                Some(span),
            ));
        }

        // Step 2: Apavada specificity ranking
        let best_spec = viable
            .iter()
            .map(|c| c.spec_score)
            .max()
            .expect("non-empty viable");
        let top_spec: Vec<Candidate> = viable
            .into_iter()
            .filter(|c| c.spec_score == best_spec)
            .collect();

        if top_spec.len() == 1 {
            let winner = &top_spec[0];
            return Ok(HirExpr {
                kind: HirExprKind::CallSutra {
                    sutra_id: winner.sig.id,
                    args: winner.full_args.clone(),
                },
                ty: winner.sig.ret_ty.clone(),
                span,
            });
        }

        // Step 3: Paratva tie-breaking (ADR-005)
        let explicit_priorities: Vec<&Candidate> = top_spec
            .iter()
            .filter(|c| c.sig.priority.is_some())
            .collect();

        let winner = if !explicit_priorities.is_empty() {
            let max_prio = explicit_priorities
                .iter()
                .map(|c| c.sig.priority.expect("some"))
                .max()
                .expect("non-empty");
            let best_prio: Vec<&Candidate> = explicit_priorities
                .into_iter()
                .filter(|c| c.sig.priority == Some(max_prio))
                .collect();
            if best_prio.len() > 1 {
                return Err(Diagnostic::error(
                    "E_TY04_AMBIGUOUS_DISPATCH",
                    format!(
                        "ambiguous dispatch for `sutra {name}` with identical specificity and @priority({max_prio})"
                    ),
                    Some(span),
                ));
            }
            best_prio[0]
        } else {
            // Later lexical declaration wins
            top_spec
                .iter()
                .max_by_key(|c| c.sig.decl_order)
                .expect("non-empty")
        };

        Ok(HirExpr {
            kind: HirExprKind::CallSutra {
                sutra_id: winner.sig.id,
                args: winner.full_args.clone(),
            },
            ty: winner.sig.ret_ty.clone(),
            span,
        })
    }

    fn check_spawn(
        &mut self,
        body_or_fn: &ast::Expr,
        expected: Option<&Ty>,
        span: Span,
    ) -> Result<HirExpr, Diagnostic> {
        if self.conc_scope_depth == 0 {
            return Err(Diagnostic::error(
                "E_CONC01_TASK_ESCAPE",
                "`spawn` requires an enclosing `scope { ... }` block so tasks cannot escape their region",
                Some(span),
            ));
        }

        let (closure_hir, ret_ty, mut captures) = match &body_or_fn.kind {
            ast::ExprKind::Closure {
                params,
                ret_ty: ann_ret,
                body,
            } => {
                if !params.is_empty() {
                    return Err(Diagnostic::error(
                        "E_TY01_ARITY",
                        "spawned task closure cannot take parameters",
                        Some(body_or_fn.span),
                    ));
                }
                let mut inner_bound: HashSet<String> = HashSet::new();
                let mut inner_mut_outer = HashSet::new();
                collect_ast_spawn_outer_mutations_block(
                    body,
                    &mut inner_bound,
                    &mut inner_mut_outer,
                );

                let expected_inner = match ann_ret {
                    Some(t) => Some(self.resolve_type(t)?),
                    None => match expected {
                        Some(Ty::Task(inner)) => Some(inner.as_ref().clone()),
                        _ => None,
                    },
                };

                let infer_mode = expected_inner.is_none();
                let prev_ret =
                    std::mem::replace(&mut self.ret_ty, expected_inner.clone().unwrap_or(Ty::Unit));
                let prev_depth = std::mem::replace(&mut self.conc_scope_depth, 0);
                let prev_infer = std::mem::replace(&mut self.infer_ret_mode, infer_mode);
                let prev_inferred = self.inferred_ret.take();

                self.push_scope();
                let body_res = self.check_block(body);
                self.pop_scope();

                let computed_ret = if infer_mode {
                    self.inferred_ret.take().unwrap_or(Ty::Unit)
                } else {
                    expected_inner.unwrap_or(Ty::Unit)
                };
                self.ret_ty = prev_ret;
                self.conc_scope_depth = prev_depth;
                self.infer_ret_mode = prev_infer;
                self.inferred_ret = prev_inferred;

                let body_hir = body_res?;
                if computed_ret.contains_task() {
                    return Err(Diagnostic::error(
                        "E_CONC01_TASK_ESCAPE",
                        "spawned task cannot return `Task<T>`",
                        Some(span),
                    ));
                }

                let mut free_bound = HashSet::new();
                let mut raw_free = Vec::new();
                collect_hir_block_free_vars(&body_hir, &mut free_bound, &mut raw_free);

                let mut captures = Vec::new();
                for (vname, vty) in raw_free {
                    if self.lowerer.const_by_name.contains_key(&vname) {
                        continue;
                    }
                    if vty.contains_task() {
                        return Err(Diagnostic::error(
                            "E_CONC01_TASK_ESCAPE",
                            format!("spawned task cannot capture `Task<T>` handle `{vname}`"),
                            Some(span),
                        ));
                    }
                    if inner_mut_outer.contains(&vname) {
                        return Err(Diagnostic::error(
                            "E_CONC02_DATA_RACE",
                            format!("spawned task cannot mutate outer variable `{vname}`"),
                            Some(span),
                        ));
                    }
                    if self.scope_mutated_vars.iter().any(|s| s.contains(&vname)) {
                        return Err(Diagnostic::error(
                            "E_CONC02_DATA_RACE",
                            format!(
                                "spawned task cannot capture variable `{vname}` mutated in enclosing `scope`"
                            ),
                            Some(span),
                        ));
                    }
                    if !captures.iter().any(|(n, _)| n == &vname) {
                        captures.push((vname, vty));
                    }
                }

                let closure = HirExpr {
                    kind: HirExprKind::Closure {
                        params: Vec::new(),
                        ret_ty: computed_ret.clone(),
                        body: body_hir,
                    },
                    ty: Ty::Sutra(Vec::new(), Box::new(computed_ret.clone())),
                    span: body_or_fn.span,
                };
                (closure, computed_ret, captures)
            }
            ast::ExprKind::Ident(sutra_name)
                if self.lookup_var(sutra_name).is_none()
                    && self.lowerer.sutras_by_name.contains_key(sutra_name) =>
            {
                let cand_ids = self.lowerer.sutras_by_name[sutra_name].clone();
                let call_hir = self.resolve_paribhasha_call(
                    sutra_name,
                    &cand_ids,
                    Vec::new(),
                    body_or_fn.span,
                )?;
                let ret_ty = call_hir.ty.clone();
                if ret_ty.contains_task() {
                    return Err(Diagnostic::error(
                        "E_CONC01_TASK_ESCAPE",
                        "spawned sutra cannot return `Task<T>`",
                        Some(span),
                    ));
                }
                let wrapper_stmt = if ret_ty == Ty::Unit {
                    vec![
                        HirStmt::Expr {
                            expr: call_hir,
                            span: body_or_fn.span,
                        },
                        HirStmt::Phala {
                            value: None,
                            span: body_or_fn.span,
                        },
                    ]
                } else {
                    vec![HirStmt::Phala {
                        value: Some(call_hir),
                        span: body_or_fn.span,
                    }]
                };
                let wrapper = HirExpr {
                    kind: HirExprKind::Closure {
                        params: Vec::new(),
                        ret_ty: ret_ty.clone(),
                        body: HirBlock {
                            stmts: wrapper_stmt,
                            span: body_or_fn.span,
                        },
                    },
                    ty: Ty::Sutra(Vec::new(), Box::new(ret_ty.clone())),
                    span: body_or_fn.span,
                };
                (wrapper, ret_ty, Vec::new())
            }
            _ => {
                let fn_hir = self.check_expr(body_or_fn, None)?;
                let ret_ty = match &fn_hir.ty {
                    Ty::Sutra(ps, rt) if ps.is_empty() => rt.as_ref().clone(),
                    Ty::Sutra(ps, _) => {
                        return Err(Diagnostic::error(
                            "E_TY01_ARITY",
                            format!("spawned callable expects 0 params, found {}", ps.len()),
                            Some(body_or_fn.span),
                        ));
                    }
                    other => {
                        return Err(Diagnostic::error(
                            "E_TY01_TYPE_MISMATCH",
                            format!("spawn expects block or 0-arg callable, found {other:?}"),
                            Some(body_or_fn.span),
                        ));
                    }
                };
                if ret_ty.contains_task() {
                    return Err(Diagnostic::error(
                        "E_CONC01_TASK_ESCAPE",
                        "spawned callable cannot return `Task<T>`",
                        Some(span),
                    ));
                }
                let mut free_bound = HashSet::new();
                let mut raw_free = Vec::new();
                collect_hir_expr_free_vars(&fn_hir, &free_bound, &mut raw_free);
                free_bound.clear();
                let mut captures = Vec::new();
                for (vname, vty) in raw_free {
                    if self.lowerer.const_by_name.contains_key(&vname) {
                        continue;
                    }
                    if vty.contains_task() {
                        return Err(Diagnostic::error(
                            "E_CONC01_TASK_ESCAPE",
                            format!("spawn cannot capture `Task<T>` variable `{vname}`"),
                            Some(span),
                        ));
                    }
                    if self.scope_mutated_vars.iter().any(|s| s.contains(&vname)) {
                        return Err(Diagnostic::error(
                            "E_CONC02_DATA_RACE",
                            format!(
                                "spawn cannot capture variable `{vname}` mutated in enclosing `scope`"
                            ),
                            Some(span),
                        ));
                    }
                    if !captures.iter().any(|(n, _)| n == &vname) {
                        captures.push((vname, vty));
                    }
                }
                let call_hir = HirExpr {
                    kind: HirExprKind::CallValue {
                        callee: Box::new(fn_hir),
                        args: Vec::new(),
                    },
                    ty: ret_ty.clone(),
                    span: body_or_fn.span,
                };
                let wrapper_stmt = if ret_ty == Ty::Unit {
                    vec![
                        HirStmt::Expr {
                            expr: call_hir,
                            span: body_or_fn.span,
                        },
                        HirStmt::Phala {
                            value: None,
                            span: body_or_fn.span,
                        },
                    ]
                } else {
                    vec![HirStmt::Phala {
                        value: Some(call_hir),
                        span: body_or_fn.span,
                    }]
                };
                let wrapper = HirExpr {
                    kind: HirExprKind::Closure {
                        params: Vec::new(),
                        ret_ty: ret_ty.clone(),
                        body: HirBlock {
                            stmts: wrapper_stmt,
                            span: body_or_fn.span,
                        },
                    },
                    ty: Ty::Sutra(Vec::new(), Box::new(ret_ty.clone())),
                    span: body_or_fn.span,
                };
                (wrapper, ret_ty, captures)
            }
        };

        let _ = &mut captures;
        Ok(HirExpr {
            kind: HirExprKind::Spawn {
                closure: Box::new(closure_hir),
                captures,
            },
            ty: Ty::Task(Box::new(ret_ty)),
            span,
        })
    }
}

fn ast_expr_root_ident(e: &ast::Expr) -> Option<String> {
    match &e.kind {
        ast::ExprKind::Ident(n) => Some(n.clone()),
        ast::ExprKind::RoleTagged { expr, .. }
        | ast::ExprKind::FieldAccess { base: expr, .. }
        | ast::ExprKind::Index { base: expr, .. } => ast_expr_root_ident(expr),
        _ => None,
    }
}

fn collect_ast_scope_mutations_block(blk: &ast::Block, mutated: &mut HashSet<String>) {
    for s in &blk.stmts {
        collect_ast_scope_mutations_stmt(s, mutated);
    }
}

fn collect_ast_scope_mutations_stmt(stmt: &ast::Stmt, mutated: &mut HashSet<String>) {
    match stmt {
        ast::Stmt::Let { init, .. } => collect_ast_scope_mutations_expr(init, mutated),
        ast::Stmt::Const(_) => {}
        ast::Stmt::Assign { target, value, .. } => {
            if let Some(root) = ast_expr_root_ident(target) {
                mutated.insert(root);
            }
            collect_ast_scope_mutations_expr(target, mutated);
            collect_ast_scope_mutations_expr(value, mutated);
        }
        ast::Stmt::Phala { value: Some(v), .. } | ast::Stmt::Expr { expr: v, .. } => {
            collect_ast_scope_mutations_expr(v, mutated);
        }
        ast::Stmt::Phala { value: None, .. } => {}
        ast::Stmt::Yadi {
            cond,
            then_blk,
            else_blk,
            ..
        } => {
            collect_ast_scope_mutations_expr(cond, mutated);
            collect_ast_scope_mutations_block(then_blk, mutated);
            if let Some(eb) = else_blk {
                collect_ast_scope_mutations_block(eb, mutated);
            }
        }
        ast::Stmt::Chakra { cond, body, .. } => {
            collect_ast_scope_mutations_expr(cond, mutated);
            collect_ast_scope_mutations_block(body, mutated);
        }
        ast::Stmt::Scope { body, .. } => collect_ast_scope_mutations_block(body, mutated),
    }
}

fn collect_ast_scope_mutations_expr(expr: &ast::Expr, mutated: &mut HashSet<String>) {
    match &expr.kind {
        ast::ExprKind::Call { callee, args } => {
            collect_ast_scope_mutations_expr(callee, mutated);
            let mutates_first = matches!(
                &callee.kind,
                ast::ExprKind::Ident(n) if matches!(n.as_str(), "vec_push" | "vec_pop" | "vec_clear")
            );
            for (idx, a) in args.iter().enumerate() {
                if a.role == Some(Vibhakti::Karta) || (mutates_first && idx == 0) {
                    if let Some(root) = ast_expr_root_ident(&a.expr) {
                        mutated.insert(root);
                    }
                }
                collect_ast_scope_mutations_expr(&a.expr, mutated);
            }
        }
        ast::ExprKind::RoleTagged { expr: inner, role } => {
            if *role == Vibhakti::Karta {
                if let Some(root) = ast_expr_root_ident(inner) {
                    mutated.insert(root);
                }
            }
            collect_ast_scope_mutations_expr(inner, mutated);
        }
        ast::ExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_ast_scope_mutations_expr(v, mutated);
            }
        }
        ast::ExprKind::ArrayLit(elems) => {
            for el in elems {
                collect_ast_scope_mutations_expr(el, mutated);
            }
        }
        ast::ExprKind::FieldAccess { base, .. }
        | ast::ExprKind::Unary { expr: base, .. }
        | ast::ExprKind::Cast { expr: base, .. } => {
            collect_ast_scope_mutations_expr(base, mutated);
        }
        ast::ExprKind::Index { base, index } => {
            collect_ast_scope_mutations_expr(base, mutated);
            collect_ast_scope_mutations_expr(index, mutated);
        }
        ast::ExprKind::Binary { lhs, rhs, .. } => {
            collect_ast_scope_mutations_expr(lhs, mutated);
            collect_ast_scope_mutations_expr(rhs, mutated);
        }
        ast::ExprKind::Closure { body, .. } => {
            collect_ast_scope_mutations_block(body, mutated);
        }
        ast::ExprKind::Match { scrutinee, arms } => {
            collect_ast_scope_mutations_expr(scrutinee, mutated);
            for arm in arms {
                for st in &arm.stmts {
                    collect_ast_scope_mutations_stmt(st, mutated);
                }
                if let Some(v) = &arm.value {
                    collect_ast_scope_mutations_expr(v, mutated);
                }
            }
        }
        ast::ExprKind::Spawn { .. } => {
            // Checked independently per spawned task so sibling spawns don't shadow each other's scope checks.
        }
        ast::ExprKind::Int(_, _)
        | ast::ExprKind::Float(_)
        | ast::ExprKind::Bool(_)
        | ast::ExprKind::Str(_)
        | ast::ExprKind::Bytes(_)
        | ast::ExprKind::Unit
        | ast::ExprKind::Ident(_)
        | ast::ExprKind::Path(_, _)
        | ast::ExprKind::GenericPath { .. }
        | ast::ExprKind::TypeApp { .. } => {}
    }
}

fn collect_ast_spawn_outer_mutations_block(
    blk: &ast::Block,
    bound: &mut HashSet<String>,
    mutated_outer: &mut HashSet<String>,
) {
    let mut local_bound = bound.clone();
    for s in &blk.stmts {
        collect_ast_spawn_outer_mutations_stmt(s, &mut local_bound, mutated_outer);
    }
}

fn collect_ast_spawn_outer_mutations_stmt(
    stmt: &ast::Stmt,
    local_bound: &mut HashSet<String>,
    mutated_outer: &mut HashSet<String>,
) {
    match stmt {
        ast::Stmt::Let { name, init, .. } => {
            collect_ast_spawn_outer_mutations_expr(init, local_bound, mutated_outer);
            local_bound.insert(name.clone());
        }
        ast::Stmt::Const(c) => {
            local_bound.insert(c.name.clone());
        }
        ast::Stmt::Assign { target, value, .. } => {
            if let Some(root) = ast_expr_root_ident(target) {
                if !local_bound.contains(&root) {
                    mutated_outer.insert(root);
                }
            }
            collect_ast_spawn_outer_mutations_expr(target, local_bound, mutated_outer);
            collect_ast_spawn_outer_mutations_expr(value, local_bound, mutated_outer);
        }
        ast::Stmt::Phala { value: Some(v), .. } | ast::Stmt::Expr { expr: v, .. } => {
            collect_ast_spawn_outer_mutations_expr(v, local_bound, mutated_outer);
        }
        ast::Stmt::Phala { value: None, .. } => {}
        ast::Stmt::Yadi {
            cond,
            then_blk,
            else_blk,
            ..
        } => {
            collect_ast_spawn_outer_mutations_expr(cond, local_bound, mutated_outer);
            collect_ast_spawn_outer_mutations_block(then_blk, local_bound, mutated_outer);
            if let Some(eb) = else_blk {
                collect_ast_spawn_outer_mutations_block(eb, local_bound, mutated_outer);
            }
        }
        ast::Stmt::Chakra { cond, body, .. } => {
            collect_ast_spawn_outer_mutations_expr(cond, local_bound, mutated_outer);
            collect_ast_spawn_outer_mutations_block(body, local_bound, mutated_outer);
        }
        ast::Stmt::Scope { body, .. } => {
            collect_ast_spawn_outer_mutations_block(body, local_bound, mutated_outer);
        }
    }
}

fn collect_ast_spawn_outer_mutations_expr(
    expr: &ast::Expr,
    local_bound: &HashSet<String>,
    mutated_outer: &mut HashSet<String>,
) {
    match &expr.kind {
        ast::ExprKind::Call { callee, args } => {
            collect_ast_spawn_outer_mutations_expr(callee, local_bound, mutated_outer);
            let mutates_first = matches!(
                &callee.kind,
                ast::ExprKind::Ident(n) if matches!(n.as_str(), "vec_push" | "vec_pop" | "vec_clear")
            );
            for (idx, a) in args.iter().enumerate() {
                if a.role == Some(Vibhakti::Karta) || (mutates_first && idx == 0) {
                    if let Some(root) = ast_expr_root_ident(&a.expr) {
                        if !local_bound.contains(&root) {
                            mutated_outer.insert(root);
                        }
                    }
                }
                collect_ast_spawn_outer_mutations_expr(&a.expr, local_bound, mutated_outer);
            }
        }
        ast::ExprKind::RoleTagged { expr: inner, role } => {
            if *role == Vibhakti::Karta {
                if let Some(root) = ast_expr_root_ident(inner) {
                    if !local_bound.contains(&root) {
                        mutated_outer.insert(root);
                    }
                }
            }
            collect_ast_spawn_outer_mutations_expr(inner, local_bound, mutated_outer);
        }
        ast::ExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_ast_spawn_outer_mutations_expr(v, local_bound, mutated_outer);
            }
        }
        ast::ExprKind::ArrayLit(elems) => {
            for el in elems {
                collect_ast_spawn_outer_mutations_expr(el, local_bound, mutated_outer);
            }
        }
        ast::ExprKind::FieldAccess { base, .. }
        | ast::ExprKind::Unary { expr: base, .. }
        | ast::ExprKind::Cast { expr: base, .. } => {
            collect_ast_spawn_outer_mutations_expr(base, local_bound, mutated_outer);
        }
        ast::ExprKind::Index { base, index } => {
            collect_ast_spawn_outer_mutations_expr(base, local_bound, mutated_outer);
            collect_ast_spawn_outer_mutations_expr(index, local_bound, mutated_outer);
        }
        ast::ExprKind::Binary { lhs, rhs, .. } => {
            collect_ast_spawn_outer_mutations_expr(lhs, local_bound, mutated_outer);
            collect_ast_spawn_outer_mutations_expr(rhs, local_bound, mutated_outer);
        }
        ast::ExprKind::Closure { params, body, .. } => {
            let mut b = local_bound.clone();
            for p in params {
                b.insert(p.name.clone());
            }
            collect_ast_spawn_outer_mutations_block(body, &mut b, mutated_outer);
        }
        ast::ExprKind::Match { scrutinee, arms } => {
            collect_ast_spawn_outer_mutations_expr(scrutinee, local_bound, mutated_outer);
            for arm in arms {
                let mut ab = local_bound.clone();
                if let ast::MatchPattern::Variant { bindings, .. } = &arm.pattern {
                    for b in bindings {
                        ab.insert(b.clone());
                    }
                }
                for st in &arm.stmts {
                    collect_ast_spawn_outer_mutations_stmt(st, &mut ab, mutated_outer);
                }
                if let Some(v) = &arm.value {
                    collect_ast_spawn_outer_mutations_expr(v, &ab, mutated_outer);
                }
            }
        }
        ast::ExprKind::Spawn { body_or_fn, .. } => {
            collect_ast_spawn_outer_mutations_expr(body_or_fn, local_bound, mutated_outer);
        }
        ast::ExprKind::Int(_, _)
        | ast::ExprKind::Float(_)
        | ast::ExprKind::Bool(_)
        | ast::ExprKind::Str(_)
        | ast::ExprKind::Bytes(_)
        | ast::ExprKind::Unit
        | ast::ExprKind::Ident(_)
        | ast::ExprKind::Path(_, _)
        | ast::ExprKind::GenericPath { .. }
        | ast::ExprKind::TypeApp { .. } => {}
    }
}

fn collect_hir_block_free_vars(
    blk: &HirBlock,
    bound: &mut HashSet<String>,
    free: &mut Vec<(String, Ty)>,
) {
    let mut local_bound = bound.clone();
    collect_hir_stmts_free_vars(&blk.stmts, &mut local_bound, free);
}

fn collect_hir_stmts_free_vars(
    stmts: &[HirStmt],
    local_bound: &mut HashSet<String>,
    free: &mut Vec<(String, Ty)>,
) {
    for stmt in stmts {
        match stmt {
            HirStmt::Let { name, init, .. } => {
                collect_hir_expr_free_vars(init, local_bound, free);
                local_bound.insert(name.clone());
            }
            HirStmt::Assign { target, value, .. } => {
                collect_hir_expr_free_vars(target, local_bound, free);
                collect_hir_expr_free_vars(value, local_bound, free);
            }
            HirStmt::Phala { value: Some(v), .. } | HirStmt::Expr { expr: v, .. } => {
                collect_hir_expr_free_vars(v, local_bound, free);
            }
            HirStmt::Phala { value: None, .. } => {}
            HirStmt::Yadi {
                cond,
                then_blk,
                else_blk,
                ..
            } => {
                collect_hir_expr_free_vars(cond, local_bound, free);
                collect_hir_block_free_vars(then_blk, local_bound, free);
                if let Some(eb) = else_blk {
                    collect_hir_block_free_vars(eb, local_bound, free);
                }
            }
            HirStmt::Chakra { cond, body, .. } => {
                collect_hir_expr_free_vars(cond, local_bound, free);
                collect_hir_block_free_vars(body, local_bound, free);
            }
            HirStmt::Scope { body, .. } => {
                collect_hir_block_free_vars(body, local_bound, free);
            }
        }
    }
}

fn collect_hir_expr_free_vars(
    expr: &HirExpr,
    local_bound: &HashSet<String>,
    free: &mut Vec<(String, Ty)>,
) {
    match &expr.kind {
        HirExprKind::Var(n) => {
            if !local_bound.contains(n) && !free.iter().any(|(x, _)| x == n) {
                free.push((n.clone(), expr.ty.clone()));
            }
        }
        HirExprKind::RoleTagged { expr: inner, .. }
        | HirExprKind::FieldAccess { base: inner, .. }
        | HirExprKind::Unary { expr: inner, .. }
        | HirExprKind::Cast { expr: inner, .. } => {
            collect_hir_expr_free_vars(inner, local_bound, free);
        }
        HirExprKind::Index { base, index } => {
            collect_hir_expr_free_vars(base, local_bound, free);
            collect_hir_expr_free_vars(index, local_bound, free);
        }
        HirExprKind::Binary { lhs, rhs, .. } => {
            collect_hir_expr_free_vars(lhs, local_bound, free);
            collect_hir_expr_free_vars(rhs, local_bound, free);
        }
        HirExprKind::CallSutra { args, .. }
        | HirExprKind::CallExtern { args, .. }
        | HirExprKind::CallBuiltin { args, .. } => {
            for a in args {
                collect_hir_expr_free_vars(&a.expr, local_bound, free);
            }
        }
        HirExprKind::CallValue { callee, args } => {
            collect_hir_expr_free_vars(callee, local_bound, free);
            for a in args {
                collect_hir_expr_free_vars(&a.expr, local_bound, free);
            }
        }
        HirExprKind::ConstructVariant { args, .. } | HirExprKind::ArrayLit(args) => {
            for a in args {
                collect_hir_expr_free_vars(a, local_bound, free);
            }
        }
        HirExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_hir_expr_free_vars(v, local_bound, free);
            }
        }
        HirExprKind::Closure { params, body, .. } => {
            let mut b = local_bound.clone();
            for (pn, _, _) in params {
                b.insert(pn.clone());
            }
            collect_hir_block_free_vars(body, &mut b, free);
        }
        HirExprKind::Spawn { captures, .. } => {
            for (cn, cty) in captures {
                if !local_bound.contains(cn) && !free.iter().any(|(x, _)| x == cn) {
                    free.push((cn.clone(), cty.clone()));
                }
            }
        }
        HirExprKind::Match { scrutinee, arms } => {
            collect_hir_expr_free_vars(scrutinee, local_bound, free);
            for arm in arms {
                let mut ab = local_bound.clone();
                if let HirMatchPattern::Variant { bindings, .. } = &arm.pattern {
                    for (bn, _) in bindings {
                        ab.insert(bn.clone());
                    }
                }
                collect_hir_stmts_free_vars(&arm.stmts, &mut ab, free);
                if let Some(v) = &arm.value {
                    collect_hir_expr_free_vars(v, &ab, free);
                }
            }
        }
        HirExprKind::Int(_)
        | HirExprKind::Float(_)
        | HirExprKind::Bool(_)
        | HirExprKind::Str(_)
        | HirExprKind::Bytes(_)
        | HirExprKind::Unit => {}
    }
}

fn match_builtin(name: &str) -> Option<BuiltinKind> {
    match name {
        "print" => Some(BuiltinKind::Print),
        "println" => Some(BuiltinKind::Println),
        "read_file" => Some(BuiltinKind::ReadFile),
        "write_file" => Some(BuiltinKind::WriteFile),
        "file_exists" => Some(BuiltinKind::FileExists),
        "append_file" => Some(BuiltinKind::AppendFile),
        "delete_file" => Some(BuiltinKind::DeleteFile),
        "create_dir" => Some(BuiltinKind::CreateDir),
        "json_validate" => Some(BuiltinKind::JsonValidate),
        "json_has" => Some(BuiltinKind::JsonHas),
        "json_get" => Some(BuiltinKind::JsonGet),
        "json_set" => Some(BuiltinKind::JsonSet),
        "json_quote" => Some(BuiltinKind::JsonQuote),
        "json_parse_raw" => Some(BuiltinKind::JsonParseRaw),
        "json_field_raw" => Some(BuiltinKind::JsonFieldRaw),
        "json_serialize_map" => Some(BuiltinKind::JsonSerializeMap),
        "http_request_raw" => Some(BuiltinKind::HttpRequest),
        "pqc_sha3_256" => Some(BuiltinKind::PqcSha3_256),
        "pqc_sha3_512" => Some(BuiltinKind::PqcSha3_512),
        "pqc_ct_eq" => Some(BuiltinKind::PqcCtEq),
        "pqc_kem_pk" => Some(BuiltinKind::PqcKemPk),
        "pqc_kem_sk" => Some(BuiltinKind::PqcKemSk),
        "pqc_kem_encaps" => Some(BuiltinKind::PqcKemEncaps),
        "pqc_kem_ct" => Some(BuiltinKind::PqcKemCt),
        "pqc_kem_ss" => Some(BuiltinKind::PqcKemSs),
        "pqc_kem_decaps" => Some(BuiltinKind::PqcKemDecaps),
        "pqc_sign_pk" => Some(BuiltinKind::PqcSignPk),
        "pqc_sign_sk" => Some(BuiltinKind::PqcSignSk),
        "pqc_sign" => Some(BuiltinKind::PqcSign),
        "pqc_sign_verify" => Some(BuiltinKind::PqcSignVerify),
        "pqc_hybrid_pk" => Some(BuiltinKind::PqcHybridPk),
        "pqc_hybrid_sk" => Some(BuiltinKind::PqcHybridSk),
        "pqc_hybrid_sign" => Some(BuiltinKind::PqcHybridSign),
        "pqc_hybrid_verify" => Some(BuiltinKind::PqcHybridVerify),
        "pqc_kdf" => Some(BuiltinKind::PqcKdf),
        "pqc_aead_seal" => Some(BuiltinKind::PqcAeadSeal),
        "pqc_aead_verify" => Some(BuiltinKind::PqcAeadVerify),
        "pqc_aead_open" => Some(BuiltinKind::PqcAeadOpen),
        "pqc_aead_seal_ad" => Some(BuiltinKind::PqcAeadSealAd),
        "pqc_aead_verify_ad" => Some(BuiltinKind::PqcAeadVerifyAd),
        "pqc_aead_open_ad" => Some(BuiltinKind::PqcAeadOpenAd),
        "pqc_hmac_sha3_256" => Some(BuiltinKind::PqcHmacSha3_256),
        "vec_new" => Some(BuiltinKind::VecNew),
        "vec_with_capacity" => Some(BuiltinKind::VecWithCapacity),
        "vec_push" => Some(BuiltinKind::VecPush),
        "vec_pop" => Some(BuiltinKind::VecPop),
        "vec_clear" => Some(BuiltinKind::VecClear),
        "vec_len" => Some(BuiltinKind::VecLen),
        "vec_get" => Some(BuiltinKind::VecGet),
        "map_new" => Some(BuiltinKind::MapNew),
        "map_insert" => Some(BuiltinKind::MapInsert),
        "map_get" => Some(BuiltinKind::MapGet),
        "map_get_or" => Some(BuiltinKind::MapGetOr),
        "map_remove" => Some(BuiltinKind::MapRemove),
        "map_contains" => Some(BuiltinKind::MapContains),
        "map_len" => Some(BuiltinKind::MapLen),
        "map_keys" => Some(BuiltinKind::MapKeys),
        "map_values" => Some(BuiltinKind::MapValues),
        "set_new" => Some(BuiltinKind::SetNew),
        "set_insert" => Some(BuiltinKind::SetInsert),
        "set_remove" => Some(BuiltinKind::SetRemove),
        "set_contains" => Some(BuiltinKind::SetContains),
        "set_len" => Some(BuiltinKind::SetLen),
        "set_values" => Some(BuiltinKind::SetValues),
        "str_len" => Some(BuiltinKind::StrLen),
        "str_concat" => Some(BuiltinKind::StrConcat),
        "str_contains" => Some(BuiltinKind::StrContains),
        "str_starts_with" => Some(BuiltinKind::StrStartsWith),
        "str_ends_with" => Some(BuiltinKind::StrEndsWith),
        "str_replace" => Some(BuiltinKind::StrReplace),
        "str_trim" => Some(BuiltinKind::StrTrim),
        "str_split" => Some(BuiltinKind::StrSplit),
        "str_slice" => Some(BuiltinKind::StrSlice),
        "str_index_of" => Some(BuiltinKind::StrIndexOf),
        "parse_i64" => Some(BuiltinKind::ParseI64),
        "i64_to_str" => Some(BuiltinKind::I64ToStr),
        "f64_to_str" => Some(BuiltinKind::F64ToStr),
        "bytes_from_str" => Some(BuiltinKind::BytesFromStr),
        "bytes_to_str" => Some(BuiltinKind::BytesToStr),
        "bytes_to_hex" => Some(BuiltinKind::BytesToHex),
        "bytes_from_hex" => Some(BuiltinKind::BytesFromHex),
        "bytes_len" => Some(BuiltinKind::BytesLen),
        "bytes_get" => Some(BuiltinKind::BytesGet),
        "panic" => Some(BuiltinKind::Panic),
        "chan" => Some(BuiltinKind::ChanNew),
        "send" => Some(BuiltinKind::ChanSend),
        "recv" => Some(BuiltinKind::ChanRecv),
        "join" => Some(BuiltinKind::TaskJoin),
        "yield_task" => Some(BuiltinKind::YieldTask),
        "clock_now_ns" => Some(BuiltinKind::ClockNowNs),
        "rng_i64" => Some(BuiltinKind::RngI64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vyak_parser::parse_source;
    use vyak_span::FileId;

    #[test]
    fn ty01_rejects_implicit_numeric_conversion() {
        let src = r#"
            sutra main() -> i64 {
                let a: i32 = 10;
                let b: i64 = 20;
                phala a + b;
            }
        "#;
        let prog = parse_source(FileId(0), src).expect("parse");
        let err = lower_program(&prog).expect_err("must reject i32 + i64");
        assert_eq!(err.code, "E_TY01_NO_IMPLICIT_CAST");
    }

    #[test]
    fn ty01_allows_explicit_as_cast() {
        let src = r#"
            sutra main() -> i64 {
                let a: i32 = 10;
                let b: i64 = 20;
                phala (a as i64) + b;
            }
        "#;
        let prog = parse_source(FileId(0), src).expect("parse");
        lower_program(&prog).expect("explicit cast succeeds");
    }

    #[test]
    fn ty02_anuvritti_missing_and_duplicate() {
        let missing = r#"
            sutra child(@anuvritti cfg:karana: i64) -> i64 { phala cfg; }
            sutra main() -> i64 { phala child(); }
        "#;
        let p1 = parse_source(FileId(0), missing).expect("parse");
        assert_eq!(lower_program(&p1).unwrap_err().code, "E_TY02_ANUVRITTI");

        let dup = r#"
            sutra child(@anuvritti cfg:karana: i64) -> i64 { phala cfg; }
            sutra main() -> i64 {
                let @anuvritti cfg: i64 = 1;
                let @anuvritti cfg: i64 = 2;
                phala child();
            }
        "#;
        let p2 = parse_source(FileId(0), dup).expect("parse");
        assert_eq!(lower_program(&p2).unwrap_err().code, "E_TY02_ANUVRITTI");
    }

    #[test]
    fn ty03_bitmask_inline_and_spilled() {
        let inline = Bitmask::from_indices(8, &[1, 3]);
        assert!(matches!(inline, Bitmask::Inline(0b1010)));
        let sup_inline = Bitmask::from_indices(8, &[0, 1, 2, 3]);
        assert!(inline.is_subset_of(&sup_inline));
        assert!(!sup_inline.is_subset_of(&inline));

        let spilled = Bitmask::from_indices(130, &[2, 65, 129]);
        assert!(matches!(spilled, Bitmask::Spilled(ref v) if v.len() == 3));
        let sup_spilled = Bitmask::from_indices(130, &[2, 65, 100, 129]);
        assert!(spilled.is_subset_of(&sup_spilled));
        assert!(!sup_spilled.is_subset_of(&spilled));
    }

    #[test]
    fn ty04_paribhasha_dispatch_and_ambiguity() {
        let src = r#"
            const ENABLE_FAST: bool = true;
            pratyahara Shape { Circle(f64), Rect(f64, f64) }

            sutra eval(s:karana: _) -> i64 { phala 1; }
            sutra eval(s:karana: Shape) -> i64 { phala 2; }
            @priority(5)
            pratishedha(ENABLE_FAST)
            apavada
            sutra eval(s:karana: Shape) -> i64 { phala 3; }

            sutra main() -> i64 {
                let c = Shape::Circle(1.0);
                phala eval(c:karana);
            }
        "#;
        let prog = parse_source(FileId(0), src).expect("parse");
        let hir = lower_program(&prog).expect("dispatch resolves");
        // Verify main calls SutraId(2) (the apavada + priority(5) overload)
        let main = hir.sutras.iter().find(|s| s.name == "main").unwrap();
        if let HirStmt::Phala { value: Some(e), .. } = &main.body.stmts[1] {
            if let HirExprKind::CallSutra { sutra_id, .. } = e.kind {
                assert_eq!(sutra_id, SutraId(2));
            } else {
                panic!("expected CallSutra");
            }
        } else {
            panic!("expected Phala");
        }

        let ambig = r#"
            @priority(5)
            sutra f(x:karma: i64) -> i64 { phala x; }
            @priority(5)
            sutra f(x:karma: i64) -> i64 { phala x + 1; }
            sutra main() -> i64 { phala f(1); }
        "#;
        let p_amb = parse_source(FileId(0), ambig).expect("parse");
        assert_eq!(
            lower_program(&p_amb).unwrap_err().code,
            "E_TY04_AMBIGUOUS_DISPATCH"
        );
    }

    #[test]
    fn ty04_pratishedha_false_and_later_lexical_tie_break() {
        let src = r#"
            const USE_V2: bool = false;
            sutra calc(x:karma: i64) -> i64 { phala x + 1; }
            sutra calc(x:karma: i64) -> i64 { phala x + 2; }
            pratishedha(USE_V2)
            sutra calc(x:karma: i64) -> i64 { phala x + 3; }

            sutra main() -> i64 {
                phala calc(10);
            }
        "#;
        let prog = parse_source(FileId(0), src).expect("parse");
        let hir = lower_program(&prog).expect("resolves");
        let main = hir.sutras.iter().find(|s| s.name == "main").unwrap();
        if let HirStmt::Phala { value: Some(e), .. } = &main.body.stmts[0] {
            if let HirExprKind::CallSutra { sutra_id, .. } = e.kind {
                // SutraId(2) filtered out by pratishedha(false); SutraId(1) beats SutraId(0) by later lexical order
                assert_eq!(sutra_id, SutraId(1));
            } else {
                panic!("expected CallSutra");
            }
        } else {
            panic!("expected Phala");
        }
    }

    #[test]
    fn golden_ty_phase_contract() {
        let src = r#"
            pratyahara TokenMask { Alpha, Beta, Gamma }

            sutra scaled(@anuvritti ctx:karana: i64, v:karma: i64) -> i64 {
                phala v * ctx;
            }

            sutra pick(x:karma: i64) -> i64 { phala x + 1; }
            @priority(10)
            apavada
            sutra pick(x:karma: i64) -> i64 { phala x + 10; }

            sutra main() -> i64 {
                let @anuvritti ctx: i64 = 3;
                let f: f64 = pick(2:karma) as f64;
                let m: TokenMask = TokenMask::Alpha;
                phala scaled((f as i64):karma);
            }
        "#;
        let prog = parse_source(FileId(0), src).expect("parse TY golden");
        let hir = lower_program(&prog).expect("lower TY golden");
        assert_eq!(hir.pratyaharas.len(), 1);
        assert_eq!(hir.pratyaharas[0].name, "TokenMask");
        let main = hir.sutras.iter().find(|s| s.name == "main").unwrap();
        assert_eq!(main.ret_ty, Ty::I64);
        assert_eq!(main.body.stmts.len(), 4);

        let bad_cast = "sutra main() -> i64 { let f: f64 = 1.5; phala f; }";
        let err = lower_program(&parse_source(FileId(0), bad_cast).unwrap()).unwrap_err();
        assert_eq!(err.code, "E_TY01_RETURN_MISMATCH");
    }

    #[test]
    fn refinement_and_contract_hir_typing_and_scoping() {
        let src = r#"
            type Port = i64 where self >= 1 && self <= 65535;
            type NonEmptyStr = str where len(self) > 0;

            @pure
            @requires(b > 0)
            @ensures(result >= 0 && result <= a)
            sutra safe_div(a:karma: i64, b:karma: i64) -> i64 {
                let result: i64 = a / b;
                phala result;
            }

            sutra use_port(p:karma: Port, s:karana: NonEmptyStr) -> Port {
                let n: i64 = len(s);
                phala p + (n - n);
            }
        "#;
        let prog = parse_source(FileId(0), src).expect("parse");
        let hir = lower_program(&prog).expect("hir");
        assert_eq!(hir.refinements.len(), 2);
        assert_eq!(hir.refinements[0].name, "Port");
        assert_eq!(hir.sutras[0].requires.len(), 1);
        assert_eq!(hir.sutras[0].ensures.len(), 1);
        assert_eq!(hir.sutras[1].params[0].ref_id, Some(0));
        assert_eq!(hir.sutras[1].params[1].ref_id, Some(1));
        assert_eq!(hir.sutras[1].ret_ref_id, Some(0));

        // Non-bool @requires predicate must fail E_TY01_TYPE_MISMATCH
        let bad_req = r#"
            @requires(a + 1)
            sutra f(a:karma: i64) -> i64 { phala a; }
        "#;
        assert_eq!(
            lower_program(&parse_source(FileId(0), bad_req).unwrap())
                .unwrap_err()
                .code,
            "E_TY01_TYPE_MISMATCH"
        );
    }

    #[test]
    fn conc_hir_scope_spawn_chan_and_e_conc01_e_conc02() {
        let valid = r#"
            sutra main() -> i64 {
                let ch: Chan<i64> = chan<i64>(2);
                scope {
                    let t: Task<i64> = spawn {
                        send(ch:karana, 21:karma);
                        phala 21;
                    };
                    let v: i64 = recv(ch:karana);
                    phala;
                }
                phala 0;
            }
        "#;
        let _ = valid;
        let valid_clean = r#"
            sutra helper(x:karma: i64) -> i64 { phala x + 1; }
            sutra main() -> i64 {
                let ch: Chan<i64> = chan<i64>(2);
                let out: i64 = 0;
                scope {
                    let t = spawn {
                        send(ch:karana, helper(20:karma):karma);
                        phala 21;
                    };
                    out = recv(ch:karana) + join(t:karma);
                }
                phala out;
            }
        "#;
        let hir = lower_program(&parse_source(FileId(0), valid_clean).unwrap())
            .expect("valid scope+spawn+chan+join lowers");
        let main = hir.sutras.iter().find(|s| s.name == "main").unwrap();
        assert!(main
            .body
            .stmts
            .iter()
            .any(|s| matches!(s, HirStmt::Scope { .. })));

        // E_CONC01: spawn outside scope
        let outside = "sutra main() -> i64 { let t = spawn { phala 1; }; phala join(t:karma); }";
        assert_eq!(
            lower_program(&parse_source(FileId(0), outside).unwrap())
                .unwrap_err()
                .code,
            "E_CONC01_TASK_ESCAPE"
        );

        // E_CONC01: returning Task<T> from sutra
        let ret_task = r#"
            sutra leak() -> Task<i64> {
                scope {
                    let t = spawn { phala 1; };
                    phala t;
                }
            }
        "#;
        assert_eq!(
            lower_program(&parse_source(FileId(0), ret_task).unwrap())
                .unwrap_err()
                .code,
            "E_CONC01_TASK_ESCAPE"
        );

        // E_CONC02: mutating outer variable inside spawn
        let mut_in_spawn = r#"
            sutra main() -> i64 {
                let x: i64 = 0;
                scope {
                    let t = spawn { x = 1; };
                    join(t:karma);
                }
                phala x;
            }
        "#;
        assert_eq!(
            lower_program(&parse_source(FileId(0), mut_in_spawn).unwrap())
                .unwrap_err()
                .code,
            "E_CONC02_DATA_RACE"
        );

        // E_CONC02: sharing variable mutated in enclosing scope with spawn
        let shared_mut = r#"
            sutra main() -> i64 {
                let x: i64 = 0;
                scope {
                    let t = spawn { println(x:karana); };
                    x = 2;
                    join(t:karma);
                }
                phala x;
            }
        "#;
        assert_eq!(
            lower_program(&parse_source(FileId(0), shared_mut).unwrap())
                .unwrap_err()
                .code,
            "E_CONC02_DATA_RACE"
        );
    }
}
