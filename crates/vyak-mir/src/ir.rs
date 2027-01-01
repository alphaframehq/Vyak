use vyak_hir::{
    BuiltinKind, GanaId, HirConst, HirExternSutra, HirPratyahara, PratyaharaId, SutraId, Ty,
};
use vyak_lexer::Vibhakti;
use vyak_parser::ast::{BinaryOp, UnaryOp};
use vyak_span::Span;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocSlot {
    Stack,
    Arena,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContractKind {
    Refinement,
    Requires,
    Ensures,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MirRefinement {
    pub id: usize,
    pub name: String,
    pub base_ty: Ty,
    pub parent_id: Option<usize>,
    pub is_secret: bool,
    pub predicate: MirExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MirProgram {
    pub ganas: Vec<MirGana>,
    pub pratyaharas: Vec<HirPratyahara>,
    pub refinements: Vec<MirRefinement>,
    pub consts: Vec<HirConst>,
    pub extern_sutras: Vec<HirExternSutra>,
    pub sutras: Vec<MirSutra>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MirGana {
    pub id: GanaId,
    pub name: String,
    pub fields: Vec<(String, Ty)>,
    pub field_ref_ids: Vec<(String, Option<usize>)>,
    pub is_closure_env: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MirLocal {
    pub name: String,
    pub ty: Ty,
    pub slot: AllocSlot,
    pub is_secret: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MirParam {
    pub is_anuvritti: bool,
    pub is_secret: bool,
    pub name: String,
    pub role: Vibhakti,
    pub ty: Ty,
    pub ref_id: Option<usize>,
    pub span: Span,
}

impl MirParam {
    /// Returns true when this secret parameter is owned by the callee (`:karta`, `:karma`,
    /// `:sampradana`) rather than immutably borrowed (`:karana`, `:apadana`), meaning its
    /// backing heap storage should be zeroized before the callee returns if not returned.
    pub fn is_owned_secret(&self) -> bool {
        self.is_secret && !matches!(self.role, Vibhakti::Karana | Vibhakti::Apadana)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MirSutra {
    pub id: SutraId,
    pub name: String,
    pub declared_effects: Option<Vec<String>>,
    pub params: Vec<MirParam>,
    pub ret_ty: Ty,
    pub ret_ref_id: Option<usize>,
    pub ret_is_secret: bool,
    pub requires: Vec<MirExpr>,
    pub ensures: Vec<MirExpr>,
    pub locals: Vec<MirLocal>,
    pub body: MirBlock,
    pub is_closure_fn: bool,
    pub captured_roles: Vec<(String, Vibhakti, Ty)>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MirBlock {
    pub nodes: Vec<MirDagNode>,
    pub dag: MirDag,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MirDag {
    pub node_count: usize,
    pub edges: Vec<(usize, usize)>,
    pub topo_order: Vec<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessRole {
    Def,
    KartaWrite,
    KarmaMove,
    SampradanaMove,
    KaranaRead,
    ApadanaSubView,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarAccess {
    pub name: String,
    pub role: AccessRole,
    pub sub_view_source: Option<String>,
    pub ty: Ty,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MirDagNode {
    pub decl_idx: usize,
    pub stmt: MirStmt,
    pub accesses: Vec<VarAccess>,
    pub is_effectful: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum MirStmt {
    Let {
        name: String,
        role: Option<Vibhakti>,
        ty: Ty,
        is_secret: bool,
        ref_id: Option<usize>,
        init: MirExpr,
        span: Span,
    },
    Assign {
        target: MirExpr,
        target_ref_id: Option<usize>,
        value: MirExpr,
        span: Span,
    },
    Phala {
        value: Option<MirExpr>,
        span: Span,
    },
    Yadi {
        cond: MirExpr,
        then_blk: MirBlock,
        else_blk: Option<MirBlock>,
        span: Span,
    },
    Chakra {
        cond: MirExpr,
        body: MirBlock,
        span: Span,
    },
    Expr {
        expr: MirExpr,
        span: Span,
    },
    Assert {
        kind: ContractKind,
        cond: MirExpr,
        message: String,
        span: Span,
    },
    Scope {
        body: MirBlock,
        span: Span,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct MirExpr {
    pub kind: MirExprKind,
    pub ty: Ty,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MirCallArg {
    pub expr: MirExpr,
    pub role: Vibhakti,
    pub is_implicit_temp: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum MirExprKind {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
    Unit,
    Var(String),
    RoleTagged {
        expr: Box<MirExpr>,
        role: Vibhakti,
    },
    CallSutra {
        sutra_id: SutraId,
        args: Vec<MirCallArg>,
    },
    CallExtern {
        extern_id: usize,
        name: String,
        args: Vec<MirCallArg>,
    },
    CallBuiltin {
        builtin: BuiltinKind,
        args: Vec<MirCallArg>,
    },
    CallClosure {
        callee: Box<MirExpr>,
        args: Vec<MirCallArg>,
    },
    MakeClosure {
        fn_id: SutraId,
        env_gana: GanaId,
        captures: Vec<(String, Vibhakti, Ty)>,
    },
    ConstructVariant {
        pratyahara: PratyaharaId,
        variant_idx: usize,
        args: Vec<MirExpr>,
    },
    VariantTag(Box<MirExpr>),
    VariantField {
        expr: Box<MirExpr>,
        field_idx: usize,
    },
    StructLit {
        gana: GanaId,
        fields: Vec<(String, MirExpr)>,
    },
    ArrayLit(Vec<MirExpr>),
    FieldAccess {
        base: Box<MirExpr>,
        field: String,
    },
    Index {
        base: Box<MirExpr>,
        index: Box<MirExpr>,
    },
    Unary {
        op: UnaryOp,
        expr: Box<MirExpr>,
    },
    Binary {
        op: BinaryOp,
        lhs: Box<MirExpr>,
        rhs: Box<MirExpr>,
    },
    Cast {
        expr: Box<MirExpr>,
        target_ty: Ty,
    },
    Spawn {
        fn_id: SutraId,
        env_gana: GanaId,
        captures: Vec<(String, Vibhakti, Ty)>,
    },
}
