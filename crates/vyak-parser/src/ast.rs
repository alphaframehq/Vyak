use vyak_lexer::{PrimType, Vibhakti};
use vyak_span::Span;

#[derive(Debug, Clone, PartialEq)]
pub struct Program {
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Import(ImportDecl),
    Sutra(SutraDecl),
    ExternSutra(ExternSutraDecl),
    Gana(GanaDecl),
    Pratyahara(PratyaharaDecl),
    Const(ConstDecl),
    TypeAlias(TypeAliasDecl),
}

#[derive(Debug, Clone, PartialEq)]
pub struct TypeAliasDecl {
    pub name: String,
    pub base_ty: TypeExpr,
    pub predicate: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ImportDecl {
    pub path: String,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExternSutraDecl {
    pub abi: String,
    pub name: String,
    pub params: Vec<Param>,
    pub ret_ty: TypeExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SutraDecl {
    pub name: String,
    pub type_params: Vec<String>,
    pub is_apavada: bool,
    pub priority: Option<i64>,
    pub pratishedha: Option<Expr>,
    /// Optional explicit effect signature (`Some(vec![])` for `@pure`, `Some([...])` for `@cap(...)`).
    pub effects: Option<Vec<String>>,
    pub requires: Vec<Expr>,
    pub ensures: Vec<Expr>,
    pub params: Vec<Param>,
    pub ret_ty: TypeExpr,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Param {
    pub is_anuvritti: bool,
    pub is_secret: bool,
    pub name: String,
    pub role: Option<Vibhakti>,
    pub ty: TypeExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GanaDecl {
    pub name: String,
    pub type_params: Vec<String>,
    pub fields: Vec<FieldDecl>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FieldDecl {
    pub name: String,
    pub ty: TypeExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PratyaharaDecl {
    pub name: String,
    pub type_params: Vec<String>,
    pub variants: Vec<VariantDecl>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VariantDecl {
    pub name: String,
    pub fields: Vec<TypeExpr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConstDecl {
    pub name: String,
    pub ty: TypeExpr,
    pub value: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TypeExpr {
    pub kind: TypeKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TypeKind {
    Prim(PrimType),
    Named(String),
    Generic { name: String, args: Vec<TypeExpr> },
    Vec(Box<TypeExpr>),
    Array(Box<TypeExpr>, usize),
    Sutra(Vec<TypeExpr>, Box<TypeExpr>),
    Secret(Box<TypeExpr>),
    Wildcard,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub stmts: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    Let {
        is_anuvritti: bool,
        is_secret: bool,
        name: String,
        role: Option<Vibhakti>,
        ty: Option<TypeExpr>,
        init: Expr,
        span: Span,
    },
    Const(ConstDecl),
    Assign {
        target: Expr,
        value: Expr,
        span: Span,
    },
    Phala {
        value: Option<Expr>,
        span: Span,
    },
    Yadi {
        cond: Expr,
        then_blk: Block,
        else_blk: Option<Block>,
        span: Span,
    },
    Chakra {
        cond: Expr,
        body: Block,
        span: Span,
    },
    Expr {
        expr: Expr,
        span: Span,
    },
    Scope {
        body: Block,
        span: Span,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ExprKind {
    Int(i64, Option<vyak_lexer::IntSuffix>),
    Float(f64),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
    Unit,
    Ident(String),
    Path(String, String),
    GenericPath {
        base: String,
        type_args: Vec<TypeExpr>,
        member: String,
    },
    TypeApp {
        name: String,
        type_args: Vec<TypeExpr>,
    },
    RoleTagged {
        expr: Box<Expr>,
        role: Vibhakti,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<CallArg>,
    },
    StructLit {
        name: String,
        type_args: Vec<TypeExpr>,
        fields: Vec<(String, Expr)>,
    },
    ArrayLit(Vec<Expr>),
    FieldAccess {
        base: Box<Expr>,
        field: String,
    },
    Index {
        base: Box<Expr>,
        index: Box<Expr>,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Cast {
        expr: Box<Expr>,
        ty: TypeExpr,
    },
    Closure {
        params: Vec<ClosureParam>,
        ret_ty: Option<TypeExpr>,
        body: Block,
    },
    Match {
        scrutinee: Box<Expr>,
        arms: Vec<MatchArm>,
    },
    Spawn {
        body_or_fn: Box<Expr>,
        is_block: bool,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct MatchArm {
    pub pattern: MatchPattern,
    pub stmts: Vec<Stmt>,
    pub value: Option<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum MatchPattern {
    Variant {
        union_name: Option<String>,
        variant: String,
        bindings: Vec<String>,
        span: Span,
    },
    Int(i64, Span),
    Bool(bool, Span),
    Wildcard(Span),
}

#[derive(Debug, Clone, PartialEq)]
pub struct CallArg {
    pub expr: Expr,
    pub role: Option<Vibhakti>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ClosureParam {
    pub name: String,
    pub role: Option<Vibhakti>,
    pub ty: Option<TypeExpr>,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}
