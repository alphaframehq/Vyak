//! WebAssembly Component Model (WIT — WebAssembly Interface Types) generator, strict parser,
//! and Canonical ABI binding emitter (`#![forbid(unsafe_code)]`).
//!
//! Enables zero-overhead cross-language Wasm interop across Rust, C/C++, JavaScript, and Python
//! libraries exposing standard `.wit` interfaces.

use vyak_hir::Ty;
use vyak_mir::effect::{verify_program_effects, CAP_CLOCK, CAP_FS, CAP_IO, CAP_NET, CAP_RNG};
use vyak_mir::MirProgram;
use vyak_span::Diagnostic;

/// Parsed WIT type expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitType {
    Bool,
    S8,
    S16,
    S32,
    S64,
    U8,
    U16,
    U32,
    U64,
    F32,
    F64,
    Char,
    String,
    List(Box<WitType>),
    Option(Box<WitType>),
    Result {
        ok: Option<Box<WitType>>,
        err: Option<Box<WitType>>,
    },
    Named(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitParam {
    pub name: String,
    pub ty: WitType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitFunc {
    pub name: String,
    pub params: Vec<WitParam>,
    pub result: Option<WitType>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitRecord {
    pub name: String,
    pub fields: Vec<WitParam>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitVariantCase {
    pub name: String,
    pub payload: Option<WitType>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitVariant {
    pub name: String,
    pub cases: Vec<WitVariantCase>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitInterface {
    pub name: String,
    pub records: Vec<WitRecord>,
    pub variants: Vec<WitVariant>,
    pub funcs: Vec<WitFunc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitWorld {
    pub name: String,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
}

/// Top-level parsed `.wit` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitDocument {
    pub package: Option<String>,
    pub interfaces: Vec<WitInterface>,
    pub worlds: Vec<WitWorld>,
}

/// Maps a Vyak HIR type to its canonical WIT representation.
pub fn vyak_ty_to_wit(ty: &Ty, mir: &MirProgram) -> String {
    match ty {
        Ty::Bool => "bool".into(),
        Ty::I32 => "s32".into(),
        Ty::I64 => "s64".into(),
        Ty::U32 => "u32".into(),
        Ty::U64 => "u64".into(),
        Ty::F64 => "f64".into(),
        Ty::Str => "string".into(),
        Ty::Bytes => "list<u8>".into(),
        Ty::Unit => "tuple<>".into(),
        Ty::Vec(inner) | Ty::Array(inner, _) | Ty::Set(inner) => {
            format!("list<{}>", vyak_ty_to_wit(inner, mir))
        }
        Ty::Map(k, v) => {
            format!(
                "list<tuple<{}, {}>>",
                vyak_ty_to_wit(k, mir),
                vyak_ty_to_wit(v, mir)
            )
        }
        Ty::Gana(gid) => mir
            .ganas
            .get(gid.0)
            .map(|g| to_kebab(&g.name))
            .unwrap_or_else(|| "unknown-record".into()),
        Ty::Pratyahara(pid) | Ty::PratyaharaVariant(pid, _) => mir
            .pratyaharas
            .get(pid.0)
            .map(|p| to_kebab(&p.name))
            .unwrap_or_else(|| "unknown-variant".into()),
        Ty::Chan(_) | Ty::Task(_) | Ty::Sutra(_, _) | Ty::Wildcard => "s64".into(),
    }
}

/// Generates a deterministic WIT interface and capability world for a compiled `MirProgram`.
///
/// # Examples
/// ```
/// use vyak_codegen_llvm::wit::{emit_wit_for_mir, parse_wit};
///
/// let mir = vyak_mir::MirProgram {
///     ganas: vec![], pratyaharas: vec![], refinements: vec![], consts: vec![], extern_sutras: vec![], sutras: vec![],
/// };
/// let wit_src = emit_wit_for_mir("demo", &mir).unwrap();
/// assert!(wit_src.contains("package vyak:demo@0.1.0;"));
/// let parsed = parse_wit(&wit_src).unwrap();
/// assert_eq!(parsed.package.as_deref(), Some("vyak:demo@0.1.0"));
/// ```
pub fn emit_wit_for_mir(pkg_name: &str, mir: &MirProgram) -> Result<String, Diagnostic> {
    let eff = verify_program_effects(mir)?;
    let clean_pkg = to_kebab(pkg_name);
    let mut out = format!("package vyak:{clean_pkg}@0.1.0;\n\ninterface exports {{\n");

    for g in &mir.ganas {
        if g.is_closure_env {
            continue;
        }
        out.push_str(&format!("  record {} {{\n", to_kebab(&g.name)));
        for (idx, (fname, fty)) in g.fields.iter().enumerate() {
            let comma = if idx + 1 < g.fields.len() { "," } else { "" };
            out.push_str(&format!(
                "    {}: {}{comma}\n",
                to_kebab(fname),
                vyak_ty_to_wit(fty, mir)
            ));
        }
        out.push_str("  }\n\n");
    }

    for p in &mir.pratyaharas {
        out.push_str(&format!("  variant {} {{\n", to_kebab(&p.name)));
        for (idx, v) in p.variants.iter().enumerate() {
            let comma = if idx + 1 < p.variants.len() { "," } else { "" };
            if v.fields.is_empty() {
                out.push_str(&format!("    {}{comma}\n", to_kebab(&v.name)));
            } else {
                let ts: Vec<String> = v.fields.iter().map(|ft| vyak_ty_to_wit(ft, mir)).collect();
                if ts.len() == 1 {
                    out.push_str(&format!("    {}({}){comma}\n", to_kebab(&v.name), ts[0]));
                } else {
                    out.push_str(&format!(
                        "    {}(tuple<{}>){comma}\n",
                        to_kebab(&v.name),
                        ts.join(", ")
                    ));
                }
            }
        }
        out.push_str("  }\n\n");
    }

    for s in &mir.sutras {
        if s.is_closure_fn || s.name.contains("__mono_") {
            continue;
        }
        let params: Vec<String> = s
            .params
            .iter()
            .map(|p| format!("{}: {}", to_kebab(&p.name), vyak_ty_to_wit(&p.ty, mir)))
            .collect();
        let ret = if s.ret_ty == Ty::Unit {
            String::new()
        } else {
            format!(" -> {}", vyak_ty_to_wit(&s.ret_ty, mir))
        };
        out.push_str(&format!(
            "  {}: func({}){ret};\n",
            to_kebab(&s.name),
            params.join(", ")
        ));
    }

    out.push_str("}\n\nworld component {\n");
    if eff.world_mask & CAP_IO != 0 {
        out.push_str("  import wasi:io/streams@0.2.0;\n");
    }
    if eff.world_mask & CAP_FS != 0 {
        out.push_str("  import wasi:filesystem/types@0.2.0;\n");
    }
    if eff.world_mask & CAP_NET != 0 {
        out.push_str("  import wasi:sockets/tcp@0.2.0;\n");
    }
    if eff.world_mask & CAP_CLOCK != 0 {
        out.push_str("  import wasi:clocks/monotonic-clock@0.2.0;\n");
    }
    if eff.world_mask & CAP_RNG != 0 {
        out.push_str("  import wasi:random/random@0.2.0;\n");
    }
    out.push_str("  export exports;\n}\n");
    Ok(out)
}

/// Strictly parses textual WIT definitions, failing loudly with `E_WIT_PARSE` on malformed input.
pub fn parse_wit(src: &str) -> Result<WitDocument, Diagnostic> {
    let tokens = lex_wit(src)?;
    let mut p = WitParser {
        tokens: &tokens,
        pos: 0,
    };
    p.parse_doc()
}

/// Emits typed Vyak `.vk` `gana`, `pratyahara`, and Canonical ABI `extern "wit"` declarations
/// corresponding to a parsed [`WitDocument`] so Rust/C/JS/Python components can be imported directly.
pub fn generate_vk_bindings_from_wit(doc: &WitDocument) -> Result<String, Diagnostic> {
    let abi_target = doc
        .package
        .as_deref()
        .map(|p| {
            let base = p.split('@').next().unwrap_or(p);
            format!("wit:{base}")
        })
        .unwrap_or_else(|| "wit".to_string());
    let mut out = String::from("// Auto-generated Vyak WIT bindings (Canonical ABI)\n\n");
    for iface in &doc.interfaces {
        for r in &iface.records {
            out.push_str(&format!("gana {} {{\n", to_pascal(&r.name)));
            for (idx, f) in r.fields.iter().enumerate() {
                let comma = if idx + 1 < r.fields.len() { "," } else { "" };
                out.push_str(&format!(
                    "    {}: {}{comma}\n",
                    to_snake(&f.name),
                    wit_ty_to_vyak(&f.ty)
                ));
            }
            out.push_str("}\n\n");
        }
        for v in &iface.variants {
            out.push_str(&format!("pratyahara {} {{\n", to_pascal(&v.name)));
            for (idx, c) in v.cases.iter().enumerate() {
                let comma = if idx + 1 < v.cases.len() { "," } else { "" };
                match &c.payload {
                    Some(pt) => out.push_str(&format!(
                        "    {}({}){comma}\n",
                        to_pascal(&c.name),
                        wit_ty_to_vyak(pt)
                    )),
                    None => out.push_str(&format!("    {}{comma}\n", to_pascal(&c.name))),
                }
            }
            out.push_str("}\n\n");
        }
        for f in &iface.funcs {
            let params: Vec<String> = f
                .params
                .iter()
                .map(|pa| {
                    let vt = wit_ty_to_vyak(&pa.ty);
                    format!("{}:karma: {vt}", to_snake(&pa.name))
                })
                .collect();
            let ret = f.result.as_ref().map(wit_ty_to_vyak).unwrap_or("unit");
            out.push_str(&format!(
                "extern \"{abi_target}\" sutra {}({}) -> {ret};\n",
                to_snake(&f.name),
                params.join(", ")
            ));
        }
        out.push('\n');
    }
    Ok(out)
}

fn wit_ty_to_vyak(t: &WitType) -> &'static str {
    match t {
        WitType::Bool => "bool",
        WitType::S8 | WitType::S16 | WitType::S32 => "i32",
        WitType::S64 => "i64",
        WitType::U8 | WitType::U16 | WitType::U32 | WitType::Char => "u32",
        WitType::U64 => "u64",
        WitType::F32 | WitType::F64 => "f64",
        WitType::String => "str",
        WitType::List(_) => "bytes",
        WitType::Option(_) | WitType::Result { .. } | WitType::Named(_) => "i64",
    }
}

fn to_kebab(s: &str) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if ch == '_' {
            out.push('-');
        } else if ch.is_uppercase() {
            if i > 0 && !out.ends_with('-') {
                out.push('-');
            }
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
        } else {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "item".into()
    } else {
        out
    }
}

fn to_snake(s: &str) -> String {
    s.replace('-', "_")
}

fn to_pascal(s: &str) -> String {
    s.split(['-', '_'])
        .filter(|p| !p.is_empty())
        .map(|p| {
            let mut chs = p.chars();
            match chs.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chs.as_str()),
                None => String::new(),
            }
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WTok {
    Ident(String),
    Colon,
    Semi,
    Comma,
    LBrace,
    RBrace,
    LParen,
    RParen,
    Lt,
    Gt,
    Arrow,
    At,
    Slash,
    Dot,
}

fn lex_wit(src: &str) -> Result<Vec<WTok>, Diagnostic> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 >= bytes.len() {
                return Err(Diagnostic::error(
                    "E_WIT_PARSE",
                    "unterminated `/* ... */` block comment in WIT",
                    None,
                ));
            }
            i += 2;
            continue;
        }
        if b == b'-' && bytes.get(i + 1) == Some(&b'>') {
            out.push(WTok::Arrow);
            i += 2;
            continue;
        }
        match b {
            b':' => {
                out.push(WTok::Colon);
                i += 1;
            }
            b';' => {
                out.push(WTok::Semi);
                i += 1;
            }
            b',' => {
                out.push(WTok::Comma);
                i += 1;
            }
            b'{' => {
                out.push(WTok::LBrace);
                i += 1;
            }
            b'}' => {
                out.push(WTok::RBrace);
                i += 1;
            }
            b'(' => {
                out.push(WTok::LParen);
                i += 1;
            }
            b')' => {
                out.push(WTok::RParen);
                i += 1;
            }
            b'<' => {
                out.push(WTok::Lt);
                i += 1;
            }
            b'>' => {
                out.push(WTok::Gt);
                i += 1;
            }
            b'@' => {
                out.push(WTok::At);
                i += 1;
            }
            b'/' => {
                out.push(WTok::Slash);
                i += 1;
            }
            b'.' => {
                out.push(WTok::Dot);
                i += 1;
            }
            _ if b.is_ascii_alphanumeric() || b == b'%' || b == b'_' || b == b'-' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric()
                        || bytes[i] == b'%'
                        || bytes[i] == b'_'
                        || bytes[i] == b'-')
                {
                    i += 1;
                }
                let word = std::str::from_utf8(&bytes[start..i]).unwrap();
                out.push(WTok::Ident(word.trim_start_matches('%').to_string()));
            }
            other => {
                return Err(Diagnostic::error(
                    "E_WIT_PARSE",
                    format!("unexpected character `{}` in WIT", other as char),
                    None,
                ));
            }
        }
    }
    Ok(out)
}

struct WitParser<'a> {
    tokens: &'a [WTok],
    pos: usize,
}

impl<'a> WitParser<'a> {
    fn peek(&self) -> Option<&WTok> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<WTok> {
        let t = self.tokens.get(self.pos)?.clone();
        self.pos += 1;
        Some(t)
    }

    fn expect(&mut self, expected: &WTok, msg: &str) -> Result<(), Diagnostic> {
        match self.bump() {
            Some(ref t) if t == expected => Ok(()),
            other => Err(Diagnostic::error(
                "E_WIT_PARSE",
                format!("expected {msg}, found {other:?}"),
                None,
            )),
        }
    }

    fn expect_ident(&mut self, msg: &str) -> Result<String, Diagnostic> {
        match self.bump() {
            Some(WTok::Ident(s)) => Ok(s),
            other => Err(Diagnostic::error(
                "E_WIT_PARSE",
                format!("expected {msg}, found {other:?}"),
                None,
            )),
        }
    }

    fn parse_doc(&mut self) -> Result<WitDocument, Diagnostic> {
        let mut package = None;
        let mut interfaces = Vec::new();
        let mut worlds = Vec::new();

        while let Some(tok) = self.peek().cloned() {
            match tok {
                WTok::Ident(ref k) if k == "package" => {
                    self.bump();
                    let ns = self.expect_ident("package namespace")?;
                    self.expect(&WTok::Colon, "`:` in package header")?;
                    let name = self.expect_ident("package name")?;
                    let pkg = if matches!(self.peek(), Some(WTok::At)) {
                        self.bump();
                        let maj = self.expect_ident("major version")?;
                        self.expect(&WTok::Dot, "`.` in semver")?;
                        let min = self.expect_ident("minor version")?;
                        self.expect(&WTok::Dot, "`.` in semver")?;
                        let pat = self.expect_ident("patch version")?;
                        format!("{ns}:{name}@{maj}.{min}.{pat}")
                    } else {
                        format!("{ns}:{name}")
                    };
                    self.expect(&WTok::Semi, "`;` after package")?;
                    package = Some(pkg);
                }
                WTok::Ident(ref k) if k == "interface" => {
                    interfaces.push(self.parse_interface()?);
                }
                WTok::Ident(ref k) if k == "world" => {
                    worlds.push(self.parse_world()?);
                }
                other => {
                    return Err(Diagnostic::error(
                        "E_WIT_PARSE",
                        format!("unexpected top-level WIT token {other:?}"),
                        None,
                    ));
                }
            }
        }

        Ok(WitDocument {
            package,
            interfaces,
            worlds,
        })
    }

    fn parse_interface(&mut self) -> Result<WitInterface, Diagnostic> {
        self.bump(); // `interface`
        let name = self.expect_ident("interface name")?;
        self.expect(&WTok::LBrace, "`{` in interface")?;
        let mut records = Vec::new();
        let mut variants = Vec::new();
        let mut funcs = Vec::new();

        while !matches!(self.peek(), Some(WTok::RBrace) | None) {
            let head = self.expect_ident("interface item")?;
            if head == "record" {
                records.push(self.parse_record()?);
            } else if head == "variant" {
                variants.push(self.parse_variant()?);
            } else {
                // `name: func(...) -> ...;`
                self.expect(&WTok::Colon, "`:` before `func`")?;
                let fkw = self.expect_ident("`func`")?;
                if fkw != "func" {
                    return Err(Diagnostic::error(
                        "E_WIT_PARSE",
                        format!("expected `func`, found `{fkw}`"),
                        None,
                    ));
                }
                self.expect(&WTok::LParen, "`(` after func")?;
                let mut params = Vec::new();
                while !matches!(self.peek(), Some(WTok::RParen) | None) {
                    let pn = self.expect_ident("param name")?;
                    self.expect(&WTok::Colon, "`:` after param name")?;
                    let pt = self.parse_type()?;
                    params.push(WitParam { name: pn, ty: pt });
                    if matches!(self.peek(), Some(WTok::Comma)) {
                        self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(&WTok::RParen, "`)` after func params")?;
                let result = if matches!(self.peek(), Some(WTok::Arrow)) {
                    self.bump();
                    Some(self.parse_type()?)
                } else {
                    None
                };
                self.expect(&WTok::Semi, "`;` after func")?;
                funcs.push(WitFunc {
                    name: head,
                    params,
                    result,
                });
            }
        }
        self.expect(&WTok::RBrace, "`}` closing interface")?;
        Ok(WitInterface {
            name,
            records,
            variants,
            funcs,
        })
    }

    fn parse_record(&mut self) -> Result<WitRecord, Diagnostic> {
        let name = self.expect_ident("record name")?;
        self.expect(&WTok::LBrace, "`{` in record")?;
        let mut fields = Vec::new();
        while !matches!(self.peek(), Some(WTok::RBrace) | None) {
            let fn_name = self.expect_ident("record field name")?;
            self.expect(&WTok::Colon, "`:` after field name")?;
            let fty = self.parse_type()?;
            fields.push(WitParam {
                name: fn_name,
                ty: fty,
            });
            if matches!(self.peek(), Some(WTok::Comma)) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(&WTok::RBrace, "`}` closing record")?;
        Ok(WitRecord { name, fields })
    }

    fn parse_variant(&mut self) -> Result<WitVariant, Diagnostic> {
        let name = self.expect_ident("variant name")?;
        self.expect(&WTok::LBrace, "`{` in variant")?;
        let mut cases = Vec::new();
        while !matches!(self.peek(), Some(WTok::RBrace) | None) {
            let cname = self.expect_ident("variant case")?;
            let payload = if matches!(self.peek(), Some(WTok::LParen)) {
                self.bump();
                let pt = self.parse_type()?;
                self.expect(&WTok::RParen, "`)` after variant payload")?;
                Some(pt)
            } else {
                None
            };
            cases.push(WitVariantCase {
                name: cname,
                payload,
            });
            if matches!(self.peek(), Some(WTok::Comma)) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(&WTok::RBrace, "`}` closing variant")?;
        Ok(WitVariant { name, cases })
    }

    fn parse_world(&mut self) -> Result<WitWorld, Diagnostic> {
        self.bump(); // `world`
        let name = self.expect_ident("world name")?;
        self.expect(&WTok::LBrace, "`{` in world")?;
        let mut imports = Vec::new();
        let mut exports = Vec::new();
        while !matches!(self.peek(), Some(WTok::RBrace) | None) {
            let dir = self.expect_ident("`import` or `export`")?;
            let mut path = String::new();
            while !matches!(self.peek(), Some(WTok::Semi) | None) {
                match self.bump() {
                    Some(WTok::Ident(s)) => path.push_str(&s),
                    Some(WTok::Colon) => path.push(':'),
                    Some(WTok::Slash) => path.push('/'),
                    Some(WTok::At) => path.push('@'),
                    Some(WTok::Dot) => path.push('.'),
                    other => {
                        return Err(Diagnostic::error(
                            "E_WIT_PARSE",
                            format!("unexpected token in world target: {other:?}"),
                            None,
                        ))
                    }
                }
            }
            self.expect(&WTok::Semi, "`;` in world item")?;
            match dir.as_str() {
                "import" => imports.push(path),
                "export" => exports.push(path),
                other => {
                    return Err(Diagnostic::error(
                        "E_WIT_PARSE",
                        format!("expected `import` or `export`, found `{other}`"),
                        None,
                    ))
                }
            }
        }
        self.expect(&WTok::RBrace, "`}` closing world")?;
        Ok(WitWorld {
            name,
            imports,
            exports,
        })
    }

    fn parse_type(&mut self) -> Result<WitType, Diagnostic> {
        let base = self.expect_ident("WIT type")?;
        match base.as_str() {
            "bool" => Ok(WitType::Bool),
            "s8" => Ok(WitType::S8),
            "s16" => Ok(WitType::S16),
            "s32" => Ok(WitType::S32),
            "s64" => Ok(WitType::S64),
            "u8" => Ok(WitType::U8),
            "u16" => Ok(WitType::U16),
            "u32" => Ok(WitType::U32),
            "u64" => Ok(WitType::U64),
            "f32" => Ok(WitType::F32),
            "f64" => Ok(WitType::F64),
            "char" => Ok(WitType::Char),
            "string" => Ok(WitType::String),
            "list" => {
                self.expect(&WTok::Lt, "`<` in list<T>")?;
                let inner = self.parse_type()?;
                self.expect(&WTok::Gt, "`>` in list<T>")?;
                Ok(WitType::List(Box::new(inner)))
            }
            "option" => {
                self.expect(&WTok::Lt, "`<` in option<T>")?;
                let inner = self.parse_type()?;
                self.expect(&WTok::Gt, "`>` in option<T>")?;
                Ok(WitType::Option(Box::new(inner)))
            }
            "result" => {
                if !matches!(self.peek(), Some(WTok::Lt)) {
                    return Ok(WitType::Result {
                        ok: None,
                        err: None,
                    });
                }
                self.bump();
                let ok = if matches!(self.peek(), Some(WTok::Ident(s)) if s == "_") {
                    self.bump();
                    None
                } else {
                    Some(Box::new(self.parse_type()?))
                };
                let err = if matches!(self.peek(), Some(WTok::Comma)) {
                    self.bump();
                    Some(Box::new(self.parse_type()?))
                } else {
                    None
                };
                self.expect(&WTok::Gt, "`>` in result<...>")?;
                Ok(WitType::Result { ok, err })
            }
            other => Ok(WitType::Named(other.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wit_emit_parse_and_generate_vk_bindings_roundtrip() {
        let src = r#"
            gana VecPair { x: i64, y: i64 }
            pratyahara Msg { Ok(i64), Err }
            @pure
            sutra add_pair(p:karana: VecPair) -> i64 { phala p.x + p.y; }
            @cap(io)
            sutra main() -> unit { println(add_pair(VecPair { x: 20, y: 22 }:karana):karana); }
        "#;
        let mir = crate::compile_to_mir("wit_test.vk", src).unwrap();
        let wit_src = emit_wit_for_mir("math_mod", &mir).unwrap();
        assert!(wit_src.contains("import wasi:io/streams@0.2.0;"));
        let doc = parse_wit(&wit_src).unwrap();
        assert_eq!(doc.interfaces[0].records[0].name, "vec-pair");
        assert_eq!(doc.interfaces[0].variants[0].name, "msg");

        let ext_wit = r#"
            package rust:crypto@0.1.0;
            interface blake {
                record digest { len: u32, tag: s64 }
                hash-i64: func(val: s64, seed: s64) -> s64;
            }
            world lib { export blake; }
        "#;
        let ext_doc = parse_wit(ext_wit).unwrap();
        let vk_ffi = generate_vk_bindings_from_wit(&ext_doc).unwrap();
        assert!(vk_ffi.contains("gana Digest"));
        assert!(vk_ffi.contains(
            "extern \"wit:rust:crypto\" sutra hash_i64(val:karma: i64, seed:karma: i64) -> i64;"
        ));

        let bad = parse_wit("interface broken { x: bad_tok $ }").unwrap_err();
        assert_eq!(bad.code, "E_WIT_PARSE");
    }
}
