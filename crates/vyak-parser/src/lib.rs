#![forbid(unsafe_code)]

pub mod ast;
pub mod fmt;
pub mod stdlib;

use ast::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use vyak_lexer::{Keyword, PrimType, Token, TokenKind};
use vyak_span::{Diagnostic, FileId, SourceMap, Span};

/// Parses a Vyak source string into an AST (`[GR-01|P1]`..`[GR-05|P1]`).
pub fn parse_source(file: FileId, source: &str) -> Result<Program, Diagnostic> {
    let tokens = vyak_lexer::lex(file, source)?;
    parse_tokens(file, &tokens)
}

/// Resolves embedded `std/...` module imports in an in-memory `Program` without touching disk imports.
pub fn resolve_std_imports(parsed: Program, sm: &mut SourceMap) -> Result<Program, Diagnostic> {
    let mut visited = HashSet::new();
    let mut merged = Vec::new();
    resolve_std_only(parsed.items, sm, &mut visited, &mut merged)?;
    Ok(Program { items: merged })
}

fn resolve_std_only(
    items: Vec<Item>,
    sm: &mut SourceMap,
    visited: &mut HashSet<&'static str>,
    out_items: &mut Vec<Item>,
) -> Result<(), Diagnostic> {
    let mut own = Vec::new();
    for item in items {
        match item {
            Item::Import(imp) => {
                if let Some((vname, std_src)) = stdlib::resolve_std_module(&imp.path) {
                    if !visited.insert(vname) {
                        continue;
                    }
                    let fid = sm.add_file(vname, std_src);
                    let sub = parse_source(fid, std_src)?;
                    resolve_std_only(sub.items, sm, visited, out_items)?;
                } else {
                    own.push(Item::Import(imp));
                }
            }
            other => own.push(other),
        }
    }
    out_items.extend(own);
    Ok(())
}

/// Reads an entry `.vk` file and recursively resolves all `import "...";` modules.
pub fn load_program_with_imports(
    entry_path: &Path,
    sm: &mut SourceMap,
) -> Result<(String, Program), Diagnostic> {
    let canon = std::fs::canonicalize(entry_path).map_err(|e| {
        Diagnostic::error(
            "E_IMPORT_IO",
            format!("failed to open `{}`: {e}", entry_path.display()),
            None,
        )
    })?;
    let entry_src = std::fs::read_to_string(&canon).map_err(|e| {
        Diagnostic::error(
            "E_IMPORT_IO",
            format!("failed to read `{}`: {e}", canon.display()),
            None,
        )
    })?;
    let fid = sm.add_file(canon.to_string_lossy(), &entry_src);
    let parsed = parse_source(fid, &entry_src)?;
    let merged = resolve_program_imports(&canon, parsed, sm)?;
    Ok((entry_src, merged))
}

/// Resolves `import "...";` items in `parsed` relative to `entry_path`, adding imported files into `sm`.
pub fn resolve_program_imports(
    entry_path: &Path,
    parsed: Program,
    sm: &mut SourceMap,
) -> Result<Program, Diagnostic> {
    let canon = std::fs::canonicalize(entry_path).unwrap_or_else(|_| entry_path.to_path_buf());
    let mut visited = HashSet::new();
    let mut visiting = vec![canon.clone()];
    let mut merged = Vec::new();
    resolve_item_list(
        &canon,
        parsed.items,
        sm,
        &mut visiting,
        &mut visited,
        &mut merged,
    )?;
    visited.insert(canon);
    Ok(Program { items: merged })
}

fn parse_manifest_deps(manifest_path: &Path) -> HashMap<String, PathBuf> {
    let mut deps = HashMap::new();
    let Ok(raw) = std::fs::read_to_string(manifest_path) else {
        return deps;
    };
    let manifest_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let mut in_deps = false;
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') {
            in_deps = trimmed == "[dependencies]";
            continue;
        }
        if !in_deps {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let name = k.trim().to_string();
            let rhs = v.trim();
            let path_val = if let Some(inner) = rhs.strip_prefix('{') {
                inner
                    .trim_end_matches('}')
                    .split(',')
                    .find_map(|kv| {
                        let (pk, pv) = kv.split_once('=')?;
                        if pk.trim() == "path" {
                            Some(pv.trim().trim_matches('"').trim_matches('\''))
                        } else {
                            None
                        }
                    })
                    .unwrap_or("")
            } else {
                rhs.trim_matches('"').trim_matches('\'')
            };
            if !name.is_empty() && !path_val.is_empty() {
                deps.insert(name, manifest_dir.join(path_val));
            }
        }
    }
    deps
}

fn find_dependency_file(start_dir: &Path, import_spec: &str) -> Option<PathBuf> {
    let spec = import_spec.strip_prefix('@').unwrap_or(import_spec);
    let (pkg, sub_path) = match spec.split_once('/') {
        Some((p, r)) => (p, Some(r)),
        None => (spec, None),
    };
    let mut dir = Some(start_dir);
    while let Some(cur) = dir {
        let manifest = cur.join("vyak.toml");
        if manifest.is_file() {
            let deps = parse_manifest_deps(&manifest);
            if let Some(pkg_root) = deps.get(pkg) {
                if let Some(sub) = sub_path {
                    return Some(pkg_root.join(sub));
                }
                let lib_vk = pkg_root.join("src/lib.vk");
                if lib_vk.is_file() {
                    return Some(lib_vk);
                }
                return Some(pkg_root.join("src/main.vk"));
            }
        }
        dir = cur.parent();
    }
    None
}

fn resolve_item_list(
    current_file: &Path,
    items: Vec<Item>,
    sm: &mut SourceMap,
    visiting: &mut Vec<PathBuf>,
    visited: &mut HashSet<PathBuf>,
    out_items: &mut Vec<Item>,
) -> Result<(), Diagnostic> {
    let parent = current_file.parent().unwrap_or_else(|| Path::new("."));
    let mut own_items = Vec::new();
    for item in items {
        match item {
            Item::Import(imp) => {
                if let Some((vname, std_src)) = stdlib::resolve_std_module(&imp.path) {
                    let vpath = PathBuf::from(vname);
                    if visited.contains(&vpath) {
                        continue;
                    }
                    let fid = sm.add_file(vname, std_src);
                    let sub = parse_source(fid, std_src)?;
                    visiting.push(vpath.clone());
                    resolve_item_list(parent, sub.items, sm, visiting, visited, out_items)?;
                    visiting.pop();
                    visited.insert(vpath);
                    continue;
                }
                let candidate = parent.join(&imp.path);
                let resolved_path = if candidate.exists() {
                    candidate
                } else if let Some(dep_path) = find_dependency_file(parent, &imp.path) {
                    dep_path
                } else {
                    candidate
                };
                let canon = std::fs::canonicalize(&resolved_path).map_err(|e| {
                    Diagnostic::error(
                        "E_IMPORT_NOT_FOUND",
                        format!("cannot resolve import `{}`: {e}", imp.path),
                        Some(imp.span),
                    )
                })?;
                if visiting.contains(&canon) {
                    return Err(Diagnostic::error(
                        "E_IMPORT_CYCLE",
                        format!("cyclic import detected for `{}`", imp.path),
                        Some(imp.span),
                    ));
                }
                if visited.contains(&canon) {
                    continue;
                }
                let src = std::fs::read_to_string(&canon).map_err(|e| {
                    Diagnostic::error(
                        "E_IMPORT_IO",
                        format!("failed to read import `{}`: {e}", imp.path),
                        Some(imp.span),
                    )
                })?;
                let fid = sm.add_file(canon.to_string_lossy(), &src);
                let sub = parse_source(fid, &src)?;
                visiting.push(canon.clone());
                resolve_item_list(&canon, sub.items, sm, visiting, visited, out_items)?;
                visiting.pop();
                visited.insert(canon);
            }
            other => own_items.push(other),
        }
    }
    out_items.extend(own_items);
    Ok(())
}

/// Parses a lexed token slice into an AST.
pub fn parse_tokens(file: FileId, tokens: &[Token]) -> Result<Program, Diagnostic> {
    let mut parser = Parser {
        file,
        tokens,
        pos: 0,
    };
    parser.parse_program()
}

struct Parser<'a> {
    file: FileId,
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_n(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.pos + offset)
    }

    fn current_span(&self) -> Span {
        self.peek()
            .map(|t| t.span)
            .or_else(|| self.tokens.last().map(|t| t.span))
            .unwrap_or(Span::new(self.file, 0, 0))
    }

    fn bump(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos)?.clone();
        self.pos += 1;
        Some(tok)
    }

    fn at_kind(&self, kind: &TokenKind) -> bool {
        self.peek().is_some_and(|t| &t.kind == kind)
    }

    fn eat(&mut self, kind: &TokenKind) -> bool {
        if self.at_kind(kind) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, kind: &TokenKind, expected: &str) -> Result<Token, Diagnostic> {
        match self.peek() {
            Some(tok) if &tok.kind == kind => {
                let out = tok.clone();
                self.pos += 1;
                Ok(out)
            }
            Some(tok) => Err(Diagnostic::error(
                "E_PARSE_UNEXPECTED_TOKEN",
                format!("expected {expected}, found {:?}", tok.kind),
                Some(tok.span),
            )),
            None => Err(Diagnostic::error(
                "E_PARSE_EOF",
                format!("expected {expected}, found end of input"),
                Some(self.current_span()),
            )),
        }
    }

    fn expect_ident(&mut self, expected: &str) -> Result<(String, Span), Diagnostic> {
        match self.peek() {
            Some(tok) => {
                if let TokenKind::Ident(name) = &tok.kind {
                    let name = name.clone();
                    let span = tok.span;
                    self.pos += 1;
                    Ok((name, span))
                } else {
                    Err(Diagnostic::error(
                        "E_PARSE_EXPECTED_IDENT",
                        format!("expected {expected}, found {:?}", tok.kind),
                        Some(tok.span),
                    ))
                }
            }
            None => Err(Diagnostic::error(
                "E_PARSE_EOF",
                format!("expected {expected}, found end of input"),
                Some(self.current_span()),
            )),
        }
    }

    fn parse_program(&mut self) -> Result<Program, Diagnostic> {
        let mut items = Vec::new();
        while self.peek().is_some() {
            items.push(self.parse_item()?);
        }
        Ok(Program { items })
    }

    fn parse_item(&mut self) -> Result<Item, Diagnostic> {
        let mut is_apavada = false;
        let mut priority = None;
        let mut pratishedha = None;
        let mut effects: Option<Vec<String>> = None;
        let mut requires: Vec<Expr> = Vec::new();
        let mut ensures: Vec<Expr> = Vec::new();

        loop {
            if self.eat(&TokenKind::Keyword(Keyword::Apavada)) {
                is_apavada = true;
            } else if self.eat(&TokenKind::Keyword(Keyword::Pratishedha)) {
                self.expect(&TokenKind::LParen, "`(` after pratishedha")?;
                let cond = self.parse_expr(true)?;
                self.expect(&TokenKind::RParen, "`)` after pratishedha")?;
                pratishedha = Some(cond);
            } else if self.at_kind(&TokenKind::At) {
                self.bump();
                if self.eat(&TokenKind::Keyword(Keyword::Apavada)) {
                    is_apavada = true;
                } else if self.eat(&TokenKind::Keyword(Keyword::Pratishedha)) {
                    self.expect(&TokenKind::LParen, "`(` after @pratishedha")?;
                    let cond = self.parse_expr(true)?;
                    self.expect(&TokenKind::RParen, "`)` after @pratishedha")?;
                    pratishedha = Some(cond);
                } else {
                    let (attr, sp) = self.expect_ident("attribute name")?;
                    if attr == "priority" {
                        self.expect(&TokenKind::LParen, "`(` after @priority")?;
                        let neg = self.eat(&TokenKind::Minus);
                        let tok = self.bump().ok_or_else(|| {
                            Diagnostic::error(
                                "E_PARSE_EOF",
                                "expected priority integer",
                                Some(self.current_span()),
                            )
                        })?;
                        let val = match tok.kind {
                            TokenKind::IntLit(v, _) => {
                                if neg {
                                    -v
                                } else {
                                    v
                                }
                            }
                            _ => {
                                return Err(Diagnostic::error(
                                    "E_PARSE_ATTR",
                                    "expected integer inside @priority(...)",
                                    Some(tok.span),
                                ))
                            }
                        };
                        self.expect(&TokenKind::RParen, "`)` after @priority")?;
                        priority = Some(val);
                    } else if attr == "pure" {
                        if let Some(existing) = &effects {
                            if !existing.is_empty() {
                                return Err(Diagnostic::error(
                                    "E_PARSE_ATTR",
                                    "`@pure` cannot be combined with non-empty `@cap(...)`",
                                    Some(sp),
                                ));
                            }
                        }
                        effects = Some(Vec::new());
                    } else if attr == "cap" {
                        self.expect(&TokenKind::LParen, "`(` after @cap")?;
                        let mut caps = match effects.take() {
                            Some(prev) if !prev.is_empty() => prev,
                            Some(_) => {
                                return Err(Diagnostic::error(
                                    "E_PARSE_ATTR",
                                    "`@cap(...)` cannot be combined with `@pure`",
                                    Some(sp),
                                ));
                            }
                            None => Vec::new(),
                        };
                        while !self.at_kind(&TokenKind::RParen) {
                            let (cap_name, _) = self.expect_ident("capability name")?;
                            if !caps.contains(&cap_name) {
                                caps.push(cap_name);
                            }
                            if !self.eat(&TokenKind::Comma) {
                                break;
                            }
                        }
                        self.expect(&TokenKind::RParen, "`)` after @cap")?;
                        effects = Some(caps);
                    } else if attr == "requires" {
                        self.expect(&TokenKind::LParen, "`(` after @requires")?;
                        let cond = self.parse_expr(true)?;
                        self.expect(&TokenKind::RParen, "`)` after @requires")?;
                        requires.push(cond);
                    } else if attr == "ensures" {
                        self.expect(&TokenKind::LParen, "`(` after @ensures")?;
                        let cond = self.parse_expr(true)?;
                        self.expect(&TokenKind::RParen, "`)` after @ensures")?;
                        ensures.push(cond);
                    } else {
                        return Err(Diagnostic::error(
                            "E_PARSE_ATTR",
                            format!("unknown item attribute `@{attr}`"),
                            Some(sp),
                        ));
                    }
                }
            } else {
                break;
            }
        }

        let reject_sutra_attrs = |parser: &Self| -> Result<(), Diagnostic> {
            if is_apavada
                || priority.is_some()
                || pratishedha.is_some()
                || effects.is_some()
                || !requires.is_empty()
                || !ensures.is_empty()
            {
                return Err(Diagnostic::error(
                    "E_PARSE_ATTR",
                    "attributes only valid on `sutra` declarations",
                    Some(parser.current_span()),
                ));
            }
            Ok(())
        };
        match self.peek().map(|t| &t.kind) {
            Some(TokenKind::Keyword(Keyword::Sutra)) => Ok(Item::Sutra(self.parse_sutra(
                is_apavada,
                priority,
                pratishedha,
                effects,
                requires,
                ensures,
            )?)),
            Some(TokenKind::Keyword(Keyword::Gana)) => {
                reject_sutra_attrs(self)?;
                Ok(Item::Gana(self.parse_gana()?))
            }
            Some(TokenKind::Keyword(Keyword::Pratyahara)) => {
                reject_sutra_attrs(self)?;
                Ok(Item::Pratyahara(self.parse_pratyahara()?))
            }
            Some(TokenKind::Keyword(Keyword::Const)) => {
                reject_sutra_attrs(self)?;
                Ok(Item::Const(self.parse_const()?))
            }
            Some(TokenKind::Ident(w)) if w == "type" => {
                reject_sutra_attrs(self)?;
                Ok(Item::TypeAlias(self.parse_type_alias()?))
            }
            Some(TokenKind::Ident(w)) if w == "import" => {
                reject_sutra_attrs(self)?;
                Ok(Item::Import(self.parse_import()?))
            }
            Some(TokenKind::Ident(w)) if w == "extern" => {
                reject_sutra_attrs(self)?;
                Ok(Item::ExternSutra(self.parse_extern_sutra()?))
            }
            Some(other) => Err(Diagnostic::error(
                "E_PARSE_ITEM",
                format!("expected top-level declaration, found {other:?}"),
                Some(self.current_span()),
            )),
            None => Err(Diagnostic::error(
                "E_PARSE_EOF",
                "unexpected end of input",
                Some(self.current_span()),
            )),
        }
    }

    fn parse_import(&mut self) -> Result<ImportDecl, Diagnostic> {
        let start = self
            .bump()
            .ok_or_else(|| {
                Diagnostic::error(
                    "E_PARSE_EOF",
                    "expected `import`",
                    Some(self.current_span()),
                )
            })?
            .span;
        let tok = self.bump().ok_or_else(|| {
            Diagnostic::error(
                "E_PARSE_EOF",
                "expected module path string after `import`",
                Some(self.current_span()),
            )
        })?;
        let path = match tok.kind {
            TokenKind::StrLit(s) => s,
            other => {
                return Err(Diagnostic::error(
                    "E_PARSE_IMPORT",
                    format!("expected string literal import path, found {other:?}"),
                    Some(tok.span),
                ))
            }
        };
        let end = self.expect(&TokenKind::Semicolon, "`;`")?.span;
        Ok(ImportDecl {
            path,
            span: start.merge(end),
        })
    }

    fn parse_type_alias(&mut self) -> Result<TypeAliasDecl, Diagnostic> {
        let start = self
            .bump()
            .ok_or_else(|| {
                Diagnostic::error("E_PARSE_EOF", "expected `type`", Some(self.current_span()))
            })?
            .span;
        let (name, _) = self.expect_ident("type alias name")?;
        self.expect(&TokenKind::Eq, "`=` after type alias name")?;
        let base_ty = self.parse_type()?;
        let (kw, kw_sp) = self.expect_ident("`where` predicate clause")?;
        if kw != "where" {
            return Err(Diagnostic::error(
                "E_PARSE_TYPE_ALIAS",
                format!("expected `where` in refinement type declaration, found `{kw}`"),
                Some(kw_sp),
            ));
        }
        let predicate = self.parse_expr(true)?;
        let end = if self.at_kind(&TokenKind::Semicolon) {
            self.bump().map(|t| t.span).unwrap_or(predicate.span)
        } else {
            predicate.span
        };
        Ok(TypeAliasDecl {
            name,
            base_ty,
            predicate,
            span: start.merge(end),
        })
    }

    fn parse_sutra(
        &mut self,
        is_apavada: bool,
        priority: Option<i64>,
        pratishedha: Option<Expr>,
        effects: Option<Vec<String>>,
        requires: Vec<Expr>,
        ensures: Vec<Expr>,
    ) -> Result<SutraDecl, Diagnostic> {
        let start = self
            .expect(&TokenKind::Keyword(Keyword::Sutra), "`sutra`")?
            .span;
        let (name, _) = self.expect_ident("function name")?;
        let type_params = self.parse_opt_type_params()?;
        self.expect(&TokenKind::LParen, "`(`")?;
        let mut params = Vec::new();
        while !self.at_kind(&TokenKind::RParen) {
            let (is_anuvritti, is_secret) = self.parse_binding_attrs()?;
            let (pname, pspan) = self.expect_ident("parameter name")?;
            let role = if let Some(TokenKind::Tag(v)) = self.peek().map(|t| &t.kind) {
                let v = *v;
                self.bump();
                Some(v)
            } else {
                None
            };
            self.expect(&TokenKind::Colon, "`:` before parameter type")?;
            let ty = self.parse_type()?;
            let span = pspan.merge(ty.span);
            params.push(Param {
                is_anuvritti,
                is_secret,
                name: pname,
                role,
                ty,
                span,
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RParen, "`)`")?;
        let ret_ty = if self.eat(&TokenKind::Arrow) {
            self.parse_type()?
        } else {
            TypeExpr {
                kind: TypeKind::Prim(PrimType::Unit),
                span: self.current_span(),
            }
        };
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(SutraDecl {
            name,
            type_params,
            is_apavada,
            priority,
            pratishedha,
            effects,
            requires,
            ensures,
            params,
            ret_ty,
            body,
            span,
        })
    }

    fn parse_opt_type_params(&mut self) -> Result<Vec<String>, Diagnostic> {
        if !self.eat(&TokenKind::Lt) {
            return Ok(Vec::new());
        }
        let mut tparams = Vec::new();
        while !self.at_kind(&TokenKind::Gt) {
            let (tp, _) = self.expect_ident("type parameter")?;
            tparams.push(tp);
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::Gt, "`>` after type parameters")?;
        Ok(tparams)
    }

    fn parse_type_args(&mut self) -> Result<(Vec<TypeExpr>, Span), Diagnostic> {
        self.expect(&TokenKind::Lt, "`<` before type arguments")?;
        let mut args = Vec::new();
        while !self.at_kind(&TokenKind::Gt) {
            args.push(self.parse_type()?);
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        let end = self
            .expect(&TokenKind::Gt, "`>` after type arguments")?
            .span;
        Ok((args, end))
    }

    fn parse_extern_sutra(&mut self) -> Result<ExternSutraDecl, Diagnostic> {
        let (_, start) = self.expect_ident("`extern`")?;
        let abi_tok = self.bump().ok_or_else(|| {
            Diagnostic::error(
                "E_PARSE_EOF",
                "expected ABI string",
                Some(self.current_span()),
            )
        })?;
        let abi = match abi_tok.kind {
            TokenKind::StrLit(s) => s,
            _ => {
                return Err(Diagnostic::error(
                    "E_PARSE_EXTERN",
                    "expected ABI string literal (e.g. \"C\") after `extern`",
                    Some(abi_tok.span),
                ))
            }
        };
        self.expect(&TokenKind::Keyword(Keyword::Sutra), "`sutra`")?;
        let (name, _) = self.expect_ident("extern function name")?;
        self.expect(&TokenKind::LParen, "`(`")?;
        let mut params = Vec::new();
        while !self.at_kind(&TokenKind::RParen) {
            let (pname, pspan) = self.expect_ident("parameter name")?;
            let role = if let Some(TokenKind::Tag(v)) = self.peek().map(|t| &t.kind) {
                let v = *v;
                self.bump();
                Some(v)
            } else {
                None
            };
            self.expect(&TokenKind::Colon, "`:` before parameter type")?;
            let ty = self.parse_type()?;
            let span = pspan.merge(ty.span);
            params.push(Param {
                is_anuvritti: false,
                is_secret: false,
                name: pname,
                role,
                ty,
                span,
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RParen, "`)`")?;
        let ret_ty = if self.eat(&TokenKind::Arrow) {
            self.parse_type()?
        } else {
            TypeExpr {
                kind: TypeKind::Prim(PrimType::Unit),
                span: self.current_span(),
            }
        };
        let end = self.expect(&TokenKind::Semicolon, "`;`")?.span;
        Ok(ExternSutraDecl {
            abi,
            name,
            params,
            ret_ty,
            span: start.merge(end),
        })
    }

    fn parse_gana(&mut self) -> Result<GanaDecl, Diagnostic> {
        let start = self
            .expect(&TokenKind::Keyword(Keyword::Gana), "`gana`")?
            .span;
        let (name, _) = self.expect_ident("struct name")?;
        let type_params = self.parse_opt_type_params()?;
        self.expect(&TokenKind::LBrace, "`{`")?;
        let mut fields = Vec::new();
        while !self.at_kind(&TokenKind::RBrace) {
            let (fname, fspan) = self.expect_ident("field name")?;
            self.expect(&TokenKind::Colon, "`:`")?;
            let ty = self.parse_type()?;
            let span = fspan.merge(ty.span);
            fields.push(FieldDecl {
                name: fname,
                ty,
                span,
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        let end = self.expect(&TokenKind::RBrace, "`}`")?.span;
        Ok(GanaDecl {
            name,
            type_params,
            fields,
            span: start.merge(end),
        })
    }

    fn parse_pratyahara(&mut self) -> Result<PratyaharaDecl, Diagnostic> {
        let start = self
            .expect(&TokenKind::Keyword(Keyword::Pratyahara), "`pratyahara`")?
            .span;
        let (name, _) = self.expect_ident("union name")?;
        let type_params = self.parse_opt_type_params()?;
        self.expect(&TokenKind::LBrace, "`{`")?;
        let mut variants = Vec::new();
        while !self.at_kind(&TokenKind::RBrace) {
            let (vname, vspan) = self.expect_ident("variant name")?;
            let mut fields = Vec::new();
            let mut end_sp = vspan;
            if self.eat(&TokenKind::LParen) {
                while !self.at_kind(&TokenKind::RParen) {
                    fields.push(self.parse_type()?);
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                end_sp = self.expect(&TokenKind::RParen, "`)`")?.span;
            }
            variants.push(VariantDecl {
                name: vname,
                fields,
                span: vspan.merge(end_sp),
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        let end = self.expect(&TokenKind::RBrace, "`}`")?.span;
        Ok(PratyaharaDecl {
            name,
            type_params,
            variants,
            span: start.merge(end),
        })
    }

    fn parse_const(&mut self) -> Result<ConstDecl, Diagnostic> {
        let start = self
            .expect(&TokenKind::Keyword(Keyword::Const), "`const`")?
            .span;
        let (name, _) = self.expect_ident("constant name")?;
        self.expect(&TokenKind::Colon, "`:`")?;
        let ty = self.parse_type()?;
        self.expect(&TokenKind::Eq, "`=`")?;
        let value = self.parse_expr(true)?;
        let end = self.expect(&TokenKind::Semicolon, "`;`")?.span;
        Ok(ConstDecl {
            name,
            ty,
            value,
            span: start.merge(end),
        })
    }

    fn parse_type(&mut self) -> Result<TypeExpr, Diagnostic> {
        let tok = self.bump().ok_or_else(|| {
            Diagnostic::error("E_PARSE_EOF", "expected type", Some(self.current_span()))
        })?;
        match tok.kind {
            TokenKind::At => {
                let (kw, kw_span) = self.expect_ident("`secret` after `@`")?;
                if kw != "secret" {
                    return Err(Diagnostic::error(
                        "E_PARSE_TYPE",
                        format!("expected `secret` type qualifier after `@`, found `{kw}`"),
                        Some(kw_span),
                    ));
                }
                let inner = self.parse_type()?;
                let span = tok.span.merge(inner.span);
                Ok(TypeExpr {
                    kind: TypeKind::Secret(Box::new(inner)),
                    span,
                })
            }
            TokenKind::Prim(p) => Ok(TypeExpr {
                kind: TypeKind::Prim(p),
                span: tok.span,
            }),
            TokenKind::Ident(name) if name == "_" => Ok(TypeExpr {
                kind: TypeKind::Wildcard,
                span: tok.span,
            }),
            TokenKind::Ident(name) if name == "Vec" => {
                self.expect(&TokenKind::Lt, "`<` after Vec")?;
                let inner = self.parse_type()?;
                let end = self.expect(&TokenKind::Gt, "`>`")?.span;
                Ok(TypeExpr {
                    kind: TypeKind::Vec(Box::new(inner)),
                    span: tok.span.merge(end),
                })
            }
            TokenKind::Ident(name) => {
                if self.at_kind(&TokenKind::Lt) {
                    let (args, end) = self.parse_type_args()?;
                    Ok(TypeExpr {
                        kind: TypeKind::Generic { name, args },
                        span: tok.span.merge(end),
                    })
                } else {
                    Ok(TypeExpr {
                        kind: TypeKind::Named(name),
                        span: tok.span,
                    })
                }
            }
            TokenKind::LBracket => {
                let elem = self.parse_type()?;
                self.expect(&TokenKind::Semicolon, "`;` in array type")?;
                let len_tok = self.bump().ok_or_else(|| {
                    Diagnostic::error(
                        "E_PARSE_EOF",
                        "expected array length",
                        Some(self.current_span()),
                    )
                })?;
                let len = match len_tok.kind {
                    TokenKind::IntLit(v, _) if v >= 0 => v as usize,
                    _ => {
                        return Err(Diagnostic::error(
                            "E_PARSE_ARRAY_LEN",
                            "expected non-negative integer array length",
                            Some(len_tok.span),
                        ))
                    }
                };
                let end = self.expect(&TokenKind::RBracket, "`]`")?.span;
                Ok(TypeExpr {
                    kind: TypeKind::Array(Box::new(elem), len),
                    span: tok.span.merge(end),
                })
            }
            TokenKind::Keyword(Keyword::Sutra) => {
                self.expect(&TokenKind::LParen, "`(` in sutra type")?;
                let mut params = Vec::new();
                while !self.at_kind(&TokenKind::RParen) {
                    params.push(self.parse_type()?);
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect(&TokenKind::RParen, "`)`")?;
                self.expect(&TokenKind::Arrow, "`->`")?;
                let ret = self.parse_type()?;
                let end = ret.span;
                Ok(TypeExpr {
                    kind: TypeKind::Sutra(params, Box::new(ret)),
                    span: tok.span.merge(end),
                })
            }
            _ => Err(Diagnostic::error(
                "E_PARSE_TYPE",
                format!("expected type, found {:?}", tok.kind),
                Some(tok.span),
            )),
        }
    }

    fn parse_block(&mut self) -> Result<Block, Diagnostic> {
        let start = self.expect(&TokenKind::LBrace, "`{`")?.span;
        let mut stmts = Vec::new();
        while !self.at_kind(&TokenKind::RBrace) {
            stmts.push(self.parse_stmt()?);
        }
        let end = self.expect(&TokenKind::RBrace, "`}`")?.span;
        Ok(Block {
            stmts,
            span: start.merge(end),
        })
    }

    fn parse_stmt(&mut self) -> Result<Stmt, Diagnostic> {
        match self.peek().map(|t| &t.kind) {
            Some(TokenKind::Keyword(Keyword::Let)) => self.parse_let(),
            Some(TokenKind::Keyword(Keyword::Const)) => Ok(Stmt::Const(self.parse_const()?)),
            Some(TokenKind::Keyword(Keyword::Phala)) => self.parse_phala(),
            Some(TokenKind::Keyword(Keyword::Yadi)) => self.parse_yadi(),
            Some(TokenKind::Keyword(Keyword::Chakra)) => self.parse_chakra(),
            Some(TokenKind::Keyword(Keyword::Scope)) => self.parse_scope(),
            _ => {
                let expr = self.parse_expr(true)?;
                if self.eat(&TokenKind::Eq) {
                    let value = self.parse_expr(true)?;
                    let end = self.expect(&TokenKind::Semicolon, "`;`")?.span;
                    let span = expr.span.merge(end);
                    Ok(Stmt::Assign {
                        target: expr,
                        value,
                        span,
                    })
                } else if matches!(expr.kind, ExprKind::Match { .. }) {
                    let end = if self.eat(&TokenKind::Semicolon) {
                        self.tokens[self.pos - 1].span
                    } else {
                        expr.span
                    };
                    let span = expr.span.merge(end);
                    Ok(Stmt::Expr { expr, span })
                } else {
                    let end = self.expect(&TokenKind::Semicolon, "`;`")?.span;
                    let span = expr.span.merge(end);
                    Ok(Stmt::Expr { expr, span })
                }
            }
        }
    }

    fn parse_binding_attrs(&mut self) -> Result<(bool, bool), Diagnostic> {
        let mut is_anuvritti = false;
        let mut is_secret = false;
        loop {
            if self.eat(&TokenKind::At) {
                match self.peek().map(|t| &t.kind) {
                    Some(TokenKind::Keyword(Keyword::Anuvritti)) => {
                        self.bump();
                        is_anuvritti = true;
                    }
                    Some(TokenKind::Ident(w)) if w == "secret" => {
                        self.bump();
                        is_secret = true;
                    }
                    Some(_) => {
                        let tok = self.bump().expect("peeked");
                        return Err(Diagnostic::error(
                            "E_PARSE_ATTR",
                            format!(
                                "expected `anuvritti` or `secret` after `@`, found {:?}",
                                tok.kind
                            ),
                            Some(tok.span),
                        ));
                    }
                    None => {
                        return Err(Diagnostic::error(
                            "E_PARSE_EOF",
                            "expected `anuvritti` or `secret` after `@`",
                            Some(self.current_span()),
                        ));
                    }
                }
            } else if self.eat(&TokenKind::Keyword(Keyword::Anuvritti)) {
                is_anuvritti = true;
            } else {
                break;
            }
        }
        Ok((is_anuvritti, is_secret))
    }

    fn parse_let(&mut self) -> Result<Stmt, Diagnostic> {
        let start = self
            .expect(&TokenKind::Keyword(Keyword::Let), "`let`")?
            .span;
        let (is_anuvritti, is_secret) = self.parse_binding_attrs()?;
        let (name, _) = self.expect_ident("variable name")?;
        let role = if let Some(TokenKind::Tag(v)) = self.peek().map(|t| &t.kind) {
            let v = *v;
            self.bump();
            Some(v)
        } else {
            None
        };
        let ty = if self.eat(&TokenKind::Colon) {
            Some(self.parse_type()?)
        } else {
            None
        };
        self.expect(&TokenKind::Eq, "`=`")?;
        let init = self.parse_expr(true)?;
        let end = self.expect(&TokenKind::Semicolon, "`;`")?.span;
        Ok(Stmt::Let {
            is_anuvritti,
            is_secret,
            name,
            role,
            ty,
            init,
            span: start.merge(end),
        })
    }

    fn parse_phala(&mut self) -> Result<Stmt, Diagnostic> {
        let start = self
            .expect(&TokenKind::Keyword(Keyword::Phala), "`phala`")?
            .span;
        if self.eat(&TokenKind::Semicolon) {
            return Ok(Stmt::Phala {
                value: None,
                span: start,
            });
        }
        let value = self.parse_expr(true)?;
        let end = self.expect(&TokenKind::Semicolon, "`;`")?.span;
        Ok(Stmt::Phala {
            value: Some(value),
            span: start.merge(end),
        })
    }

    fn parse_yadi(&mut self) -> Result<Stmt, Diagnostic> {
        let start = self
            .expect(&TokenKind::Keyword(Keyword::Yadi), "`yadi`")?
            .span;
        let cond = self.parse_expr(false)?;
        let then_blk = self.parse_block()?;
        let mut end = then_blk.span;
        let else_blk = if self.eat(&TokenKind::Keyword(Keyword::Anyatha)) {
            if self.at_kind(&TokenKind::Keyword(Keyword::Yadi)) {
                let nested = self.parse_yadi()?;
                let nspan = match &nested {
                    Stmt::Yadi { span, .. } => *span,
                    _ => unreachable!(),
                };
                end = nspan;
                Some(Block {
                    stmts: vec![nested],
                    span: nspan,
                })
            } else {
                let blk = self.parse_block()?;
                end = blk.span;
                Some(blk)
            }
        } else {
            None
        };
        Ok(Stmt::Yadi {
            cond,
            then_blk,
            else_blk,
            span: start.merge(end),
        })
    }

    fn parse_chakra(&mut self) -> Result<Stmt, Diagnostic> {
        let start = self
            .expect(&TokenKind::Keyword(Keyword::Chakra), "`chakra`")?
            .span;
        let cond = self.parse_expr(false)?;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(Stmt::Chakra { cond, body, span })
    }

    fn parse_scope(&mut self) -> Result<Stmt, Diagnostic> {
        let start = self
            .expect(&TokenKind::Keyword(Keyword::Scope), "`scope`")?
            .span;
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(Stmt::Scope { body, span })
    }

    fn parse_expr(&mut self, allow_struct: bool) -> Result<Expr, Diagnostic> {
        self.parse_bp(1, allow_struct)
    }

    fn parse_bp(&mut self, min_bp: u8, allow_struct: bool) -> Result<Expr, Diagnostic> {
        let mut lhs = self.parse_prefix(allow_struct)?;

        loop {
            if let Some(TokenKind::Keyword(Keyword::As)) = self.peek().map(|t| &t.kind) {
                if 11 < min_bp {
                    break;
                }
                self.bump();
                let ty = self.parse_type()?;
                let span = lhs.span.merge(ty.span);
                lhs = Expr {
                    kind: ExprKind::Cast {
                        expr: Box::new(lhs),
                        ty,
                    },
                    span,
                };
                continue;
            }

            let op = match self.peek().map(|t| &t.kind) {
                Some(TokenKind::OrOr) => BinaryOp::Or,
                Some(TokenKind::AndAnd) => BinaryOp::And,
                Some(TokenKind::EqEq) => BinaryOp::Eq,
                Some(TokenKind::BangEq) => BinaryOp::Neq,
                Some(TokenKind::Lt) => BinaryOp::Lt,
                Some(TokenKind::LtEq) => BinaryOp::Le,
                Some(TokenKind::Gt) => BinaryOp::Gt,
                Some(TokenKind::GtEq) => BinaryOp::Ge,
                Some(TokenKind::Plus) => BinaryOp::Add,
                Some(TokenKind::Minus) => BinaryOp::Sub,
                Some(TokenKind::Star) => BinaryOp::Mul,
                Some(TokenKind::Slash) => BinaryOp::Div,
                Some(TokenKind::Percent) => BinaryOp::Rem,
                _ => break,
            };

            let (l_bp, r_bp) = infix_bp(op);
            if l_bp < min_bp {
                break;
            }
            self.bump();
            let rhs = self.parse_bp(r_bp, allow_struct)?;
            let span = lhs.span.merge(rhs.span);
            lhs = Expr {
                kind: ExprKind::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
                span,
            };
        }

        Ok(lhs)
    }

    fn parse_prefix(&mut self, allow_struct: bool) -> Result<Expr, Diagnostic> {
        let tok = self.peek().cloned().ok_or_else(|| {
            Diagnostic::error(
                "E_PARSE_EOF",
                "expected expression",
                Some(self.current_span()),
            )
        })?;
        let mut expr = match tok.kind {
            TokenKind::Minus => {
                self.bump();
                let inner = self.parse_bp(13, allow_struct)?;
                let span = tok.span.merge(inner.span);
                Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Neg,
                        expr: Box::new(inner),
                    },
                    span,
                }
            }
            TokenKind::Bang => {
                self.bump();
                let inner = self.parse_bp(13, allow_struct)?;
                let span = tok.span.merge(inner.span);
                Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(inner),
                    },
                    span,
                }
            }
            TokenKind::Pipe | TokenKind::OrOr => self.parse_closure()?,
            TokenKind::Keyword(Keyword::Spawn) => self.parse_spawn(allow_struct)?,
            _ => self.parse_primary(allow_struct)?,
        };

        // Postfix chain: calls, field accesses, indexing, Karaka role tags
        loop {
            match self.peek().map(|t| &t.kind) {
                Some(TokenKind::LParen) => {
                    self.bump();
                    let mut args = Vec::new();
                    while !self.at_kind(&TokenKind::RParen) {
                        let arg_expr = self.parse_expr(true)?;
                        let (unwrapped, role, arg_span) = match arg_expr.kind {
                            ExprKind::RoleTagged { expr, role } => {
                                let sp = arg_expr.span;
                                (*expr, Some(role), sp)
                            }
                            _ => {
                                let sp = arg_expr.span;
                                (arg_expr, None, sp)
                            }
                        };
                        args.push(CallArg {
                            expr: unwrapped,
                            role,
                            span: arg_span,
                        });
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                    }
                    let end = self.expect(&TokenKind::RParen, "`)`")?.span;
                    let span = expr.span.merge(end);
                    expr = Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(expr),
                            args,
                        },
                        span,
                    };
                }
                Some(TokenKind::Dot) => {
                    self.bump();
                    let (field, fspan) = self.expect_ident("field name")?;
                    let span = expr.span.merge(fspan);
                    expr = Expr {
                        kind: ExprKind::FieldAccess {
                            base: Box::new(expr),
                            field,
                        },
                        span,
                    };
                }
                Some(TokenKind::LBracket) => {
                    self.bump();
                    let index = self.parse_expr(true)?;
                    let end = self.expect(&TokenKind::RBracket, "`]`")?.span;
                    let span = expr.span.merge(end);
                    expr = Expr {
                        kind: ExprKind::Index {
                            base: Box::new(expr),
                            index: Box::new(index),
                        },
                        span,
                    };
                }
                Some(TokenKind::Tag(role)) => {
                    let role = *role;
                    let rspan = self.bump().map(|t| t.span).unwrap_or(expr.span);
                    let span = expr.span.merge(rspan);
                    expr = Expr {
                        kind: ExprKind::RoleTagged {
                            expr: Box::new(expr),
                            role,
                        },
                        span,
                    };
                }
                _ => break,
            }
        }

        Ok(expr)
    }

    fn parse_spawn(&mut self, allow_struct: bool) -> Result<Expr, Diagnostic> {
        let start = self
            .expect(&TokenKind::Keyword(Keyword::Spawn), "`spawn`")?
            .span;
        if self.at_kind(&TokenKind::LBrace) {
            let blk = self.parse_block()?;
            let span = start.merge(blk.span);
            let closure_expr = Expr {
                kind: ExprKind::Closure {
                    params: Vec::new(),
                    ret_ty: None,
                    body: blk,
                },
                span,
            };
            Ok(Expr {
                kind: ExprKind::Spawn {
                    body_or_fn: Box::new(closure_expr),
                    is_block: true,
                },
                span,
            })
        } else if self.eat(&TokenKind::LParen) {
            let inner = self.parse_expr(allow_struct)?;
            let end = self
                .expect(&TokenKind::RParen, "`)` after spawn argument")?
                .span;
            let span = start.merge(end);
            Ok(Expr {
                kind: ExprKind::Spawn {
                    body_or_fn: Box::new(inner),
                    is_block: false,
                },
                span,
            })
        } else {
            let inner = self.parse_prefix(allow_struct)?;
            let span = start.merge(inner.span);
            Ok(Expr {
                kind: ExprKind::Spawn {
                    body_or_fn: Box::new(inner),
                    is_block: false,
                },
                span,
            })
        }
    }

    fn parse_closure(&mut self) -> Result<Expr, Diagnostic> {
        let mut params = Vec::new();
        let start = if self.eat(&TokenKind::OrOr) {
            self.tokens[self.pos - 1].span
        } else {
            let s = self.expect(&TokenKind::Pipe, "`|`")?.span;
            while !self.at_kind(&TokenKind::Pipe) {
                let (pname, pspan) = self.expect_ident("closure parameter")?;
                let role = if let Some(TokenKind::Tag(v)) = self.peek().map(|t| &t.kind) {
                    let v = *v;
                    self.bump();
                    Some(v)
                } else {
                    None
                };
                let ty = if self.eat(&TokenKind::Colon) {
                    Some(self.parse_type()?)
                } else {
                    None
                };
                let end_sp = ty.as_ref().map(|t| t.span).unwrap_or(pspan);
                params.push(ClosureParam {
                    name: pname,
                    role,
                    ty,
                    span: pspan.merge(end_sp),
                });
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect(&TokenKind::Pipe, "`|`")?;
            s
        };
        let ret_ty = if self.eat(&TokenKind::Arrow) {
            Some(self.parse_type()?)
        } else {
            None
        };
        let body = self.parse_block()?;
        let span = start.merge(body.span);
        Ok(Expr {
            kind: ExprKind::Closure {
                params,
                ret_ty,
                body,
            },
            span,
        })
    }

    fn parse_primary(&mut self, allow_struct: bool) -> Result<Expr, Diagnostic> {
        let tok = self.bump().ok_or_else(|| {
            Diagnostic::error(
                "E_PARSE_EOF",
                "expected expression",
                Some(self.current_span()),
            )
        })?;
        match tok.kind {
            TokenKind::IntLit(v, suffix) => Ok(Expr {
                kind: ExprKind::Int(v, suffix),
                span: tok.span,
            }),
            TokenKind::FloatLit(v) => Ok(Expr {
                kind: ExprKind::Float(v),
                span: tok.span,
            }),
            TokenKind::BoolLit(b) => Ok(Expr {
                kind: ExprKind::Bool(b),
                span: tok.span,
            }),
            TokenKind::StrLit(s) => Ok(Expr {
                kind: ExprKind::Str(s),
                span: tok.span,
            }),
            TokenKind::BytesLit(b) => Ok(Expr {
                kind: ExprKind::Bytes(b),
                span: tok.span,
            }),
            TokenKind::LParen => {
                if self.eat(&TokenKind::RParen) {
                    return Ok(Expr {
                        kind: ExprKind::Unit,
                        span: tok.span,
                    });
                }
                let inner = self.parse_expr(true)?;
                self.expect(&TokenKind::RParen, "`)`")?;
                Ok(inner)
            }
            TokenKind::LBracket => {
                let mut elems = Vec::new();
                while !self.at_kind(&TokenKind::RBracket) {
                    elems.push(self.parse_expr(true)?);
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                let end = self.expect(&TokenKind::RBracket, "`]`")?.span;
                Ok(Expr {
                    kind: ExprKind::ArrayLit(elems),
                    span: tok.span.merge(end),
                })
            }
            TokenKind::Ident(name) => {
                if name == "match" && self.looks_like_match_head() {
                    return self.parse_match(tok.span);
                }
                if name == "chan" && self.at_kind(&TokenKind::Lt) {
                    let saved = self.pos;
                    if let Ok((type_args, end)) = self.parse_type_args() {
                        if self.at_kind(&TokenKind::LParen) {
                            return Ok(Expr {
                                kind: ExprKind::TypeApp { name, type_args },
                                span: tok.span.merge(end),
                            });
                        }
                    }
                    self.pos = saved;
                }
                if self.eat(&TokenKind::ColonColon) {
                    if self.at_kind(&TokenKind::Lt) {
                        let (type_args, end) = self.parse_type_args()?;
                        if self.eat(&TokenKind::ColonColon) {
                            let (variant, vspan) = self.expect_ident("variant name")?;
                            return Ok(Expr {
                                kind: ExprKind::GenericPath {
                                    base: name,
                                    type_args,
                                    member: variant,
                                },
                                span: tok.span.merge(vspan),
                            });
                        }
                        if allow_struct && self.looks_like_struct_lit() {
                            return self.parse_struct_lit_body(name, type_args, tok.span);
                        }
                        return Ok(Expr {
                            kind: ExprKind::TypeApp { name, type_args },
                            span: tok.span.merge(end),
                        });
                    }
                    let (variant, vspan) = self.expect_ident("variant name")?;
                    return Ok(Expr {
                        kind: ExprKind::Path(name, variant),
                        span: tok.span.merge(vspan),
                    });
                }
                if allow_struct && self.looks_like_struct_lit() {
                    return self.parse_struct_lit_body(name, Vec::new(), tok.span);
                }
                Ok(Expr {
                    kind: ExprKind::Ident(name),
                    span: tok.span,
                })
            }
            other => Err(Diagnostic::error(
                "E_PARSE_EXPR",
                format!("unexpected token in expression: {other:?}"),
                Some(tok.span),
            )),
        }
    }

    fn parse_struct_lit_body(
        &mut self,
        name: String,
        type_args: Vec<TypeExpr>,
        start: Span,
    ) -> Result<Expr, Diagnostic> {
        self.expect(&TokenKind::LBrace, "`{`")?;
        let mut fields = Vec::new();
        while !self.at_kind(&TokenKind::RBrace) {
            let (fname, _) = self.expect_ident("field name")?;
            self.expect(&TokenKind::Colon, "`:`")?;
            let val = self.parse_expr(true)?;
            fields.push((fname, val));
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        let end = self.expect(&TokenKind::RBrace, "`}`")?.span;
        Ok(Expr {
            kind: ExprKind::StructLit {
                name,
                type_args,
                fields,
            },
            span: start.merge(end),
        })
    }

    fn looks_like_struct_lit(&self) -> bool {
        if !matches!(self.peek().map(|t| &t.kind), Some(TokenKind::LBrace)) {
            return false;
        }
        match self.peek_n(1).map(|t| &t.kind) {
            Some(TokenKind::RBrace) => true,
            Some(TokenKind::Ident(_)) => {
                matches!(self.peek_n(2).map(|t| &t.kind), Some(TokenKind::Colon))
            }
            _ => false,
        }
    }

    fn looks_like_match_head(&self) -> bool {
        matches!(
            self.peek().map(|t| &t.kind),
            Some(
                TokenKind::Ident(_)
                    | TokenKind::IntLit(_, _)
                    | TokenKind::FloatLit(_)
                    | TokenKind::BoolLit(_)
                    | TokenKind::StrLit(_)
                    | TokenKind::LParen
                    | TokenKind::LBracket
                    | TokenKind::Minus
                    | TokenKind::Bang
                    | TokenKind::Pipe
                    | TokenKind::OrOr
            )
        )
    }

    fn parse_match(&mut self, start: Span) -> Result<Expr, Diagnostic> {
        let scrutinee = Box::new(self.parse_expr(false)?);
        self.expect(&TokenKind::LBrace, "`{`")?;
        let mut arms = Vec::new();
        while !self.at_kind(&TokenKind::RBrace) {
            let pattern = self.parse_match_pattern()?;
            let pat_span = match &pattern {
                MatchPattern::Variant { span, .. }
                | MatchPattern::Int(_, span)
                | MatchPattern::Bool(_, span)
                | MatchPattern::Wildcard(span) => *span,
            };
            self.expect(&TokenKind::FatArrow, "`=>`")?;
            let (stmts, value, end_span) = if self.eat(&TokenKind::LBrace) {
                let mut stmts = Vec::new();
                let mut value = None;
                while !self.at_kind(&TokenKind::RBrace) {
                    if matches!(
                        self.peek().map(|t| &t.kind),
                        Some(
                            TokenKind::Keyword(Keyword::Let)
                                | TokenKind::Keyword(Keyword::Const)
                                | TokenKind::Keyword(Keyword::Phala)
                                | TokenKind::Keyword(Keyword::Yadi)
                                | TokenKind::Keyword(Keyword::Chakra)
                                | TokenKind::Keyword(Keyword::Scope)
                        )
                    ) {
                        stmts.push(self.parse_stmt()?);
                    } else {
                        let expr = self.parse_expr(true)?;
                        if self.eat(&TokenKind::Eq) {
                            let rhs = self.parse_expr(true)?;
                            let end = self.expect(&TokenKind::Semicolon, "`;`")?.span;
                            let span = expr.span.merge(end);
                            stmts.push(Stmt::Assign {
                                target: expr,
                                value: rhs,
                                span,
                            });
                        } else if self.eat(&TokenKind::Semicolon) {
                            let end = self.tokens[self.pos - 1].span;
                            let span = expr.span.merge(end);
                            stmts.push(Stmt::Expr { expr, span });
                        } else if self.at_kind(&TokenKind::RBrace) {
                            value = Some(expr);
                            break;
                        } else {
                            let end = self.expect(&TokenKind::Semicolon, "`;` or `}`")?.span;
                            let span = expr.span.merge(end);
                            stmts.push(Stmt::Expr { expr, span });
                        }
                    }
                }
                let end = self.expect(&TokenKind::RBrace, "`}`")?.span;
                (stmts, value, end)
            } else {
                let expr = self.parse_expr(true)?;
                let end = expr.span;
                (Vec::new(), Some(expr), end)
            };
            let _ = self.eat(&TokenKind::Comma);
            arms.push(MatchArm {
                pattern,
                stmts,
                value,
                span: pat_span.merge(end_span),
            });
        }
        let end = self.expect(&TokenKind::RBrace, "`}`")?.span;
        Ok(Expr {
            kind: ExprKind::Match { scrutinee, arms },
            span: start.merge(end),
        })
    }

    fn parse_match_pattern(&mut self) -> Result<MatchPattern, Diagnostic> {
        let tok = self.bump().ok_or_else(|| {
            Diagnostic::error(
                "E_PARSE_EOF",
                "expected match pattern",
                Some(self.current_span()),
            )
        })?;
        match tok.kind {
            TokenKind::IntLit(v, _) => Ok(MatchPattern::Int(v, tok.span)),
            TokenKind::Minus => {
                let nt = self.bump().ok_or_else(|| {
                    Diagnostic::error("E_PARSE_PAT", "expected integer after `-`", Some(tok.span))
                })?;
                if let TokenKind::IntLit(v, _) = nt.kind {
                    Ok(MatchPattern::Int(-v, tok.span.merge(nt.span)))
                } else {
                    Err(Diagnostic::error(
                        "E_PARSE_PAT",
                        "expected integer literal in match pattern",
                        Some(nt.span),
                    ))
                }
            }
            TokenKind::BoolLit(b) => Ok(MatchPattern::Bool(b, tok.span)),
            TokenKind::Ident(first) if first == "_" => Ok(MatchPattern::Wildcard(tok.span)),
            TokenKind::Ident(first) => {
                let (union_name, variant, mut end_span) = if self.eat(&TokenKind::ColonColon) {
                    let (vname, vsp) = self.expect_ident("variant name")?;
                    (Some(first), vname, vsp)
                } else {
                    (None, first, tok.span)
                };
                let mut bindings = Vec::new();
                if self.eat(&TokenKind::LParen) {
                    while !self.at_kind(&TokenKind::RParen) {
                        let (bname, _) = self.expect_ident("pattern binding")?;
                        bindings.push(bname);
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                    }
                    end_span = self.expect(&TokenKind::RParen, "`)`")?.span;
                }
                Ok(MatchPattern::Variant {
                    union_name,
                    variant,
                    bindings,
                    span: tok.span.merge(end_span),
                })
            }
            other => Err(Diagnostic::error(
                "E_PARSE_PAT",
                format!("unexpected token in match pattern: {other:?}"),
                Some(tok.span),
            )),
        }
    }
}

fn infix_bp(op: BinaryOp) -> (u8, u8) {
    match op {
        BinaryOp::Or => (1, 2),
        BinaryOp::And => (3, 4),
        BinaryOp::Eq | BinaryOp::Neq => (5, 6),
        BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => (7, 8),
        BinaryOp::Add | BinaryOp::Sub => (9, 10),
        BinaryOp::Mul | BinaryOp::Div | BinaryOp::Rem => (11, 12),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use vyak_lexer::Vibhakti;

    #[test]
    fn parse_full_vyak_program_constructs() {
        let src = r#"
            gana Point { x: f64, y: f64 }
            pratyahara Shape { Circle(f64), Rect(f64, f64) }
            const SCALE: i64 = 2;

            @priority(10)
            pratishedha(SCALE == 2)
            apavada
            sutra compute(@anuvritti ctx:karana: i64, p:karma: Point) -> f64 {
                let arr: [i64; 3] = [1, 2, 3];
                let v: Vec<i64> = vec_new();
                let f = |z:karana| -> i64 { phala z + ctx; };
                yadi true {
                    let s = Shape::Circle(p.x);
                    println(s:karana);
                } anyatha {
                    chakra false {
                        phala 0.0;
                    }
                }
                phala p.x + (f(arr[0]:karana) as f64);
            }
        "#;
        let prog = parse_source(FileId(0), src).expect("parse ok");
        assert_eq!(prog.items.len(), 4);
    }

    #[test]
    fn parse_devanagari_identifiers_and_call_tags() {
        let src = r#"
            sutra योग(अ:karana: i64, ब:karma: i64) -> i64 {
                let परिणाम: i64 = transform(अ:karana, ब:karma, 42);
                phala परिणाम;
            }
        "#;
        let prog = parse_source(FileId(0), src).expect("devanagari parse ok");
        if let Item::Sutra(s) = &prog.items[0] {
            assert_eq!(s.name, "योग");
            assert_eq!(s.params[0].name, "अ");
            assert_eq!(s.params[0].role, Some(Vibhakti::Karana));
            if let Stmt::Let { init, .. } = &s.body.stmts[0] {
                if let ExprKind::Call { args, .. } = &init.kind {
                    assert_eq!(args[0].role, Some(Vibhakti::Karana));
                    assert_eq!(args[1].role, Some(Vibhakti::Karma));
                    assert_eq!(args[2].role, None); // implicit :karma temporary [GR-04|P1]
                } else {
                    panic!("expected call");
                }
            } else {
                panic!("expected let");
            }
        } else {
            panic!("expected sutra");
        }
    }

    #[test]
    fn parse_and_format_secret_bindings_and_types() {
        let src = r#"
            sutra derive(@secret key:karana: str, out: @secret str) -> @secret str {
                let @secret tmp: str = key:karana;
                phala tmp:karma;
            }
        "#;
        let prog = parse_source(FileId(0), src).unwrap();
        let formatted = crate::fmt::format_program(&prog);
        assert!(formatted.contains("@secret key:karana: str"));
        assert!(formatted.contains("-> @secret str"));
        assert!(formatted.contains("let @secret tmp: str"));
        let reparsed = parse_source(FileId(0), &formatted).unwrap();
        assert_eq!(crate::fmt::format_program(&reparsed), formatted);
    }

    proptest! {
        #[test]
        fn prop_parse_generated_arith_programs(a in -1000i64..1000, b in 1i64..1000, flag in any::<bool>()) {
            let src = format!(
                "sutra main() -> i64 {{ let x: i64 = ({a} + {b}) * 2; yadi {flag} {{ phala x; }} anyatha {{ phala x - 1; }} }}"
            );
            let prog = parse_source(FileId(0), &src).expect("valid generated program");
            prop_assert_eq!(prog.items.len(), 1);
        }

        #[test]
        fn prop_parser_never_panics_on_arbitrary_ascii(s in "[ -~]{0,80}") {
            let _ = parse_source(FileId(0), &s);
        }

        #[test]
        fn prop_parser_never_panics_on_unicode_and_fuzzed_tokens(
            s in "\\PC{0,120}",
            a in -500i64..500,
            op in prop::sample::select(vec!["+", "-", "*", "%", "==", "!=", "<="])
        ) {
            let _ = parse_source(FileId(0), &s);
            let mutated = format!("sutra f(x:karma: i64) -> i64 {{ let y: i64 = x {op} {a}; phala y; }}");
            let _ = parse_source(FileId(0), &mutated);
        }

        #[test]
        fn prop_parse_fmt_roundtrip_idempotent(
            a in -1000i64..1000,
            b in 1i64..1000,
            flag in any::<bool>()
        ) {
            let src = format!(
                "@pure\nsutra add_two(x:karma: i64, y:karana: i64) -> i64 {{ phala x + y; }}\n\
                 @cap(io)\nsutra main() -> i64 {{ let v: i64 = add_two({a}:karma, {b}:karana); yadi {flag} {{ phala v; }} anyatha {{ phala v - 1; }} }}"
            );
            let ast1 = parse_source(FileId(0), &src).expect("initial parse");
            let fmt1 = crate::fmt::format_program(&ast1);
            let ast2 = parse_source(FileId(0), &fmt1).expect("re-parse formatted");
            let fmt2 = crate::fmt::format_program(&ast2);
            prop_assert_eq!(&fmt1, &fmt2);
            prop_assert_eq!(ast1.items.len(), ast2.items.len());
        }
    }

    #[test]
    fn golden_gr_parse_fmt_contract() {
        let src = r#"
            gana Pair { left: i64, right: i64 }
            sutra sum_pair(p:karana: Pair, bias:karma: i64) -> i64 {
                phala p.left + p.right + bias;
            }
            sutra main() -> i64 {
                let pair: Pair = Pair { left: 10, right: 32 };
                phala sum_pair(pair:karana, 0:karma);
            }
        "#;
        let prog = parse_source(FileId(0), src).expect("parse golden GR contract");
        let formatted = crate::fmt::format_program(&prog);
        let expected = concat!(
            "gana Pair {\n",
            "    left: i64,\n",
            "    right: i64\n",
            "}\n",
            "\n",
            "sutra sum_pair(p:karana: Pair, bias:karma: i64) -> i64 {\n",
            "    phala ((p.left + p.right) + bias);\n",
            "}\n",
            "\n",
            "sutra main() -> i64 {\n",
            "    let pair: Pair = Pair { left: 10, right: 32 };\n",
            "    phala sum_pair(pair:karana, 0:karma);\n",
            "}\n",
        );
        assert_eq!(formatted, expected);
        let reparsed = parse_source(FileId(0), &formatted).expect("reparse golden GR");
        assert_eq!(crate::fmt::format_program(&reparsed), expected);
    }

    #[test]
    fn parse_and_fmt_refinement_and_contracts_roundtrip() {
        let src = r#"
            type Port = i64 where self >= 1 && self <= 65535;

            @pure
            @requires(b > 0)
            @ensures(result >= 0 && result <= a)
            sutra checked_div(a:karma: i64, b:karma: i64) -> i64 {
                phala a / b;
            }
        "#;
        let prog = parse_source(FileId(0), src).expect("parse refinement & contracts");
        let fmt1 = crate::fmt::format_program(&prog);
        assert!(fmt1.contains("type Port = i64 where"));
        assert!(fmt1.contains("@requires("));
        assert!(fmt1.contains("@ensures("));
        let reparsed = parse_source(FileId(0), &fmt1).expect("reparse formatted");
        assert_eq!(crate::fmt::format_program(&reparsed), fmt1);
    }

    #[test]
    fn parse_and_fmt_structured_concurrency_roundtrip() {
        let src = r#"
            sutra main() -> i64 {
                let ch: Chan<i64> = chan<i64>(4);
                let out: i64 = 0;
                scope {
                    let t1: Task<unit> = spawn {
                        send(ch:karana, 21:karma);
                    };
                    let f = || -> unit {
                        send(ch:karana, 21:karma);
                    };
                    let t2 = spawn(f);
                    out = recv(ch:karana) + recv(ch:karana);
                    join(t1:karma);
                    join(t2:karma);
                }
                phala out;
            }
        "#;
        let prog = parse_source(FileId(0), src).expect("parse structured concurrency");
        let fmt1 = crate::fmt::format_program(&prog);
        assert!(fmt1.contains("scope {"));
        assert!(fmt1.contains("spawn {"));
        assert!(fmt1.contains("spawn(f)"));
        assert!(fmt1.contains("chan::<i64>(4)"));
        let reparsed = parse_source(FileId(0), &fmt1).expect("reparse concurrency");
        assert_eq!(crate::fmt::format_program(&reparsed), fmt1);
    }
}
