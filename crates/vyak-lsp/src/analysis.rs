#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use vyak_hir::{HirBlock, HirProgram, HirStmt, HirSutra, Ty};
use vyak_parser::ast::{
    Block, ExternSutraDecl, GanaDecl, Item, PratyaharaDecl, Program, Stmt, SutraDecl, TypeExpr,
    TypeKind,
};
use vyak_parser::fmt::format_program;
use vyak_span::{json, remediation_hint, Diagnostic, FileId, SourceMap, Span};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Utf16Pos {
    pub(crate) line: usize,
    pub(crate) character: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Utf16Range {
    pub(crate) start: Utf16Pos,
    pub(crate) end: Utf16Pos,
}

pub(crate) struct AnalysisSnapshot {
    pub(crate) sm: SourceMap,
    pub(crate) main_fid: FileId,
    pub(crate) resolved_ast: Option<Program>,
    pub(crate) hir: Option<HirProgram>,
    pub(crate) diagnostics: Vec<Diagnostic>,
}

pub(crate) fn byte_offset_to_utf16_line_col(text: &str, byte_off: usize) -> Utf16Pos {
    let clamped = byte_off.min(text.len());
    let mut off = clamped;
    while off > 0 && !text.is_char_boundary(off) {
        off -= 1;
    }
    let before = &text[..off];
    let line = before.bytes().filter(|&b| b == b'\n').count();
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let character = text[line_start..off].encode_utf16().count();
    Utf16Pos { line, character }
}

pub(crate) fn utf16_line_col_to_byte(
    text: &str,
    target_line: usize,
    target_col: usize,
) -> Option<usize> {
    let mut pos = 0usize;
    for (cur_line, raw_line) in text.split('\n').enumerate() {
        if cur_line == target_line {
            let line_clean = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let mut u16_acc = 0usize;
            for (byte_idx, ch) in line_clean.char_indices() {
                if u16_acc >= target_col {
                    return Some(pos + byte_idx);
                }
                u16_acc += ch.len_utf16();
            }
            return Some(pos + line_clean.len());
        }
        pos += raw_line.len() + 1;
    }
    None
}

fn line_end_utf16_pos(text: &str) -> Utf16Pos {
    byte_offset_to_utf16_line_col(text, text.len())
}

fn span_to_utf16_range_in_file(text: &str, start: u32, end: u32) -> Utf16Range {
    let s = byte_offset_to_utf16_line_col(text, start as usize);
    let e_off = (end as usize).max(start as usize + 1).min(text.len());
    let mut e = byte_offset_to_utf16_line_col(text, e_off);
    if e == s {
        e.character += 1;
    }
    Utf16Range { start: s, end: e }
}

fn find_import_fallback_range(main_text: &str) -> Utf16Range {
    for (idx, line) in main_text.lines().enumerate() {
        if line.trim_start().starts_with("import ") {
            let cols = line.encode_utf16().count();
            return Utf16Range {
                start: Utf16Pos {
                    line: idx,
                    character: 0,
                },
                end: Utf16Pos {
                    line: idx,
                    character: cols.max(1),
                },
            };
        }
    }
    Utf16Range {
        start: Utf16Pos {
            line: 0,
            character: 0,
        },
        end: Utf16Pos {
            line: 0,
            character: 1,
        },
    }
}

pub(crate) fn span_to_utf16_range(
    sm: &SourceMap,
    main_fid: FileId,
    span: Option<Span>,
) -> Utf16Range {
    let main_text = sm.get(main_fid).map(|f| f.source.as_str()).unwrap_or("");
    let Some(sp) = span else {
        return Utf16Range {
            start: Utf16Pos {
                line: 0,
                character: 0,
            },
            end: Utf16Pos {
                line: 0,
                character: 1,
            },
        };
    };
    if sp.file == main_fid {
        return span_to_utf16_range_in_file(main_text, sp.start, sp.end);
    }
    find_import_fallback_range(main_text)
}

fn range_json(r: Utf16Range) -> String {
    format!(
        "{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}}",
        r.start.line, r.start.character, r.end.line, r.end.character
    )
}

fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let raw = uri.strip_prefix("file://")?;
    let mut out = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h1), Some(h2)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h1 << 4) | h2);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok().map(PathBuf::from)
}

fn path_to_file_uri(path: &str) -> String {
    if path.starts_with("file://") {
        path.to_string()
    } else if path.starts_with('/') {
        format!("file://{path}")
    } else {
        format!("file:///{path}")
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn analyze_source(uri: &str, text: &str) -> AnalysisSnapshot {
    let mut sm = SourceMap::new();
    let display_name = uri_to_path(uri)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| uri.to_string());
    let main_fid = sm.add_file(display_name, text);

    let parsed = match vyak_parser::parse_source(main_fid, text) {
        Ok(ast) => ast,
        Err(d) => {
            return AnalysisSnapshot {
                sm,
                main_fid,
                resolved_ast: None,
                hir: None,
                diagnostics: vec![d],
            };
        }
    };

    let resolved_res = match uri_to_path(uri) {
        Some(p) if p.parent().is_some_and(Path::exists) => {
            vyak_parser::resolve_program_imports(&p, parsed, &mut sm)
        }
        _ => vyak_parser::resolve_std_imports(parsed, &mut sm),
    };
    let resolved_ast = match resolved_res {
        Ok(ast) => ast,
        Err(d) => {
            return AnalysisSnapshot {
                sm,
                main_fid,
                resolved_ast: None,
                hir: None,
                diagnostics: vec![d],
            };
        }
    };

    let hir = match vyak_hir::lower_program(&resolved_ast) {
        Ok(h) => h,
        Err(d) => {
            return AnalysisSnapshot {
                sm,
                main_fid,
                resolved_ast: Some(resolved_ast),
                hir: None,
                diagnostics: vec![d],
            };
        }
    };

    let mut mir = match vyak_mir::lower::lower_hir(&hir) {
        Ok(m) => m,
        Err(d) => {
            return AnalysisSnapshot {
                sm,
                main_fid,
                resolved_ast: Some(resolved_ast),
                hir: Some(hir),
                diagnostics: vec![d],
            };
        }
    };

    let mut diagnostics = Vec::new();
    if let Err(d) = vyak_mir::verify_and_lower_contracts(&mut mir) {
        diagnostics.push(d);
    }
    if let Err(d) = vyak_mir::check_program_borrows(&mir) {
        diagnostics.push(d);
    }
    if let Err(d) = vyak_mir::verify_program_effects(&mir) {
        diagnostics.push(d);
    }
    if let Err(d) = vyak_mir::verify_program_secrets(&mut mir) {
        diagnostics.push(d);
    }

    AnalysisSnapshot {
        sm,
        main_fid,
        resolved_ast: Some(resolved_ast),
        hir: Some(hir),
        diagnostics,
    }
}

pub(crate) fn publish_diagnostics_notification(uri: &str, text: &str) -> String {
    let snap = analyze_source(uri, text);
    let arr: Vec<String> = snap
        .diagnostics
        .iter()
        .map(|d| format_lsp_diag(&snap.sm, snap.main_fid, d))
        .collect();
    format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{{\"uri\":{},\"diagnostics\":[{}]}}}}",
        json::json_quote(uri),
        arr.join(",")
    )
}

fn format_lsp_diag(sm: &SourceMap, main_fid: FileId, diag: &Diagnostic) -> String {
    let range = span_to_utf16_range(sm, main_fid, diag.span);
    let hint = remediation_hint(diag.code, &diag.message);
    let full_msg = format!("{}\nhint: {hint}", diag.message);
    format!(
        "{{\"range\":{},\"severity\":1,\"code\":{},\"source\":\"vyak\",\"message\":{},\"data\":{{\"hint\":{}}}}}",
        range_json(range),
        json::json_quote(diag.code),
        json::json_quote(&full_msg),
        json::json_quote(hint),
    )
}

pub(crate) fn provide_formatting(_uri: &str, text: &str) -> String {
    let mut sm = SourceMap::new();
    let fid = sm.add_file("fmt.vk", text);
    let Ok(ast) = vyak_parser::parse_source(fid, text) else {
        return "[]".to_string();
    };
    let formatted = format_program(&ast);
    let end = line_end_utf16_pos(text);
    let r = Utf16Range {
        start: Utf16Pos {
            line: 0,
            character: 0,
        },
        end,
    };
    format!(
        "[{{\"range\":{},\"newText\":{}}}]",
        range_json(r),
        json::json_quote(&formatted)
    )
}

fn is_vyak_ident_char(ch: char) -> bool {
    let code = ch as u32;
    ch.is_alphanumeric() || ch == '_' || (0x0900..=0x097F).contains(&code)
}

fn word_at_utf16_pos(
    text: &str,
    line: usize,
    utf16_col: usize,
) -> Option<(String, usize, Option<char>, String)> {
    let byte_off = utf16_line_col_to_byte(text, line, utf16_col)?;
    let line_start = text[..byte_off].rfind('\n').map_or(0, |i| i + 1);
    let line_end = text[byte_off..]
        .find('\n')
        .map_or(text.len(), |i| byte_off + i);
    let line_slice = &text[line_start..line_end];
    let rel = byte_off.saturating_sub(line_start).min(line_slice.len());

    let mut start = rel;
    for (idx, ch) in line_slice[..rel].char_indices().rev() {
        if is_vyak_ident_char(ch) {
            start = idx;
        } else {
            break;
        }
    }
    let mut end = rel;
    for (off, ch) in line_slice[rel..].char_indices() {
        if is_vyak_ident_char(ch) {
            end = rel + off + ch.len_utf8();
        } else {
            break;
        }
    }
    let word = line_slice[start..end].to_string();
    let prev_char = line_slice[..start].chars().next_back();
    let line_prefix = line_slice[..rel].to_string();
    Some((word, byte_off, prev_char, line_prefix))
}

pub(crate) fn provide_document_symbols(_uri: &str, text: &str) -> String {
    let mut sm = SourceMap::new();
    let fid = sm.add_file("sym.vk", text);
    let Ok(ast) = vyak_parser::parse_source(fid, text) else {
        return "[]".to_string();
    };
    let mut syms = Vec::new();
    for item in &ast.items {
        let entry = match item {
            Item::Import(imp) => {
                let r = range_json(span_to_utf16_range_in_file(
                    text,
                    imp.span.start,
                    imp.span.end,
                ));
                format!(
                    "{{\"name\":{},\"detail\":\"import\",\"kind\":2,\"range\":{r},\"selectionRange\":{r}}}",
                    json::json_quote(&imp.path)
                )
            }
            Item::Sutra(s) => {
                let r = range_json(span_to_utf16_range_in_file(text, s.span.start, s.span.end));
                let detail = fmt_sutra_sig(s, None, None);
                format!(
                    "{{\"name\":{},\"detail\":{},\"kind\":12,\"range\":{r},\"selectionRange\":{r}}}",
                    json::json_quote(&s.name),
                    json::json_quote(&detail)
                )
            }
            Item::ExternSutra(ex) => {
                let r = range_json(span_to_utf16_range_in_file(
                    text,
                    ex.span.start,
                    ex.span.end,
                ));
                let detail = fmt_extern_sig(ex);
                format!(
                    "{{\"name\":{},\"detail\":{},\"kind\":12,\"range\":{r},\"selectionRange\":{r}}}",
                    json::json_quote(&ex.name),
                    json::json_quote(&detail)
                )
            }
            Item::Gana(g) => {
                let r = range_json(span_to_utf16_range_in_file(text, g.span.start, g.span.end));
                let detail = fmt_gana_sig(g);
                format!(
                    "{{\"name\":{},\"detail\":{},\"kind\":23,\"range\":{r},\"selectionRange\":{r}}}",
                    json::json_quote(&g.name),
                    json::json_quote(&detail)
                )
            }
            Item::Pratyahara(p) => {
                let r = range_json(span_to_utf16_range_in_file(text, p.span.start, p.span.end));
                let detail = fmt_pratyahara_sig(p);
                format!(
                    "{{\"name\":{},\"detail\":{},\"kind\":10,\"range\":{r},\"selectionRange\":{r}}}",
                    json::json_quote(&p.name),
                    json::json_quote(&detail)
                )
            }
            Item::TypeAlias(t) => {
                let r = range_json(span_to_utf16_range_in_file(text, t.span.start, t.span.end));
                let detail = format!("type {} = {} where ...", t.name, fmt_type_expr(&t.base_ty));
                format!(
                    "{{\"name\":{},\"detail\":{},\"kind\":26,\"range\":{r},\"selectionRange\":{r}}}",
                    json::json_quote(&t.name),
                    json::json_quote(&detail)
                )
            }
            Item::Const(c) => {
                let r = range_json(span_to_utf16_range_in_file(text, c.span.start, c.span.end));
                let detail = format!("const {}: {}", c.name, fmt_type_expr(&c.ty));
                format!(
                    "{{\"name\":{},\"detail\":{},\"kind\":14,\"range\":{r},\"selectionRange\":{r}}}",
                    json::json_quote(&c.name),
                    json::json_quote(&detail)
                )
            }
        };
        syms.push(entry);
    }
    format!("[{}]", syms.join(","))
}

pub(crate) fn provide_hover(
    uri: &str,
    text: &str,
    line: usize,
    character: usize,
    legacy_doc: fn(&str, bool) -> Option<&'static str>,
) -> String {
    let Some((word, cursor_byte, prev_char, _)) = word_at_utf16_pos(text, line, character) else {
        return "null".to_string();
    };
    if word.is_empty() {
        return "null".to_string();
    }
    if let Some(doc) =
        static_hover_doc(&word, prev_char).or_else(|| legacy_doc(&word, prev_char == Some(':')))
    {
        return format!(
            "{{\"contents\":{{\"kind\":\"markdown\",\"value\":{}}}}}",
            json::json_quote(doc)
        );
    }

    let snap = analyze_source(uri, text);
    if let Some(ast) = &snap.resolved_ast {
        // 1. Check enclosing sutra local bindings & params first
        if let Some(doc) =
            hover_in_enclosing_sutra(ast, snap.hir.as_ref(), snap.main_fid, cursor_byte, &word)
        {
            return format!(
                "{{\"contents\":{{\"kind\":\"markdown\",\"value\":{}}}}}",
                json::json_quote(&doc)
            );
        }
        // 2. Check top-level items (including imported std/* & user modules)
        for item in &ast.items {
            if let Some((name, sp, sig)) = item_decl_info(item, snap.hir.as_ref()) {
                if name == word {
                    let mut md = format!("```vyak\n{sig}\n```");
                    if let Some(sf) = snap.sm.get(sp.file) {
                        if let Some(comments) = extract_doc_comments(&sf.source, sp.start) {
                            md.push_str("\n\n");
                            md.push_str(&comments);
                        }
                    }
                    return format!(
                        "{{\"contents\":{{\"kind\":\"markdown\",\"value\":{}}}}}",
                        json::json_quote(&md)
                    );
                }
            }
        }
    }
    "null".to_string()
}

pub(crate) fn provide_definition(uri: &str, text: &str, line: usize, character: usize) -> String {
    let Some((word, cursor_byte, prev_char, _)) = word_at_utf16_pos(text, line, character) else {
        return "null".to_string();
    };
    if word.is_empty() || matches!(prev_char, Some(':') | Some('@')) {
        return "null".to_string();
    }
    let snap = analyze_source(uri, text);
    let Some(ast) = &snap.resolved_ast else {
        return "null".to_string();
    };

    // 1. Search local parameter / `let` declaration in enclosing sutra
    if let Some(local_sp) = find_local_def_span(ast, snap.main_fid, cursor_byte, &word) {
        let range = span_to_utf16_range(&snap.sm, snap.main_fid, Some(local_sp));
        return format!(
            "{{\"uri\":{},\"range\":{}}}",
            json::json_quote(uri),
            range_json(range)
        );
    }

    // 2. Search top-level declarations in main file or on-disk imported modules
    for item in &ast.items {
        if let Some((name, sp, _)) = item_decl_info(item, snap.hir.as_ref()) {
            if name == word {
                if sp.file == snap.main_fid {
                    let range = span_to_utf16_range_in_file(text, sp.start, sp.end);
                    return format!(
                        "{{\"uri\":{},\"range\":{}}}",
                        json::json_quote(uri),
                        range_json(range)
                    );
                }
                if let Some(sf) = snap.sm.get(sp.file) {
                    if !sf.name.starts_with('<') {
                        let range = span_to_utf16_range_in_file(&sf.source, sp.start, sp.end);
                        let target_uri = path_to_file_uri(&sf.name);
                        return format!(
                            "{{\"uri\":{},\"range\":{}}}",
                            json::json_quote(&target_uri),
                            range_json(range)
                        );
                    }
                }
            }
        }
    }
    "null".to_string()
}

pub(crate) fn provide_completion(uri: &str, text: &str, line: usize, character: usize) -> String {
    let ctx = word_at_utf16_pos(text, line, character);
    let prev_char = ctx.as_ref().and_then(|c| c.2);
    let cursor_byte = ctx.as_ref().map(|c| c.1).unwrap_or(0);
    let line_prefix = ctx.as_ref().map(|c| c.3.as_str()).unwrap_or("");

    let mut items = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    if line_prefix.contains("import")
        && (line_prefix.contains("std/")
            || line_prefix.contains("std::")
            || line_prefix.contains('"'))
    {
        for (mod_path, doc) in STD_MODULES {
            if seen.insert((*mod_path).to_string()) {
                items.push(completion_item(mod_path, 9, doc));
            }
        }
        return format!("[{}]", items.join(","));
    }

    if prev_char == Some(':') {
        for (role, doc) in VIBHAKTI_ROLES {
            if seen.insert((*role).to_string()) {
                items.push(completion_item(role, 20, doc));
            }
        }
        return format!("[{}]", items.join(","));
    }

    if prev_char == Some('@') {
        for (attr, doc) in ATTR_ITEMS {
            if seen.insert((*attr).to_string()) {
                items.push(completion_item(attr, 14, doc));
            }
        }
        return format!("[{}]", items.join(","));
    }

    let snap = analyze_source(uri, text);
    if let Some(ast) = &snap.resolved_ast {
        for (vname, vty) in
            collect_visible_locals(ast, snap.hir.as_ref(), snap.main_fid, cursor_byte)
        {
            if seen.insert(vname.clone()) {
                items.push(completion_item(&vname, 6, &vty));
            }
        }
        for item in &ast.items {
            if let Some((name, _sp, sig)) = item_decl_info(item, snap.hir.as_ref()) {
                if seen.insert(name.to_string()) {
                    let kind = match item {
                        Item::Sutra(_) | Item::ExternSutra(_) => 3,
                        Item::Gana(_) | Item::TypeAlias(_) => 22,
                        Item::Pratyahara(_) => 13,
                        Item::Const(_) => 21,
                        Item::Import(_) => 9,
                    };
                    items.push(completion_item(name, kind, &sig));
                }
            }
        }
    }

    for &(kw, doc) in KEYWORD_ITEMS {
        if seen.insert(kw.to_string()) {
            items.push(completion_item(kw, 14, doc));
        }
    }
    for &(role, doc) in VIBHAKTI_ROLES {
        if seen.insert(role.to_string()) {
            items.push(completion_item(role, 20, doc));
        }
    }
    for &(ty, doc) in TYPE_ITEMS {
        if seen.insert(ty.to_string()) {
            items.push(completion_item(ty, 25, doc));
        }
    }
    for &(bf, doc) in BUILTIN_ITEMS {
        if seen.insert(bf.to_string()) {
            items.push(completion_item(bf, 3, doc));
        }
    }
    format!("[{}]", items.join(","))
}

fn completion_item(label: &str, kind: u32, detail: &str) -> String {
    format!(
        "{{\"label\":{},\"kind\":{kind},\"detail\":{}}}",
        json::json_quote(label),
        json::json_quote(detail)
    )
}

pub(crate) fn provide_code_actions(
    uri: &str,
    text: &str,
    req_start_line: usize,
    req_end_line: usize,
) -> String {
    let snap = analyze_source(uri, text);
    let mut actions = Vec::new();

    for diag in &snap.diagnostics {
        let diag_range = span_to_utf16_range(&snap.sm, snap.main_fid, diag.span);
        let overlaps =
            req_end_line >= diag_range.start.line && req_start_line <= diag_range.end.line;
        let same_enclosing_sutra = snap.resolved_ast.as_ref().is_some_and(|ast| {
            find_diagnostic_sutra(ast, &diag.message, diag.span, snap.main_fid).is_some_and(|s| {
                let s_start = byte_offset_to_utf16_line_col(text, s.span.start as usize).line;
                let s_end = byte_offset_to_utf16_line_col(text, s.span.end as usize).line;
                req_start_line + 4 >= s_start && req_start_line <= s_end
            })
        });
        if !(overlaps || same_enclosing_sutra || (req_start_line == 0 && req_end_line == 0)) {
            continue;
        }

        if diag.code.starts_with("E_EF03") {
            if let Some(missing_caps) = extract_bracket_caps(&diag.message, "requires capability [")
            {
                if let Some(ast) = &snap.resolved_ast {
                    if let Some(s) =
                        find_diagnostic_sutra(ast, &diag.message, diag.span, snap.main_fid)
                    {
                        if let Some(edit) = build_add_cap_edit(text, s, &missing_caps) {
                            let title = format!(
                                "{}: Add `@cap({missing_caps})` capability to sutra `{}`",
                                diag.code, s.name
                            );
                            actions.push(format!(
                                "{{\"title\":{},\"kind\":\"quickfix\",\"isPreferred\":true,\"edit\":{{\"changes\":{{{}:[{}]}}}}}}",
                                json::json_quote(&title),
                                json::json_quote(uri),
                                edit
                            ));
                        }
                    }
                }
            }
        } else if diag.code.starts_with("E_EF01") {
            let caps = extract_bracket_caps(&diag.message, "requires [")
                .unwrap_or_else(|| "io".to_string());
            if let Some(ast) = &snap.resolved_ast {
                if let Some(s) = find_diagnostic_sutra(ast, &diag.message, diag.span, snap.main_fid)
                {
                    if let Some(pure_pos) = find_attr_token_above(text, s.span.start, "@pure") {
                        let pure_end = Utf16Pos {
                            line: pure_pos.line,
                            character: pure_pos.character + "@pure".len(),
                        };
                        let r_json = range_json(Utf16Range {
                            start: pure_pos,
                            end: pure_end,
                        });
                        let rep_edit = format!(
                            "{{\"range\":{r_json},\"newText\":{}}}",
                            json::json_quote(&format!("@cap({caps})"))
                        );
                        let rem_edit = format!("{{\"range\":{r_json},\"newText\":\"\"}}");
                        actions.push(format!(
                            "{{\"title\":{},\"kind\":\"quickfix\",\"isPreferred\":true,\"edit\":{{\"changes\":{{{}:[{}]}}}}}}",
                            json::json_quote(&format!("Replace `@pure` with `@cap({caps})` on `{}`", s.name)),
                            json::json_quote(uri),
                            rep_edit
                        ));
                        actions.push(format!(
                            "{{\"title\":{},\"kind\":\"quickfix\",\"edit\":{{\"changes\":{{{}:[{}]}}}}}}",
                            json::json_quote(&format!("Remove `@pure` from `{}`", s.name)),
                            json::json_quote(uri),
                            rem_edit
                        ));
                    }
                }
            }
        } else if diag.code.starts_with("E_KR02") {
            let dline = diag_range.start.line;
            let lines: Vec<&str> = text.lines().collect();
            let scan_from = snap
                .resolved_ast
                .as_ref()
                .and_then(|ast| find_diagnostic_sutra(ast, &diag.message, diag.span, snap.main_fid))
                .map(|s| byte_offset_to_utf16_line_col(text, s.span.start as usize).line)
                .unwrap_or_else(|| dline.saturating_sub(8));
            let mut found_edit = None;
            for l in (scan_from..=dline).rev() {
                if let Some(line_str) = lines.get(l) {
                    if let Some(col_byte) = line_str.find(":karma") {
                        let start_c = line_str[..col_byte].encode_utf16().count();
                        let end_c = start_c + ":karma".len();
                        found_edit = Some(format!(
                            "{{\"range\":{},\"newText\":\":karana\"}}",
                            range_json(Utf16Range {
                                start: Utf16Pos {
                                    line: l,
                                    character: start_c,
                                },
                                end: Utf16Pos {
                                    line: l,
                                    character: end_c,
                                },
                            })
                        ));
                        break;
                    }
                }
            }
            let title = format!(
                "{}: Change `:karma` move to `:karana` shared borrow",
                diag.code
            );
            if let Some(edit) = found_edit {
                actions.push(format!(
                    "{{\"title\":{},\"kind\":\"quickfix\",\"isPreferred\":true,\"edit\":{{\"changes\":{{{}:[{}]}}}}}}",
                    json::json_quote(&title),
                    json::json_quote(uri),
                    edit
                ));
            } else {
                actions.push(format!(
                    "{{\"title\":{},\"kind\":\"quickfix\"}}",
                    json::json_quote(&format!(
                        "{}: {}",
                        diag.code,
                        remediation_hint(diag.code, &diag.message)
                    ))
                ));
            }
        } else {
            let hint = remediation_hint(diag.code, &diag.message);
            let title = format!("{}: {hint}", diag.code);
            actions.push(format!(
                "{{\"title\":{},\"kind\":\"quickfix\"}}",
                json::json_quote(&title)
            ));
        }
    }
    format!("[{}]", actions.join(","))
}

fn extract_bracket_caps(msg: &str, needle: &str) -> Option<String> {
    let idx = msg.find(needle)?;
    let rest = &msg[idx + needle.len()..];
    let end = rest.find(']')?;
    let inner = rest[..end].trim();
    if inner.is_empty() {
        None
    } else {
        Some(inner.to_string())
    }
}

fn find_diagnostic_sutra<'a>(
    ast: &'a Program,
    msg: &str,
    span: Option<Span>,
    main_fid: FileId,
) -> Option<&'a SutraDecl> {
    if let Some(idx) = msg.find("sutra `") {
        let rest = &msg[idx + "sutra `".len()..];
        if let Some(end) = rest.find('`') {
            let sname = &rest[..end];
            if let Some(found) = ast.items.iter().find_map(|it| match it {
                Item::Sutra(s) if s.name == sname && s.span.file == main_fid => Some(s),
                _ => None,
            }) {
                return Some(found);
            }
        }
    }
    if let Some(sp) = span.filter(|sp| sp.file == main_fid) {
        return ast.items.iter().find_map(|it| match it {
            Item::Sutra(s)
                if s.span.file == main_fid && s.span.start <= sp.start && sp.end <= s.span.end =>
            {
                Some(s)
            }
            _ => None,
        });
    }
    None
}

fn find_attr_token_above(text: &str, sutra_start_byte: u32, token: &str) -> Option<Utf16Pos> {
    let spos = byte_offset_to_utf16_line_col(text, sutra_start_byte as usize);
    let lines: Vec<&str> = text.lines().collect();
    let start_scan = spos.line.saturating_sub(6);
    for l in (start_scan..=spos.line).rev() {
        if let Some(line) = lines.get(l) {
            if let Some(byte_c) = line.find(token) {
                let c = line[..byte_c].encode_utf16().count();
                return Some(Utf16Pos {
                    line: l,
                    character: c,
                });
            }
        }
    }
    None
}

fn build_add_cap_edit(text: &str, s: &SutraDecl, caps_to_add: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    let spos = byte_offset_to_utf16_line_col(text, s.span.start as usize);
    let start_scan = spos.line.saturating_sub(6);
    for l in (start_scan..=spos.line).rev() {
        let Some(line) = lines.get(l) else { continue };
        if let Some(cap_idx) = line.find("@cap(") {
            let after_open = &line[cap_idx + "@cap(".len()..];
            if let Some(close_rel) = after_open.find(')') {
                let existing = after_open[..close_rel].trim();
                let mut merged: Vec<String> = existing
                    .split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect();
                for req in caps_to_add
                    .split(',')
                    .map(str::trim)
                    .filter(|c| !c.is_empty())
                {
                    if !merged.iter().any(|m| m == req) {
                        merged.push(req.to_string());
                    }
                }
                let start_c = line[..cap_idx + "@cap(".len()].encode_utf16().count();
                let end_c = line[..cap_idx + "@cap(".len() + close_rel]
                    .encode_utf16()
                    .count();
                let r = Utf16Range {
                    start: Utf16Pos {
                        line: l,
                        character: start_c,
                    },
                    end: Utf16Pos {
                        line: l,
                        character: end_c,
                    },
                };
                return Some(format!(
                    "{{\"range\":{},\"newText\":{}}}",
                    range_json(r),
                    json::json_quote(&merged.join(", "))
                ));
            }
        }
        if let Some(pure_idx) = line.find("@pure") {
            let start_c = line[..pure_idx].encode_utf16().count();
            let r = Utf16Range {
                start: Utf16Pos {
                    line: l,
                    character: start_c,
                },
                end: Utf16Pos {
                    line: l,
                    character: start_c + "@pure".len(),
                },
            };
            return Some(format!(
                "{{\"range\":{},\"newText\":{}}}",
                range_json(r),
                json::json_quote(&format!("@cap({caps_to_add})"))
            ));
        }
    }
    let sline_text = lines.get(spos.line).copied().unwrap_or("");
    let indent: String = sline_text
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect();
    let r = Utf16Range {
        start: Utf16Pos {
            line: spos.line,
            character: 0,
        },
        end: Utf16Pos {
            line: spos.line,
            character: 0,
        },
    };
    Some(format!(
        "{{\"range\":{},\"newText\":{}}}",
        range_json(r),
        json::json_quote(&format!("{indent}@cap({caps_to_add})\n"))
    ))
}

fn fmt_type_expr(te: &TypeExpr) -> String {
    match &te.kind {
        TypeKind::Prim(p) => format!("{p:?}").to_lowercase(),
        TypeKind::Named(n) => n.clone(),
        TypeKind::Generic { name, args } => {
            let a: Vec<String> = args.iter().map(fmt_type_expr).collect();
            format!("{name}<{}>", a.join(", "))
        }
        TypeKind::Vec(inner) => format!("Vec<{}>", fmt_type_expr(inner)),
        TypeKind::Array(inner, n) => format!("[{}; {n}]", fmt_type_expr(inner)),
        TypeKind::Sutra(ps, ret) => {
            let p: Vec<String> = ps.iter().map(fmt_type_expr).collect();
            format!("sutra({}) -> {}", p.join(", "), fmt_type_expr(ret))
        }
        TypeKind::Secret(inner) => format!("@secret {}", fmt_type_expr(inner)),
        TypeKind::Wildcard => "_".to_string(),
    }
}

fn fmt_hir_ty(ty: &Ty, hir: Option<&HirProgram>) -> String {
    match ty {
        Ty::I32 => "i32".into(),
        Ty::I64 => "i64".into(),
        Ty::U32 => "u32".into(),
        Ty::U64 => "u64".into(),
        Ty::F64 => "f64".into(),
        Ty::Bool => "bool".into(),
        Ty::Str => "str".into(),
        Ty::Bytes => "bytes".into(),
        Ty::Unit => "unit".into(),
        Ty::Gana(gid) => hir
            .and_then(|h| h.ganas.iter().find(|g| g.id == *gid))
            .map(|g| g.name.clone())
            .unwrap_or_else(|| format!("Gana#{}", gid.0)),
        Ty::Pratyahara(pid) | Ty::PratyaharaVariant(pid, _) => hir
            .and_then(|h| h.pratyaharas.iter().find(|p| p.id == *pid))
            .map(|p| p.name.clone())
            .unwrap_or_else(|| format!("Pratyahara#{}", pid.0)),
        Ty::Vec(t) => format!("Vec<{}>", fmt_hir_ty(t, hir)),
        Ty::Map(k, v) => format!("Map<{}, {}>", fmt_hir_ty(k, hir), fmt_hir_ty(v, hir)),
        Ty::Set(t) => format!("Set<{}>", fmt_hir_ty(t, hir)),
        Ty::Chan(t) => format!("Chan<{}>", fmt_hir_ty(t, hir)),
        Ty::Task(t) => format!("Task<{}>", fmt_hir_ty(t, hir)),
        Ty::Array(t, n) => format!("[{}; {n}]", fmt_hir_ty(t, hir)),
        Ty::Sutra(params, ret) => {
            let p: Vec<String> = params.iter().map(|t| fmt_hir_ty(t, hir)).collect();
            format!("sutra({}) -> {}", p.join(", "), fmt_hir_ty(ret, hir))
        }
        Ty::Wildcard => "_".into(),
    }
}

fn fmt_vibhakti<T: std::fmt::Debug>(role: Option<T>) -> &'static str {
    let Some(r) = role else { return "" };
    match format!("{r:?}").as_str() {
        "Karta" => ":karta",
        "Karma" => ":karma",
        "Karana" => ":karana",
        "Sampradana" => ":sampradana",
        "Apadana" => ":apadana",
        "Adhikarana" => ":adhikarana",
        _ => "",
    }
}

fn fmt_sutra_sig(s: &SutraDecl, hir_s: Option<&HirSutra>, hir: Option<&HirProgram>) -> String {
    let mut prefix = String::new();
    if let Some(effs) = &s.effects {
        if effs.is_empty() {
            prefix.push_str("@pure\n");
        } else {
            prefix.push_str(&format!("@cap({})\n", effs.join(", ")));
        }
    }
    if !s.requires.is_empty() {
        prefix.push_str(&format!("@requires({} condition(s))\n", s.requires.len()));
    }
    if !s.ensures.is_empty() {
        prefix.push_str(&format!("@ensures({} condition(s))\n", s.ensures.len()));
    }
    let tp = if s.type_params.is_empty() {
        String::new()
    } else {
        format!("<{}>", s.type_params.join(", "))
    };
    let params: Vec<String> = s
        .params
        .iter()
        .map(|p| {
            let role = fmt_vibhakti(p.role);
            let sec = if p.is_secret { "@secret " } else { "" };
            let anu = if p.is_anuvritti { "@anuvritti " } else { "" };
            format!("{anu}{}{role}: {sec}{}", p.name, fmt_type_expr(&p.ty))
        })
        .collect();
    let ret = hir_s
        .map(|hs| {
            if hs.ret_is_secret {
                format!("@secret {}", fmt_hir_ty(&hs.ret_ty, hir))
            } else {
                fmt_hir_ty(&hs.ret_ty, hir)
            }
        })
        .unwrap_or_else(|| fmt_type_expr(&s.ret_ty));
    format!(
        "{prefix}sutra {}{tp}({}) -> {ret}",
        s.name,
        params.join(", ")
    )
}

fn fmt_extern_sig(ex: &ExternSutraDecl) -> String {
    let params: Vec<String> = ex
        .params
        .iter()
        .map(|p| {
            format!(
                "{}{}: {}",
                p.name,
                fmt_vibhakti(p.role),
                fmt_type_expr(&p.ty)
            )
        })
        .collect();
    format!(
        "extern \"C\" sutra {}({}) -> {}",
        ex.name,
        params.join(", "),
        fmt_type_expr(&ex.ret_ty)
    )
}

fn fmt_gana_sig(g: &GanaDecl) -> String {
    let tp = if g.type_params.is_empty() {
        String::new()
    } else {
        format!("<{}>", g.type_params.join(", "))
    };
    let fields: Vec<String> = g
        .fields
        .iter()
        .map(|f| format!("{}: {}", f.name, fmt_type_expr(&f.ty)))
        .collect();
    format!("gana {}{tp} {{ {} }}", g.name, fields.join(", "))
}

fn fmt_pratyahara_sig(p: &PratyaharaDecl) -> String {
    let tp = if p.type_params.is_empty() {
        String::new()
    } else {
        format!("<{}>", p.type_params.join(", "))
    };
    let vars: Vec<String> = p.variants.iter().map(|v| v.name.clone()).collect();
    format!("pratyahara {}{tp} {{ {} }}", p.name, vars.join(" | "))
}

fn item_decl_info<'a>(item: &'a Item, hir: Option<&HirProgram>) -> Option<(&'a str, Span, String)> {
    match item {
        Item::Sutra(s) => {
            let hs = hir.and_then(|h| {
                h.sutras
                    .iter()
                    .find(|hs| hs.name == s.name && hs.span == s.span)
            });
            Some((&s.name, s.span, fmt_sutra_sig(s, hs, hir)))
        }
        Item::ExternSutra(ex) => Some((&ex.name, ex.span, fmt_extern_sig(ex))),
        Item::Gana(g) => Some((&g.name, g.span, fmt_gana_sig(g))),
        Item::Pratyahara(p) => Some((&p.name, p.span, fmt_pratyahara_sig(p))),
        Item::TypeAlias(t) => Some((
            &t.name,
            t.span,
            format!(
                "type {} = {} where <refinement>",
                t.name,
                fmt_type_expr(&t.base_ty)
            ),
        )),
        Item::Const(c) => Some((
            &c.name,
            c.span,
            format!("const {}: {}", c.name, fmt_type_expr(&c.ty)),
        )),
        Item::Import(_) => None,
    }
}

fn extract_doc_comments(source: &str, decl_start: u32) -> Option<String> {
    let pos = byte_offset_to_utf16_line_col(source, decl_start as usize);
    let lines: Vec<&str> = source.lines().collect();
    let mut docs = Vec::new();
    let mut l = pos.line;
    while l > 0 {
        l -= 1;
        let trimmed = lines[l].trim();
        if trimmed.starts_with("@") {
            continue;
        }
        if let Some(d) = trimmed
            .strip_prefix("///")
            .or_else(|| trimmed.strip_prefix("//"))
        {
            docs.push(d.trim().to_string());
        } else {
            break;
        }
    }
    if docs.is_empty() {
        None
    } else {
        docs.reverse();
        Some(docs.join("\n"))
    }
}

fn hover_in_enclosing_sutra(
    ast: &Program,
    hir: Option<&HirProgram>,
    main_fid: FileId,
    cursor_byte: usize,
    word: &str,
) -> Option<String> {
    let c = cursor_byte as u32;
    let s = ast.items.iter().find_map(|it| match it {
        Item::Sutra(s) if s.span.file == main_fid && s.span.start <= c && c <= s.span.end => {
            Some(s)
        }
        _ => None,
    })?;
    let hs = hir.and_then(|h| {
        h.sutras
            .iter()
            .find(|hs| hs.name == s.name && hs.span == s.span)
    });

    // Check local let bindings first if HIR is available
    if let Some(hir_s) = hs {
        if let Some(desc) = find_hir_binding_hover(&hir_s.body, hir, c, word) {
            return Some(desc);
        }
    } else if let Some(desc) = find_ast_binding_hover(&s.body, c, word) {
        return Some(desc);
    }

    for (idx, p) in s.params.iter().enumerate() {
        if p.name == word {
            let role = fmt_vibhakti(p.role);
            let sec = if p.is_secret { "@secret " } else { "" };
            let ty_str = hs
                .and_then(|h| h.params.get(idx))
                .map(|hp| fmt_hir_ty(&hp.ty, hir))
                .unwrap_or_else(|| fmt_type_expr(&p.ty));
            return Some(format!(
                "```vyak\n(param) {}{role}: {sec}{ty_str}\n```",
                p.name
            ));
        }
    }
    None
}

fn find_hir_binding_hover(
    blk: &HirBlock,
    hir: Option<&HirProgram>,
    cursor: u32,
    word: &str,
) -> Option<String> {
    let mut found = None;
    for stmt in &blk.stmts {
        match stmt {
            HirStmt::Let {
                is_secret,
                name,
                role,
                ty,
                ref_id,
                span,
                ..
            } => {
                if name == word && span.start <= cursor {
                    let sec = if *is_secret { "@secret " } else { "" };
                    let r = fmt_vibhakti(*role);
                    let base = fmt_hir_ty(ty, hir);
                    let ref_suffix = ref_id
                        .and_then(|rid| hir.and_then(|h| h.refinements.get(rid)))
                        .map(|rf| format!(" ({} = {base})", rf.name))
                        .unwrap_or_else(|| format!(" {base}"));
                    found = Some(format!("```vyak\nlet {name}{r}: {sec}{ref_suffix}\n```"));
                }
            }
            HirStmt::Yadi {
                then_blk,
                else_blk,
                span,
                ..
            } if span.start <= cursor && cursor <= span.end => {
                if let Some(d) = find_hir_binding_hover(then_blk, hir, cursor, word) {
                    return Some(d);
                }
                if let Some(eb) = else_blk {
                    if let Some(d) = find_hir_binding_hover(eb, hir, cursor, word) {
                        return Some(d);
                    }
                }
            }
            HirStmt::Chakra { body, span, .. } | HirStmt::Scope { body, span }
                if span.start <= cursor && cursor <= span.end =>
            {
                if let Some(d) = find_hir_binding_hover(body, hir, cursor, word) {
                    return Some(d);
                }
            }
            _ => {}
        }
    }
    found
}

fn find_ast_binding_hover(blk: &Block, cursor: u32, word: &str) -> Option<String> {
    let mut found = None;
    for stmt in &blk.stmts {
        match stmt {
            Stmt::Let {
                is_secret,
                name,
                role,
                ty,
                span,
                ..
            } if name == word && span.start <= cursor => {
                let sec = if *is_secret { "@secret " } else { "" };
                let r = fmt_vibhakti(*role);
                let ty_str = ty
                    .as_ref()
                    .map(fmt_type_expr)
                    .unwrap_or_else(|| "<inferred>".into());
                found = Some(format!("```vyak\nlet {name}{r}: {sec}{ty_str}\n```"));
            }
            Stmt::Yadi {
                then_blk,
                else_blk,
                span,
                ..
            } if span.start <= cursor && cursor <= span.end => {
                if let Some(d) = find_ast_binding_hover(then_blk, cursor, word) {
                    return Some(d);
                }
                if let Some(eb) = else_blk {
                    if let Some(d) = find_ast_binding_hover(eb, cursor, word) {
                        return Some(d);
                    }
                }
            }
            Stmt::Chakra { body, span, .. } | Stmt::Scope { body, span }
                if span.start <= cursor && cursor <= span.end =>
            {
                if let Some(d) = find_ast_binding_hover(body, cursor, word) {
                    return Some(d);
                }
            }
            _ => {}
        }
    }
    found
}

fn find_local_def_span(
    ast: &Program,
    main_fid: FileId,
    cursor_byte: usize,
    word: &str,
) -> Option<Span> {
    let c = cursor_byte as u32;
    let s = ast.items.iter().find_map(|it| match it {
        Item::Sutra(s) if s.span.file == main_fid && s.span.start <= c && c <= s.span.end => {
            Some(s)
        }
        _ => None,
    })?;
    if let Some(sp) = find_stmt_def_span(&s.body, c, word) {
        return Some(sp);
    }
    for p in &s.params {
        if p.name == word {
            return Some(p.span);
        }
    }
    None
}

fn find_stmt_def_span(blk: &Block, cursor: u32, word: &str) -> Option<Span> {
    let mut found = None;
    for stmt in &blk.stmts {
        match stmt {
            Stmt::Let { name, span, .. } if name == word && span.start <= cursor => {
                found = Some(*span);
            }
            Stmt::Yadi {
                then_blk,
                else_blk,
                span,
                ..
            } if span.start <= cursor && cursor <= span.end => {
                if let Some(sp) = find_stmt_def_span(then_blk, cursor, word) {
                    return Some(sp);
                }
                if let Some(eb) = else_blk {
                    if let Some(sp) = find_stmt_def_span(eb, cursor, word) {
                        return Some(sp);
                    }
                }
            }
            Stmt::Chakra { body, span, .. } | Stmt::Scope { body, span }
                if span.start <= cursor && cursor <= span.end =>
            {
                if let Some(sp) = find_stmt_def_span(body, cursor, word) {
                    return Some(sp);
                }
            }
            _ => {}
        }
    }
    found
}

fn collect_visible_locals(
    ast: &Program,
    hir: Option<&HirProgram>,
    main_fid: FileId,
    cursor_byte: usize,
) -> Vec<(String, String)> {
    let c = cursor_byte as u32;
    let Some(s) = ast.items.iter().find_map(|it| match it {
        Item::Sutra(s) if s.span.file == main_fid && s.span.start <= c && c <= s.span.end => {
            Some(s)
        }
        _ => None,
    }) else {
        return Vec::new();
    };
    let hs = hir.and_then(|h| {
        h.sutras
            .iter()
            .find(|hs| hs.name == s.name && hs.span == s.span)
    });
    let mut out = Vec::new();
    for (idx, p) in s.params.iter().enumerate() {
        let ty = hs
            .and_then(|h| h.params.get(idx))
            .map(|hp| fmt_hir_ty(&hp.ty, hir))
            .unwrap_or_else(|| fmt_type_expr(&p.ty));
        out.push((p.name.clone(), ty));
    }
    if let Some(h) = hs {
        collect_hir_locals(&h.body, hir, c, &mut out);
    } else {
        collect_ast_locals(&s.body, c, &mut out);
    }
    out
}

fn collect_hir_locals(
    blk: &HirBlock,
    hir: Option<&HirProgram>,
    cursor: u32,
    out: &mut Vec<(String, String)>,
) {
    for stmt in &blk.stmts {
        match stmt {
            HirStmt::Let {
                is_secret,
                name,
                ty,
                span,
                ..
            } if span.start <= cursor => {
                let sec = if *is_secret { "@secret " } else { "" };
                out.push((name.clone(), format!("{sec}{}", fmt_hir_ty(ty, hir))));
            }
            HirStmt::Yadi {
                then_blk,
                else_blk,
                span,
                ..
            } if span.start <= cursor && cursor <= span.end => {
                collect_hir_locals(then_blk, hir, cursor, out);
                if let Some(eb) = else_blk {
                    collect_hir_locals(eb, hir, cursor, out);
                }
            }
            HirStmt::Chakra { body, span, .. } | HirStmt::Scope { body, span }
                if span.start <= cursor && cursor <= span.end =>
            {
                collect_hir_locals(body, hir, cursor, out);
            }
            _ => {}
        }
    }
}

fn collect_ast_locals(blk: &Block, cursor: u32, out: &mut Vec<(String, String)>) {
    for stmt in &blk.stmts {
        match stmt {
            Stmt::Let { name, ty, span, .. } if span.start <= cursor => {
                out.push((
                    name.clone(),
                    ty.as_ref().map(fmt_type_expr).unwrap_or_else(|| "_".into()),
                ));
            }
            Stmt::Yadi {
                then_blk,
                else_blk,
                span,
                ..
            } if span.start <= cursor && cursor <= span.end => {
                collect_ast_locals(then_blk, cursor, out);
                if let Some(eb) = else_blk {
                    collect_ast_locals(eb, cursor, out);
                }
            }
            Stmt::Chakra { body, span, .. } | Stmt::Scope { body, span }
                if span.start <= cursor && cursor <= span.end =>
            {
                collect_ast_locals(body, cursor, out);
            }
            _ => {}
        }
    }
}

fn static_hover_doc(word: &str, prev_char: Option<char>) -> Option<&'static str> {
    if prev_char == Some(':') {
        return match word {
            "karta" => Some("**:karta** — Exclusive mutable borrow (`&mut T`). Conflict triggers `E_KR01_CONFLICT`."),
            "karma" => Some("**:karma** — Ownership move / consumption. Post-move read triggers `E_KR02_USE_AFTER_MOVE`."),
            "karana" => Some("**:karana** — Shared immutable borrow (`&T`). Multiple concurrent readers allowed."),
            "sampradana" => Some("**:sampradana** — Scoped target reference (`E_KR05` escape guarded)."),
            "apadana" => Some("**:apadana** — Sub-view projection borrow (NLL released on final use)."),
            "adhikarana" => Some("**:adhikarana** — Region / bump-arena allocation context."),
            _ => None,
        };
    }
    if prev_char == Some('@') {
        return match word {
            "pure" => Some("**@pure** — Effect-free contract (`world_mask == 0`). Enforced by `E_EF01`."),
            "cap" => Some("**@cap(...)** — Declared effects: `io`, `fs`, `net`, `clock`, `rng`, `state` (`E_EF03`)."),
            "secret" => Some("**@secret** — Constant-time sensitive taint (`E_SEC01`..`E_SEC03` + zeroization)."),
            "requires" => Some("**@requires(pred)** — Pure Design-by-Contract precondition."),
            "ensures" => Some("**@ensures(pred)** — Pure Design-by-Contract postcondition binding `result`."),
            "anuvritti" => Some("**@anuvritti** — Inherited scoped contextual parameter (`E_TY02`)."),
            "priority" => Some("**@priority(N)** — Paribhasha overload precedence (`E_TY04`)."),
            _ => None,
        };
    }
    match word {
        "map_new" => Some("```vyak\nmap_new<K, V>() -> Map<K, V>\n```\nDeterministic B-tree ordered map (`std/collections`)."),
        "map_insert" => Some("```vyak\nmap_insert(m:karta: Map<K, V>, k:karana: K, v:karma: V) -> unit\n```"),
        "map_get" => Some("```vyak\nmap_get(m:karana: Map<K, V>, k:karana: K) -> V\n```"),
        "map_get_or" => Some("```vyak\nmap_get_or(m:karana: Map<K, V>, k:karana: K, fallback:karma: V) -> V\n```"),
        "map_keys" => Some("```vyak\nmap_keys(m:karana: Map<K, V>) -> Vec<K>\n```\nSorted deterministic keys."),
        "map_values" => Some("```vyak\nmap_values(m:karana: Map<K, V>) -> Vec<V>\n```"),
        "set_new" => Some("```vyak\nset_new<T>() -> Set<T>\n```\nDeterministic ordered set (`std/collections`)."),
        "set_insert" => Some("```vyak\nset_insert(s:karta: Set<T>, elem:karma: T) -> bool\n```"),
        "set_values" => Some("```vyak\nset_values(s:karana: Set<T>) -> Vec<T>\n```\nSorted deterministic elements."),
        "json_parse_raw" => Some("```vyak\njson_parse_raw(input:karana: str) -> str\n```\nCanonical sorted-key UTF-8 JSON parser (`1:<canon>` / `0:<err>`). Rejects `@secret` (`E_SEC03`)."),
        "json_serialize_map" => Some("```vyak\njson_serialize_map(m:karana: Map<str, str>) -> str\n```\nCanonical sorted-key UTF-8 JSON serializer."),
        "http_request_raw" => Some("```vyak\nhttp_request_raw(method:karana: str, url:karana: str, headers:karana: str, body:karana: str) -> str\n```\nRequires `@cap(net)`. Replays offline from `.vktr` trace (`CapNet`)."),
        "pqc_sha3_512" => Some("```vyak\npqc_sha3_512(data:karana: str) -> str\n```\nNIST FIPS 202 SHA3-512 lowercase hex digest."),
        "pqc_hybrid_pk" => Some("```vyak\npqc_hybrid_pk(seed:karana: str) -> str\n```\nHybrid Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-128f public key."),
        "pqc_hybrid_sk" => Some("```vyak\npqc_hybrid_sk(seed:karana: str) -> @secret str\n```\nHybrid Ed25519 + SLH-DSA-SHAKE-128f secret key (`@secret` tainted)."),
        "pqc_hybrid_sign" => Some("```vyak\npqc_hybrid_sign(sk:karana: @secret str, msg:karana: str) -> str\n```\nHybrid RFC 8032 + FIPS 205 signature."),
        "pqc_hybrid_verify" => Some("```vyak\npqc_hybrid_verify(pk:karana: str, msg:karana: str, sig:karana: str) -> bool\n```"),
        "scope" => Some("**scope { ... }** — Structured concurrency lexical barrier (`E_CONC01`, `E_CONC02`)."),
        "spawn" => Some("**spawn { ... } -> Task<T>** — Deterministic cooperative fiber inside `scope`."),
        "chan" => Some("```vyak\nchan<T>(capacity: i64) -> Chan<T>\n```\nBounded FIFO deterministic MPSC channel."),
        "where" => Some("**type Name = Base where pred(self)** — Refinement type invariant (`E_REF0*`)."),
        _ => None,
    }
}

const STD_MODULES: &[(&str, &str)] = &[
    (
        "std/collections",
        "Deterministic ordered Map<K, V> and Set<T> helpers",
    ),
    (
        "std/json",
        "Canonical UTF-8 Result-returning JSON parser and serializer",
    ),
    (
        "std/log",
        "Capability-gated structured JSON logger (@cap(io))",
    ),
    (
        "std/http",
        "HTTP/1.1 client (@cap(net)) with .vktr offline replay",
    ),
    (
        "std/crypto",
        "SHA3-256/512, hybrid Ed25519+SLH-DSA, ML-KEM-512, AEAD (@secret tainted)",
    ),
    ("std/pqc", "Post-quantum cryptography helpers and structs"),
    ("std/option", "Option<T> algebraic sum type and helpers"),
    ("std/result", "Result<T, E> algebraic sum type and helpers"),
    (
        "std/prelude",
        "Core Option/Result/PQC convenience re-exports",
    ),
];

const VIBHAKTI_ROLES: &[(&str, &str)] = &[
    ("karma", "Move / consume ownership"),
    ("karana", "Shared immutable borrow (&T)"),
    ("karta", "Exclusive mutable borrow (&mut T)"),
    ("sampradana", "Scoped recipient borrow"),
    ("apadana", "Sub-view projection borrow"),
    ("adhikarana", "Arena region context"),
];

const ATTR_ITEMS: &[(&str, &str)] = &[
    ("pure", "Zero-effect pure function (@pure)"),
    ("cap(io)", "I/O capability"),
    ("cap(fs)", "Filesystem capability"),
    ("cap(net)", "Network / KEM capability"),
    ("cap(clock)", "Wall clock capability"),
    ("cap(rng)", "Entropy capability"),
    ("secret", "Constant-time secret taint"),
    ("requires(true)", "Design-by-contract precondition"),
    ("ensures(true)", "Design-by-contract postcondition"),
    ("anuvritti", "Contextual implicit binding"),
    ("priority(1)", "Overload dispatch priority"),
];

const KEYWORD_ITEMS: &[(&str, &str)] = &[
    ("sutra", "Function declaration"),
    ("gana", "Product struct declaration"),
    ("pratyahara", "Tagged union declaration"),
    ("type", "Refinement type alias (`type T = Base where pred`)"),
    ("where", "Refinement predicate clause"),
    ("import", "Module import (`import \"std/...\";`)"),
    ("let", "Local immutable or mutable binding"),
    ("const", "Compile-time constant"),
    ("yadi", "Conditional branch"),
    ("anyatha", "Else branch"),
    ("chakra", "Loop construct"),
    ("phala", "Function return"),
    ("scope", "Structured concurrency block"),
    ("spawn", "Cooperative task spawn"),
    ("apavada", "Specialized overload override"),
    ("pratishedha", "Compile-time overload guard"),
];

const TYPE_ITEMS: &[(&str, &str)] = &[
    ("i32", "Signed 32-bit integer"),
    ("i64", "Signed 64-bit integer"),
    ("u32", "Unsigned 32-bit integer"),
    ("u64", "Unsigned 64-bit integer"),
    ("f64", "IEEE 754 64-bit float"),
    ("bool", "Boolean (`true` | `false`)"),
    ("str", "UTF-8 string"),
    ("bytes", "Byte buffer"),
    ("unit", "Empty unit type"),
    ("Map<str, str>", "Deterministic B-tree ordered map"),
    ("Set<str>", "Deterministic B-tree ordered set"),
    ("Vec<i64>", "Dynamic vector"),
    ("Chan<i64>", "Bounded cooperative channel"),
    ("Task<i64>", "Scoped structured task handle"),
];

const BUILTIN_ITEMS: &[(&str, &str)] = &[
    ("map_new", "<K, V>() -> Map<K, V>"),
    ("map_insert", "(Map<K, V>, K, V) -> unit"),
    ("map_get", "(Map<K, V>, K) -> V"),
    ("map_get_or", "(Map<K, V>, K, V) -> V"),
    ("map_remove", "(Map<K, V>, K) -> bool"),
    ("map_contains", "(Map<K, V>, K) -> bool"),
    ("map_len", "(Map<K, V>) -> i64"),
    ("map_keys", "(Map<K, V>) -> Vec<K>"),
    ("map_values", "(Map<K, V>) -> Vec<V>"),
    ("set_new", "<T>() -> Set<T>"),
    ("set_insert", "(Set<T>, T) -> bool"),
    ("set_remove", "(Set<T>, T) -> bool"),
    ("set_contains", "(Set<T>, T) -> bool"),
    ("set_len", "(Set<T>) -> i64"),
    ("set_values", "(Set<T>) -> Vec<T>"),
    ("json_parse_raw", "(str) -> str"),
    ("json_field_raw", "(str, str) -> str"),
    ("json_serialize_map", "(Map<str, str>) -> str"),
    (
        "http_request_raw",
        "(str, str, str, str) -> str [@cap(net)]",
    ),
    ("pqc_sha3_256", "(str) -> str"),
    ("pqc_sha3_512", "(str) -> str"),
    ("pqc_hybrid_pk", "(str) -> str"),
    ("pqc_hybrid_sk", "(str) -> @secret str"),
    ("pqc_hybrid_sign", "(@secret str, str) -> str"),
    ("pqc_hybrid_verify", "(str, str, str) -> bool"),
    ("println", "(T) -> unit [@cap(io)]"),
    ("read_file", "(str) -> str [@cap(fs)]"),
    ("write_file", "(str, str) -> unit [@cap(fs)]"),
    ("clock_now_ns", "() -> i64 [@cap(clock)]"),
    ("rng_i64", "() -> i64 [@cap(rng)]"),
    ("chan", "<T>(i64) -> Chan<T>"),
    ("send", "(Chan<T>, T) -> unit"),
    ("recv", "(Chan<T>) -> T"),
    ("join", "(Task<T>) -> T"),
];
