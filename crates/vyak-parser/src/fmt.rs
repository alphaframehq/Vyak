use crate::ast::*;
use vyak_lexer::{PrimType, Vibhakti};

/// Formats a parsed Vyak AST into canonical 4-space source code (`vk fmt`).
pub fn format_program(prog: &Program) -> String {
    let mut out = String::new();
    for (i, item) in prog.items.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        fmt_item(item, &mut out);
    }
    out
}

fn fmt_item(item: &Item, out: &mut String) {
    match item {
        Item::Import(imp) => {
            out.push_str(&format!(
                "import {};\n",
                vyak_span::json::json_quote(&imp.path)
            ));
        }
        Item::Const(c) => {
            out.push_str(&format!(
                "const {}: {} = {};\n",
                c.name,
                fmt_type(&c.ty),
                fmt_expr(&c.value)
            ));
        }
        Item::TypeAlias(ta) => {
            out.push_str(&format!(
                "type {} = {} where {};\n",
                ta.name,
                fmt_type(&ta.base_ty),
                fmt_expr(&ta.predicate)
            ));
        }
        Item::ExternSutra(ex) => {
            let params: Vec<String> = ex
                .params
                .iter()
                .map(|p| {
                    let mut s = p.name.clone();
                    if let Some(r) = p.role {
                        s.push_str(fmt_vibhakti(r));
                    }
                    s.push_str(": ");
                    s.push_str(&fmt_type(&p.ty));
                    s
                })
                .collect();
            out.push_str(&format!(
                "extern \"{}\" sutra {}({}) -> {};\n",
                ex.abi,
                ex.name,
                params.join(", "),
                fmt_type(&ex.ret_ty)
            ));
        }
        Item::Gana(g) => {
            let tps = if g.type_params.is_empty() {
                String::new()
            } else {
                format!("<{}>", g.type_params.join(", "))
            };
            out.push_str(&format!("gana {}{} {{\n", g.name, tps));
            for (idx, f) in g.fields.iter().enumerate() {
                let comma = if idx + 1 < g.fields.len() { "," } else { "" };
                out.push_str(&format!("    {}: {}{comma}\n", f.name, fmt_type(&f.ty)));
            }
            out.push_str("}\n");
        }
        Item::Pratyahara(p) => {
            let tps = if p.type_params.is_empty() {
                String::new()
            } else {
                format!("<{}>", p.type_params.join(", "))
            };
            out.push_str(&format!("pratyahara {}{} {{\n", p.name, tps));
            for (idx, v) in p.variants.iter().enumerate() {
                let comma = if idx + 1 < p.variants.len() { "," } else { "" };
                if v.fields.is_empty() {
                    out.push_str(&format!("    {}{comma}\n", v.name));
                } else {
                    let fs: Vec<String> = v.fields.iter().map(fmt_type).collect();
                    out.push_str(&format!("    {}({}){comma}\n", v.name, fs.join(", ")));
                }
            }
            out.push_str("}\n");
        }
        Item::Sutra(s) => {
            if let Some(effs) = &s.effects {
                if effs.is_empty() {
                    out.push_str("@pure\n");
                } else {
                    out.push_str(&format!("@cap({})\n", effs.join(", ")));
                }
            }
            if let Some(prio) = s.priority {
                out.push_str(&format!("@priority({prio})\n"));
            }
            if let Some(guard) = &s.pratishedha {
                out.push_str(&format!("pratishedha({})\n", fmt_expr(guard)));
            }
            for req in &s.requires {
                out.push_str(&format!("@requires({})\n", fmt_expr(req)));
            }
            for ens in &s.ensures {
                out.push_str(&format!("@ensures({})\n", fmt_expr(ens)));
            }
            if s.is_apavada {
                out.push_str("apavada\n");
            }
            let params: Vec<String> = s
                .params
                .iter()
                .map(|p| {
                    let mut s = String::new();
                    if p.is_anuvritti {
                        s.push_str("@anuvritti ");
                    }
                    if p.is_secret {
                        s.push_str("@secret ");
                    }
                    s.push_str(&p.name);
                    if let Some(r) = p.role {
                        s.push_str(fmt_vibhakti(r));
                    }
                    s.push_str(": ");
                    s.push_str(&fmt_type(&p.ty));
                    s
                })
                .collect();
            let tps = if s.type_params.is_empty() {
                String::new()
            } else {
                format!("<{}>", s.type_params.join(", "))
            };
            out.push_str(&format!(
                "sutra {}{}({}) -> {} ",
                s.name,
                tps,
                params.join(", "),
                fmt_type(&s.ret_ty)
            ));
            fmt_block(&s.body, 0, out);
            out.push('\n');
        }
    }
}

fn fmt_block(blk: &Block, indent: usize, out: &mut String) {
    out.push_str("{\n");
    for stmt in &blk.stmts {
        fmt_stmt(stmt, indent + 1, out);
    }
    push_indent(indent, out);
    out.push('}');
}

fn fmt_stmt(stmt: &Stmt, indent: usize, out: &mut String) {
    push_indent(indent, out);
    match stmt {
        Stmt::Let {
            is_anuvritti,
            is_secret,
            name,
            role,
            ty,
            init,
            ..
        } => {
            out.push_str("let ");
            if *is_anuvritti {
                out.push_str("@anuvritti ");
            }
            if *is_secret {
                out.push_str("@secret ");
            }
            out.push_str(name);
            if let Some(r) = role {
                out.push_str(fmt_vibhakti(*r));
            }
            if let Some(t) = ty {
                out.push_str(": ");
                out.push_str(&fmt_type(t));
            }
            out.push_str(" = ");
            out.push_str(&fmt_expr(init));
            out.push_str(";\n");
        }
        Stmt::Const(c) => {
            out.push_str(&format!(
                "const {}: {} = {};\n",
                c.name,
                fmt_type(&c.ty),
                fmt_expr(&c.value)
            ));
        }
        Stmt::Assign { target, value, .. } => {
            out.push_str(&format!("{} = {};\n", fmt_expr(target), fmt_expr(value)));
        }
        Stmt::Phala { value, .. } => match value {
            Some(v) => out.push_str(&format!("phala {};\n", fmt_expr(v))),
            None => out.push_str("phala;\n"),
        },
        Stmt::Yadi {
            cond,
            then_blk,
            else_blk,
            ..
        } => {
            out.push_str(&format!("yadi {} ", fmt_expr(cond)));
            fmt_block(then_blk, indent, out);
            if let Some(eb) = else_blk {
                out.push_str(" anyatha ");
                fmt_block(eb, indent, out);
            }
            out.push('\n');
        }
        Stmt::Chakra { cond, body, .. } => {
            out.push_str(&format!("chakra {} ", fmt_expr(cond)));
            fmt_block(body, indent, out);
            out.push('\n');
        }
        Stmt::Expr { expr, .. } => {
            out.push_str(&format!("{};\n", fmt_expr(expr)));
        }
        Stmt::Scope { body, .. } => {
            out.push_str("scope ");
            fmt_block(body, indent, out);
            out.push('\n');
        }
    }
}

pub fn fmt_expr(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Int(v, suf) => match suf {
            Some(vyak_lexer::IntSuffix::I32) => format!("{v}i32"),
            Some(vyak_lexer::IntSuffix::I64) => format!("{v}i64"),
            Some(vyak_lexer::IntSuffix::U32) => format!("{v}u32"),
            Some(vyak_lexer::IntSuffix::U64) => format!("{v}u64"),
            None => v.to_string(),
        },
        ExprKind::Float(v) => vyak_span::primitives::format_f64(*v),
        ExprKind::Bool(b) => b.to_string(),
        ExprKind::Str(s) => vyak_span::json::json_quote(s),
        ExprKind::Bytes(b) => format!("b\"{}\"", String::from_utf8_lossy(b)),
        ExprKind::Unit => "()".to_string(),
        ExprKind::Ident(n) => n.clone(),
        ExprKind::Path(a, b) => format!("{a}::{b}"),
        ExprKind::GenericPath {
            base,
            type_args,
            member,
        } => {
            let ts: Vec<String> = type_args.iter().map(fmt_type).collect();
            format!("{base}::<{}>::{member}", ts.join(", "))
        }
        ExprKind::TypeApp { name, type_args } => {
            let ts: Vec<String> = type_args.iter().map(fmt_type).collect();
            format!("{name}::<{}>", ts.join(", "))
        }
        ExprKind::RoleTagged { expr, role } => format!("{}{}", fmt_expr(expr), fmt_vibhakti(*role)),
        ExprKind::Call { callee, args } => {
            let arg_s: Vec<String> = args
                .iter()
                .map(|a| {
                    let mut s = fmt_expr(&a.expr);
                    if let Some(r) = a.role {
                        s.push_str(fmt_vibhakti(r));
                    }
                    s
                })
                .collect();
            format!("{}({})", fmt_expr(callee), arg_s.join(", "))
        }
        ExprKind::StructLit {
            name,
            type_args,
            fields,
        } => {
            let fs: Vec<String> = fields
                .iter()
                .map(|(k, v)| format!("{k}: {}", fmt_expr(v)))
                .collect();
            let ta = if type_args.is_empty() {
                String::new()
            } else {
                let ts: Vec<String> = type_args.iter().map(fmt_type).collect();
                format!("::<{}>", ts.join(", "))
            };
            format!("{name}{ta} {{ {} }}", fs.join(", "))
        }
        ExprKind::ArrayLit(elems) => {
            let es: Vec<String> = elems.iter().map(fmt_expr).collect();
            format!("[{}]", es.join(", "))
        }
        ExprKind::FieldAccess { base, field } => format!("{}.{field}", fmt_expr(base)),
        ExprKind::Index { base, index } => format!("{}[{}]", fmt_expr(base), fmt_expr(index)),
        ExprKind::Unary { op, expr } => {
            let sym = match op {
                UnaryOp::Neg => "-",
                UnaryOp::Not => "!",
            };
            format!("{sym}{}", fmt_expr(expr))
        }
        ExprKind::Binary { op, lhs, rhs } => {
            let sym = match op {
                BinaryOp::Add => "+",
                BinaryOp::Sub => "-",
                BinaryOp::Mul => "*",
                BinaryOp::Div => "/",
                BinaryOp::Rem => "%",
                BinaryOp::Eq => "==",
                BinaryOp::Neq => "!=",
                BinaryOp::Lt => "<",
                BinaryOp::Le => "<=",
                BinaryOp::Gt => ">",
                BinaryOp::Ge => ">=",
                BinaryOp::And => "&&",
                BinaryOp::Or => "||",
            };
            format!("({} {sym} {})", fmt_expr(lhs), fmt_expr(rhs))
        }
        ExprKind::Cast { expr, ty } => format!("({} as {})", fmt_expr(expr), fmt_type(ty)),
        ExprKind::Closure {
            params,
            ret_ty,
            body,
        } => {
            let ps: Vec<String> = params
                .iter()
                .map(|p| {
                    let mut s = p.name.clone();
                    if let Some(r) = p.role {
                        s.push_str(fmt_vibhakti(r));
                    }
                    if let Some(t) = &p.ty {
                        s.push_str(": ");
                        s.push_str(&fmt_type(t));
                    }
                    s
                })
                .collect();
            let mut out = format!("|{}|", ps.join(", "));
            if let Some(rt) = ret_ty {
                out.push_str(&format!(" -> {}", fmt_type(rt)));
            }
            out.push(' ');
            fmt_block(body, 1, &mut out);
            out
        }
        ExprKind::Match { scrutinee, arms } => {
            let mut out = format!("match {} {{\n", fmt_expr(scrutinee));
            for arm in arms {
                let pat = match &arm.pattern {
                    MatchPattern::Wildcard(_) => "_".to_string(),
                    MatchPattern::Int(v, _) => v.to_string(),
                    MatchPattern::Bool(b, _) => b.to_string(),
                    MatchPattern::Variant {
                        union_name,
                        variant,
                        bindings,
                        ..
                    } => {
                        let mut p = if let Some(u) = union_name {
                            format!("{u}::{variant}")
                        } else {
                            variant.clone()
                        };
                        if !bindings.is_empty() {
                            p.push_str(&format!("({})", bindings.join(", ")));
                        }
                        p
                    }
                };
                if arm.stmts.is_empty() {
                    if let Some(val) = &arm.value {
                        out.push_str(&format!("    {pat} => {},\n", fmt_expr(val)));
                        continue;
                    }
                }
                out.push_str(&format!("    {pat} => {{\n"));
                for s in &arm.stmts {
                    fmt_stmt(s, 2, &mut out);
                }
                if let Some(val) = &arm.value {
                    out.push_str(&format!("        {}\n", fmt_expr(val)));
                }
                out.push_str("    }\n");
            }
            out.push('}');
            out
        }
        ExprKind::Spawn {
            body_or_fn,
            is_block,
        } => {
            if *is_block {
                if let ExprKind::Closure { body, .. } = &body_or_fn.kind {
                    let mut out = String::from("spawn ");
                    fmt_block(body, 1, &mut out);
                    return out;
                }
            }
            format!("spawn({})", fmt_expr(body_or_fn))
        }
    }
}

pub fn fmt_type(ty: &TypeExpr) -> String {
    match &ty.kind {
        TypeKind::Prim(p) => match p {
            PrimType::I32 => "i32",
            PrimType::I64 => "i64",
            PrimType::U32 => "u32",
            PrimType::U64 => "u64",
            PrimType::F64 => "f64",
            PrimType::Bool => "bool",
            PrimType::Str => "str",
            PrimType::Bytes => "bytes",
            PrimType::Unit => "unit",
        }
        .to_string(),
        TypeKind::Named(n) => n.clone(),
        TypeKind::Generic { name, args } => {
            let ts: Vec<String> = args.iter().map(fmt_type).collect();
            format!("{name}<{}>", ts.join(", "))
        }
        TypeKind::Vec(inner) => format!("Vec<{}>", fmt_type(inner)),
        TypeKind::Array(inner, len) => format!("[{}; {len}]", fmt_type(inner)),
        TypeKind::Sutra(params, ret) => {
            let ps: Vec<String> = params.iter().map(fmt_type).collect();
            format!("sutra({}) -> {}", ps.join(", "), fmt_type(ret))
        }
        TypeKind::Secret(inner) => format!("@secret {}", fmt_type(inner)),
        TypeKind::Wildcard => "_".to_string(),
    }
}

pub fn fmt_vibhakti(v: Vibhakti) -> &'static str {
    match v {
        Vibhakti::Karta => ":karta",
        Vibhakti::Karma => ":karma",
        Vibhakti::Karana => ":karana",
        Vibhakti::Sampradana => ":sampradana",
        Vibhakti::Apadana => ":apadana",
        Vibhakti::Adhikarana => ":adhikarana",
    }
}

fn push_indent(indent: usize, out: &mut String) {
    for _ in 0..indent {
        out.push_str("    ");
    }
}
