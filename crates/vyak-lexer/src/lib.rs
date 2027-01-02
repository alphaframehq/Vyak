#![forbid(unsafe_code)]

use logos::Logos;
use unicode_ident::{is_xid_continue, is_xid_start};
use vyak_span::{Diagnostic, FileId, Span};

/// Language keywords (`[GR-01|P1]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Keyword {
    Sutra,
    Gana,
    Pratyahara,
    Anuvritti,
    Apavada,
    Pratishedha,
    Yadi,
    Anyatha,
    Chakra,
    Phala,
    Let,
    Const,
    As,
    Scope,
    Spawn,
}

/// Built-in primitive type keywords (`[GR-01|P1]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrimType {
    I32,
    I64,
    U32,
    U64,
    F64,
    Bool,
    Str,
    Bytes,
    Unit,
}

/// Six Karaka / Vibhakti ownership and borrow tags (`[GR-03|P1]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Vibhakti {
    Karta,
    Karma,
    Karana,
    Sampradana,
    Apadana,
    Adhikarana,
}

/// Integer literal suffix if explicitly provided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IntSuffix {
    I32,
    I64,
    U32,
    U64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    Keyword(Keyword),
    Prim(PrimType),
    Tag(Vibhakti),
    Ident(String),
    IntLit(i64, Option<IntSuffix>),
    FloatLit(f64),
    BoolLit(bool),
    StrLit(String),
    BytesLit(Vec<u8>),

    // Punctuation & delimiters
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semicolon,
    Colon,
    ColonColon,
    Dot,
    Arrow,
    FatArrow,
    Pipe,
    At,

    // Operators
    Eq,
    EqEq,
    BangEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Bang,
    AndAnd,
    OrOr,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

#[derive(Logos, Debug, Clone, PartialEq)]
#[logos(skip r"[ \t\r\n]+")]
#[logos(skip r"//[^\n]*")]
#[logos(skip r"/\*([^*]|\*+[^*/])*\*+/")]
enum RawToken {
    #[token(":karta", |_| Vibhakti::Karta)]
    #[token(":karma", |_| Vibhakti::Karma)]
    #[token(":karana", |_| Vibhakti::Karana)]
    #[token(":sampradana", |_| Vibhakti::Sampradana)]
    #[token(":apadana", |_| Vibhakti::Apadana)]
    #[token(":adhikarana", |_| Vibhakti::Adhikarana)]
    Tag(Vibhakti),

    #[token("::")]
    ColonColon,
    #[token("->")]
    Arrow,
    #[token("=>")]
    FatArrow,
    #[token("==")]
    EqEq,
    #[token("!=")]
    BangEq,
    #[token("<=")]
    LtEq,
    #[token(">=")]
    GtEq,
    #[token("&&")]
    AndAnd,
    #[token("||")]
    OrOr,

    #[token("(")]
    LParen,
    #[token(")")]
    RParen,
    #[token("{")]
    LBrace,
    #[token("}")]
    RBrace,
    #[token("[")]
    LBracket,
    #[token("]")]
    RBracket,
    #[token(",")]
    Comma,
    #[token(";")]
    Semicolon,
    #[token(":")]
    Colon,
    #[token(".")]
    Dot,
    #[token("|")]
    Pipe,
    #[token("@")]
    At,
    #[token("=")]
    Eq,
    #[token("<")]
    Lt,
    #[token(">")]
    Gt,
    #[token("+")]
    Plus,
    #[token("-")]
    Minus,
    #[token("*")]
    Star,
    #[token("/")]
    Slash,
    #[token("%")]
    Percent,
    #[token("!")]
    Bang,

    #[regex(r"[0-9][0-9_]*\.[0-9][0-9_]*([eE][+-]?[0-9_]+)?", lex_float)]
    Float(f64),

    #[regex(r"0[xX][0-9a-fA-F_]+(i32|i64|u32|u64)?", lex_hex_int)]
    HexInt((i64, Option<IntSuffix>)),

    #[regex(r"[0-9][0-9_]*(i32|i64|u32|u64)?", lex_dec_int)]
    DecInt((i64, Option<IntSuffix>)),

    #[regex(r#"b"([^"\\]|\\.)*""#, lex_bytes)]
    Bytes(Vec<u8>),

    #[regex(r#""([^"\\]|\\.)*""#, lex_string)]
    Str(String),

    #[regex(r"[^\x00-\x7f]|[_a-zA-Z]", lex_xid_or_kw)]
    Word(TokenKind),
}

fn lex_float(lex: &mut logos::Lexer<'_, RawToken>) -> Result<f64, ()> {
    let clean: String = lex.slice().chars().filter(|&c| c != '_').collect();
    clean.parse::<f64>().map_err(|_| ())
}

fn split_int_suffix(s: &str) -> (&str, Option<IntSuffix>) {
    if let Some(num) = s.strip_suffix("i32") {
        (num, Some(IntSuffix::I32))
    } else if let Some(num) = s.strip_suffix("i64") {
        (num, Some(IntSuffix::I64))
    } else if let Some(num) = s.strip_suffix("u32") {
        (num, Some(IntSuffix::U32))
    } else if let Some(num) = s.strip_suffix("u64") {
        (num, Some(IntSuffix::U64))
    } else {
        (s, None)
    }
}

fn lex_hex_int(lex: &mut logos::Lexer<'_, RawToken>) -> Result<(i64, Option<IntSuffix>), ()> {
    let (body, suffix) = split_int_suffix(lex.slice());
    let hex_digits: String = body[2..].chars().filter(|&c| c != '_').collect();
    let val = u64::from_str_radix(&hex_digits, 16).map_err(|_| ())?;
    Ok((val as i64, suffix))
}

fn lex_dec_int(lex: &mut logos::Lexer<'_, RawToken>) -> Result<(i64, Option<IntSuffix>), ()> {
    let (body, suffix) = split_int_suffix(lex.slice());
    let digits: String = body.chars().filter(|&c| c != '_').collect();
    if let Ok(v) = digits.parse::<i64>() {
        Ok((v, suffix))
    } else if matches!(suffix, Some(IntSuffix::U64)) {
        let u = digits.parse::<u64>().map_err(|_| ())?;
        Ok((u as i64, suffix))
    } else {
        Err(())
    }
}

fn unescape_bytes(inner: &str) -> Result<Vec<u8>, ()> {
    let mut out = Vec::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push(b'\n'),
                Some('r') => out.push(b'\r'),
                Some('t') => out.push(b'\t'),
                Some('\\') => out.push(b'\\'),
                Some('"') => out.push(b'"'),
                Some('0') => out.push(b'\0'),
                _ => return Err(()),
            }
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    Ok(out)
}

fn lex_bytes(lex: &mut logos::Lexer<'_, RawToken>) -> Result<Vec<u8>, ()> {
    let s = lex.slice();
    let inner = &s[2..s.len() - 1];
    unescape_bytes(inner)
}

fn lex_string(lex: &mut logos::Lexer<'_, RawToken>) -> Result<String, ()> {
    let s = lex.slice();
    let inner = &s[1..s.len() - 1];
    let bytes = unescape_bytes(inner)?;
    String::from_utf8(bytes).map_err(|_| ())
}

fn lex_xid_or_kw(lex: &mut logos::Lexer<'_, RawToken>) -> Result<TokenKind, ()> {
    let first = lex.slice().chars().next().ok_or(())?;
    if first != '_' && !is_xid_start(first) {
        return Err(());
    }
    let rem = lex.remainder();
    let mut extra_bytes = 0usize;
    for ch in rem.chars() {
        if is_xid_continue(ch) {
            extra_bytes += ch.len_utf8();
        } else {
            break;
        }
    }
    if extra_bytes > 0 {
        lex.bump(extra_bytes);
    }
    let word = lex.slice();
    let kind = match word {
        "sutra" => TokenKind::Keyword(Keyword::Sutra),
        "gana" => TokenKind::Keyword(Keyword::Gana),
        "pratyahara" => TokenKind::Keyword(Keyword::Pratyahara),
        "anuvritti" => TokenKind::Keyword(Keyword::Anuvritti),
        "apavada" => TokenKind::Keyword(Keyword::Apavada),
        "pratishedha" => TokenKind::Keyword(Keyword::Pratishedha),
        "yadi" => TokenKind::Keyword(Keyword::Yadi),
        "anyatha" => TokenKind::Keyword(Keyword::Anyatha),
        "chakra" => TokenKind::Keyword(Keyword::Chakra),
        "phala" => TokenKind::Keyword(Keyword::Phala),
        "let" => TokenKind::Keyword(Keyword::Let),
        "const" => TokenKind::Keyword(Keyword::Const),
        "as" => TokenKind::Keyword(Keyword::As),
        "scope" => TokenKind::Keyword(Keyword::Scope),
        "spawn" => TokenKind::Keyword(Keyword::Spawn),

        "i32" => TokenKind::Prim(PrimType::I32),
        "i64" => TokenKind::Prim(PrimType::I64),
        "u32" => TokenKind::Prim(PrimType::U32),
        "u64" => TokenKind::Prim(PrimType::U64),
        "f64" => TokenKind::Prim(PrimType::F64),
        "bool" => TokenKind::Prim(PrimType::Bool),
        "str" => TokenKind::Prim(PrimType::Str),
        "bytes" => TokenKind::Prim(PrimType::Bytes),
        "unit" => TokenKind::Prim(PrimType::Unit),

        "true" => TokenKind::BoolLit(true),
        "false" => TokenKind::BoolLit(false),
        _ => TokenKind::Ident(word.to_string()),
    };
    Ok(kind)
}

/// Lexes UTF-8 Vyak source code into a stream of spanned tokens (`[GR-01|P1]`, `[GR-03|P1]`, `[GR-05|P1]`).
pub fn lex(file: FileId, source: &str) -> Result<Vec<Token>, Diagnostic> {
    let mut lexer = RawToken::lexer(source);
    let mut tokens = Vec::new();
    while let Some(res) = lexer.next() {
        let range = lexer.span();
        let span = Span::new(file, range.start, range.end);
        let raw = res.map_err(|()| {
            let bad = &source[range.start..range.end];
            Diagnostic::error(
                "E_LEX01_INVALID_TOKEN",
                format!("unexpected token `{bad}`"),
                Some(span),
            )
        })?;
        let kind = match raw {
            RawToken::Tag(v) => TokenKind::Tag(v),
            RawToken::ColonColon => TokenKind::ColonColon,
            RawToken::Arrow => TokenKind::Arrow,
            RawToken::FatArrow => TokenKind::FatArrow,
            RawToken::EqEq => TokenKind::EqEq,
            RawToken::BangEq => TokenKind::BangEq,
            RawToken::LtEq => TokenKind::LtEq,
            RawToken::GtEq => TokenKind::GtEq,
            RawToken::AndAnd => TokenKind::AndAnd,
            RawToken::OrOr => TokenKind::OrOr,
            RawToken::LParen => TokenKind::LParen,
            RawToken::RParen => TokenKind::RParen,
            RawToken::LBrace => TokenKind::LBrace,
            RawToken::RBrace => TokenKind::RBrace,
            RawToken::LBracket => TokenKind::LBracket,
            RawToken::RBracket => TokenKind::RBracket,
            RawToken::Comma => TokenKind::Comma,
            RawToken::Semicolon => TokenKind::Semicolon,
            RawToken::Colon => TokenKind::Colon,
            RawToken::Dot => TokenKind::Dot,
            RawToken::Pipe => TokenKind::Pipe,
            RawToken::At => TokenKind::At,
            RawToken::Eq => TokenKind::Eq,
            RawToken::Lt => TokenKind::Lt,
            RawToken::Gt => TokenKind::Gt,
            RawToken::Plus => TokenKind::Plus,
            RawToken::Minus => TokenKind::Minus,
            RawToken::Star => TokenKind::Star,
            RawToken::Slash => TokenKind::Slash,
            RawToken::Percent => TokenKind::Percent,
            RawToken::Bang => TokenKind::Bang,
            RawToken::Float(v) => TokenKind::FloatLit(v),
            RawToken::HexInt((v, s)) | RawToken::DecInt((v, s)) => TokenKind::IntLit(v, s),
            RawToken::Bytes(b) => TokenKind::BytesLit(b),
            RawToken::Str(s) => TokenKind::StrLit(s),
            RawToken::Word(k) => k,
        };
        tokens.push(Token { kind, span });
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lex_keywords_primitives_and_vibhakti_tags() {
        let src = "sutra gana pratyahara anuvritti apavada pratishedha yadi anyatha chakra phala let const as \
                   i32 i64 u32 u64 f64 bool str bytes unit \
                   :karta :karma :karana :sampradana :apadana :adhikarana";
        let toks = lex(FileId(0), src).expect("lex ok");
        assert_eq!(toks.len(), 13 + 9 + 6);
        assert_eq!(toks[0].kind, TokenKind::Keyword(Keyword::Sutra));
        assert_eq!(toks[12].kind, TokenKind::Keyword(Keyword::As));
        assert_eq!(toks[13].kind, TokenKind::Prim(PrimType::I32));
        assert_eq!(toks[21].kind, TokenKind::Prim(PrimType::Unit));
        assert_eq!(toks[22].kind, TokenKind::Tag(Vibhakti::Karta));
        assert_eq!(toks[27].kind, TokenKind::Tag(Vibhakti::Adhikarana));
    }

    #[test]
    fn lex_devanagari_xid_identifiers() {
        let src = "let संख्या: i64 = 42; let योगः = संख्या:karana;";
        let toks = lex(FileId(0), src).expect("devanagari lex ok");
        assert_eq!(toks[1].kind, TokenKind::Ident("संख्या".to_string()));
        assert_eq!(toks[8].kind, TokenKind::Ident("योगः".to_string()));
        assert_eq!(toks[10].kind, TokenKind::Ident("संख्या".to_string()));
        assert_eq!(toks[11].kind, TokenKind::Tag(Vibhakti::Karana));
    }

    #[test]
    fn lex_concurrency_keywords() {
        let src = "scope spawn chan send recv join yield_task";
        let toks = lex(FileId(0), src).expect("lex concurrency ok");
        assert_eq!(toks[0].kind, TokenKind::Keyword(Keyword::Scope));
        assert_eq!(toks[1].kind, TokenKind::Keyword(Keyword::Spawn));
        assert_eq!(toks[2].kind, TokenKind::Ident("chan".to_string()));
    }

    #[test]
    fn reject_invalid_non_xid_symbol() {
        let err = lex(FileId(0), "let x = €;").expect_err("euro sign must fail");
        assert_eq!(err.code, "E_LEX01_INVALID_TOKEN");
    }
}
