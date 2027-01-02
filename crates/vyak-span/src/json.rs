//! Shared pure-Rust RFC 8259 JSON validator, lookup, and string serializer (`std::json`).

use std::borrow::Cow;

/// Validates whether `input` is well-formed JSON.
pub fn validate_json(input: &str) -> bool {
    let mut p = JsonParser::new(input);
    p.skip_ws();
    p.parse_value().is_ok() && {
        p.skip_ws();
        p.pos == p.bytes.len()
    }
}

/// Returns `true` if `input` is a valid JSON object containing `key`.
pub fn json_has(input: &str, key: &str) -> Result<bool, &'static str> {
    let mut p = JsonParser::new(input);
    p.skip_ws();
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing characters in JSON");
    }
    match val {
        JsonVal::Object(entries) => Ok(entries.iter().any(|(k, _)| k == key)),
        _ => Ok(false),
    }
}

/// Looks up `key` in a root JSON object, returning string contents (or serialized JSON scalar/container),
/// or `""` when `key` is absent.
pub fn json_get(input: &str, key: &str) -> Result<String, &'static str> {
    let mut p = JsonParser::new(input);
    p.skip_ws();
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing characters in JSON");
    }
    match val {
        JsonVal::Object(entries) => {
            if let Some((_, found)) = entries.into_iter().find(|(k, _)| k == key) {
                Ok(found.into_vyak_str())
            } else {
                Ok(String::new())
            }
        }
        _ => Err("json_get requires a root JSON object"),
    }
}

/// Inserts or updates `key` with parsed `raw_val` in a valid RFC 8259 JSON object.
pub fn json_set(input: &str, key: &str, raw_val: &str) -> Result<String, &'static str> {
    let mut obj_p = JsonParser::new(input);
    obj_p.skip_ws();
    let obj_val = obj_p.parse_value()?;
    obj_p.skip_ws();
    if obj_p.pos != obj_p.bytes.len() {
        return Err("trailing characters in JSON");
    }
    let mut entries = match obj_val {
        JsonVal::Object(e) => e,
        _ => return Err("json_set requires a root JSON object"),
    };

    let mut val_p = JsonParser::new(raw_val);
    val_p.skip_ws();
    let new_val = val_p.parse_value()?;
    val_p.skip_ws();
    if val_p.pos != val_p.bytes.len() {
        return Err("json_set value is not valid JSON");
    }

    if let Some((_, slot)) = entries.iter_mut().find(|(k, _)| k == key) {
        *slot = new_val;
    } else {
        entries.push((Cow::Borrowed(key), new_val));
    }
    Ok(JsonVal::Object(entries).into_vyak_str())
}

/// Extracts the first element of a JSON array as its raw JSON representation (or unquoted string).
pub fn json_array_first(input: &str) -> Result<String, &'static str> {
    let mut p = JsonParser::new(input);
    p.skip_ws();
    if p.peek() != Some(b'[') {
        return Err("expected '['");
    }
    p.pos += 1;
    p.skip_ws();
    if p.peek() == Some(b']') {
        return Err("empty JSON array");
    }
    let val = p.parse_value()?;
    Ok(val.into_vyak_str())
}

/// Serializes a string as a JSON string literal (`"..."`) with proper escaping.
pub fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    append_quoted(&mut out, s);
    out
}

fn append_quoted(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    let mut start = 0;
    for (i, b) in s.bytes().enumerate() {
        // ASCII escape points always fall on UTF-8 boundaries.
        if b >= 0x20 && b != b'"' && b != b'\\' {
            continue;
        }
        out.push_str(&s[start..i]);
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            _ => {
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 15) as usize] as char);
            }
        }
        start = i + 1;
    }
    out.push_str(&s[start..]);
    out.push('"');
}

enum CanonVal<'a> {
    Null,
    Bool(bool),
    Raw(&'a str),
    Str(Cow<'a, str>),
    Array(Vec<CanonVal<'a>>),
    Object(std::collections::BTreeMap<Cow<'a, str>, CanonVal<'a>>),
}

impl<'a> CanonVal<'a> {
    fn write_canonical_json(&self, out: &mut String) {
        match self {
            CanonVal::Null => out.push_str("null"),
            CanonVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            CanonVal::Raw(r) => out.push_str(r),
            CanonVal::Str(s) => append_quoted(out, s),
            CanonVal::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_canonical_json(out);
                }
                out.push(']');
            }
            CanonVal::Object(entries) => {
                out.push('{');
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    append_quoted(out, k);
                    out.push(':');
                    v.write_canonical_json(out);
                }
                out.push('}');
            }
        }
    }
}

/// Parses RFC 8259 JSON and re-serializes it deterministically with recursively sorted keys.
pub fn json_canonical(input: &str) -> Result<String, &'static str> {
    canonical_with_prefix(input, "")
}

fn canonical_with_prefix(input: &str, prefix: &str) -> Result<String, &'static str> {
    let mut p = JsonParser::new(input);
    p.skip_ws();
    let v = p.parse_canon_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing characters in JSON");
    }
    // Bound the initial reservation for whitespace-heavy inputs and repeated keys.
    let mut out = String::with_capacity(prefix.len() + input.len().min(4096));
    out.push_str(prefix);
    v.write_canonical_json(&mut out);
    Ok(out)
}

/// Parses RFC 8259 JSON and returns `"1:<canonical_json>"` or `"0:<error>"` without panicking.
pub fn json_parse_result(input: &str) -> String {
    canonical_with_prefix(input, "1:").unwrap_or_else(|e| format!("0:{e}"))
}

/// Extracts `key` from a JSON object cleanly returning `"1:<value>"` or `"0:<error>"`.
pub fn json_field_result(input: &str, key: &str) -> String {
    let mut p = JsonParser::new(input);
    p.skip_ws();
    let val = match p.parse_value() {
        Ok(v) => v,
        Err(e) => return format!("0:{e}"),
    };
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return "0:trailing characters in JSON".to_string();
    }
    match val {
        JsonVal::Object(entries) => {
            if let Some((_, found)) = entries.into_iter().find(|(k, _)| k == key) {
                let mut out = String::new();
                out.push_str("1:");
                found.write_vyak_str(&mut out);
                out
            } else {
                format!("0:missing JSON key `{key}`")
            }
        }
        _ => "0:json lookup requires a root JSON object".to_string(),
    }
}

/// Parses a root JSON object whose values are scalar strings/numbers/bools into a `BTreeMap`.
pub fn json_object_string_entries(
    input: &str,
) -> Result<std::collections::BTreeMap<String, String>, &'static str> {
    let mut p = JsonParser::new(input);
    p.skip_ws();
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing characters in JSON");
    }
    match val {
        JsonVal::Object(entries) => {
            let mut out = std::collections::BTreeMap::new();
            for (k, v) in entries {
                out.insert(k.into_owned(), v.into_vyak_str());
            }
            Ok(out)
        }
        _ => Err("expected JSON object"),
    }
}

/// Serializes an ordered map of strings deterministically as a canonical JSON object.
pub fn json_serialize_str_map(entries: &std::collections::BTreeMap<String, String>) -> String {
    let mut out = String::from("{");
    for (i, (k, v)) in entries.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        append_quoted(&mut out, k);
        out.push(':');
        append_quoted(&mut out, v);
    }
    out.push('}');
    out
}

enum JsonVal<'a> {
    Null,
    Bool(bool),
    Raw(&'a str),
    Str(Cow<'a, str>),
    Array(&'a str),
    Object(Vec<(Cow<'a, str>, JsonVal<'a>)>),
}

impl<'a> JsonVal<'a> {
    fn into_vyak_str(self) -> String {
        if let JsonVal::Str(s) = self {
            return s.into_owned();
        }
        let mut out = String::new();
        self.write_vyak_str(&mut out);
        out
    }

    fn write_vyak_str(&self, out: &mut String) {
        match self {
            JsonVal::Null => out.push_str("null"),
            JsonVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonVal::Raw(r) | JsonVal::Array(r) => out.push_str(r),
            JsonVal::Str(s) => out.push_str(s),
            JsonVal::Object(entries) => {
                out.push('{');
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    append_quoted(out, k);
                    out.push(':');
                    match v {
                        JsonVal::Str(s) => append_quoted(out, s),
                        other => other.write_vyak_str(out),
                    }
                }
                out.push('}');
            }
        }
    }
}

pub const MAX_JSON_DEPTH: usize = 64;

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn with_depth<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds maximum limit (64)");
        }
        self.depth += 1;
        let res = f(self);
        self.depth -= 1;
        res
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonVal<'a>, &'static str> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => Ok(JsonVal::Str(self.parse_string()?)),
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(JsonVal::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonVal::Bool(false))
            }
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(JsonVal::Null)
            }
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            _ => Err("invalid JSON value"),
        }
    }

    fn expect_bytes(&mut self, lit: &[u8]) -> Result<(), &'static str> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("unexpected literal in JSON")
        }
    }

    fn parse_string(&mut self) -> Result<Cow<'a, str>, &'static str> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'");
        }
        self.pos += 1;
        let start = self.pos;
        let mut segment = start;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let tail = &self.src[segment..self.pos];
                self.pos += 1;
                if segment == start {
                    return Ok(Cow::Borrowed(tail));
                }
                out.push_str(tail);
                return Ok(Cow::Owned(out));
            }
            if b == b'\\' {
                out.push_str(&self.src[segment..self.pos]);
                self.pos += 1;
                let esc = *self.bytes.get(self.pos).ok_or("unterminated escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = self
                            .src
                            .get(self.pos..self.pos + 4)
                            .ok_or("invalid \\u escape")?;
                        let code =
                            u32::from_str_radix(hex, 16).map_err(|_| "invalid hex in \\u")?;
                        let ch = char::from_u32(code).ok_or("invalid unicode scalar")?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    _ => return Err("unknown JSON escape"),
                }
                segment = self.pos;
            } else if b < 0x20 {
                return Err("unescaped control char in JSON string");
            } else {
                // Slice only at an ASCII quote or backslash, never within a code point.
                self.pos += 1;
            }
        }
        Err("unterminated JSON string")
    }

    fn parse_number(&mut self) -> Result<JsonVal<'a>, &'static str> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number"),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid JSON fraction");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid JSON exponent");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(JsonVal::Raw(&self.src[start..self.pos]))
    }

    fn parse_array(&mut self) -> Result<JsonVal<'a>, &'static str> {
        self.with_depth(|this| {
            let start = this.pos;
            this.pos += 1;
            this.skip_ws();
            if this.peek() == Some(b']') {
                this.pos += 1;
                return Ok(JsonVal::Array(&this.src[start..this.pos]));
            }
            loop {
                let _ = this.parse_value()?;
                this.skip_ws();
                match this.peek() {
                    Some(b',') => this.pos += 1,
                    Some(b']') => {
                        this.pos += 1;
                        return Ok(JsonVal::Array(&this.src[start..this.pos]));
                    }
                    _ => return Err("expected ',' or ']' in JSON array"),
                }
            }
        })
    }

    fn parse_canon_value(&mut self) -> Result<CanonVal<'a>, &'static str> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => Ok(CanonVal::Str(self.parse_string()?)),
            Some(b'{') => self.with_depth(|this| {
                this.pos += 1;
                this.skip_ws();
                let mut map = std::collections::BTreeMap::new();
                if this.peek() == Some(b'}') {
                    this.pos += 1;
                    return Ok(CanonVal::Object(map));
                }
                loop {
                    this.skip_ws();
                    let key = this.parse_string()?;
                    this.skip_ws();
                    if this.peek() != Some(b':') {
                        return Err("expected ':' in JSON object");
                    }
                    this.pos += 1;
                    let val = this.parse_canon_value()?;
                    map.insert(key, val);
                    this.skip_ws();
                    match this.peek() {
                        Some(b',') => this.pos += 1,
                        Some(b'}') => {
                            this.pos += 1;
                            return Ok(CanonVal::Object(map));
                        }
                        _ => return Err("expected ',' or '}' in JSON object"),
                    }
                }
            }),
            Some(b'[') => self.with_depth(|this| {
                this.pos += 1;
                this.skip_ws();
                let mut items = Vec::new();
                if this.peek() == Some(b']') {
                    this.pos += 1;
                    return Ok(CanonVal::Array(items));
                }
                loop {
                    items.push(this.parse_canon_value()?);
                    this.skip_ws();
                    match this.peek() {
                        Some(b',') => this.pos += 1,
                        Some(b']') => {
                            this.pos += 1;
                            return Ok(CanonVal::Array(items));
                        }
                        _ => return Err("expected ',' or ']' in JSON array"),
                    }
                }
            }),
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(CanonVal::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(CanonVal::Bool(false))
            }
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(CanonVal::Null)
            }
            Some(b'-') | Some(b'0'..=b'9') => match self.parse_number()? {
                JsonVal::Raw(r) => Ok(CanonVal::Raw(r)),
                _ => unreachable!(),
            },
            _ => Err("invalid JSON value"),
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal<'a>, &'static str> {
        self.with_depth(|this| {
            this.pos += 1;
            this.skip_ws();
            let mut entries = Vec::new();
            if this.peek() == Some(b'}') {
                this.pos += 1;
                return Ok(JsonVal::Object(entries));
            }
            loop {
                this.skip_ws();
                let key = this.parse_string()?;
                this.skip_ws();
                if this.peek() != Some(b':') {
                    return Err("expected ':' in JSON object");
                }
                this.pos += 1;
                let val = this.parse_value()?;
                entries.push((key, val));
                this.skip_ws();
                match this.peek() {
                    Some(b',') => this.pos += 1,
                    Some(b'}') => {
                        this.pos += 1;
                        return Ok(JsonVal::Object(entries));
                    }
                    _ => return Err("expected ',' or '}' in JSON object"),
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_parse_validate_and_quote() {
        let doc = r#"{"lang":"vyak","ver":2,"ok":true,"arr":[1,2]}"#;
        assert!(validate_json(doc));
        assert!(!validate_json("{bad}"));
        assert_eq!(json_has(doc, "ver"), Ok(true));
        assert_eq!(json_has(doc, "missing"), Ok(false));
        assert_eq!(json_get(doc, "lang"), Ok("vyak".to_string()));
        assert_eq!(json_get(doc, "ver"), Ok("2".to_string()));
        assert_eq!(json_get(doc, "ok"), Ok("true".to_string()));
        assert_eq!(json_get(doc, "arr"), Ok("[1,2]".to_string()));
        assert_eq!(json_quote("a\"b\nc"), "\"a\\\"b\\nc\"");
        let updated = json_set(r#"{"a":1}"#, "b", "\"hi\"").unwrap();
        assert_eq!(updated, r#"{"a":1,"b":"hi"}"#);
        let replaced = json_set(&updated, "a", "42").unwrap();
        assert_eq!(replaced, r#"{"a":42,"b":"hi"}"#);

        let messy = r#"{"z": [ {"b":2, "a":"नमस्ते 🚀"} ], "a": 1}"#;
        assert_eq!(
            json_canonical(messy).unwrap(),
            r#"{"a":1,"z":[{"a":"नमस्ते 🚀","b":2}]}"#
        );
        assert!(json_parse_result(r#"{"b":1,"a":2}"#).starts_with("1:{\"a\":2,\"b\":1}"));
        assert!(json_parse_result("{broken").starts_with("0:"));
        assert_eq!(json_field_result(messy, "a"), "1:1");
        assert!(json_field_result(messy, "missing").starts_with("0:"));
    }

    #[test]
    fn plain_strings_borrow_and_escaped_strings_keep_utf8_boundaries() {
        let plain = JsonParser::new(r#""नमस्ते 🚀""#).parse_string().unwrap();
        assert!(matches!(plain, Cow::Borrowed("नमस्ते 🚀")));
        let doc = r#"{"a\"b":"न\n\u03b1🚀\\末","c":"\b\f\t\r\/\u001f"}"#;
        assert_eq!(json_field_result(doc, "a\"b"), "1:न\nα🚀\\末");
        assert_eq!(
            json_parse_result(doc),
            r#"1:{"a\"b":"न\nα🚀\\末","c":"\u0008\u000c\t\r/\u001f"}"#
        );
        assert_eq!(json_quote("\0\u{b}\u{10}"), r#""\u0000\u000b\u0010""#);
    }

    #[test]
    fn canonical_and_lookup_preserve_distinct_duplicate_and_order_rules() {
        let doc = r#"{"k":{"z":[ 2, 1 ],"a":"\n"},"\u006b":-1.25E+03,"a":[null,false,true]}"#;
        assert_eq!(
            json_canonical(doc).unwrap(),
            r#"{"a":[null,false,true],"k":-1.25E+03}"#
        );
        assert_eq!(json_field_result(doc, "k"), r#"1:{"z":[ 2, 1 ],"a":"\n"}"#);
        let entries = json_object_string_entries(doc).unwrap();
        assert_eq!(entries["k"], "-1.25E+03");
        assert_eq!(
            json_set(doc, "k", r#""\u0061""#).unwrap(),
            r#"{"k":"a","k":-1.25E+03,"a":[null,false,true]}"#
        );
    }

    #[test]
    fn lookup_validates_the_entire_document_after_matching_a_key() {
        let raw_control = "{\"a\":\"ok\",\"b\":\"\n\"}";
        for (doc, error) in [
            (r#"{"a":"ok","b":"\q"}"#, "unknown JSON escape"),
            (r#"{"a":"ok","b":"\ud800"}"#, "invalid unicode scalar"),
            (r#"{"a":"ok"}!"#, "trailing characters in JSON"),
            (raw_control, "unescaped control char in JSON string"),
        ] {
            assert_eq!(json_field_result(doc, "a"), format!("0:{error}"));
            assert_eq!(json_parse_result(doc), format!("0:{error}"));
        }
    }

    #[test]
    fn json_depth_limit_rejects_deeply_nested_dos() {
        let ok_arr = format!(
            "{}0{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert!(validate_json(&ok_arr));
        assert!(json_canonical(&ok_arr).is_ok());

        let deep_arr = format!(
            "{}0{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        assert!(!validate_json(&deep_arr));
        assert!(json_canonical(&deep_arr).is_err());
        assert!(json_parse_result(&deep_arr).starts_with("0:"));

        let mut deep_obj = "0".to_string();
        for _ in 0..=MAX_JSON_DEPTH {
            deep_obj = format!("{{\"a\":{deep_obj}}}");
        }
        assert!(!validate_json(&deep_obj));
        assert!(json_canonical(&deep_obj).is_err());
    }
}
