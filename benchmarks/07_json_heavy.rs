use std::collections::BTreeMap;

#[derive(Clone)]
enum Val<'a> {
    Str(String),
    Raw(&'a str),
    Obj(BTreeMap<String, Val<'a>>),
    Arr(Vec<Val<'a>>),
    Bool(bool),
    Null,
}

struct Parser<'a> {
    b: &'a [u8],
    s: &'a str,
    p: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.p < self.b.len() && matches!(self.b[self.p], b' ' | b'\t' | b'\r' | b'\n') {
            self.p += 1;
        }
    }
    fn parse_str(&mut self) -> Result<String, ()> {
        if self.b.get(self.p) != Some(&b'"') {
            return Err(());
        }
        self.p += 1;
        let mut out = String::new();
        while self.p < self.b.len() {
            let c = self.b[self.p];
            if c == b'"' {
                self.p += 1;
                return Ok(out);
            }
            if c == b'\\' {
                self.p += 1;
                let esc = *self.b.get(self.p).ok_or(())?;
                self.p += 1;
                out.push(esc as char);
            } else {
                let ch = self.s[self.p..].chars().next().ok_or(())?;
                out.push(ch);
                self.p += ch.len_utf8();
            }
        }
        Err(())
    }
    fn parse_val(&mut self) -> Result<Val<'a>, ()> {
        self.ws();
        match self.b.get(self.p).copied() {
            Some(b'"') => Ok(Val::Str(self.parse_str()?)),
            Some(b'{') => {
                self.p += 1;
                self.ws();
                let mut m = BTreeMap::new();
                if self.b.get(self.p) == Some(&b'}') {
                    self.p += 1;
                    return Ok(Val::Obj(m));
                }
                loop {
                    self.ws();
                    let k = self.parse_str()?;
                    self.ws();
                    if self.b.get(self.p) != Some(&b':') {
                        return Err(());
                    }
                    self.p += 1;
                    let v = self.parse_val()?;
                    m.insert(k, v);
                    self.ws();
                    match self.b.get(self.p).copied() {
                        Some(b',') => self.p += 1,
                        Some(b'}') => {
                            self.p += 1;
                            return Ok(Val::Obj(m));
                        }
                        _ => return Err(()),
                    }
                }
            }
            Some(b'[') => {
                self.p += 1;
                self.ws();
                let mut a = Vec::new();
                if self.b.get(self.p) == Some(&b']') {
                    self.p += 1;
                    return Ok(Val::Arr(a));
                }
                loop {
                    a.push(self.parse_val()?);
                    self.ws();
                    match self.b.get(self.p).copied() {
                        Some(b',') => self.p += 1,
                        Some(b']') => {
                            self.p += 1;
                            return Ok(Val::Arr(a));
                        }
                        _ => return Err(()),
                    }
                }
            }
            Some(b't') if self.b.get(self.p..self.p + 4) == Some(b"true") => {
                self.p += 4;
                Ok(Val::Bool(true))
            }
            Some(b'f') if self.b.get(self.p..self.p + 5) == Some(b"false") => {
                self.p += 5;
                Ok(Val::Bool(false))
            }
            Some(b'n') if self.b.get(self.p..self.p + 4) == Some(b"null") => {
                self.p += 4;
                Ok(Val::Null)
            }
            Some(b'-') | Some(b'0'..=b'9') => {
                let start = self.p;
                if self.b.get(self.p) == Some(&b'-') {
                    self.p += 1;
                }
                while self.p < self.b.len()
                    && matches!(self.b[self.p], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                {
                    self.p += 1;
                }
                Ok(Val::Raw(&self.s[start..self.p]))
            }
            _ => Err(()),
        }
    }
}

fn quote_json(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn emit_canon(v: &Val<'_>, out: &mut String) {
    match v {
        Val::Str(s) => quote_json(s, out),
        Val::Raw(r) => out.push_str(r),
        Val::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Val::Null => out.push_str("null"),
        Val::Arr(a) => {
            out.push('[');
            for (i, it) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                emit_canon(it, out);
            }
            out.push(']');
        }
        Val::Obj(m) => {
            out.push('{');
            for (i, (k, val)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                quote_json(k, out);
                out.push(':');
                emit_canon(val, out);
            }
            out.push('}');
        }
    }
}

fn lookup_field(src: &str, key: &str) -> String {
    let mut p = Parser {
        b: src.as_bytes(),
        s: src,
        p: 0,
    };
    if let Ok(Val::Obj(m)) = p.parse_val() {
        if let Some(v) = m.get(key) {
            return match v {
                Val::Str(s) => s.clone(),
                Val::Raw(r) => r.to_string(),
                Val::Bool(b) => b.to_string(),
                Val::Null => "null".to_string(),
                other => {
                    let mut s = String::new();
                    emit_canon(other, &mut s);
                    s
                }
            };
        }
    }
    String::new()
}

fn main() {
    let payload = "{\"zeta\":99,\"nested\":{\"b\":2,\"a\":\"alpha\"},\"role\":\"karana\",\"alpha\":1,\"meta\":{\"k\":7,\"id\":\"vk-01\"}}";
    let mut total_len: i64 = 0;
    let mut acc: i64 = 0;
    for i in 0..10000i64 {
        let mut p = Parser {
            b: payload.as_bytes(),
            s: payload,
            p: 0,
        };
        let v = p.parse_val().unwrap();
        let mut canon = String::with_capacity(payload.len());
        emit_canon(&v, &mut canon);
        let role = lookup_field(&canon, "role");
        let z = lookup_field(&canon, "zeta");
        if i == 0 {
            let expected = r#"{"alpha":1,"meta":{"id":"vk-01","k":7},"nested":{"a":"alpha","b":2},"role":"karana","zeta":99}"#;
            if canon != expected || role != "karana" || z != "99" {
                std::process::exit(2);
            }
        }
        total_len += canon.len() as i64;
        acc = (acc * 131 + (role.len() as i64) + (z.len() as i64) + i) % 1000000007;
    }
    println!("{total_len}");
    println!("{acc}");
}
