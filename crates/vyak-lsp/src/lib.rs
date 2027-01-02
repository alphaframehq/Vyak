#![forbid(unsafe_code)]

mod analysis;

use std::collections::HashMap;
use std::io::{BufRead, Write};
use vyak_span::json;

/// Stateful Language Server Protocol handler for Vyak (`.vk`) documents.
#[derive(Debug, Default)]
pub struct LspServer {
    docs: HashMap<String, String>,
    pub shutdown_requested: bool,
    pub should_exit: bool,
}

impl LspServer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Processes one JSON-RPC 2.0 request/notification and returns serialized JSON-RPC payloads.
    pub fn handle_message(&mut self, msg: &str) -> Vec<String> {
        let method = json::json_get(msg, "method").unwrap_or_default();
        let has_id = json::json_has(msg, "id").unwrap_or(false);
        let id_raw = if has_id {
            json::json_get(msg, "id").unwrap_or_else(|_| "null".to_string())
        } else {
            String::new()
        };
        let params = json::json_get(msg, "params").unwrap_or_default();

        match method.as_str() {
            "initialize" => {
                let res = "{\"capabilities\":{\"textDocumentSync\":1,\"documentFormattingProvider\":true,\"documentSymbolProvider\":true,\"hoverProvider\":true,\"definitionProvider\":true,\"codeActionProvider\":true,\"completionProvider\":{\"triggerCharacters\":[\":\",\"@\",\"/\",\".\"]}},\"serverInfo\":{\"name\":\"vyak-lsp\",\"version\":\"0.1.0\"}}";
                vec![rpc_result(&id_raw, res)]
            }
            "initialized" | "$/cancelRequest" => Vec::new(),
            "shutdown" => {
                self.shutdown_requested = true;
                vec![rpc_result(&id_raw, "null")]
            }
            "exit" => {
                self.should_exit = true;
                Vec::new()
            }
            "textDocument/didOpen" => {
                if let Ok(td) = json::json_get(&params, "textDocument") {
                    let uri = json::json_get(&td, "uri").unwrap_or_default();
                    let text = json::json_get(&td, "text").unwrap_or_default();
                    self.docs.insert(uri.clone(), text.clone());
                    return vec![analysis::publish_diagnostics_notification(&uri, &text)];
                }
                Vec::new()
            }
            "textDocument/didChange" => {
                if let Ok(td) = json::json_get(&params, "textDocument") {
                    let uri = json::json_get(&td, "uri").unwrap_or_default();
                    if let Ok(changes) = json::json_get(&params, "contentChanges") {
                        if let Ok(first) = json::json_array_first(&changes) {
                            if let Ok(text) = json::json_get(&first, "text") {
                                self.docs.insert(uri.clone(), text.clone());
                                return vec![analysis::publish_diagnostics_notification(
                                    &uri, &text,
                                )];
                            }
                        }
                    }
                }
                Vec::new()
            }
            "textDocument/didSave" => {
                if let Ok(td) = json::json_get(&params, "textDocument") {
                    let uri = json::json_get(&td, "uri").unwrap_or_default();
                    if let Some(text) = self.docs.get(&uri).cloned() {
                        return vec![analysis::publish_diagnostics_notification(&uri, &text)];
                    }
                }
                Vec::new()
            }
            "textDocument/didClose" => {
                if let Ok(td) = json::json_get(&params, "textDocument") {
                    let uri = json::json_get(&td, "uri").unwrap_or_default();
                    self.docs.remove(&uri);
                    return vec![format!(
                        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{{\"uri\":{},\"diagnostics\":[]}}}}",
                        json::json_quote(&uri)
                    )];
                }
                Vec::new()
            }
            "textDocument/formatting" => {
                let uri = json::json_get(&params, "textDocument")
                    .and_then(|td| json::json_get(&td, "uri"))
                    .unwrap_or_default();
                let edits = if let Some(text) = self.docs.get(&uri) {
                    analysis::provide_formatting(&uri, text)
                } else {
                    "[]".to_string()
                };
                vec![rpc_result(&id_raw, &edits)]
            }
            "textDocument/documentSymbol" => {
                let uri = json::json_get(&params, "textDocument")
                    .and_then(|td| json::json_get(&td, "uri"))
                    .unwrap_or_default();
                let syms = if let Some(text) = self.docs.get(&uri) {
                    analysis::provide_document_symbols(&uri, text)
                } else {
                    "[]".to_string()
                };
                vec![rpc_result(&id_raw, &syms)]
            }
            "textDocument/hover" => {
                let (uri, line, ch) = extract_uri_and_pos(&params);
                let res = self
                    .docs
                    .get(&uri)
                    .map(|text| analysis::provide_hover(&uri, text, line, ch, static_hover_doc))
                    .unwrap_or_else(|| "null".to_string());
                vec![rpc_result(&id_raw, &res)]
            }
            "textDocument/definition" => {
                let (uri, line, ch) = extract_uri_and_pos(&params);
                let res = self
                    .docs
                    .get(&uri)
                    .map(|text| analysis::provide_definition(&uri, text, line, ch))
                    .unwrap_or_else(|| "null".to_string());
                vec![rpc_result(&id_raw, &res)]
            }
            "textDocument/completion" => {
                let (uri, line, ch) = extract_uri_and_pos(&params);
                let res = self
                    .docs
                    .get(&uri)
                    .map(|text| analysis::provide_completion(&uri, text, line, ch))
                    .unwrap_or_else(|| "[]".to_string());
                vec![rpc_result(&id_raw, &res)]
            }
            "textDocument/codeAction" => {
                let (uri, start_line, end_line) = extract_uri_and_range(&params);
                let res = self
                    .docs
                    .get(&uri)
                    .map(|text| analysis::provide_code_actions(&uri, text, start_line, end_line))
                    .unwrap_or_else(|| "[]".to_string());
                vec![rpc_result(&id_raw, &res)]
            }
            _ => {
                if has_id {
                    vec![rpc_error(&id_raw, -32601, "method not found")]
                } else {
                    Vec::new()
                }
            }
        }
    }
}

fn extract_uri_and_pos(params: &str) -> (String, usize, usize) {
    let uri = json::json_get(params, "textDocument")
        .and_then(|td| json::json_get(&td, "uri"))
        .unwrap_or_default();
    let pos = json::json_get(params, "position").unwrap_or_default();
    let line = json::json_get(&pos, "line")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let ch = json::json_get(&pos, "character")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    (uri, line, ch)
}

fn extract_uri_and_range(params: &str) -> (String, usize, usize) {
    let uri = json::json_get(params, "textDocument")
        .and_then(|td| json::json_get(&td, "uri"))
        .unwrap_or_default();
    let range = json::json_get(params, "range").unwrap_or_default();
    let sline = json::json_get(&range, "start")
        .and_then(|p| json::json_get(&p, "line"))
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let eline = json::json_get(&range, "end")
        .and_then(|p| json::json_get(&p, "line"))
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(sline);
    (uri, sline, eline)
}

fn static_hover_doc(word: &str, preceded_by_colon: bool) -> Option<&'static str> {
    if preceded_by_colon {
        return match word {
            "karta" => {
                Some("`:karta` — Unique mutable agent ownership (`&mut` linear write access)")
            }
            "karma" => Some("`:karma` — Consuming move / owned transfer of linear resource"),
            "karana" => Some("`:karana` — Shared immutable read-only borrow (`&`)"),
            "sampradana" => Some("`:sampradana` — Recipient out-slot / destination transfer"),
            "apadana" => Some("`:apadana` — Non-lexical sub-borrow provenance from source object"),
            "adhikarana" => Some("`:adhikarana` — Arena/region allocation locative scope"),
            _ => None,
        };
    }
    match word {
        "println" => Some("`println(val:karana) -> unit` — Prints formatted value followed by newline"),
        "print" => Some("`print(val:karana) -> unit` — Prints formatted value without newline"),
        "vec_new" => Some("`vec_new<T>() -> Vec<T>` — Allocates an empty arena-backed dynamic vector"),
        "vec_with_capacity" => Some("`vec_with_capacity<T>(cap:karma: i64) -> Vec<T>` — Allocates a dynamic vector with stack/arena capacity"),
        "vec_push" => Some("`vec_push<T>(v:karta: Vec<T>, elem:karma: T) -> unit` — Appends an element to a vector"),
        "vec_pop" => Some("`vec_pop<T>(v:karta: Vec<T>) -> T` — Pops and returns the last element (panics if empty)"),
        "vec_clear" => Some("`vec_clear<T>(v:karta: Vec<T>) -> unit` — Clears all elements from a vector"),
        "vec_get" => Some("`vec_get<T>(v:karana: Vec<T>, idx:karma: i64) -> T` — Bounds-checked element read"),
        "vec_len" => Some("`vec_len<T>(v:karana: Vec<T>) -> i64` — Returns vector length"),
        "read_file" => Some("`read_file(path:karana: str) -> str` — Reads UTF-8 file contents"),
        "write_file" => Some("`write_file(path:karana: str, data:karana: str) -> unit` — Writes string contents to file"),
        "file_exists" => Some("`file_exists(path:karana: str) -> bool` — Checks whether path exists"),
        "json_validate" => Some("`json_validate(raw:karana: str) -> bool` — Validates RFC 8259 JSON"),
        "json_has" => Some("`json_has(raw:karana: str, key:karana: str) -> bool` — Checks if root JSON object contains key"),
        "json_get" => Some("`json_get(raw:karana: str, key:karana: str) -> str` — Extracts JSON field value as string"),
        "json_set" => Some("`json_set(obj:karana: str, key:karana: str, raw_val:karana: str) -> str` — Inserts or updates JSON object field with validated JSON value"),
        "json_quote" => Some("`json_quote(raw:karana: str) -> str` — Escapes and quotes string as RFC 8259 JSON string"),
        "pqc_sha3_256" => Some("`pqc_sha3_256(data:karana: str) -> str` — Computes FIPS 202 SHA3-256 post-quantum 64-hex digest"),
        "pqc_ct_eq" => Some("`pqc_ct_eq(a:karana: str, b:karana: str) -> bool` — Constant-time equality preventing timing side-channels"),
        "pqc_kem_pk" => Some("`pqc_kem_pk(seed:karana: str) -> str` — Derives ML-KEM-512 Module-LWE public encapsulation key"),
        "pqc_kem_sk" => Some("`pqc_kem_sk(seed:karana: str) -> str` — Derives ML-KEM-512 Module-LWE decapsulation secret key"),
        "pqc_kem_encaps" => Some("`pqc_kem_encaps(pk:karana: str, seed:karana: str) -> str` — ML-KEM-512 encapsulation bundle (`ct:ss`)"),
        "pqc_kem_ct" => Some("`pqc_kem_ct(bundle:karana: str) -> str` — Extracts ML-KEM-512 ciphertext hex from encapsulation bundle"),
        "pqc_kem_ss" => Some("`pqc_kem_ss(bundle:karana: str) -> str` — Extracts ML-KEM-512 shared secret hex from encapsulation bundle"),
        "pqc_kem_decaps" => Some("`pqc_kem_decaps(sk:karana: str, ct:karana: str) -> str` — ML-KEM-512 IND-CCA2 decapsulation (constant-time FO implicit rejection)"),
        "pqc_sign_pk" => Some("`pqc_sign_pk(seed:karana: str) -> str` — Derives stateless SLH-DSA / post-quantum public key"),
        "pqc_sign_sk" => Some("`pqc_sign_sk(seed:karana: str) -> str` — Derives stateless post-quantum signing key"),
        "pqc_sign" => Some("`pqc_sign(sk:karana: str, msg:karana: str) -> str` — Signs message with post-quantum signature"),
        "pqc_sign_verify" => Some("`pqc_sign_verify(pk:karana: str, msg:karana: str, sig:karana: str) -> bool` — Verifies post-quantum signature in constant time"),
        "pqc_kdf" => Some("`pqc_kdf(ikm:karana: str, context:karana: str) -> str` — Derives 256-bit SHAKE256 domain-separated subkey"),
        "pqc_aead_seal" => Some("`pqc_aead_seal(key:karana: str, nonce:karana: str, plaintext:karana: str) -> str` — Post-quantum authenticated encryption (`ct:tag`)"),
        "pqc_aead_verify" => Some("`pqc_aead_verify(key:karana: str, nonce:karana: str, sealed:karana: str) -> bool` — Constant-time PQ AEAD authentication tag check"),
        "pqc_aead_open" => Some("`pqc_aead_open(key:karana: str, nonce:karana: str, sealed:karana: str) -> str` — Verifies tag in constant time and decrypts UTF-8 plaintext"),
        "pqc_aead_seal_ad" => Some("`pqc_aead_seal_ad(key:karana: str, nonce:karana: str, ad:karana: str, plaintext:karana: str) -> str` — Post-quantum authenticated encryption with associated data (`ct:tag`)"),
        "pqc_aead_verify_ad" => Some("`pqc_aead_verify_ad(key:karana: str, nonce:karana: str, ad:karana: str, sealed:karana: str) -> bool` — Constant-time PQ AEAD-with-AD tag verification"),
        "pqc_aead_open_ad" => Some("`pqc_aead_open_ad(key:karana: str, nonce:karana: str, ad:karana: str, sealed:karana: str) -> str` — Verifies AAD+ciphertext tag and decrypts UTF-8 plaintext"),
        "pqc_hmac_sha3_256" => Some("`pqc_hmac_sha3_256(key:karana: str, msg:karana: str) -> str` — Computes RFC 2104 HMAC-SHA3-256 hex digest"),
        "str_contains" => Some("`str_contains(hay:karana: str, needle:karana: str) -> bool` — Checks if string contains substring"),
        "str_starts_with" => Some("`str_starts_with(hay:karana: str, prefix:karana: str) -> bool` — Checks whether string begins with prefix"),
        "str_ends_with" => Some("`str_ends_with(hay:karana: str, suffix:karana: str) -> bool` — Checks whether string ends with suffix"),
        "str_replace" => Some("`str_replace(s:karana: str, from:karana: str, to:karana: str) -> str` — Replaces non-overlapping occurrences of `from` with `to`"),
        "str_trim" => Some("`str_trim(s:karana: str) -> str` — Trims leading/trailing whitespace"),
        "str_split" => Some("`str_split(s:karana: str, sep:karana: str) -> Vec<str>` — Splits string into vector of substrings"),
        "str_slice" => Some("`str_slice(s:karana: str, start:karma: i64, end:karma: i64) -> str` — Bounds-checked UTF-8 substring slice"),
        "str_index_of" => Some("`str_index_of(hay:karana: str, needle:karana: str) -> i64` — Byte index of substring or `-1`"),
        "parse_i64" => Some("`parse_i64(s:karana: str) -> i64` — Parses decimal integer from string"),
        "i64_to_str" => Some("`i64_to_str(n:karma: i64) -> str` — Formats integer as decimal string"),
        "f64_to_str" => Some("`f64_to_str(x:karma: f64) -> str` — Formats float deterministically via `ryu`"),
        "bytes_from_str" => Some("`bytes_from_str(s:karana: str) -> bytes` — Converts UTF-8 string to immutable byte buffer"),
        "bytes_to_str" => Some("`bytes_to_str(b:karana: bytes) -> str` — Decodes UTF-8 bytes back to string (panics on invalid UTF-8)"),
        "bytes_to_hex" => Some("`bytes_to_hex(b:karana: bytes) -> str` — Encodes raw bytes as lowercase hex string"),
        "bytes_from_hex" => Some("`bytes_from_hex(h:karana: str) -> bytes` — Decodes hex string to bytes (panics on odd length or invalid hex)"),
        "bytes_len" => Some("`bytes_len(b:karana: bytes) -> i64` — Returns byte length"),
        "bytes_get" => Some("`bytes_get(b:karana: bytes, idx:karma: i64) -> i64` — Bounds-checked byte read"),
        "sutra" => Some("`sutra` — Function declaration keyword"),
        "gana" => Some("`gana` — Product struct declaration keyword"),
        "pratyahara" => Some("`pratyahara` — Tagged sum union declaration with bitmask subtyping"),
        "anuvritti" => Some("`@anuvritti` — Implicit lexical context binding parameter/let"),
        "apavada" => Some("`@apavada` — Specialized overload rule (takes priority over general rule)"),
        "pratishedha" => Some("`pratishedha` — Compile-time `const` dispatch guard"),
        "phala" => Some("`phala` — Return value from `sutra` or closure"),
        _ => None,
    }
}

fn rpc_result(id_raw: &str, result_json: &str) -> String {
    let id = if id_raw.is_empty() { "null" } else { id_raw };
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result_json}}}")
}

fn rpc_error(id_raw: &str, code: i32, msg: &str) -> String {
    let id = if id_raw.is_empty() { "null" } else { id_raw };
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        json::json_quote(msg)
    )
}

/// Runs the Content-Length framed JSON-RPC 2.0 LSP loop over buffered streams.
pub fn serve_stdio<R: BufRead, W: Write>(mut reader: R, mut writer: W) -> std::io::Result<()> {
    let mut server = LspServer::new();
    loop {
        let mut content_len: Option<usize> = None;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                return Ok(());
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
                content_len = rest.trim().parse::<usize>().ok();
            }
        }

        let Some(len) = content_len else {
            continue;
        };
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        let msg = String::from_utf8_lossy(&buf);

        for resp in server.handle_message(&msg) {
            let header = format!("Content-Length: {}\r\n\r\n", resp.len());
            writer.write_all(header.as_bytes())?;
            writer.write_all(resp.as_bytes())?;
            writer.flush()?;
        }

        if server.should_exit {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(body: &str) -> Vec<u8> {
        format!("Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    #[test]
    fn lsp_publishes_karaka_borrow_diagnostics_and_symbols() {
        let mut srv = LspServer::new();
        let init =
            srv.handle_message(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#);
        assert!(init[0].contains("documentFormattingProvider"));

        let bad_doc = r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///test.vk","text":"gana B { v: i64 }\nsutra kill(b:karma: B) -> unit {}\nsutra main() -> i64 {\n  let b: B = B { v: 1 };\n  kill(b:karma);\n  phala b.v;\n}\n"}}}"#;
        let diags = srv.handle_message(bad_doc);
        assert!(diags[0].contains("E_KR02_USE_AFTER_MOVE"));
        assert!(diags[0].contains("\"hint\":"));

        let actions = srv.handle_message(r#"{"jsonrpc":"2.0","id":7,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///test.vk"}}}"#);
        assert!(actions[0].contains("quickfix"));
        assert!(actions[0].contains("E_KR02_USE_AFTER_MOVE"));
        assert!(actions[0].contains("\":karana\""));

        let syms = srv.handle_message(r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/documentSymbol","params":{"textDocument":{"uri":"file:///test.vk"}}}"#);
        assert!(syms[0].contains("\"name\":\"B\""));
        assert!(syms[0].contains("\"name\":\"main\""));

        let hover = srv.handle_message(r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///test.vk"},"position":{"line":4,"character":3}}}"#);
        assert!(hover[0].contains("sutra kill(b:karma: B) -> unit"));

        let tag_hover = srv.handle_message(r#"{"jsonrpc":"2.0","id":4,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///test.vk"},"position":{"line":4,"character":10}}}"#);
        assert!(tag_hover[0].contains(":karma"));

        let def = srv.handle_message(r#"{"jsonrpc":"2.0","id":5,"method":"textDocument/definition","params":{"textDocument":{"uri":"file:///test.vk"},"position":{"line":3,"character":9}}}"#);
        assert!(def[0].contains("\"line\":0"));

        let comp = srv.handle_message(r#"{"jsonrpc":"2.0","id":6,"method":"textDocument/completion","params":{"textDocument":{"uri":"file:///test.vk"},"position":{"line":3,"character":0}}}"#);
        assert!(comp[0].contains("\"label\":\"B\""));
        assert!(comp[0].contains("\"label\":\"karana\""));
    }

    #[test]
    fn lsp_code_actions_edit_capabilities_and_pure_violations() {
        let mut srv = LspServer::new();
        let src_missing = "import \"std/http\";\n@cap(io)\nsutra fetch() -> i64 {\n  let raw: str = http_request_raw(\"GET\":karana, \"http://127.0.0.1:1\":karana, \"\":karana, \"\":karana);\n  println(raw:karana);\n  phala 0;\n}\n";
        let open = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":\"file:///cap.vk\",\"text\":{}}}}}}}",
            json::json_quote(src_missing)
        );
        let diags = srv.handle_message(&open);
        assert!(
            diags[0].contains("E_EF03_CAPABILITY_MISSING"),
            "{}",
            diags[0]
        );

        let act = srv.handle_message(r#"{"jsonrpc":"2.0","id":10,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///cap.vk"},"range":{"start":{"line":3,"character":0},"end":{"line":3,"character":10}}}}"#);
        assert!(act[0].contains("E_EF03_CAPABILITY_MISSING"), "{}", act[0]);
        assert!(act[0].contains("io, net"), "{}", act[0]);
        assert!(act[0].contains("\"changes\""), "{}", act[0]);

        let src_pure = "@pure\nsutra bad_io() -> unit {\n  println(\"hi\":karana);\n}\n";
        let open_pure = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":\"file:///pure.vk\",\"text\":{}}}}}}}",
            json::json_quote(src_pure)
        );
        let p_diags = srv.handle_message(&open_pure);
        assert!(
            p_diags[0].contains("E_EF01_PURE_EFFECT_VIOLATION"),
            "{}",
            p_diags[0]
        );
        let p_act = srv.handle_message(r#"{"jsonrpc":"2.0","id":11,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///pure.vk"},"range":{"start":{"line":2,"character":2},"end":{"line":2,"character":8}}}}"#);
        assert!(
            p_act[0].contains("Replace `@pure` with `@cap(io)`"),
            "{}",
            p_act[0]
        );
    }

    #[test]
    fn lsp_utf16_devanagari_emoji_hover_definition_secret_refinement_and_stdio() {
        // Emoji "🔐" occupies 2 UTF-16 code units before `नाम` on line 3.
        let src = concat!(
            "import \"std/crypto\";\n",
            "type Pos = i64 where self > 0;\n",
            "/// Validates UTF-16 local hover and definition.\n",
            "@cap(io)\n",
            "sutra main() -> i64 {\n",
            "  let tag: str = \"🔐\"; let नाम: Pos = 7;\n",
            "  let leaked: @secret str = crypto_hybrid_sk(\"seed\":karana);\n",
            "  println(tag:karana);\n",
            "  println(leaked:karana);\n",
            "  phala नाम;\n",
            "}\n",
        );

        let mut lsp_in = Vec::new();
        lsp_in.extend_from_slice(&frame(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        let open_msg = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":\"file:///u16.vk\",\"text\":{}}}}}}}",
            json::json_quote(src)
        );
        lsp_in.extend_from_slice(&frame(&open_msg));
        // Hover over `नाम` at line 9 (`  phala नाम;`, `नाम` starts at UTF-16 col 8)
        lsp_in.extend_from_slice(&frame(
            r#"{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///u16.vk"},"position":{"line":9,"character":9}}}"#,
        ));
        // Hover over `leaked` on line 8 (`  println(leaked:karana);`, `leaked` at col 10)
        lsp_in.extend_from_slice(&frame(
            r#"{"jsonrpc":"2.0","id":3,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///u16.vk"},"position":{"line":8,"character":11}}}"#,
        ));
        // Jump to definition from `नाम` on line 9 -> line 5 after `🔐`
        lsp_in.extend_from_slice(&frame(
            r#"{"jsonrpc":"2.0","id":4,"method":"textDocument/definition","params":{"textDocument":{"uri":"file:///u16.vk"},"position":{"line":9,"character":9}}}"#,
        ));
        // Jump to `Pos` refinement type on line 5 (`Pos` starts after `"🔐\"; let नाम: `)
        let line5 = src.lines().nth(5).unwrap();
        let pos_col_u16 = line5[..line5.find("Pos").unwrap()].encode_utf16().count();
        lsp_in.extend_from_slice(&frame(&format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"textDocument/definition\",\"params\":{{\"textDocument\":{{\"uri\":\"file:///u16.vk\"}},\"position\":{{\"line\":5,\"character\":{pos_col_u16}}}}}}}"
        )));
        // Context completion after `@` and `import "std/`
        let ctx_src = "import \"std/\n@cap(io)\nsutra f() -> unit {}\n";
        lsp_in.extend_from_slice(&frame(&format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{{\"textDocument\":{{\"uri\":\"file:///comp.vk\",\"text\":{}}}}}}}",
            json::json_quote(ctx_src)
        )));
        lsp_in.extend_from_slice(&frame(
            r#"{"jsonrpc":"2.0","id":6,"method":"textDocument/completion","params":{"textDocument":{"uri":"file:///comp.vk"},"position":{"line":0,"character":12}}}"#,
        ));
        lsp_in.extend_from_slice(&frame(
            r#"{"jsonrpc":"2.0","id":7,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///u16.vk"}}}"#,
        ));
        lsp_in.extend_from_slice(&frame(
            r#"{"jsonrpc":"2.0","id":8,"method":"shutdown","params":null}"#,
        ));
        lsp_in.extend_from_slice(&frame(r#"{"jsonrpc":"2.0","method":"exit"}"#));

        let mut lsp_out = Vec::new();
        serve_stdio(Cursor::new(lsp_in), &mut lsp_out).unwrap();
        let out_str = String::from_utf8(lsp_out).unwrap();

        assert!(out_str.contains("E_SEC03_SECRET_LEAK"), "{out_str}");
        assert!(out_str.contains("let नाम"), "{out_str}");
        assert!(out_str.contains("@secret str"), "{out_str}");
        assert!(out_str.contains("\"line\":5"), "{out_str}");
        // Definition of `नाम` must have UTF-16 column accounting for 2-code-unit `🔐`
        let nam_def_char_u16 = line5[..line5.find("let नाम").unwrap()]
            .encode_utf16()
            .count();
        assert!(
            out_str.contains(&format!("\"line\":5,\"character\":{nam_def_char_u16}")),
            "expected UTF-16 char {nam_def_char_u16} in {out_str}"
        );
        assert!(out_str.contains("std/collections"), "{out_str}");
        assert!(out_str.contains("\"newText\""), "{out_str}");
    }
}
