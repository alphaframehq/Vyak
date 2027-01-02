//! Model Context Protocol (`vk mcp`) JSON-RPC 2.0 stdio server for AI coding agents.

use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use vyak_span::json;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Default)]
pub struct McpServer;

impl McpServer {
    pub fn new() -> Self {
        Self
    }

    /// Processes a single JSON-RPC 2.0 MCP request or notification.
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
                let res = "{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"vyak-mcp\",\"version\":\"0.1.0\"}}";
                vec![rpc_result(&id_raw, res)]
            }
            "notifications/initialized" | "initialized" => Vec::new(),
            "tools/list" => vec![rpc_result(&id_raw, tools_list_json())],
            "tools/call" => {
                let tool_name = json::json_get(&params, "name").unwrap_or_default();
                let args_json = json::json_get(&params, "arguments").unwrap_or_default();
                let (text, is_error) = dispatch_tool(&tool_name, &args_json);
                let res = format!(
                    "{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":{is_error}}}",
                    json::json_quote(&text)
                );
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

fn tools_list_json() -> &'static str {
    "{\"tools\":[\
     {\"name\":\"vyak_schema\",\"description\":\"Returns machine-readable Vyak grammar, Vibhakti tags, primitives, and PQC/string/JSON builtins JSON.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{}}},\
     {\"name\":\"vyak_doc\",\"description\":\"Extracts machine-readable JSON or Markdown API documentation (sutras, Karaka roles, structs, unions) from a Vyak package or file.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"json\":{\"type\":\"boolean\"}},\"required\":[\"path\"]}},\
     {\"name\":\"vyak_explain\",\"description\":\"Explains a Vyak compiler or Karaka borrow error code with cause, remediation hint, and before/after examples.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"code\":{\"type\":\"string\"}},\"required\":[\"code\"]}},\
     {\"name\":\"vyak_verify\",\"description\":\"Simultaneously type-checks, Karaka borrow-checks, runs VM/native/WASM differential verification (`vm`, `native`, `wasm`, `both`, `all`), computes SHA3-256 digest, optionally verifies vk.lock, and returns AI remediation hints.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"source\":{\"type\":\"string\"},\"backend\":{\"type\":\"string\"},\"locked\":{\"type\":\"boolean\"},\"sign_seed\":{\"type\":\"string\"},\"verify_sig\":{\"type\":\"string\"}}}},\
     {\"name\":\"vyak_lock\",\"description\":\"Generates or verifies SHA3-256 + optional FORS-signed vk.lock supply-chain manifest for a Vyak package.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"check\":{\"type\":\"boolean\"},\"sign_seed\":{\"type\":\"string\"}},\"required\":[\"path\"]}},\
     {\"name\":\"vyak_check\",\"description\":\"Fast static HIR+MIR Karaka borrow and escape analysis check in JSON.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"source\":{\"type\":\"string\"}}}},\
     {\"name\":\"vyak_run\",\"description\":\"Compiles and executes Vyak source or file on VM, Cranelift native, or wasm32-wasip1 backend.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"source\":{\"type\":\"string\"},\"backend\":{\"type\":\"string\"},\"parallel\":{\"type\":\"boolean\"}}}},\
     {\"name\":\"vyak_test\",\"description\":\"Runs Vyak test files on VM, Cranelift native, wasm32-wasip1, `both`, or `all` backends with expect-exit/expect-stdout assertions and returns JSON summary.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"backend\":{\"type\":\"string\"}}}},\
     {\"name\":\"vyak_new\",\"description\":\"Scaffolds a new Vyak package directory with vyak.toml, src/main.vk, and tests/smoke.vk.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"dir\":{\"type\":\"string\"}},\"required\":[\"dir\"]}},\
     {\"name\":\"vyak_fmt\",\"description\":\"Formats or checks canonical Vyak formatting on a file or directory.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"check\":{\"type\":\"boolean\"}},\"required\":[\"path\"]}},\
     {\"name\":\"vyak_build\",\"description\":\"Compiles a Vyak program to native binary, LLVM IR (.ll), or wasm32-wasip1 (.wasm).\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"target\":{\"type\":\"string\"},\"emit\":{\"type\":\"string\"},\"out\":{\"type\":\"string\"}},\"required\":[\"path\"]}}\
     ]}"
}

fn materialize_target(args_json: &str) -> Result<(String, Option<std::path::PathBuf>), String> {
    if let Ok(path) = json::json_get(args_json, "path") {
        if !path.is_empty() {
            return Ok((path, None));
        }
    }
    if let Ok(src) = json::json_get(args_json, "source") {
        if !src.is_empty() {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp =
                std::env::temp_dir().join(format!("vyak_mcp_{}_{}.vk", std::process::id(), seq));
            std::fs::write(&tmp, src).map_err(|e| format!("failed to write temp source: {e}"))?;
            return Ok((tmp.display().to_string(), Some(tmp)));
        }
    }
    Err("expected `path` or inline `source` argument".to_string())
}

fn dispatch_tool(name: &str, args_json: &str) -> (String, bool) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    match name {
        "vyak_schema" => {
            let rc = crate::run_cli(
                &["vk".into(), "schema".into(), "--json".into()],
                &mut out,
                &mut err,
            );
            format_cli_result(rc, out, err)
        }
        "vyak_doc" => {
            let path = json::json_get(args_json, "path").unwrap_or_default();
            if path.is_empty() {
                return ("expected `path` argument".to_string(), true);
            }
            let mut cli_args = vec!["vk".to_string(), "doc".to_string(), path];
            if json::json_get(args_json, "json").ok().as_deref() != Some("false") {
                cli_args.push("--json".to_string());
            }
            let rc = crate::run_cli(&cli_args, &mut out, &mut err);
            format_cli_result(rc, out, err)
        }
        "vyak_explain" => {
            let code = json::json_get(args_json, "code").unwrap_or_default();
            let mut cli_args = vec!["vk".to_string(), "explain".to_string()];
            if !code.is_empty() {
                cli_args.push(code);
            } else {
                cli_args.push("--list".to_string());
            }
            cli_args.push("--json".to_string());
            let rc = crate::run_cli(&cli_args, &mut out, &mut err);
            format_cli_result(rc, out, err)
        }
        "vyak_verify" => match materialize_target(args_json) {
            Ok((target, cleanup)) => {
                let mut cli_args = vec![
                    "vk".to_string(),
                    "verify".to_string(),
                    target,
                    "--json".to_string(),
                ];
                if let Ok(backend) = json::json_get(args_json, "backend") {
                    if !backend.is_empty() {
                        cli_args.push("--backend".to_string());
                        cli_args.push(backend);
                    }
                }
                if json::json_get(args_json, "locked").ok().as_deref() == Some("true") {
                    cli_args.push("--locked".to_string());
                }
                if let Ok(seed) = json::json_get(args_json, "sign_seed") {
                    if !seed.is_empty() {
                        cli_args.push("--sign-seed".to_string());
                        cli_args.push(seed);
                    }
                }
                if let Ok(vsig) = json::json_get(args_json, "verify_sig") {
                    if !vsig.is_empty() {
                        cli_args.push("--verify-sig".to_string());
                        cli_args.push(vsig);
                    }
                }
                let rc = crate::run_cli(&cli_args, &mut out, &mut err);
                if let Some(p) = cleanup {
                    let _ = std::fs::remove_file(p);
                }
                format_cli_result(rc, out, err)
            }
            Err(m) => (m, true),
        },
        "vyak_lock" => {
            let path = json::json_get(args_json, "path").unwrap_or_default();
            if path.is_empty() {
                return ("expected `path` argument".to_string(), true);
            }
            let mut cli_args = vec![
                "vk".to_string(),
                "lock".to_string(),
                path,
                "--json".to_string(),
            ];
            if json::json_get(args_json, "check").ok().as_deref() == Some("true") {
                cli_args.push("--check".to_string());
            }
            if let Ok(seed) = json::json_get(args_json, "sign_seed") {
                if !seed.is_empty() {
                    cli_args.push("--sign-seed".to_string());
                    cli_args.push(seed);
                }
            }
            let rc = crate::run_cli(&cli_args, &mut out, &mut err);
            format_cli_result(rc, out, err)
        }
        "vyak_check" => match materialize_target(args_json) {
            Ok((target, cleanup)) => {
                let rc = crate::run_cli(
                    &["vk".into(), "check".into(), target, "--json".into()],
                    &mut out,
                    &mut err,
                );
                if let Some(p) = cleanup {
                    let _ = std::fs::remove_file(p);
                }
                format_cli_result(rc, out, err)
            }
            Err(m) => (m, true),
        },
        "vyak_run" => match materialize_target(args_json) {
            Ok((target, cleanup)) => {
                let mut cli_args = vec!["vk".to_string(), "run".to_string(), target];
                if let Ok(backend) = json::json_get(args_json, "backend") {
                    if !backend.is_empty() {
                        cli_args.push("--backend".to_string());
                        cli_args.push(backend);
                    }
                }
                if json::json_get(args_json, "parallel").ok().as_deref() == Some("true") {
                    cli_args.push("--parallel".to_string());
                }
                let rc = crate::run_cli(&cli_args, &mut out, &mut err);
                if let Some(p) = cleanup {
                    let _ = std::fs::remove_file(p);
                }
                format_cli_result(rc, out, err)
            }
            Err(m) => (m, true),
        },
        "vyak_test" => {
            let mut cli_args = vec!["vk".to_string(), "test".to_string(), "--json".to_string()];
            if let Ok(path) = json::json_get(args_json, "path") {
                if !path.is_empty() {
                    cli_args.push(path);
                }
            }
            if let Ok(backend) = json::json_get(args_json, "backend") {
                if !backend.is_empty() {
                    cli_args.push("--backend".to_string());
                    cli_args.push(backend);
                }
            }
            let rc = crate::run_cli(&cli_args, &mut out, &mut err);
            format_cli_result(rc, out, err)
        }
        "vyak_new" => {
            let dir = json::json_get(args_json, "dir").unwrap_or_default();
            if dir.is_empty() {
                return ("expected `dir` argument".to_string(), true);
            }
            let rc = crate::run_cli(&["vk".into(), "new".into(), dir], &mut out, &mut err);
            format_cli_result(rc, out, err)
        }
        "vyak_fmt" => {
            let path = json::json_get(args_json, "path").unwrap_or_default();
            if path.is_empty() {
                return ("expected `path` argument".to_string(), true);
            }
            let mut cli_args = vec!["vk".into(), "fmt".into(), path];
            if json::json_get(args_json, "check").ok().as_deref() == Some("true") {
                cli_args.push("--check".into());
            }
            let rc = crate::run_cli(&cli_args, &mut out, &mut err);
            format_cli_result(rc, out, err)
        }
        "vyak_build" => {
            let path = json::json_get(args_json, "path").unwrap_or_default();
            if path.is_empty() {
                return ("expected `path` argument".to_string(), true);
            }
            let mut cli_args = vec!["vk".into(), "build".into(), path];
            if let Ok(target) = json::json_get(args_json, "target") {
                if !target.is_empty() {
                    cli_args.push("--target".into());
                    cli_args.push(target);
                }
            }
            if let Ok(emit) = json::json_get(args_json, "emit") {
                if !emit.is_empty() {
                    cli_args.push("--emit".into());
                    cli_args.push(emit);
                }
            }
            if let Ok(out_p) = json::json_get(args_json, "out") {
                if !out_p.is_empty() {
                    cli_args.push("-o".into());
                    cli_args.push(out_p);
                }
            }
            let rc = crate::run_cli(&cli_args, &mut out, &mut err);
            format_cli_result(rc, out, err)
        }
        other => (format!("unknown tool `{other}`"), true),
    }
}

fn format_cli_result(rc: i32, out: Vec<u8>, err: Vec<u8>) -> (String, bool) {
    let stdout = String::from_utf8_lossy(&out).trim().to_string();
    let stderr = String::from_utf8_lossy(&err).trim().to_string();
    let text = if !stdout.is_empty() { stdout } else { stderr };
    (text, rc != 0)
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

/// Runs the MCP JSON-RPC 2.0 server over stdio (line-delimited JSON or Content-Length framing).
pub fn serve_stdio<R: BufRead, W: Write>(mut reader: R, mut writer: W) -> std::io::Result<()> {
    let mut server = McpServer::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg = if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            let len = rest.trim().parse::<usize>().unwrap_or(0);
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr)? == 0 || hdr.trim().is_empty() {
                    break;
                }
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf)?;
            String::from_utf8_lossy(&buf).into_owned()
        } else {
            trimmed.to_string()
        };

        for resp in server.handle_message(&msg) {
            writeln!(writer, "{resp}")?;
            writer.flush()?;
        }
    }
}

pub fn cmd_mcp(err: &mut dyn Write) -> i32 {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    if let Err(e) = serve_stdio(stdin.lock(), stdout.lock()) {
        let _ = writeln!(err, "error: mcp server failed: {e}");
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_server_lists_and_executes_verify_and_schema_tools() {
        let mut srv = McpServer::new();
        let init =
            srv.handle_message(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#);
        assert!(init[0].contains("2024-11-05"));

        let list =
            srv.handle_message(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#);
        assert!(list[0].contains("vyak_verify"));
        assert!(list[0].contains("vyak_schema"));

        let schema = srv.handle_message(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vyak_schema","arguments":{}}}"#,
        );
        assert!(schema[0].contains("\"isError\":false"));
        assert!(schema[0].contains("pqc_sha3_256"));

        let ok_call = srv.handle_message(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"vyak_verify","arguments":{"backend":"all","sign_seed":"mcp-test-seed","source":"sutra main() -> i64 { println(str_concat(i64_to_str(42):karana, f64_to_str(1.5):karana):karana); phala 0; }"}}}"#,
        );
        assert!(ok_call[0].contains("\"isError\":false"));
        assert!(ok_call[0].contains("\\\"diff_matched\\\":true"));
        assert!(ok_call[0].contains("421.5"));
        assert!(ok_call[0].contains("source_sha3_256"));
        assert!(ok_call[0].contains("FORS-SHA3-256"));
        assert!(ok_call[0].contains("signature"));

        let bad_sig_call = srv.handle_message(
            r#"{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"vyak_verify","arguments":{"backend":"vm","verify_sig":"deadbeef:0000","source":"sutra main() -> i64 { phala 0; }"}}}"#,
        );
        assert!(bad_sig_call[0].contains("\"isError\":true"));
        assert!(bad_sig_call[0].contains("E_PQC_SIG_INVALID"));

        let err_call = srv.handle_message(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"vyak_verify","arguments":{"backend":"vm","source":"gana G { x: i64 }\nsutra drop_g(g:karma: G) -> unit {}\nsutra main() -> i64 { let g: G = G { x: 1 }; drop_g(g:karma); phala g.x; }"}}}"#,
        );
        assert!(err_call[0].contains("\"isError\":true"));
        assert!(err_call[0].contains("E_KR02_USE_AFTER_MOVE"));

        assert!(list[0].contains("vyak_build"));
        assert!(list[0].contains("vyak_lock"));
        assert!(list[0].contains("vyak_doc"));
        assert!(list[0].contains("vyak_explain"));
        let tmp_wasm = std::env::temp_dir().join(format!("vyak_mcp_w_{}.wasm", std::process::id()));
        let build_src_path =
            std::env::temp_dir().join(format!("vyak_mcp_w_{}.vk", std::process::id()));
        std::fs::write(
            &build_src_path,
            "sutra main() -> i64 { println(pqc_sha3_256(\"abc\":karana):karana); phala 0; }",
        )
        .unwrap();
        let build_call = srv.handle_message(&format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{{\"name\":\"vyak_build\",\"arguments\":{{\"path\":{},\"target\":\"wasm32-wasip1\",\"out\":{}}}}}}}",
            json::json_quote(&build_src_path.display().to_string()),
            json::json_quote(&tmp_wasm.display().to_string()),
        ));
        assert!(
            build_call[0].contains("\"isError\":false"),
            "mcp wasm build: {}",
            build_call[0]
        );
        assert!(tmp_wasm.exists());
        let _ = std::fs::remove_file(&tmp_wasm);
        let _ = std::fs::remove_file(&build_src_path);
    }
}
