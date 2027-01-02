//! Pure-Rust deterministic HTTP/1.1 client over `std::net::TcpStream` (`#![forbid(unsafe_code)]`).
//!
//! Shared across `vyak-runtime`, `vyak-vm`, and `vyak-codegen-llvm` (`wasm_exec`) so native,
//! VM, and sandboxed Wasm hosts behave identically with structured error propagation.

use crate::json;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Performs an HTTP/1.1 request and returns a canonical tag-encoded result string:
/// - `"1:<status>\n<body>"` on HTTP response receipt
/// - `"0:<error>"` on invalid URL, unsupported TLS/scheme, connect failure, or malformed HTTP
pub fn http_request(method: &str, url: &str, headers: &str, body: &str) -> String {
    match http_request_inner(method, url, headers, body) {
        Ok((status, resp_body)) => format!("1:{status}\n{resp_body}"),
        Err(msg) => format!("0:{msg}"),
    }
}

fn parse_http_url(url: &str) -> Result<(String, String, u16, String), String> {
    let trimmed = url.trim();
    if trimmed.starts_with("https://") {
        return Err("https scheme requires local TLS gateway in std::http v0.1".to_string());
    }
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return Err(format!(
            "invalid HTTP URL `{trimmed}` (expected http://...)"
        ));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err("missing host in HTTP URL".to_string());
    }
    let (host, port) = if let Some(host_end) = authority.strip_prefix('[') {
        let Some((ipv6, rem)) = host_end.split_once(']') else {
            return Err("invalid IPv6 bracket in HTTP URL".to_string());
        };
        let port = if let Some(pstr) = rem.strip_prefix(':') {
            pstr.parse::<u16>()
                .map_err(|_| format!("invalid port `{pstr}`"))?
        } else if rem.is_empty() {
            80
        } else {
            return Err("invalid authority after IPv6 host".to_string());
        };
        (format!("[{ipv6}]"), port)
    } else if let Some((h, pstr)) = authority.rsplit_once(':') {
        let port = pstr
            .parse::<u16>()
            .map_err(|_| format!("invalid port `{pstr}`"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        return Err("empty host in HTTP URL".to_string());
    }
    Ok((authority.to_string(), host, port, path.to_string()))
}

fn parse_headers_input(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let trimmed = raw.trim();
    let mut map = BTreeMap::new();
    if trimmed.is_empty() {
        return Ok(map);
    }
    if trimmed.starts_with('{') {
        // Parse sorted JSON object headers safely if caller passed a JSON object.
        if !json::validate_json(trimmed) {
            return Err("invalid JSON headers object".to_string());
        }
        // Walk canonical pairs via simple top-level object parse in json module.
        return json::json_object_string_entries(trimmed)
            .map_err(|e| format!("header JSON error: {e}"));
    }
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let Some((k, v)) = l.split_once(':') else {
            return Err(format!("malformed header line `{l}`"));
        };
        let key = k.trim();
        if key.contains('\r') || key.contains('\n') || v.contains('\r') || v.contains('\n') {
            return Err("CRLF injection rejected in HTTP header".to_string());
        }
        map.insert(key.to_string(), v.trim().to_string());
    }
    Ok(map)
}

fn http_request_inner(
    method: &str,
    url: &str,
    headers: &str,
    body: &str,
) -> Result<(u16, String), String> {
    let method_upper = method.trim().to_ascii_uppercase();
    if method_upper.is_empty() || method_upper.bytes().any(|b| !b.is_ascii_alphabetic()) {
        return Err(format!("invalid HTTP method `{method}`"));
    }
    let (host_header, host, port, path) = parse_http_url(url)?;
    let hdr_map = parse_headers_input(headers)?;

    let resolve_host = host.trim_start_matches('[').trim_end_matches(']');
    let addr = (resolve_host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS/address error for `{resolve_host}:{port}`: {e}"))?
        .next()
        .ok_or_else(|| format!("no address resolved for `{resolve_host}:{port}`"))?;

    let mut stream = TcpStream::connect_timeout(&addr, HTTP_TIMEOUT)
        .map_err(|e| format!("TCP connect failed for `{addr}`: {e}"))?;
    let _ = stream.set_read_timeout(Some(HTTP_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));

    let mut req = format!(
        "{method_upper} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nUser-Agent: vyak-http/0.1\r\n"
    );
    let mut has_len = false;
    for (k, v) in &hdr_map {
        if k.eq_ignore_ascii_case("content-length") {
            has_len = true;
        }
        if !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("connection") {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
    }
    if !has_len && (!body.is_empty() || method_upper == "POST" || method_upper == "PUT") {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    let mut full_req = req.into_bytes();
    if !body.is_empty() {
        full_req.extend_from_slice(body.as_bytes());
    }
    stream
        .write_all(&full_req)
        .and_then(|_| stream.flush())
        .map_err(|e| format!("HTTP write failed: {e}"))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut target_len: Option<usize> = None;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos);
                        if let Ok(h) = std::str::from_utf8(&raw[..pos]) {
                            for line in h.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        if let Ok(cl) = v.trim().parse::<usize>() {
                                            target_len = Some(pos + 4 + cl);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(tl) = target_len {
                    if raw.len() >= tl {
                        break;
                    }
                }
            }
            Err(e) => {
                if header_end.is_some() && target_len.is_none() {
                    break;
                }
                return Err(format!("HTTP read failed: {e}"));
            }
        }
    }

    let split_pos = header_end
        .ok_or_else(|| "malformed HTTP response (missing header terminator)".to_string())?;
    let head_str = std::str::from_utf8(&raw[..split_pos])
        .map_err(|_| "non-UTF8 HTTP response headers".to_string())?;
    let end_pos = target_len.map_or(raw.len(), |tl| tl.min(raw.len()));
    let body_bytes = &raw[split_pos + 4..end_pos];

    let mut lines = head_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP response status line".to_string())?;
    let mut parts = status_line.split_whitespace();
    let _proto = parts.next();
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line `{status_line}`"))?;

    let mut chunked = false;
    for hl in lines {
        if let Some((hk, hv)) = hl.split_once(':') {
            if hk.trim().eq_ignore_ascii_case("transfer-encoding")
                && hv.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let decoded = if chunked {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    let body_str =
        String::from_utf8(decoded).map_err(|_| "non-UTF8 HTTP response body".to_string())?;
    Ok((status, body_str))
}

fn decode_chunked_body(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < bytes.len() {
        let Some(crlf) = bytes[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunk size line".to_string());
        };
        let size_line = std::str::from_utf8(&bytes[pos..pos + crlf])
            .map_err(|_| "invalid chunk size UTF-8".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let sz = usize::from_str_radix(size_line, 16)
            .map_err(|_| format!("invalid hex chunk size `{size_line}`"))?;
        pos += crlf + 2;
        if sz == 0 {
            break;
        }
        if pos + sz > bytes.len() {
            return Err("truncated HTTP chunk body".to_string());
        }
        out.extend_from_slice(&bytes[pos..pos + sz]);
        pos += sz;
        if bytes.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn http_client_loopback_get_post_and_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for idx in 0..2 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if idx == 0 {
                    assert!(req.starts_with("GET /hello HTTP/1.1"), "{req}");
                    let payload = r#"{"msg":"नमस्ते","status":"ok"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    sock.write_all(resp.as_bytes()).unwrap();
                } else {
                    assert!(req.starts_with("POST /submit HTTP/1.1"), "{req}");
                    assert!(req.contains("X-Trace: 42"), "{req}");
                    assert!(req.contains("{\"k\":1}"), "{req}");
                    let payload = "accepted";
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    sock.write_all(resp.as_bytes()).unwrap();
                    let _ = sock.flush();
                }
            }
        });

        let get_raw = http_request("GET", &format!("http://{addr}/hello"), "", "");
        assert_eq!(get_raw, "1:200\n{\"msg\":\"नमस्ते\",\"status\":\"ok\"}");

        let post_raw = http_request(
            "POST",
            &format!("http://{addr}/submit"),
            "{\"X-Trace\":\"42\"}",
            "{\"k\":1}",
        );
        assert_eq!(post_raw, "1:201\naccepted");
        handle.join().unwrap();

        let bad_url = http_request("GET", "ftp://example.com", "", "");
        assert!(bad_url.starts_with("0:"), "{bad_url}");
    }
}
