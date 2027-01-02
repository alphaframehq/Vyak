//! Embedded Vyak standard library modules (`import "std/option";`, `"std/result";`, `"std/pqc";`, `"std/prelude";`).

const STD_OPTION: &str = r#"pratyahara Option<T> {
    Some(T),
    None,
}

sutra option_is_some<T>(opt:karana: Option<T>) -> bool {
    let ok: bool = match opt {
        Option::Some(_) => true,
        Option::None => false,
    };
    phala ok;
}

sutra option_unwrap_or<T>(opt:karana: Option<T>, fallback:karma: T) -> T {
    let out: T = match opt {
        Option::Some(v) => v,
        Option::None => fallback,
    };
    phala out;
}
"#;

const STD_RESULT: &str = r#"pratyahara Result<T, E> {
    Ok(T),
    Err(E),
}

sutra result_is_ok<T, E>(res:karana: Result<T, E>) -> bool {
    let ok: bool = match res {
        Result::Ok(_) => true,
        Result::Err(_) => false,
    };
    phala ok;
}

sutra result_unwrap_or<T, E>(res:karana: Result<T, E>, fallback:karma: T) -> T {
    let out: T = match res {
        Result::Ok(v) => v,
        Result::Err(_) => fallback,
    };
    phala out;
}
"#;

const STD_PQC: &str = r#"import "std/result";

gana PqKeyPair {
    pk: str,
    sk: str,
}

gana PqEnvelope {
    header: str,
    sealed: str,
    sig: str,
}

sutra pq_kem_pair(seed:karana: str) -> PqKeyPair {
    phala PqKeyPair {
        pk: pqc_kem_pk(seed:karana),
        sk: pqc_kem_sk(seed:karana),
    };
}

sutra pq_sign_pair(seed:karana: str) -> PqKeyPair {
    phala PqKeyPair {
        pk: pqc_sign_pk(seed:karana),
        sk: pqc_sign_sk(seed:karana),
    };
}

sutra pq_seal_envelope(enc_key:karana: str, nonce:karana: str, header:karma: str, msg:karana: str, sign_sk:karana: str) -> PqEnvelope {
    let ct: str = pqc_aead_seal_ad(enc_key:karana, nonce:karana, header:karana, msg:karana);
    let s: str = pqc_sign(sign_sk:karana, ct:karana);
    phala PqEnvelope {
        header: header,
        sealed: ct,
        sig: s,
    };
}

sutra pq_open_envelope(enc_key:karana: str, nonce:karana: str, signer_pk:karana: str, env:karana: PqEnvelope) -> Result<str, str> {
    yadi !pqc_sign_verify(signer_pk:karana, env.sealed:karana, env.sig:karana) {
        phala Result::<str, str>::Err("invalid FORS envelope signature");
    }
    yadi !pqc_aead_verify_ad(enc_key:karana, nonce:karana, env.header:karana, env.sealed:karana) {
        phala Result::<str, str>::Err("invalid AEAD-AD envelope authentication");
    }
    let pt: str = pqc_aead_open_ad(enc_key:karana, nonce:karana, env.header:karana, env.sealed:karana);
    phala Result::<str, str>::Ok(pt:karma);
}

@cap(net)
sutra net_kem_pair(seed:karana: str) -> PqKeyPair {
    phala PqKeyPair {
        pk: pqc_kem_pk(seed:karana),
        sk: pqc_kem_sk(seed:karana),
    };
}

@cap(net)
sutra net_kem_encaps(pk:karana: str, seed:karana: str) -> str {
    phala pqc_kem_encaps(pk:karana, seed:karana);
}

@cap(net)
sutra net_kem_decaps(sk:karana: str, ct:karana: str) -> str {
    phala pqc_kem_decaps(sk:karana, ct:karana);
}
"#;

const STD_PRELUDE: &str = r#"import "std/option";
import "std/result";
import "std/pqc";
"#;

const STD_COLLECTIONS: &str = r#"import "std/option";

sutra map_is_empty<K, V>(m:karana: Map<K, V>) -> bool {
    phala map_len(m:karana) == 0;
}

sutra set_is_empty<T>(s:karana: Set<T>) -> bool {
    phala set_len(s:karana) == 0;
}

sutra map_try_get<K, V>(m:karana: Map<K, V>, k:karana: K) -> Option<V> {
    yadi map_contains(m:karana, k:karana) {
        let v: V = map_get(m:karana, k:karana);
        phala Option::<V>::Some(v:karma);
    }
    phala Option::<V>::None();
}
"#;

const STD_JSON: &str = r#"import "std/result";
import "std/collections";

@pure
sutra json_parse(raw:karana: str) -> Result<str, str> {
    let tagged: str = json_parse_raw(raw:karana);
    yadi str_starts_with(tagged:karana, "1:":karana) {
        phala Result::<str, str>::Ok(str_slice(tagged:karana, 2:karma, str_len(tagged:karana):karma):karma);
    }
    phala Result::<str, str>::Err(str_slice(tagged:karana, 2:karma, str_len(tagged:karana):karma):karma);
}

@pure
sutra json_canonical(raw:karana: str) -> Result<str, str> {
    phala json_parse(raw:karana);
}

@pure
sutra json_lookup(raw:karana: str, key:karana: str) -> Result<str, str> {
    let tagged: str = json_field_raw(raw:karana, key:karana);
    yadi str_starts_with(tagged:karana, "1:":karana) {
        phala Result::<str, str>::Ok(str_slice(tagged:karana, 2:karma, str_len(tagged:karana):karma):karma);
    }
    phala Result::<str, str>::Err(str_slice(tagged:karana, 2:karma, str_len(tagged:karana):karma):karma);
}

@pure
sutra json_stringify(s:karana: str) -> str {
    phala json_quote(s:karana);
}

@pure
sutra json_from_map(m:karana: Map<str, str>) -> str {
    phala json_serialize_map(m:karana);
}
"#;

const STD_LOG: &str = r#"import "std/json";
import "std/collections";

@cap(io)
sutra log_line(level:karana: str, msg:karana: str) -> unit {
    let p1: str = str_concat("{\"level\":":karana, json_quote(level:karana):karana);
    let p2: str = str_concat(p1:karana, ",\"msg\":":karana);
    let p3: str = str_concat(p2:karana, json_quote(msg:karana):karana);
    let line: str = str_concat(p3:karana, "}":karana);
    println(line:karana);
}

@cap(io)
sutra log_info(msg:karana: str) -> unit {
    log_line("info":karana, msg:karana);
}

@cap(io)
sutra log_warn(msg:karana: str) -> unit {
    log_line("warn":karana, msg:karana);
}

@cap(io)
sutra log_error(msg:karana: str) -> unit {
    log_line("error":karana, msg:karana);
}

@cap(io)
sutra log_event(level:karana: str, msg:karana: str, fields:karana: Map<str, str>) -> unit {
    let p1: str = str_concat("{\"fields\":":karana, json_from_map(fields:karana):karana);
    let p2: str = str_concat(p1:karana, ",\"level\":":karana);
    let p3: str = str_concat(p2:karana, json_quote(level:karana):karana);
    let p4: str = str_concat(p3:karana, ",\"msg\":":karana);
    let p5: str = str_concat(p4:karana, json_quote(msg:karana):karana);
    let line: str = str_concat(p5:karana, "}":karana);
    println(line:karana);
}

@cap(io, clock)
sutra log_info_ts(msg:karana: str) -> unit {
    let ts: str = i64_to_str(clock_now_ns():karma);
    let p1: str = str_concat("{\"level\":\"info\",\"msg\":":karana, json_quote(msg:karana):karana);
    let p2: str = str_concat(p1:karana, ",\"ts_ns\":":karana);
    let p3: str = str_concat(p2:karana, ts:karana);
    let line: str = str_concat(p3:karana, "}":karana);
    println(line:karana);
}

@cap(io, clock)
sutra log_warn_ts(msg:karana: str) -> unit {
    let ts: str = i64_to_str(clock_now_ns():karma);
    let p1: str = str_concat("{\"level\":\"warn\",\"msg\":":karana, json_quote(msg:karana):karana);
    let p2: str = str_concat(p1:karana, ",\"ts_ns\":":karana);
    let p3: str = str_concat(p2:karana, ts:karana);
    let line: str = str_concat(p3:karana, "}":karana);
    println(line:karana);
}

@cap(io, clock)
sutra log_error_ts(msg:karana: str) -> unit {
    let ts: str = i64_to_str(clock_now_ns():karma);
    let p1: str = str_concat("{\"level\":\"error\",\"msg\":":karana, json_quote(msg:karana):karana);
    let p2: str = str_concat(p1:karana, ",\"ts_ns\":":karana);
    let p3: str = str_concat(p2:karana, ts:karana);
    let line: str = str_concat(p3:karana, "}":karana);
    println(line:karana);
}
"#;

const STD_HTTP: &str = r#"import "std/result";

gana HttpResponse {
    status: i64,
    body: str,
}

@cap(net)
sutra http_request(method:karana: str, url:karana: str, headers:karana: str, body:karana: str) -> Result<HttpResponse, str> {
    let raw: str = http_request_raw(method:karana, url:karana, headers:karana, body:karana);
    yadi str_starts_with(raw:karana, "1:":karana) {
        let nl: i64 = str_index_of(raw:karana, "\n":karana);
        yadi nl >= 2 {
            let st_str: str = str_slice(raw:karana, 2:karma, nl:karma);
            let st_code: i64 = parse_i64(st_str:karana);
            let b_str: str = str_slice(raw:karana, (nl + 1):karma, str_len(raw:karana):karma);
            phala Result::<HttpResponse, str>::Ok(HttpResponse { status: st_code, body: b_str }:karma);
        }
        phala Result::<HttpResponse, str>::Err("malformed HTTP response envelope");
    }
    phala Result::<HttpResponse, str>::Err(str_slice(raw:karana, 2:karma, str_len(raw:karana):karma):karma);
}

@cap(net)
sutra http_get(url:karana: str, headers:karana: str) -> Result<HttpResponse, str> {
    phala http_request("GET":karana, url:karana, headers:karana, "":karana);
}

@cap(net)
sutra http_post(url:karana: str, headers:karana: str, body:karana: str) -> Result<HttpResponse, str> {
    phala http_request("POST":karana, url:karana, headers:karana, body:karana);
}
"#;

const STD_CRYPTO: &str = r#"import "std/result";

@pure
sutra crypto_sha3_256(data:karana: str) -> str {
    phala pqc_sha3_256(data:karana);
}

@pure
sutra crypto_sha3_512(data:karana: str) -> str {
    phala pqc_sha3_512(data:karana);
}

@pure
sutra crypto_ct_eq(@secret a:karana: str, @secret b:karana: str) -> bool {
    phala pqc_ct_eq(a:karana, b:karana);
}

@pure
sutra crypto_kdf(@secret ikm:karana: str, context:karana: str) -> @secret str {
    phala pqc_kdf(ikm:karana, context:karana);
}

@pure
sutra crypto_hybrid_pk(seed:karana: str) -> str {
    phala pqc_hybrid_pk(seed:karana);
}

@pure
sutra crypto_hybrid_sk(seed:karana: str) -> @secret str {
    phala pqc_hybrid_sk(seed:karana);
}

@pure
sutra crypto_hybrid_sign(@secret sk:karana: str, msg:karana: str) -> str {
    phala pqc_hybrid_sign(sk:karana, msg:karana);
}

@pure
sutra crypto_hybrid_verify(pk:karana: str, msg:karana: str, sig:karana: str) -> bool {
    phala pqc_hybrid_verify(pk:karana, msg:karana, sig:karana);
}

@cap(net)
sutra crypto_kem_pk(seed:karana: str) -> str {
    phala pqc_kem_pk(seed:karana);
}

@cap(net)
sutra crypto_kem_sk(seed:karana: str) -> @secret str {
    phala pqc_kem_sk(seed:karana);
}

@cap(net)
sutra crypto_kem_encaps(pk:karana: str, seed:karana: str) -> str {
    phala pqc_kem_encaps(pk:karana, seed:karana);
}

@pure
sutra crypto_kem_ct(bundle:karana: str) -> str {
    phala pqc_kem_ct(bundle:karana);
}

@pure
sutra crypto_kem_ss(bundle:karana: str) -> @secret str {
    phala pqc_kem_ss(bundle:karana);
}

@cap(net)
sutra crypto_kem_decaps(@secret sk:karana: str, ct:karana: str) -> @secret str {
    phala pqc_kem_decaps(sk:karana, ct:karana);
}

@pure
sutra crypto_aead_seal(@secret key:karana: str, nonce:karana: str, ad:karana: str, pt:karana: str) -> str {
    phala pqc_aead_seal_ad(key:karana, nonce:karana, ad:karana, pt:karana);
}

@pure
sutra crypto_aead_open(@secret key:karana: str, nonce:karana: str, ad:karana: str, sealed:karana: str) -> @secret str {
    phala pqc_aead_open_ad(key:karana, nonce:karana, ad:karana, sealed:karana);
}
"#;

/// Resolves built-in `std/...` import specifications to `(virtual_path, source)`.
pub fn resolve_std_module(spec: &str) -> Option<(&'static str, &'static str)> {
    let norm = spec.replace("::", "/");
    match norm.trim_end_matches(".vk") {
        "std/option" => Some(("std/option.vk", STD_OPTION)),
        "std/result" => Some(("std/result.vk", STD_RESULT)),
        "std/pqc" => Some(("std/pqc.vk", STD_PQC)),
        "std/prelude" => Some(("std/prelude.vk", STD_PRELUDE)),
        "std/collections" => Some(("std/collections.vk", STD_COLLECTIONS)),
        "std/json" => Some(("std/json.vk", STD_JSON)),
        "std/log" => Some(("std/log.vk", STD_LOG)),
        "std/http" => Some(("std/http.vk", STD_HTTP)),
        "std/crypto" => Some(("std/crypto.vk", STD_CRYPTO)),
        _ => None,
    }
}
