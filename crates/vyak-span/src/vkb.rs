//! Ultra-Hyper Compressed & Indexed Bytecode Container (`VYKB` v1, `#![forbid(unsafe_code)]`).
//!
//! Layout:
//! - 16-byte header (`b"VYKB"`, version `u16`, flags `u16`, section_count `u16`, reserved `u16`, `dir_offset: u32`)
//! - Tightly packed sections:
//!   - `"STRP"`: ULEB128 deduplicated UTF-8 string pool
//!   - `"ASTI"`: Sorted ULEB128 symbol index (`name_id`, `kind`, `offset`, `length`, `arity`, `effect_mask`)
//!   - `"WASM"`: Optional LZ-compressed or raw canonical `wasm32` bytes
//!   - `"WITM"`: Optional LZ-compressed or raw UTF-8 `.wit` interface
//! - Section directory at `dir_offset` (`tag[4]`, `offset: u32`, `length: u32`)
//! - 32-byte FIPS 202 SHA3-256 trailer checked in constant time via [`crate::pqc::ct_eq`].

use crate::pqc;
use crate::Diagnostic;
use std::collections::BTreeMap;

pub const VKB_MAGIC: [u8; 4] = *b"VYKB";
pub const VKB_VERSION: u16 = 1;
pub const VKB_FLAG_COMPRESSED: u16 = 1 << 0;
pub const VKB_FLAG_SEALED: u16 = 1 << 1;
pub const VKB_FLAG_SIGNED: u16 = 1 << 2;

/// Computes deterministic obfuscated symbol identifier for `--sealed` builds.
pub fn sealed_symbol_id(name: &str, kind: SymbolKind) -> String {
    let h = pqc::sha3_256_hex(&format!("VYAK-SEALED-SYM\0{}\0{name}", kind as u8));
    format!("sym_{}", &h[..16])
}

/// Kind of indexed declaration recorded inside `"ASTI"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SymbolKind {
    Sutra = 1,
    Gana = 2,
    Pratyahara = 3,
    Const = 4,
    ExternSutra = 5,
}

impl SymbolKind {
    fn from_u8(b: u8) -> Result<Self, Diagnostic> {
        match b {
            1 => Ok(Self::Sutra),
            2 => Ok(Self::Gana),
            3 => Ok(Self::Pratyahara),
            4 => Ok(Self::Const),
            5 => Ok(Self::ExternSutra),
            _ => Err(Diagnostic::error(
                "E_VKB_CORRUPT",
                format!("invalid VKB symbol kind tag {b}"),
                None,
            )),
        }
    }
}

/// One indexed symbol entry stored sorted by `name` inside `"ASTI"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstIndexEntry {
    pub name: String,
    pub kind: SymbolKind,
    pub offset: u32,
    pub length: u32,
    pub arity: u16,
    pub effect_mask: u8,
}

/// Decoded contents of a verified `.vkb` container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VkbContainer {
    pub flags: u16,
    pub symbols: Vec<AstIndexEntry>,
    pub wasm_bytes: Vec<u8>,
    pub wit_text: Option<String>,
}

/// Encodes `symbols`, `wasm_bytes`, and optional `wit_text` into a compressed,
/// SHA3-256-sealed `VYKB` v1 container.
///
/// # Examples
/// ```
/// use vyak_span::vkb::{AstIndexEntry, SymbolKind, encode_vkb, decode_vkb, lookup_symbol};
///
/// let entries = vec![AstIndexEntry {
///     name: "main".into(),
///     kind: SymbolKind::Sutra,
///     offset: 0,
///     length: 12,
///     arity: 0,
///     effect_mask: 0,
/// }];
/// let packed = encode_vkb(&entries, b"\0asm\x01\x00\x00\x00", Some("package app:main@0.1.0;"));
/// let decoded = decode_vkb(&packed).unwrap();
/// assert_eq!(decoded.wasm_bytes, b"\0asm\x01\x00\x00\x00");
/// assert!(lookup_symbol(&packed, "main").unwrap().is_some());
/// ```
pub fn encode_vkb(symbols: &[AstIndexEntry], wasm_bytes: &[u8], wit_text: Option<&str>) -> Vec<u8> {
    encode_vkb_with_opts(symbols, wasm_bytes, wit_text, false)
}

/// Encodes `symbols`, `wasm_bytes`, and optional `wit_text` with optional `--sealed`
/// zero-metadata symbol hashing (`VKB_FLAG_SEALED`, omitted `WITM`, zeroed spans).
pub fn encode_vkb_with_opts(
    symbols: &[AstIndexEntry],
    wasm_bytes: &[u8],
    wit_text: Option<&str>,
    sealed: bool,
) -> Vec<u8> {
    let mut pool = Vec::<String>::new();
    let mut pool_map = BTreeMap::<String, u32>::new();
    let mut intern = |s: &str| -> u32 {
        if let Some(&id) = pool_map.get(s) {
            return id;
        }
        let id = pool.len() as u32;
        pool.push(s.to_string());
        pool_map.insert(s.to_string(), id);
        id
    };

    let mut sorted: Vec<AstIndexEntry> = symbols
        .iter()
        .map(|e| {
            if sealed {
                AstIndexEntry {
                    name: sealed_symbol_id(&e.name, e.kind),
                    kind: e.kind,
                    offset: 0,
                    length: 0,
                    arity: e.arity,
                    effect_mask: 0,
                }
            } else {
                e.clone()
            }
        })
        .collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let mut sym_ids = Vec::with_capacity(sorted.len());
    for e in &sorted {
        sym_ids.push(intern(&e.name));
    }

    let mut strp = Vec::new();
    write_uleb32(&mut strp, pool.len() as u32);
    for s in &pool {
        write_uleb32(&mut strp, s.len() as u32);
        strp.extend_from_slice(s.as_bytes());
    }

    let mut asti = Vec::new();
    write_uleb32(&mut asti, sorted.len() as u32);
    for (e, &sid) in sorted.iter().zip(sym_ids.iter()) {
        write_uleb32(&mut asti, sid);
        asti.push(e.kind as u8);
        write_uleb32(&mut asti, e.offset);
        write_uleb32(&mut asti, e.length);
        write_uleb32(&mut asti, u32::from(e.arity));
        asti.push(e.effect_mask);
    }

    let comp_wasm = compress_frame(wasm_bytes);
    let (wasm_sec, mut flags) = if comp_wasm.len() < wasm_bytes.len() {
        (comp_wasm, VKB_FLAG_COMPRESSED)
    } else {
        (encode_raw_frame(wasm_bytes), 0)
    };
    if sealed {
        flags |= VKB_FLAG_SEALED;
    }

    let mut sections: Vec<([u8; 4], Vec<u8>)> =
        vec![(*b"STRP", strp), (*b"ASTI", asti), (*b"WASM", wasm_sec)];

    if !sealed {
        if let Some(wit) = wit_text {
            let comp_wit = compress_frame(wit.as_bytes());
            let wit_sec = if comp_wit.len() < wit.len() {
                comp_wit
            } else {
                encode_raw_frame(wit.as_bytes())
            };
            sections.push((*b"WITM", wit_sec));
        }
    }

    assemble_vkb(flags, &sections)
}

fn assemble_vkb(flags: u16, sections: &[([u8; 4], Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&VKB_MAGIC);
    out.extend_from_slice(&VKB_VERSION.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&(sections.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    let mut dir = Vec::with_capacity(sections.len() * 12);
    for (tag, payload) in sections {
        let off = out.len() as u32;
        let len = payload.len() as u32;
        out.extend_from_slice(payload);
        dir.extend_from_slice(tag);
        dir.extend_from_slice(&off.to_le_bytes());
        dir.extend_from_slice(&len.to_le_bytes());
    }

    let dir_offset = out.len() as u32;
    out[12..16].copy_from_slice(&dir_offset.to_le_bytes());
    out.extend_from_slice(&dir);

    let digest = pqc::sha3_256_bytes(&out);
    out.extend_from_slice(&digest);
    out
}

/// Attaches a hybrid Ed25519 + SLH-DSA signature over SHA3-512 inside section `"SIGP"`.
pub fn sign_vkb(
    vkb_bytes: &[u8],
    sk_ed25519: &str,
    sk_slh_dsa: &str,
) -> Result<Vec<u8>, Diagnostic> {
    let (flags, table) = verify_and_index(vkb_bytes)?;
    let mut base_sections = Vec::new();
    for (tag, off, len) in &table {
        if *tag != *b"SIGP" {
            base_sections.push((
                *tag,
                vkb_bytes[*off as usize..(*off + *len) as usize].to_vec(),
            ));
        }
    }
    let clean_flags = flags & !VKB_FLAG_SIGNED;
    let unsigned_blob = assemble_vkb(clean_flags, &base_sections);
    let sig = pqc::hybrid_sign(sk_ed25519, sk_slh_dsa, &unsigned_blob)
        .map_err(|m| Diagnostic::error("E_VKB_SIG_INVALID", m, None))?;
    base_sections.push((*b"SIGP", sig.into_bytes()));
    Ok(assemble_vkb(clean_flags | VKB_FLAG_SIGNED, &base_sections))
}

/// Verifies integrity trailer and hybrid Ed25519 + SLH-DSA signature (`E_VKB_SIG_INVALID`).
pub fn verify_vkb_signature(
    vkb_bytes: &[u8],
    pk_ed25519: &str,
    pk_slh_dsa: &str,
) -> Result<(), Diagnostic> {
    let (flags, table) = verify_and_index(vkb_bytes)?;
    let sig_bytes = find_section(vkb_bytes, &table, *b"SIGP").map_err(|_| {
        Diagnostic::error(
            "E_VKB_SIG_INVALID",
            "missing hybrid signature section `SIGP` in VKB artifact",
            None,
        )
    })?;
    let sig_str = std::str::from_utf8(sig_bytes).map_err(|_| {
        Diagnostic::error("E_VKB_SIG_INVALID", "non-UTF-8 signature in `SIGP`", None)
    })?;
    let mut base_sections = Vec::new();
    for (tag, off, len) in &table {
        if *tag != *b"SIGP" {
            base_sections.push((
                *tag,
                vkb_bytes[*off as usize..(*off + *len) as usize].to_vec(),
            ));
        }
    }
    let unsigned_blob = assemble_vkb(flags & !VKB_FLAG_SIGNED, &base_sections);
    if !pqc::hybrid_verify(pk_ed25519, pk_slh_dsa, &unsigned_blob, sig_str) {
        return Err(Diagnostic::error(
            "E_VKB_SIG_INVALID",
            "hybrid Ed25519+SLH-DSA signature verification failed for VKB container",
            None,
        ));
    }
    Ok(())
}

/// Looks up a symbol by plaintext name in unsealed VKB or hashed opaque ID in `--sealed` VKB.
pub fn lookup_sealed_symbol(
    bytes: &[u8],
    orig_name: &str,
    kind: SymbolKind,
) -> Result<Option<AstIndexEntry>, Diagnostic> {
    let (flags, _) = verify_and_index(bytes)?;
    if flags & VKB_FLAG_SEALED != 0 {
        let hashed = sealed_symbol_id(orig_name, kind);
        lookup_symbol(bytes, &hashed)
    } else {
        lookup_symbol(bytes, orig_name)
    }
}

/// `(tag, offset, length)` entry inside the VYKB section directory.
pub type VkbSectionEntry = ([u8; 4], u32, u32);

/// Verifies header and constant-time SHA3-256 footer integrity, returning `(flags, section_table)`.
pub fn verify_and_index(bytes: &[u8]) -> Result<(u16, Vec<VkbSectionEntry>), Diagnostic> {
    if bytes.len() < 16 + 32 || bytes[0..4] != VKB_MAGIC {
        return Err(Diagnostic::error(
            "E_VKB_CORRUPT",
            "invalid VKB magic header or truncated file",
            None,
        ));
    }
    let body_end = bytes.len() - 32;
    let expected = pqc::sha3_256_bytes(&bytes[..body_end]);
    if !pqc::ct_eq(&expected, &bytes[body_end..]) {
        return Err(Diagnostic::error(
            "E_VKB_CORRUPT",
            "SHA3-256 integrity trailer mismatch in VKB container",
            None,
        ));
    }

    let ver = u16::from_le_bytes([bytes[4], bytes[5]]);
    if ver != VKB_VERSION {
        return Err(Diagnostic::error(
            "E_VKB_CORRUPT",
            format!("unsupported VKB version {ver}"),
            None,
        ));
    }
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    let sec_count = usize::from(u16::from_le_bytes([bytes[8], bytes[9]]));
    let dir_off = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    let dir_len = sec_count
        .checked_mul(12)
        .ok_or_else(|| Diagnostic::error("E_VKB_CORRUPT", "directory size overflow", None))?;
    if dir_off < 16 || dir_off.saturating_add(dir_len) != body_end {
        return Err(Diagnostic::error(
            "E_VKB_CORRUPT",
            "corrupt VKB section directory bounds",
            None,
        ));
    }

    let mut table = Vec::with_capacity(sec_count);
    for i in 0..sec_count {
        let pos = dir_off + i * 12;
        let tag: [u8; 4] = bytes[pos..pos + 4].try_into().expect("4 bytes");
        let off = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]);
        let len = u32::from_le_bytes([
            bytes[pos + 8],
            bytes[pos + 9],
            bytes[pos + 10],
            bytes[pos + 11],
        ]);
        let end = (off as usize).saturating_add(len as usize);
        if (off as usize) < 16 || end > dir_off {
            return Err(Diagnostic::error(
                "E_VKB_CORRUPT",
                "section bounds escape VKB body",
                None,
            ));
        }
        table.push((tag, off, len));
    }
    Ok((flags, table))
}

/// Performs indexed binary-search symbol lookup in `"ASTI"` without decompressing `"WASM"`.
pub fn lookup_symbol(bytes: &[u8], target_name: &str) -> Result<Option<AstIndexEntry>, Diagnostic> {
    let (_, table) = verify_and_index(bytes)?;
    let strp = find_section(bytes, &table, *b"STRP")?;
    let asti = find_section(bytes, &table, *b"ASTI")?;
    let pool = decode_str_pool(strp)?;
    let entries = decode_asti(asti, &pool)?;
    Ok(entries
        .binary_search_by(|e| e.name.as_str().cmp(target_name))
        .ok()
        .map(|i| entries[i].clone()))
}

/// Verifies integrity and decodes all indexed symbols, Wasm bytes, and optional WIT text.
pub fn decode_vkb(bytes: &[u8]) -> Result<VkbContainer, Diagnostic> {
    let (flags, table) = verify_and_index(bytes)?;
    let strp = find_section(bytes, &table, *b"STRP")?;
    let asti = find_section(bytes, &table, *b"ASTI")?;
    let wasm_sec = find_section(bytes, &table, *b"WASM")?;
    let pool = decode_str_pool(strp)?;
    let symbols = decode_asti(asti, &pool)?;
    let wasm_bytes = decompress_frame(wasm_sec)?;
    let wit_text = if let Some((_, off, len)) = table.iter().find(|(t, _, _)| *t == *b"WITM") {
        let raw = decompress_frame(&bytes[*off as usize..(*off + *len) as usize])?;
        Some(String::from_utf8(raw).map_err(|_| {
            Diagnostic::error("E_VKB_CORRUPT", "invalid UTF-8 in WITM section", None)
        })?)
    } else {
        None
    };

    Ok(VkbContainer {
        flags,
        symbols,
        wasm_bytes,
        wit_text,
    })
}

fn find_section<'a>(
    bytes: &'a [u8],
    table: &[VkbSectionEntry],
    tag: [u8; 4],
) -> Result<&'a [u8], Diagnostic> {
    table
        .iter()
        .find(|(t, _, _)| *t == tag)
        .map(|(_, off, len)| &bytes[*off as usize..(*off + *len) as usize])
        .ok_or_else(|| {
            Diagnostic::error(
                "E_VKB_CORRUPT",
                format!(
                    "missing required section `{}`",
                    String::from_utf8_lossy(&tag)
                ),
                None,
            )
        })
}

fn decode_str_pool(mut data: &[u8]) -> Result<Vec<String>, Diagnostic> {
    let count = read_uleb32(&mut data)? as usize;
    let mut pool = Vec::with_capacity(count.min(16_384));
    for _ in 0..count {
        let len = read_uleb32(&mut data)? as usize;
        if data.len() < len {
            return Err(Diagnostic::error(
                "E_VKB_CORRUPT",
                "truncated STRP string entry",
                None,
            ));
        }
        let s = std::str::from_utf8(&data[..len])
            .map_err(|_| Diagnostic::error("E_VKB_CORRUPT", "non-UTF-8 string in STRP", None))?;
        pool.push(s.to_string());
        data = &data[len..];
    }
    Ok(pool)
}

fn decode_asti(mut data: &[u8], pool: &[String]) -> Result<Vec<AstIndexEntry>, Diagnostic> {
    let count = read_uleb32(&mut data)? as usize;
    let mut entries = Vec::with_capacity(count.min(16_384));
    for _ in 0..count {
        let sid = read_uleb32(&mut data)? as usize;
        let name = pool
            .get(sid)
            .ok_or_else(|| Diagnostic::error("E_VKB_CORRUPT", "invalid STRP index", None))?
            .clone();
        if data.is_empty() {
            return Err(Diagnostic::error(
                "E_VKB_CORRUPT",
                "truncated ASTI kind byte",
                None,
            ));
        }
        let kind = SymbolKind::from_u8(data[0])?;
        data = &data[1..];
        let offset = read_uleb32(&mut data)?;
        let length = read_uleb32(&mut data)?;
        let arity = read_uleb32(&mut data)? as u16;
        if data.is_empty() {
            return Err(Diagnostic::error(
                "E_VKB_CORRUPT",
                "truncated ASTI effect_mask",
                None,
            ));
        }
        let effect_mask = data[0];
        data = &data[1..];
        entries.push(AstIndexEntry {
            name,
            kind,
            offset,
            length,
            arity,
            effect_mask,
        });
    }
    Ok(entries)
}

fn write_uleb32(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn read_uleb32(data: &mut &[u8]) -> Result<u32, Diagnostic> {
    let mut res = 0u32;
    let mut shift = 0u32;
    loop {
        let Some((&b, rest)) = data.split_first() else {
            return Err(Diagnostic::error(
                "E_VKB_CORRUPT",
                "unexpected EOF in ULEB128",
                None,
            ));
        };
        *data = rest;
        if shift >= 35 {
            return Err(Diagnostic::error("E_VKB_CORRUPT", "overlong ULEB128", None));
        }
        res |= u32::from(b & 0x7f).checked_shl(shift).unwrap_or(0);
        if (b & 0x80) == 0 {
            return Ok(res);
        }
        shift += 7;
    }
}

fn encode_raw_frame(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + input.len());
    out.push(0x00); // mode 0 = raw uncompressed
    write_uleb32(&mut out, input.len() as u32);
    out.extend_from_slice(input);
    out
}

/// Pure-Rust deterministic byte-aligned LZ77 frame encoder (window 4096, min match 4).
pub fn compress_frame(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 2 + 8);
    out.push(0x01); // mode 1 = LZ token stream
    write_uleb32(&mut out, input.len() as u32);

    let mut head = vec![u32::MAX; 4096];
    let mut i = 0usize;
    let mut lit_start = 0usize;

    while i + 4 <= input.len() {
        let h = ((usize::from(input[i]) * 131
            + usize::from(input[i + 1]) * 17
            + usize::from(input[i + 2]))
            ^ usize::from(input[i + 3]))
            & 4095;
        let cand = head[h];
        head[h] = i as u32;

        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if cand != u32::MAX {
            let c = cand as usize;
            let dist = i - c;
            if dist > 0 && dist <= 4095 {
                let max_l = (input.len() - i).min(258);
                let mut l = 0usize;
                while l < max_l && input[c + l] == input[i + l] {
                    l += 1;
                }
                if l >= 4 {
                    best_len = l;
                    best_dist = dist;
                }
            }
        }

        if best_len >= 4 {
            while lit_start < i {
                let chunk = (i - lit_start).min(127);
                out.push(chunk as u8);
                out.extend_from_slice(&input[lit_start..lit_start + chunk]);
                lit_start += chunk;
            }
            // Match token: 0x80 | (len - 4 mapped into 7 bits up to 127), plus 2-byte dist LE
            let mlen = best_len.min(131);
            out.push(0x80 | ((mlen - 4) as u8));
            out.extend_from_slice(&(best_dist as u16).to_le_bytes());
            i += mlen;
            lit_start = i;
        } else {
            i += 1;
        }
    }

    while lit_start < input.len() {
        let chunk = (input.len() - lit_start).min(127);
        out.push(chunk as u8);
        out.extend_from_slice(&input[lit_start..lit_start + chunk]);
        lit_start += chunk;
    }
    out
}

/// Decodes a frame created by [`compress_frame`] or raw storage.
pub fn decompress_frame(mut data: &[u8]) -> Result<Vec<u8>, Diagnostic> {
    let Some((&mode, rest)) = data.split_first() else {
        return Err(Diagnostic::error(
            "E_VKB_CORRUPT",
            "empty frame payload",
            None,
        ));
    };
    data = rest;
    let orig_len = read_uleb32(&mut data)? as usize;
    if orig_len > 64 * 1024 * 1024 {
        return Err(Diagnostic::error(
            "E_VKB_CORRUPT",
            "frame uncompressed size exceeds 64 MiB safety cap",
            None,
        ));
    }
    if mode == 0x00 {
        if data.len() != orig_len {
            return Err(Diagnostic::error(
                "E_VKB_CORRUPT",
                "raw frame length mismatch",
                None,
            ));
        }
        return Ok(data.to_vec());
    }
    if mode != 0x01 {
        return Err(Diagnostic::error(
            "E_VKB_CORRUPT",
            format!("unknown VKB frame compression mode {mode}"),
            None,
        ));
    }

    let mut out = Vec::with_capacity(orig_len.min(64 * 1024));
    while let Some((&tag, rest)) = data.split_first() {
        data = rest;
        if tag & 0x80 == 0 {
            let l = usize::from(tag);
            if l == 0 || data.len() < l || out.len() + l > orig_len {
                return Err(Diagnostic::error(
                    "E_VKB_CORRUPT",
                    "corrupt literal run in compressed frame",
                    None,
                ));
            }
            out.extend_from_slice(&data[..l]);
            data = &data[l..];
        } else {
            let l = usize::from(tag & 0x7f) + 4;
            if data.len() < 2 {
                return Err(Diagnostic::error(
                    "E_VKB_CORRUPT",
                    "truncated LZ distance",
                    None,
                ));
            }
            let dist = usize::from(u16::from_le_bytes([data[0], data[1]]));
            data = &data[2..];
            if dist == 0 || dist > out.len() || out.len() + l > orig_len {
                return Err(Diagnostic::error(
                    "E_VKB_CORRUPT",
                    "out-of-bounds LZ back-reference",
                    None,
                ));
            }
            for _ in 0..l {
                let b = out[out.len() - dist];
                out.push(b);
            }
        }
    }
    if out.len() != orig_len {
        return Err(Diagnostic::error(
            "E_VKB_CORRUPT",
            "decompressed length mismatch",
            None,
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vkb_roundtrip_indexed_lookup_compression_and_tamper_rejection() {
        let mut fake_wasm = Vec::from(&b"\0asm\x01\x00\x00\x00"[..]);
        for _ in 0..80 {
            fake_wasm.extend_from_slice(&[0x20, 0x00, 0x42, 0x01, 0x7c, 0x0b]);
        }
        let entries = vec![
            AstIndexEntry {
                name: "zebra".into(),
                kind: SymbolKind::Gana,
                offset: 120,
                length: 30,
                arity: 2,
                effect_mask: 0,
            },
            AstIndexEntry {
                name: "alpha".into(),
                kind: SymbolKind::Sutra,
                offset: 10,
                length: 40,
                arity: 1,
                effect_mask: 1,
            },
        ];
        let vkb = encode_vkb(&entries, &fake_wasm, Some("package test:pkg@0.1.0;"));
        assert!(
            vkb.len() < fake_wasm.len(),
            "expected compressed VKB smaller than repetitive payload"
        );

        let sym = lookup_symbol(&vkb, "alpha")
            .unwrap()
            .expect("alpha indexed");
        assert_eq!(sym.arity, 1);
        assert_eq!(sym.effect_mask, 1);
        assert!(lookup_symbol(&vkb, "missing").unwrap().is_none());

        let decoded = decode_vkb(&vkb).unwrap();
        assert_eq!(decoded.wasm_bytes, fake_wasm);
        assert_eq!(decoded.wit_text.as_deref(), Some("package test:pkg@0.1.0;"));

        let mut tampered = vkb.clone();
        tampered[20] ^= 0xff;
        assert_eq!(decode_vkb(&tampered).unwrap_err().code, "E_VKB_CORRUPT");
    }

    #[test]
    fn vkb_fuzz_malformed_and_compress_roundtrip() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_u8 = || -> u8 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xff) as u8
        };

        for iter in 0..256usize {
            let len = (iter * 7) % 1024;
            let mut buf = Vec::with_capacity(len);
            for j in 0..len {
                let b = if j % 5 == 0 { 0x41 } else { next_u8() };
                buf.push(b);
            }
            let framed = compress_frame(&buf);
            let restored = decompress_frame(&framed).unwrap();
            assert_eq!(restored, buf);
            assert!(decode_vkb(&buf).is_err());
        }
    }

    #[test]
    fn sealed_vkb_strips_plaintext_metadata_and_hybrid_sig_rejects_tamper() {
        let fake_wasm = b"\0asm\x01\x00\x00\x00";
        let entries = vec![AstIndexEntry {
            name: "secret_entry_fn".into(),
            kind: SymbolKind::Sutra,
            offset: 42,
            length: 99,
            arity: 1,
            effect_mask: 2,
        }];
        let sealed =
            encode_vkb_with_opts(&entries, fake_wasm, Some("package app:sec@0.1.0;"), true);
        let decoded = decode_vkb(&sealed).unwrap();
        assert_ne!(decoded.flags & VKB_FLAG_SEALED, 0);
        assert!(decoded.wit_text.is_none());
        assert_eq!(decoded.symbols[0].offset, 0);
        assert_ne!(decoded.symbols[0].name, "secret_entry_fn");
        assert!(
            lookup_sealed_symbol(&sealed, "secret_entry_fn", SymbolKind::Sutra)
                .unwrap()
                .is_some()
        );

        let kp = pqc::hybrid_keygen("vkb-signing-seed");
        let signed = sign_vkb(&sealed, &kp.sk_ed25519, &kp.sk_slh_dsa).unwrap();
        verify_vkb_signature(&signed, &kp.pk_ed25519, &kp.pk_slh_dsa).unwrap();

        // Wrong pubkey -> E_VKB_SIG_INVALID
        let other = pqc::hybrid_keygen("other");
        assert_eq!(
            verify_vkb_signature(&signed, &other.pk_ed25519, &other.pk_slh_dsa)
                .unwrap_err()
                .code,
            "E_VKB_SIG_INVALID"
        );

        // Multi-message regression: sign 12 distinct VKB artifacts with same keypair
        for idx in 0..12u8 {
            let vkb_i = encode_vkb_with_opts(
                &[AstIndexEntry {
                    name: format!("sym_{idx}"),
                    kind: SymbolKind::Sutra,
                    offset: 0,
                    length: 10,
                    arity: 0,
                    effect_mask: 0,
                }],
                &[0, b'a', b's', b'm', 1, 0, 0, idx],
                None,
                true,
            );
            let s_i = sign_vkb(&vkb_i, &kp.sk_ed25519, &kp.sk_slh_dsa).unwrap();
            verify_vkb_signature(&s_i, &kp.pk_ed25519, &kp.pk_slh_dsa).unwrap();
            let mut tampered = s_i.clone();
            tampered[18] ^= 0x01;
            let e = verify_vkb_signature(&tampered, &kp.pk_ed25519, &kp.pk_slh_dsa).unwrap_err();
            assert!(e.code == "E_VKB_CORRUPT" || e.code == "E_VKB_SIG_INVALID");
        }

        // Bit flip in header -> E_VKB_CORRUPT
        let mut hdr_bad = signed.clone();
        hdr_bad[7] ^= 0x01;
        assert_eq!(
            verify_vkb_signature(&hdr_bad, &kp.pk_ed25519, &kp.pk_slh_dsa)
                .unwrap_err()
                .code,
            "E_VKB_CORRUPT"
        );
    }

    #[test]
    fn vkb_rejects_truncated_and_hostile_fuzzed_inputs_without_panicking() {
        let valid = encode_vkb_with_opts(
            &[AstIndexEntry {
                name: "main".into(),
                kind: SymbolKind::Sutra,
                offset: 0,
                length: 12,
                arity: 0,
                effect_mask: 0,
            }],
            b"\0asm\x01\x00\x00\x00",
            Some("package fuzz:t@0.1.0;"),
            false,
        );

        // Truncate at every prefix length -> clean Err
        for cut in 0..valid.len() {
            assert!(
                verify_and_index(&valid[..cut]).is_err(),
                "truncated VKB of len {cut} must fail"
            );
        }

        // Single-byte corruption sweep across entire binary
        for idx in 0..valid.len() {
            let mut mutated = valid.clone();
            mutated[idx] ^= 0x81;
            assert!(
                verify_and_index(&mutated).is_err(),
                "corrupted VKB byte {idx} must fail"
            );
        }

        // Hostile decompression payloads (huge orig_len, unknown mode, bad LZ bounds)
        assert!(decompress_frame(&[]).is_err());
        assert!(decompress_frame(&[0x01, 0xff, 0xff, 0xff, 0xff, 0x0f]).is_err());
        assert!(decompress_frame(&[0x99, 0x04, 1, 2, 3, 4]).is_err());
        assert!(decompress_frame(&[0x01, 0x08, 0x85, 0x01, 0x00]).is_err());
        assert!(decompress_frame(&[0x01, 0x08, 0x01, b'A']).is_err());

        // Garbage magic & oversized section count
        let mut garbage = vec![b'B', b'A', b'D', b'!', 1, 0, 0, 0, 0xff, 0xff, 0, 0];
        garbage.extend_from_slice(&[0u8; 40]);
        assert!(decode_vkb(&garbage).is_err());
    }
}
