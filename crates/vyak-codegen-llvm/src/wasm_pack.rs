//! Deterministic `wasm32-wasip1` section compaction and `VYKB` indexed container packing
//! (`#![forbid(unsafe_code)]`).

use crate::wasm32::emit_wasm32_with_opts;
use crate::wasm_verify::validate_wasm32_module;
use crate::wit::emit_wit_for_mir;
use vyak_mir::{verify_program_effects, MirProgram};
use vyak_span::vkb::{encode_vkb_with_opts, AstIndexEntry, SymbolKind};
use vyak_span::Diagnostic;

/// Validates and compacts a `wasm32` binary module by removing non-essential custom debug
/// sections (`name`, `producers`, `target_features`, `sourceMappingURL`, `.debug_*`) and
/// canonicalizing LEB128 section headers for minimal size and bit-for-bit reproducibility.
///
/// # Examples
/// ```
/// use vyak_codegen_llvm::wasm_pack::pack_wasm_module;
///
/// let raw = b"\0asm\x01\x00\x00\x00";
/// let packed = pack_wasm_module(raw).unwrap();
/// assert_eq!(packed, raw);
/// ```
pub fn pack_wasm_module(wasm: &[u8]) -> Result<Vec<u8>, Diagnostic> {
    validate_wasm32_module(wasm).map_err(|e| {
        Diagnostic::error(
            "E_WASM_VERIFY",
            format!("invalid wasm before pack: {e}"),
            None,
        )
    })?;

    let mut out = Vec::with_capacity(wasm.len());
    out.extend_from_slice(b"\0asm\x01\x00\x00\x00");
    let mut pos = 8usize;
    while pos < wasm.len() {
        let sec_id = wasm[pos];
        pos += 1;
        let (sec_len, adv) = read_uleb(&wasm[pos..])?;
        pos += adv;
        let end = pos
            .checked_add(sec_len as usize)
            .filter(|&e| e <= wasm.len())
            .ok_or_else(|| Diagnostic::error("E_WASM_VERIFY", "truncated wasm section", None))?;
        let payload = &wasm[pos..end];
        pos = end;

        if sec_id == 0 && is_strippable_custom_section(payload) {
            continue;
        }
        out.push(sec_id);
        write_uleb(&mut out, payload.len() as u32);
        out.extend_from_slice(payload);
    }

    validate_wasm32_module(&out).map_err(|e| {
        Diagnostic::error(
            "E_WASM_VERIFY",
            format!("packed wasm verify failed: {e}"),
            None,
        )
    })?;
    Ok(out)
}

/// Compiles `mir` into a hardened `wasm32-wasip1` binary, packs it alongside sorted
/// indexed MIR metadata and optional WIT text, and seals the result as a `.vkb` container.
pub fn pack_mir_to_vkb(
    pkg_name: &str,
    mir: &MirProgram,
    include_wit: bool,
) -> Result<Vec<u8>, Diagnostic> {
    pack_mir_to_vkb_with_opts(pkg_name, mir, include_wit, false)
}

/// Compiles `mir` into a hardened `wasm32-wasip1` binary (optionally `--sealed` with CFF and
/// zero-metadata symbol stripping), packs it alongside indexed metadata / WIT, and emits `.vkb`.
pub fn pack_mir_to_vkb_with_opts(
    pkg_name: &str,
    mir: &MirProgram,
    include_wit: bool,
    sealed: bool,
) -> Result<Vec<u8>, Diagnostic> {
    let eff = verify_program_effects(mir)?;
    let raw_wasm = emit_wasm32_with_opts(mir, sealed)?;
    let packed_wasm = pack_wasm_module(&raw_wasm)?;

    let mut entries = Vec::new();
    for s in &mir.sutras {
        entries.push(AstIndexEntry {
            name: s.name.clone(),
            kind: SymbolKind::Sutra,
            offset: s.span.start,
            length: s.span.end.saturating_sub(s.span.start),
            arity: s.params.len() as u16,
            effect_mask: eff.sutra_effects.get(&s.id).copied().unwrap_or(0),
        });
    }
    for g in &mir.ganas {
        entries.push(AstIndexEntry {
            name: g.name.clone(),
            kind: SymbolKind::Gana,
            offset: g.span.start,
            length: g.span.end.saturating_sub(g.span.start),
            arity: g.fields.len() as u16,
            effect_mask: 0,
        });
    }
    for p in &mir.pratyaharas {
        entries.push(AstIndexEntry {
            name: p.name.clone(),
            kind: SymbolKind::Pratyahara,
            offset: p.span.start,
            length: p.span.end.saturating_sub(p.span.start),
            arity: p.variants.len() as u16,
            effect_mask: 0,
        });
    }

    let wit = if include_wit && !sealed {
        Some(emit_wit_for_mir(pkg_name, mir)?)
    } else {
        None
    };

    Ok(encode_vkb_with_opts(
        &entries,
        &packed_wasm,
        wit.as_deref(),
        sealed,
    ))
}

fn is_strippable_custom_section(mut payload: &[u8]) -> bool {
    let Ok((name_len, adv)) = read_uleb(payload) else {
        return false;
    };
    payload = &payload[adv..];
    let Some(name_bytes) = payload.get(..name_len as usize) else {
        return false;
    };
    let Ok(name) = std::str::from_utf8(name_bytes) else {
        return false;
    };
    matches!(
        name,
        "name" | "producers" | "target_features" | "sourceMappingURL"
    ) || name.starts_with(".debug_")
}

fn read_uleb(bytes: &[u8]) -> Result<(u32, usize), Diagnostic> {
    let mut val = 0u32;
    let mut shift = 0u32;
    for (idx, &b) in bytes.iter().enumerate() {
        if shift >= 35 {
            break;
        }
        val |= u32::from(b & 0x7f).checked_shl(shift).unwrap_or(0);
        if b & 0x80 == 0 {
            return Ok((val, idx + 1));
        }
        shift += 7;
    }
    Err(Diagnostic::error(
        "E_WASM_VERIFY",
        "invalid ULEB128 section length",
        None,
    ))
}

fn write_uleb(out: &mut Vec<u8>, mut val: u32) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wasm32::emit_wasm32_wasip1;
    use crate::wasm_exec::execute_wasm32_wasip1;
    use vyak_span::vkb::{decode_vkb, lookup_sealed_symbol, lookup_symbol, VKB_FLAG_SEALED};

    #[test]
    fn pack_strips_debug_custom_sections_and_produces_deterministic_vkb() {
        let src = r#"
            @pure
            sutra calc(x:karma: i64) -> i64 { phala (x * 6) + 7; }
            @cap(io)
            sutra main() -> unit { println(calc(5:karma):karana); }
        "#;
        let mir = crate::compile_to_mir("pack.vk", src).unwrap();
        let vkb1 = pack_mir_to_vkb("demo", &mir, true).unwrap();
        let vkb2 = pack_mir_to_vkb("demo", &mir, true).unwrap();
        assert_eq!(vkb1, vkb2, "VKB packing must be bit-for-bit deterministic");

        let raw_wasm = emit_wasm32_wasip1(&mir).unwrap();
        assert!(
            vkb1.len() < raw_wasm.len(),
            "VKB compressed size ({}) should be < raw wasm ({})",
            vkb1.len(),
            raw_wasm.len()
        );

        let sym = lookup_symbol(&vkb1, "calc").unwrap().unwrap();
        assert_eq!(sym.effect_mask, 0);
        let decoded = decode_vkb(&vkb1).unwrap();
        assert!(decoded.wit_text.unwrap().contains("calc: func("));
        let exec = execute_wasm32_wasip1(&decoded.wasm_bytes).unwrap();
        assert_eq!(exec.stdout, "37\n");
    }

    #[test]
    fn sealed_vkb_flattens_control_flow_strips_symbols_and_matches_unsealed_output() {
        let src = r#"
            @cap(io)
            sutra sum_even(limit:karma: i64) -> i64 {
                let acc:karta: i64 = 0;
                let i:karta: i64 = 0;
                chakra i < limit {
                    yadi (i % 2) == 0 {
                        acc = acc + i;
                    }
                    i = i + 1;
                }
                phala acc;
            }
            @cap(io)
            sutra main() -> unit {
                let total: i64 = sum_even(10:karma);
                println(total:karana);
            }
        "#;
        let mir = crate::compile_to_mir("sealed_demo.vk", src).unwrap();
        let unsealed_vkb = pack_mir_to_vkb_with_opts("demo", &mir, true, false).unwrap();
        let sealed_vkb_a = pack_mir_to_vkb_with_opts("demo", &mir, true, true).unwrap();
        let sealed_vkb_b = pack_mir_to_vkb_with_opts("demo", &mir, true, true).unwrap();
        assert_eq!(sealed_vkb_a, sealed_vkb_b, "--sealed must be deterministic");

        // Plaintext symbols & WIT must be stripped from sealed container
        assert!(lookup_symbol(&sealed_vkb_a, "sum_even").unwrap().is_none());
        assert!(
            lookup_sealed_symbol(&sealed_vkb_a, "sum_even", SymbolKind::Sutra)
                .unwrap()
                .is_some()
        );
        let plain_str = String::from_utf8_lossy(&sealed_vkb_a);
        assert!(!plain_str.contains("sum_even"));
        let decoded_sealed = decode_vkb(&sealed_vkb_a).unwrap();
        assert_ne!(decoded_sealed.flags & VKB_FLAG_SEALED, 0);
        assert!(decoded_sealed.wit_text.is_none());
        assert!(decoded_sealed
            .symbols
            .iter()
            .all(|s| !s.name.contains("sum_even") && s.offset == 0 && s.length == 0));
        assert!(decoded_sealed.wasm_bytes.contains(&0x0e));

        // Output must match unsealed execution bit-for-bit
        let decoded_unsealed = decode_vkb(&unsealed_vkb).unwrap();
        let out_u = execute_wasm32_wasip1(&decoded_unsealed.wasm_bytes).unwrap();
        let out_s = execute_wasm32_wasip1(&decoded_sealed.wasm_bytes).unwrap();
        assert_eq!(out_s.stdout, "20\n");
        assert_eq!(out_s.stdout, out_u.stdout);
        assert_eq!(out_s.exit_code, out_u.exit_code);
    }
}
