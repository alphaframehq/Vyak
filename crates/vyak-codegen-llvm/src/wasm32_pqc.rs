//! Pure-WASM (`wasm32-wasip1`) FIPS 202 Keccak-f[1600], SHA3-256, SHAKE256,
//! PQC KDF & Encrypt-then-MAC AEAD, and string/integer helpers (`#![forbid(unsafe_code)]`).

use crate::wasm32::{
    write_sleb, write_uleb, FN_ALLOC, FN_FORS_NODE, FN_FORS_TREE, FN_FROM_HEX, FN_I64_TO_STR,
    FN_JSON_PARSE_VAL, FN_JSON_QUOTE, FN_JSON_SKIP_WS, FN_JSON_VALIDATE, FN_KECCAK_F1600,
    FN_KECCAK_SPONGE, FN_PQC_AEAD_SUBKEY, FN_PQC_AEAD_VERIFY, FN_PQC_AEAD_VERIFY_AD, FN_PQC_CT_EQ,
    FN_PROC_EXIT, FN_TO_HEX, FN_VEC_NEW, FN_VEC_PUSH,
};

pub(crate) fn emit_fn(extra_i32: u32, extra_i64: u32, build: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut b = Vec::new();
    let mut groups = Vec::new();
    if extra_i32 > 0 {
        groups.push((extra_i32, 0x7f));
    }
    if extra_i64 > 0 {
        groups.push((extra_i64, 0x7e));
    }
    write_uleb(&mut b, groups.len() as u32);
    for (cnt, ty) in groups {
        write_uleb(&mut b, cnt);
        b.push(ty);
    }
    build(&mut b);
    b.push(0x0b);
    b
}

pub(crate) fn c_i32(b: &mut Vec<u8>, v: i64) {
    b.push(0x41);
    write_sleb(b, v);
}

pub(crate) fn c_i64(b: &mut Vec<u8>, v: i64) {
    b.push(0x42);
    write_sleb(b, v);
}

pub(crate) fn lget(b: &mut Vec<u8>, idx: u32) {
    b.push(0x20);
    write_uleb(b, idx);
}

pub(crate) fn lset(b: &mut Vec<u8>, idx: u32) {
    b.push(0x21);
    write_uleb(b, idx);
}

pub(crate) fn call(b: &mut Vec<u8>, fidx: u32) {
    b.push(0x10);
    write_uleb(b, fidx);
}

pub(crate) fn unpack_str(b: &mut Vec<u8>, s_loc: u32, ptr_loc: u32, len_loc: u32) {
    lget(b, s_loc);
    c_i64(b, 32);
    b.push(0x88); // i64.shr_u
    b.push(0xa7); // i32.wrap_i64
    lset(b, ptr_loc);
    lget(b, s_loc);
    b.push(0xa7);
    lset(b, len_loc);
}

pub(crate) fn pack_str(b: &mut Vec<u8>, ptr_loc: u32, len_loc: u32) {
    lget(b, ptr_loc);
    b.push(0xad); // i64.extend_i32_u
    c_i64(b, 32);
    b.push(0x86); // i64.shl
    lget(b, len_loc);
    b.push(0xad);
    b.push(0x84); // i64.or
}

pub(crate) fn emit_memcpy(
    b: &mut Vec<u8>,
    dst_expr_loc: u32,
    dst_off: Option<u32>,
    src_ptr_loc: u32,
    len_loc: u32,
    idx_loc: u32,
) {
    c_i32(b, 0);
    lset(b, idx_loc);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    lget(b, idx_loc);
    lget(b, len_loc);
    b.push(0x4f); // ge_u
    b.extend_from_slice(&[0x0d, 0x01]);
    lget(b, dst_expr_loc);
    if let Some(off_loc) = dst_off {
        lget(b, off_loc);
        b.push(0x6a);
    }
    lget(b, idx_loc);
    b.push(0x6a);
    lget(b, src_ptr_loc);
    lget(b, idx_loc);
    b.push(0x6a);
    b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x3a, 0x00, 0x00]);
    lget(b, idx_loc);
    c_i32(b, 1);
    b.push(0x6a);
    lset(b, idx_loc);
    b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
}

pub(crate) fn emit_keccak_f1600_helper(tbl_ptr: u32) -> Vec<u8> {
    // param 0: st (i32) -> i32 (returns st)
    // i32 locals: 1:r, 2:i, 3:j, 4:bc_ptr
    // i64 locals: 5:t, 6:next
    emit_fn(4, 2, |b| {
        lget(b, 0);
        c_i32(b, 200);
        b.push(0x6a);
        lset(b, 4); // bc_ptr = st + 200

        c_i32(b, 0);
        lset(b, 1); // r = 0
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 1);
        c_i32(b, 24);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);

        // Theta 1: i = 0..5: bc[i] = st[i]^st[i+5]^st[i+10]^st[i+15]^st[i+20]
        c_i32(b, 0);
        lset(b, 2);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 2);
        c_i32(b, 5);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 4);
        lget(b, 2);
        c_i32(b, 3);
        b.push(0x74);
        b.push(0x6a); // addr bc[i]
        c_i64(b, 0);
        for row in 0..5 {
            lget(b, 0);
            lget(b, 2);
            c_i32(b, row * 5);
            b.push(0x6a);
            c_i32(b, 3);
            b.push(0x74);
            b.push(0x6a);
            b.extend_from_slice(&[0x29, 0x03, 0x00, 0x85]); // xor
        }
        b.extend_from_slice(&[0x37, 0x03, 0x00]); // i64.store bc[i]
        lget(b, 2);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 2);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        // Theta 2: i = 0..5: t = bc[(i+4)%5] ^ rotl(bc[(i+1)%5], 1); xor into st[row*5 + i]
        c_i32(b, 0);
        lset(b, 2);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 2);
        c_i32(b, 5);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 4);
        lget(b, 2);
        c_i32(b, 4);
        b.push(0x6a);
        c_i32(b, 5);
        b.push(0x70);
        c_i32(b, 3);
        b.push(0x74);
        b.push(0x6a);
        b.extend_from_slice(&[0x29, 0x03, 0x00]);
        lget(b, 4);
        lget(b, 2);
        c_i32(b, 1);
        b.push(0x6a);
        c_i32(b, 5);
        b.push(0x70);
        c_i32(b, 3);
        b.push(0x74);
        b.push(0x6a);
        b.extend_from_slice(&[0x29, 0x03, 0x00]);
        c_i64(b, 1);
        b.push(0x89); // i64.rotl
        b.push(0x85);
        lset(b, 5);
        for row in 0..5 {
            lget(b, 0);
            lget(b, 2);
            c_i32(b, row * 5);
            b.push(0x6a);
            c_i32(b, 3);
            b.push(0x74);
            b.push(0x6a);
            b.push(0x22);
            write_uleb(b, 3); // tee j = addr
            lget(b, 3);
            b.extend_from_slice(&[0x29, 0x03, 0x00]);
            lget(b, 5);
            b.push(0x85);
            b.extend_from_slice(&[0x37, 0x03, 0x00]);
        }
        lget(b, 2);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 2);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        // Rho & Pi: t = st[1]; for i = 0..24
        lget(b, 0);
        b.extend_from_slice(&[0x29, 0x03, 0x08]); // st[1] at offset 8
        lset(b, 5);
        c_i32(b, 0);
        lset(b, 2);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 2);
        c_i32(b, 24);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        // j = addr(st[PILN[i]])
        lget(b, 0);
        c_i32(b, (tbl_ptr + 216) as i64);
        lget(b, 2);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        c_i32(b, 3);
        b.push(0x74);
        b.push(0x6a);
        lset(b, 3);
        // next = load64(j)
        lget(b, 3);
        b.extend_from_slice(&[0x29, 0x03, 0x00]);
        lset(b, 6);
        // store64(j, rotl(t, ROTC[i]))
        lget(b, 3);
        lget(b, 5);
        c_i32(b, (tbl_ptr + 192) as i64);
        lget(b, 2);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        b.push(0xad);
        b.push(0x89);
        b.extend_from_slice(&[0x37, 0x03, 0x00]);
        lget(b, 6);
        lset(b, 5);
        lget(b, 2);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 2);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        // Chi: j = 0,5,10,15,20
        c_i32(b, 0);
        lset(b, 3);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 3);
        c_i32(b, 25);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        for i in 0..5 {
            lget(b, 4);
            lget(b, 0);
            lget(b, 3);
            c_i32(b, i);
            b.push(0x6a);
            c_i32(b, 3);
            b.push(0x74);
            b.push(0x6a);
            b.extend_from_slice(&[0x29, 0x03, 0x00, 0x37, 0x03]);
            write_uleb(b, (i * 8) as u32);
        }
        for i in 0..5usize {
            // addr st[j+i]
            lget(b, 0);
            lget(b, 3);
            c_i32(b, i as i64);
            b.push(0x6a);
            c_i32(b, 3);
            b.push(0x74);
            b.push(0x6a);
            b.push(0x22);
            write_uleb(b, 2); // temp addr
            lget(b, 2);
            b.extend_from_slice(&[0x29, 0x03, 0x00]);
            lget(b, 4);
            b.extend_from_slice(&[0x29, 0x03]);
            write_uleb(b, (((i + 1) % 5) * 8) as u32);
            c_i64(b, -1);
            b.push(0x85); // ~bc[(i+1)%5]
            lget(b, 4);
            b.extend_from_slice(&[0x29, 0x03]);
            write_uleb(b, (((i + 2) % 5) * 8) as u32);
            b.push(0x83); // & bc[(i+2)%5]
            b.push(0x85); // ^=
            b.extend_from_slice(&[0x37, 0x03, 0x00]);
        }
        lget(b, 3);
        c_i32(b, 5);
        b.push(0x6a);
        lset(b, 3);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        // Iota: st[0] ^= RC[r]
        lget(b, 0);
        lget(b, 0);
        b.extend_from_slice(&[0x29, 0x03, 0x00]);
        c_i32(b, tbl_ptr as i64);
        lget(b, 1);
        c_i32(b, 3);
        b.push(0x74);
        b.push(0x6a);
        b.extend_from_slice(&[0x29, 0x03, 0x00, 0x85, 0x37, 0x03, 0x00]);

        lget(b, 1);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 1);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        lget(b, 0);
    })
}

pub(crate) fn emit_keccak_sponge_helper() -> Vec<u8> {
    // params: 0:in_ptr, 1:in_len, 2:dom_sep, 3:out_ptr, 4:out_len -> out_ptr (i32)
    // i32 locals: 5:st, 6:blk, 7:off, 8:i, 9:rem, 10:written, 11:take
    emit_fn(7, 0, |b| {
        c_i32(b, 384);
        call(b, FN_ALLOC);
        lset(b, 5); // st
        lget(b, 5);
        c_i32(b, 240);
        b.push(0x6a);
        lset(b, 6); // blk = st + 240

        // zero st (0..200)
        c_i32(b, 0);
        lset(b, 8);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 8);
        c_i32(b, 200);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 5);
        lget(b, 8);
        b.push(0x6a);
        c_i64(b, 0);
        b.extend_from_slice(&[0x37, 0x03, 0x00]);
        lget(b, 8);
        c_i32(b, 8);
        b.push(0x6a);
        lset(b, 8);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        // absorb full 136-byte blocks
        c_i32(b, 0);
        lset(b, 7);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 7);
        c_i32(b, 136);
        b.push(0x6a);
        lget(b, 1);
        b.push(0x4b); // gt_u
        b.extend_from_slice(&[0x0d, 0x01]);
        c_i32(b, 0);
        lset(b, 8);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 8);
        c_i32(b, 17);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        // st[i] ^= load64(in_ptr + off + i*8)
        lget(b, 5);
        lget(b, 8);
        c_i32(b, 3);
        b.push(0x74);
        b.push(0x6a);
        b.push(0x22);
        write_uleb(b, 9);
        lget(b, 9);
        b.extend_from_slice(&[0x29, 0x03, 0x00]);
        lget(b, 0);
        lget(b, 7);
        b.push(0x6a);
        lget(b, 8);
        c_i32(b, 3);
        b.push(0x74);
        b.push(0x6a);
        b.extend_from_slice(&[0x29, 0x03, 0x00, 0x85, 0x37, 0x03, 0x00]);
        lget(b, 8);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 8);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        lget(b, 5);
        call(b, FN_KECCAK_F1600);
        b.push(0x1a);
        lget(b, 7);
        c_i32(b, 136);
        b.push(0x6a);
        lset(b, 7);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        // zero blk[0..136]
        c_i32(b, 0);
        lset(b, 8);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 8);
        c_i32(b, 136);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 6);
        lget(b, 8);
        b.push(0x6a);
        c_i64(b, 0);
        b.extend_from_slice(&[0x37, 0x03, 0x00]);
        lget(b, 8);
        c_i32(b, 8);
        b.push(0x6a);
        lset(b, 8);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        // copy rem bytes
        lget(b, 1);
        lget(b, 7);
        b.push(0x6b);
        lset(b, 9);
        c_i32(b, 0);
        lset(b, 8);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 8);
        lget(b, 9);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 6);
        lget(b, 8);
        b.push(0x6a);
        lget(b, 0);
        lget(b, 7);
        b.push(0x6a);
        lget(b, 8);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x3a, 0x00, 0x00]);
        lget(b, 8);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 8);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        // blk[rem] ^= dom_sep; blk[135] ^= 0x80
        lget(b, 6);
        lget(b, 9);
        b.push(0x6a);
        b.push(0x22);
        write_uleb(b, 8);
        lget(b, 8);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lget(b, 2);
        b.push(0x73);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);

        lget(b, 6);
        b.extend_from_slice(&[0x2d, 0x00]);
        write_uleb(b, 135);
        c_i32(b, 0x80);
        b.push(0x73);
        lset(b, 8);
        lget(b, 6);
        lget(b, 8);
        b.extend_from_slice(&[0x3a, 0x00]);
        write_uleb(b, 135);

        // xor blk into st and permute
        c_i32(b, 0);
        lset(b, 8);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 8);
        c_i32(b, 17);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 5);
        lget(b, 8);
        c_i32(b, 3);
        b.push(0x74);
        b.push(0x6a);
        b.push(0x22);
        write_uleb(b, 9);
        lget(b, 9);
        b.extend_from_slice(&[0x29, 0x03, 0x00]);
        lget(b, 6);
        lget(b, 8);
        c_i32(b, 3);
        b.push(0x74);
        b.push(0x6a);
        b.extend_from_slice(&[0x29, 0x03, 0x00, 0x85, 0x37, 0x03, 0x00]);
        lget(b, 8);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 8);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        lget(b, 5);
        call(b, FN_KECCAK_F1600);
        b.push(0x1a);

        // squeeze loop: written = 0
        c_i32(b, 0);
        lset(b, 10);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 10);
        lget(b, 4);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        // take = min(136, out_len - written)
        c_i32(b, 136);
        lget(b, 4);
        lget(b, 10);
        b.push(0x6b);
        b.push(0x22);
        write_uleb(b, 9);
        c_i32(b, 136);
        lget(b, 9);
        b.push(0x49); // 136 < rem
        b.push(0x1b); // select
        lset(b, 11);
        // copy take bytes from st to out_ptr + written
        c_i32(b, 0);
        lset(b, 8);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 8);
        lget(b, 11);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 3);
        lget(b, 10);
        b.push(0x6a);
        lget(b, 8);
        b.push(0x6a);
        lget(b, 5);
        lget(b, 8);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x3a, 0x00, 0x00]);
        lget(b, 8);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 8);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        lget(b, 10);
        lget(b, 11);
        b.push(0x6a);
        lset(b, 10);
        lget(b, 10);
        lget(b, 4);
        b.push(0x49); // written < out_len
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 5);
        call(b, FN_KECCAK_F1600);
        b.push(0x1a);
        b.push(0x0b);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        lget(b, 3);
    })
}

pub(crate) fn emit_to_hex_helper(hex_tbl: u32) -> Vec<u8> {
    // 0:packed_bytes (i64) -> i64
    // i32 locals: 1:ptr, 2:len, 3:out, 4:i, 5:byte
    emit_fn(5, 0, |b| {
        unpack_str(b, 0, 1, 2);
        lget(b, 2);
        c_i32(b, 2);
        b.push(0x6c);
        call(b, FN_ALLOC);
        lset(b, 3);
        c_i32(b, 0);
        lset(b, 4);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 4);
        lget(b, 2);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 1);
        lget(b, 4);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lset(b, 5);
        // out[2*i]
        lget(b, 3);
        lget(b, 4);
        c_i32(b, 1);
        b.push(0x74);
        b.push(0x6a);
        c_i32(b, hex_tbl as i64);
        lget(b, 5);
        c_i32(b, 4);
        b.push(0x76); // shr_u
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x3a, 0x00, 0x00]);
        // out[2*i + 1]
        lget(b, 3);
        lget(b, 4);
        c_i32(b, 1);
        b.push(0x74);
        b.push(0x6a);
        c_i32(b, 1);
        b.push(0x6a);
        c_i32(b, hex_tbl as i64);
        lget(b, 5);
        c_i32(b, 15);
        b.push(0x71);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x3a, 0x00, 0x00]);
        lget(b, 4);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 4);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        lget(b, 2);
        c_i32(b, 2);
        b.push(0x6c);
        lset(b, 4);
        pack_str(b, 3, 4);
    })
}

pub(crate) fn emit_from_hex_helper() -> Vec<u8> {
    // 0:hex (i64) -> i64 packed decoded bytes
    // i32 locals: 1:ptr, 2:len, 3:out_len, 4:out, 5:i, 6:hi, 7:lo
    emit_fn(7, 0, |b| {
        unpack_str(b, 0, 1, 2);
        lget(b, 2);
        c_i32(b, 1);
        b.push(0x76);
        lset(b, 3);
        lget(b, 3);
        call(b, FN_ALLOC);
        lset(b, 4);
        c_i32(b, 0);
        lset(b, 5);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 5);
        lget(b, 3);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        for (off, dst) in [(0i64, 6u32), (1, 7)] {
            lget(b, 1);
            lget(b, 5);
            c_i32(b, 1);
            b.push(0x74);
            b.push(0x6a);
            if off == 1 {
                c_i32(b, 1);
                b.push(0x6a);
            }
            b.extend_from_slice(&[0x2d, 0x00, 0x00]);
            lset(b, dst);
            // if dst >= 'a' { dst - 87 } else if dst >= 'A' { dst - 55 } else { dst - 48 }
            lget(b, dst);
            c_i32(b, 97);
            b.push(0x4f);
            b.extend_from_slice(&[0x04, 0x7f]);
            lget(b, dst);
            c_i32(b, 87);
            b.push(0x6b);
            b.push(0x05);
            lget(b, dst);
            c_i32(b, 65);
            b.push(0x4f);
            b.extend_from_slice(&[0x04, 0x7f]);
            lget(b, dst);
            c_i32(b, 55);
            b.push(0x6b);
            b.push(0x05);
            lget(b, dst);
            c_i32(b, 48);
            b.push(0x6b);
            b.extend_from_slice(&[0x0b, 0x0b]);
            lset(b, dst);
        }
        lget(b, 4);
        lget(b, 5);
        b.push(0x6a);
        lget(b, 6);
        c_i32(b, 4);
        b.push(0x74);
        lget(b, 7);
        b.push(0x72);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        lget(b, 5);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 5);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        pack_str(b, 4, 3);
    })
}

pub(crate) fn emit_pqc_sha3_256_helper() -> Vec<u8> {
    // 0:s(i64) -> i64
    // i32 locals: 1:ptr, 2:len, 3:out32
    emit_fn(3, 0, |b| {
        unpack_str(b, 0, 1, 2);
        c_i32(b, 32);
        call(b, FN_ALLOC);
        lset(b, 3);
        lget(b, 1);
        lget(b, 2);
        c_i32(b, 0x06);
        lget(b, 3);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);
        c_i32(b, 32);
        lset(b, 2);
        pack_str(b, 3, 2);
        call(b, FN_TO_HEX);
    })
}

pub(crate) fn emit_pqc_kdf_helper(prefix_ptr: u32) -> Vec<u8> {
    // 0:ikm(i64), 1:ctx(i64) -> i64
    // i32 locals: 2:ip, 3:il, 4:cp, 5:cl, 6:buf, 7:out32, 8:idx, 9:pp
    emit_fn(8, 0, |b| {
        unpack_str(b, 0, 2, 3);
        unpack_str(b, 1, 4, 5);
        c_i32(b, 24);
        lget(b, 5);
        b.push(0x6a);
        lget(b, 3);
        b.push(0x6a);
        call(b, FN_ALLOC);
        lset(b, 6);
        c_i32(b, prefix_ptr as i64);
        lset(b, 9);
        c_i32(b, 16);
        lset(b, 7);
        emit_memcpy(b, 6, None, 9, 7, 8);
        // write i64(cl) at buf + 16
        lget(b, 6);
        lget(b, 5);
        b.push(0xad);
        b.extend_from_slice(&[0x37, 0x03, 16]);
        // copy ctx at buf + 24
        lget(b, 6);
        c_i32(b, 24);
        b.push(0x6a);
        lset(b, 9);
        emit_memcpy(b, 9, None, 4, 5, 8);
        // copy ikm at buf + 24 + cl
        lget(b, 9);
        lget(b, 5);
        b.push(0x6a);
        lset(b, 9);
        emit_memcpy(b, 9, None, 2, 3, 8);

        c_i32(b, 32);
        call(b, FN_ALLOC);
        lset(b, 7);
        lget(b, 6);
        c_i32(b, 24);
        lget(b, 5);
        b.push(0x6a);
        lget(b, 3);
        b.push(0x6a);
        c_i32(b, 0x1f);
        lget(b, 7);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);
        c_i32(b, 32);
        lset(b, 8);
        pack_str(b, 7, 8);
        call(b, FN_TO_HEX);
    })
}

pub(crate) fn emit_pqc_aead_subkey_helper(enc_prefix: u32, mac_prefix: u32) -> Vec<u8> {
    // 0:key(i64), 1:nonce(i64), 2:is_mac(i32) -> i64 packed 32B subkey
    // i32 locals: 3:kp, 4:kl, 5:np, 6:nl, 7:buf, 8:out32, 9:idx, 10:tmp
    emit_fn(8, 0, |b| {
        unpack_str(b, 0, 3, 4);
        unpack_str(b, 1, 5, 6);
        c_i32(b, 22);
        lget(b, 6);
        b.push(0x6a);
        lget(b, 4);
        b.push(0x6a);
        call(b, FN_ALLOC);
        lset(b, 7);
        c_i32(b, mac_prefix as i64);
        c_i32(b, enc_prefix as i64);
        lget(b, 2);
        b.push(0x1b);
        lset(b, 10);
        c_i32(b, 14);
        lset(b, 8);
        emit_memcpy(b, 7, None, 10, 8, 9);
        lget(b, 7);
        lget(b, 6);
        b.push(0xad);
        b.extend_from_slice(&[0x37, 0x03, 14]);
        lget(b, 7);
        c_i32(b, 22);
        b.push(0x6a);
        lset(b, 10);
        emit_memcpy(b, 10, None, 5, 6, 9);
        lget(b, 10);
        lget(b, 6);
        b.push(0x6a);
        lset(b, 10);
        emit_memcpy(b, 10, None, 3, 4, 9);

        c_i32(b, 32);
        call(b, FN_ALLOC);
        lset(b, 8);
        lget(b, 7);
        c_i32(b, 22);
        lget(b, 6);
        b.push(0x6a);
        lget(b, 4);
        b.push(0x6a);
        c_i32(b, 0x06);
        lget(b, 8);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);
        c_i32(b, 32);
        lset(b, 9);
        pack_str(b, 8, 9);
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_aead_mac_compute(
    b: &mut Vec<u8>,
    mp: u32,
    ad_locs: Option<(u32, u32)>,
    np: u32,
    nl: u32,
    ctp: u32,
    ctl: u32,
    mac_in: u32,
    mac_len: u32,
    cur: u32,
    idx: u32,
    out_tag32: u32,
) {
    // mac_len = 48 + nl + ctl + (16 + al if with_ad)
    c_i32(b, if ad_locs.is_some() { 64 } else { 48 });
    lget(b, nl);
    b.push(0x6a);
    lget(b, ctl);
    b.push(0x6a);
    if let Some((_, al)) = ad_locs {
        lget(b, al);
        b.push(0x6a);
    }
    b.push(0x22);
    write_uleb(b, mac_len);
    call(b, FN_ALLOC);
    lset(b, mac_in);

    // copy mac_key (32 bytes)
    c_i32(b, 32);
    lset(b, cur);
    emit_memcpy(b, mac_in, None, mp, cur, idx);
    lget(b, mac_in);
    c_i32(b, 32);
    b.push(0x6a);
    lset(b, cur);

    if let Some((ap, al)) = ad_locs {
        // "VYAK-AD\0" (le u64) + u64(al) + ad
        lget(b, cur);
        c_i64(b, 0x0044_412d_4b41_5956_u64 as i64);
        b.extend_from_slice(&[0x37, 0x00, 0]);
        lget(b, cur);
        c_i32(b, 8);
        b.push(0x6a);
        lget(b, al);
        b.push(0xad);
        b.extend_from_slice(&[0x37, 0x00, 0]);
        lget(b, cur);
        c_i32(b, 16);
        b.push(0x6a);
        lset(b, cur);
        emit_memcpy(b, cur, None, ap, al, idx);
        lget(b, cur);
        lget(b, al);
        b.push(0x6a);
        lset(b, cur);
    }

    // u64(nl) + nonce + u64(ctl) + ct
    lget(b, cur);
    lget(b, nl);
    b.push(0xad);
    b.extend_from_slice(&[0x37, 0x00, 0]);
    lget(b, cur);
    c_i32(b, 8);
    b.push(0x6a);
    lset(b, cur);
    emit_memcpy(b, cur, None, np, nl, idx);
    lget(b, cur);
    lget(b, nl);
    b.push(0x6a);
    b.push(0x22);
    write_uleb(b, cur);
    lget(b, ctl);
    b.push(0xad);
    b.extend_from_slice(&[0x37, 0x00, 0]);
    lget(b, cur);
    c_i32(b, 8);
    b.push(0x6a);
    lset(b, cur);
    emit_memcpy(b, cur, None, ctp, ctl, idx);

    c_i32(b, 32);
    call(b, FN_ALLOC);
    lset(b, out_tag32);
    lget(b, mac_in);
    lget(b, mac_len);
    c_i32(b, 0x06);
    lget(b, out_tag32);
    c_i32(b, 32);
    call(b, FN_KECCAK_SPONGE);
    b.push(0x1a);
}

pub(crate) fn emit_pqc_aead_seal_helper(with_ad: bool) -> Vec<u8> {
    // 0:key, 1:nonce, [2:ad,] pt -> i64 "<ct_hex>:<tag_hex>"
    let pt_p = if with_ad { 3 } else { 2 };
    let b0 = pt_p + 1;
    let (pp, pl, np, nl, ct, ks, i, mac_in, tag32, ep, mp, out, cth, th, mac_len) = (
        b0,
        b0 + 1,
        b0 + 2,
        b0 + 3,
        b0 + 4,
        b0 + 5,
        b0 + 6,
        b0 + 7,
        b0 + 8,
        b0 + 9,
        b0 + 10,
        b0 + 11,
        b0 + 12,
        b0 + 13,
        b0 + 14,
    );
    let extra_i32 = if with_ad { 17 } else { 15 };
    let (ap, al) = (b0 + 15, b0 + 16);
    let ct_hex = b0 + extra_i32;
    let tag_hex = ct_hex + 1;
    emit_fn(extra_i32, 2, |b| {
        unpack_str(b, pt_p, pp, pl);
        unpack_str(b, 1, np, nl);
        let ad_locs = if with_ad {
            unpack_str(b, 2, ap, al);
            Some((ap, al))
        } else {
            None
        };
        lget(b, 0);
        lget(b, 1);
        c_i32(b, 0);
        call(b, FN_PQC_AEAD_SUBKEY);
        c_i64(b, 32);
        b.push(0x88);
        b.push(0xa7);
        lset(b, ep);

        lget(b, 0);
        lget(b, 1);
        c_i32(b, 1);
        call(b, FN_PQC_AEAD_SUBKEY);
        c_i64(b, 32);
        b.push(0x88);
        b.push(0xa7);
        lset(b, mp);

        // ks = shake256(enc_key, 32, 0x1f, pl); ct[i] = pt[i] ^ ks[i]
        lget(b, pl);
        call(b, FN_ALLOC);
        lset(b, ct);
        lget(b, pl);
        call(b, FN_ALLOC);
        lset(b, ks);
        lget(b, ep);
        c_i32(b, 32);
        c_i32(b, 0x1f);
        lget(b, ks);
        lget(b, pl);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);
        c_i32(b, 0);
        lset(b, i);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, i);
        lget(b, pl);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, ct);
        lget(b, i);
        b.push(0x6a);
        lget(b, pp);
        lget(b, i);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lget(b, ks);
        lget(b, i);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x73, 0x3a, 0x00, 0x00]);
        lget(b, i);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, i);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        emit_aead_mac_compute(
            b, mp, ad_locs, np, nl, ct, pl, mac_in, mac_len, out, i, tag32,
        );

        pack_str(b, ct, pl);
        call(b, FN_TO_HEX);
        lset(b, ct_hex);
        c_i32(b, 32);
        lset(b, out);
        pack_str(b, tag32, out);
        call(b, FN_TO_HEX);
        lset(b, tag_hex);

        // join "<ct_hex>:<tag_hex>"
        unpack_str(b, ct_hex, cth, out);
        unpack_str(b, tag_hex, th, ep);
        lget(b, out);
        c_i32(b, 65);
        b.push(0x6a);
        call(b, FN_ALLOC);
        lset(b, ks);
        emit_memcpy(b, ks, None, cth, out, i);
        lget(b, ks);
        lget(b, out);
        b.push(0x6a);
        c_i32(b, b':' as i64);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        lget(b, ks);
        lget(b, out);
        b.push(0x6a);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, mp);
        emit_memcpy(b, mp, None, th, ep, i);
        lget(b, out);
        c_i32(b, 65);
        b.push(0x6a);
        lset(b, out);
        pack_str(b, ks, out);
    })
}

fn emit_split_colon(b: &mut Vec<u8>, sp: u32, sl: u32, idx: u32, colon: u32) {
    lget(b, sl);
    lset(b, colon);
    c_i32(b, 0);
    lset(b, idx);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    lget(b, idx);
    lget(b, sl);
    b.push(0x4f);
    b.extend_from_slice(&[0x0d, 0x01]);
    lget(b, sp);
    lget(b, idx);
    b.push(0x6a);
    b.extend_from_slice(&[0x2d, 0x00, 0x00]);
    c_i32(b, b':' as i64);
    b.push(0x46);
    b.extend_from_slice(&[0x04, 0x40]);
    lget(b, idx);
    lset(b, colon);
    b.extend_from_slice(&[0x0c, 0x02, 0x0b]);
    lget(b, idx);
    c_i32(b, 1);
    b.push(0x6a);
    lset(b, idx);
    b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
}

pub(crate) fn emit_pqc_aead_verify_helper(with_ad: bool) -> Vec<u8> {
    // 0:key, 1:nonce, [2:ad,] sealed -> i64 (0 or 1)
    let s_p = if with_ad { 3 } else { 2 };
    let b0 = s_p + 1;
    let (sp, sl, col, idx, ctp, ctl, np, nl, mp, mac_in, exp32, tmp, mac_len) = (
        b0,
        b0 + 1,
        b0 + 2,
        b0 + 3,
        b0 + 4,
        b0 + 5,
        b0 + 6,
        b0 + 7,
        b0 + 8,
        b0 + 9,
        b0 + 10,
        b0 + 11,
        b0 + 12,
    );
    let extra_i32 = if with_ad { 15 } else { 13 };
    let (ap, al) = (b0 + 13, b0 + 14);
    let (ct_bytes, tag_bytes, exp_packed) =
        (b0 + extra_i32, b0 + extra_i32 + 1, b0 + extra_i32 + 2);
    emit_fn(extra_i32, 3, |b| {
        unpack_str(b, s_p, sp, sl);
        emit_split_colon(b, sp, sl, idx, col);
        // if col == sl || (sl - col - 1) != 64 { return 0 }
        lget(b, col);
        lget(b, sl);
        b.push(0x46);
        lget(b, sl);
        lget(b, col);
        b.push(0x6b);
        c_i32(b, 1);
        b.push(0x6b);
        c_i32(b, 64);
        b.push(0x47);
        b.push(0x72);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i64(b, 0);
        b.push(0x0f);
        b.push(0x0b);

        pack_str(b, sp, col);
        call(b, FN_FROM_HEX);
        lset(b, ct_bytes);
        unpack_str(b, ct_bytes, ctp, ctl);

        lget(b, sp);
        lget(b, col);
        b.push(0x6a);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, tmp);
        c_i32(b, 64);
        lset(b, idx);
        pack_str(b, tmp, idx);
        call(b, FN_FROM_HEX);
        lset(b, tag_bytes);

        lget(b, 0);
        lget(b, 1);
        c_i32(b, 1);
        call(b, FN_PQC_AEAD_SUBKEY);
        c_i64(b, 32);
        b.push(0x88);
        b.push(0xa7);
        lset(b, mp);

        unpack_str(b, 1, np, nl);
        let ad_locs = if with_ad {
            unpack_str(b, 2, ap, al);
            Some((ap, al))
        } else {
            None
        };
        emit_aead_mac_compute(
            b, mp, ad_locs, np, nl, ctp, ctl, mac_in, mac_len, tmp, idx, exp32,
        );

        c_i32(b, 32);
        lset(b, tmp);
        pack_str(b, exp32, tmp);
        lset(b, exp_packed);
        lget(b, tag_bytes);
        lget(b, exp_packed);
        call(b, FN_PQC_CT_EQ);
    })
}

pub(crate) fn emit_pqc_aead_open_helper(with_ad: bool) -> Vec<u8> {
    // 0:key, 1:nonce, [2:ad,] sealed -> i64 plaintext
    let s_p = if with_ad { 3 } else { 2 };
    let b0 = s_p + 1;
    let (sp, sl, col, idx, ctp, ctl, ep, ks, pt) = (
        b0,
        b0 + 1,
        b0 + 2,
        b0 + 3,
        b0 + 4,
        b0 + 5,
        b0 + 6,
        b0 + 7,
        b0 + 8,
    );
    let ct_bytes = b0 + 9;
    emit_fn(9, 1, |b| {
        lget(b, 0);
        lget(b, 1);
        if with_ad {
            lget(b, 2);
            lget(b, 3);
            call(b, FN_PQC_AEAD_VERIFY_AD);
        } else {
            lget(b, 2);
            call(b, FN_PQC_AEAD_VERIFY);
        }
        b.push(0x50); // i64.eqz
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);

        unpack_str(b, s_p, sp, sl);
        emit_split_colon(b, sp, sl, idx, col);
        pack_str(b, sp, col);
        call(b, FN_FROM_HEX);
        lset(b, ct_bytes);
        unpack_str(b, ct_bytes, ctp, ctl);

        lget(b, 0);
        lget(b, 1);
        c_i32(b, 0);
        call(b, FN_PQC_AEAD_SUBKEY);
        c_i64(b, 32);
        b.push(0x88);
        b.push(0xa7);
        lset(b, ep);

        lget(b, ctl);
        call(b, FN_ALLOC);
        lset(b, ks);
        lget(b, ctl);
        call(b, FN_ALLOC);
        lset(b, pt);
        lget(b, ep);
        c_i32(b, 32);
        c_i32(b, 0x1f);
        lget(b, ks);
        lget(b, ctl);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        c_i32(b, 0);
        lset(b, idx);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, idx);
        lget(b, ctl);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, pt);
        lget(b, idx);
        b.push(0x6a);
        lget(b, ctp);
        lget(b, idx);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lget(b, ks);
        lget(b, idx);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x73, 0x3a, 0x00, 0x00]);
        lget(b, idx);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, idx);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        pack_str(b, pt, ctl);
    })
}

pub(crate) fn emit_str_contains_helper() -> Vec<u8> {
    // 0:hay(i64), 1:needle(i64) -> i64 (0 or 1)
    // i32 locals: 2:hp, 3:hl, 4:np, 5:nl, 6:i, 7:j, 8:ok, 9:lim
    emit_fn(8, 0, |b| {
        unpack_str(b, 0, 2, 3);
        unpack_str(b, 1, 4, 5);
        lget(b, 5);
        b.push(0x45); // nl == 0
        b.extend_from_slice(&[0x04, 0x40]);
        c_i64(b, 1);
        b.push(0x0f);
        b.push(0x0b);
        lget(b, 5);
        lget(b, 3);
        b.push(0x4b); // nl > hl
        b.extend_from_slice(&[0x04, 0x40]);
        c_i64(b, 0);
        b.push(0x0f);
        b.push(0x0b);

        lget(b, 3);
        lget(b, 5);
        b.push(0x6b);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 9);
        c_i32(b, 0);
        lset(b, 6);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 6);
        lget(b, 9);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        c_i32(b, 1);
        lset(b, 8);
        c_i32(b, 0);
        lset(b, 7);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 7);
        lget(b, 5);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 2);
        lget(b, 6);
        b.push(0x6a);
        lget(b, 7);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lget(b, 4);
        lget(b, 7);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x47]);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 0);
        lset(b, 8);
        b.extend_from_slice(&[0x0c, 0x02, 0x0b]);
        lget(b, 7);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 7);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        lget(b, 8);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i64(b, 1);
        b.push(0x0f);
        b.push(0x0b);
        lget(b, 6);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 6);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        c_i64(b, 0);
    })
}

pub(crate) fn emit_str_trim_helper() -> Vec<u8> {
    // 0:s -> i64
    // i32 locals: 1:p, 2:l, 3:start, 4:end, 5:ch
    emit_fn(5, 0, |b| {
        unpack_str(b, 0, 1, 2);
        c_i32(b, 0);
        lset(b, 3);
        lget(b, 2);
        lset(b, 4);
        // trim start (space/tab/nl/cr <= 32)
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 3);
        lget(b, 4);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 1);
        lget(b, 3);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lset(b, 5);
        lget(b, 5);
        c_i32(b, 32);
        b.push(0x4b);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 3);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 3);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        // trim end
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 4);
        lget(b, 3);
        b.push(0x4d); // le_u
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 1);
        lget(b, 4);
        c_i32(b, 1);
        b.push(0x6b);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lset(b, 5);
        lget(b, 5);
        c_i32(b, 32);
        b.push(0x4b);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 4);
        c_i32(b, 1);
        b.push(0x6b);
        lset(b, 4);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        lget(b, 1);
        lget(b, 3);
        b.push(0x6a);
        lset(b, 1);
        lget(b, 4);
        lget(b, 3);
        b.push(0x6b);
        lset(b, 2);
        pack_str(b, 1, 2);
    })
}

pub(crate) fn emit_str_split_helper() -> Vec<u8> {
    // 0:s(i64), 1:sep(i64) -> Vec<str>(i64)
    // i32 locals: 2:sp, 3:sl, 4:dp, 5:dl, 6:start, 7:i, 8:j, 9:eq, 10:ps, 11:pl
    // i64 locals: 12:vec
    emit_fn(10, 1, |b| {
        unpack_str(b, 0, 2, 3);
        unpack_str(b, 1, 4, 5);
        c_i64(b, 4);
        call(b, FN_VEC_NEW);
        lset(b, 12);
        // if dl == 0 -> push whole string as 1 chunk if empty, or each byte
        c_i32(b, 0);
        lset(b, 6);
        c_i32(b, 0);
        lset(b, 7);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 7);
        lget(b, 5);
        b.push(0x6a);
        lget(b, 3);
        b.push(0x4b); // i + dl > sl
        b.extend_from_slice(&[0x0d, 0x01]);
        c_i32(b, 1);
        lset(b, 9);
        c_i32(b, 0);
        lset(b, 8);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 8);
        lget(b, 5);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 2);
        lget(b, 7);
        b.push(0x6a);
        lget(b, 8);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lget(b, 4);
        lget(b, 8);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x47]);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 0);
        lset(b, 9);
        b.extend_from_slice(&[0x0c, 0x02, 0x0b]);
        lget(b, 8);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 8);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        lget(b, 9);
        lget(b, 5);
        c_i32(b, 0);
        b.push(0x4b); // dl > 0
        b.push(0x71);
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 2);
        lget(b, 6);
        b.push(0x6a);
        lset(b, 10);
        lget(b, 7);
        lget(b, 6);
        b.push(0x6b);
        lset(b, 11);
        lget(b, 12);
        pack_str(b, 10, 11);
        call(b, FN_VEC_PUSH);
        lget(b, 7);
        lget(b, 5);
        b.push(0x6a);
        lset(b, 6);
        lget(b, 6);
        lset(b, 7);
        b.extend_from_slice(&[0x0c, 0x01, 0x0b]);
        lget(b, 7);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 7);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        // trailing slice [start..sl]
        lget(b, 2);
        lget(b, 6);
        b.push(0x6a);
        lset(b, 10);
        lget(b, 3);
        lget(b, 6);
        b.push(0x6b);
        lset(b, 11);
        lget(b, 12);
        pack_str(b, 10, 11);
        call(b, FN_VEC_PUSH);
        lget(b, 12);
    })
}

pub(crate) fn emit_parse_i64_helper() -> Vec<u8> {
    // 0:s(i64) -> i64
    // i32 locals: 1:p, 2:l, 3:i, 4:neg, 5:ch
    // i64 locals: 6:acc
    emit_fn(5, 1, |b| {
        unpack_str(b, 0, 1, 2);
        c_i32(b, 0);
        lset(b, 3);
        c_i32(b, 0);
        lset(b, 4);
        c_i64(b, 0);
        lset(b, 6);
        // skip leading whitespace
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 3);
        lget(b, 2);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 1);
        lget(b, 3);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        c_i32(b, 32);
        b.push(0x4b);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 3);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 3);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        lget(b, 3);
        lget(b, 2);
        b.push(0x49);
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 1);
        lget(b, 3);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        c_i32(b, b'-' as i64);
        b.push(0x46);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 1);
        lset(b, 4);
        lget(b, 3);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 3);
        b.extend_from_slice(&[0x0b, 0x0b]);

        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 3);
        lget(b, 2);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 1);
        lget(b, 3);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lset(b, 5);
        lget(b, 5);
        c_i32(b, b'0' as i64);
        b.push(0x49);
        lget(b, 5);
        c_i32(b, b'9' as i64);
        b.push(0x4b);
        b.push(0x72);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 6);
        c_i64(b, 10);
        b.push(0x7e); // mul
        lget(b, 5);
        c_i32(b, b'0' as i64);
        b.push(0x6b);
        b.push(0xad);
        b.push(0x7c); // add
        lset(b, 6);
        lget(b, 3);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 3);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        c_i64(b, 0);
        lget(b, 6);
        b.push(0x7d); // -acc
        lget(b, 6);
        lget(b, 4);
        b.push(0x1b);
    })
}

pub(crate) fn emit_i64_to_str_helper() -> Vec<u8> {
    // 0:n(i64) -> i64
    // i32 locals: 1:buf, 2:pos, 3:len, 4:neg
    // i64 locals: 5:u, 6:d
    emit_fn(4, 2, |b| {
        c_i32(b, 24);
        call(b, FN_ALLOC);
        lset(b, 1);
        c_i32(b, 24);
        lset(b, 2);
        lget(b, 0);
        c_i64(b, 0);
        b.push(0x51); // n == 0
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 1);
        c_i32(b, b'0' as i64);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        c_i32(b, 1);
        lset(b, 3);
        pack_str(b, 1, 3);
        b.push(0x0f);
        b.push(0x0b);

        lget(b, 0);
        c_i64(b, 0);
        b.push(0x53); // n < 0
        b.push(0x22);
        write_uleb(b, 4);
        b.extend_from_slice(&[0x04, 0x7e]);
        c_i64(b, 0);
        lget(b, 0);
        b.push(0x7d);
        b.push(0x05);
        lget(b, 0);
        b.push(0x0b);
        lset(b, 5);

        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 5);
        b.push(0x50);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 2);
        c_i32(b, 1);
        b.push(0x6b);
        lset(b, 2);
        lget(b, 1);
        lget(b, 2);
        b.push(0x6a);
        lget(b, 5);
        c_i64(b, 10);
        b.push(0x82); // i64.rem_u
        b.push(0xa7);
        c_i32(b, b'0' as i64);
        b.push(0x6a);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        lget(b, 5);
        c_i64(b, 10);
        b.push(0x80); // i64.div_u
        lset(b, 5);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        lget(b, 4);
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 2);
        c_i32(b, 1);
        b.push(0x6b);
        lset(b, 2);
        lget(b, 1);
        lget(b, 2);
        b.push(0x6a);
        c_i32(b, b'-' as i64);
        b.extend_from_slice(&[0x3a, 0x00, 0x00, 0x0b]);

        lget(b, 1);
        lget(b, 2);
        b.push(0x6a);
        lset(b, 1);
        c_i32(b, 24);
        lget(b, 2);
        b.push(0x6b);
        lset(b, 3);
        pack_str(b, 1, 3);
    })
}

pub(crate) fn emit_f64_to_str_helper(
    nan: (u32, u32),
    inf: (u32, u32),
    ninf: (u32, u32),
    zero_f: (u32, u32),
) -> Vec<u8> {
    // 0:val(f64) -> i64
    // i32 locals: 1:buf, 2:pos, 3:int_ptr, 4:int_len, 5:i, 6:idx, 7:frac_end
    // i64 locals: 8:ipart, 9:fpart, 10:int_packed
    emit_fn(7, 3, |b| {
        let emit_static = |b: &mut Vec<u8>, s: (u32, u32)| {
            c_i64(b, (i64::from(s.0) << 32) | i64::from(s.1));
            b.push(0x0f);
            b.push(0x0b);
        };

        // NaN
        lget(b, 0);
        lget(b, 0);
        b.extend_from_slice(&[0x62, 0x04, 0x40]);
        emit_static(b, nan);

        // 0.0 / -0.0
        lget(b, 0);
        b.push(0x44);
        b.extend_from_slice(&0.0f64.to_le_bytes());
        b.extend_from_slice(&[0x61, 0x04, 0x40]);
        emit_static(b, zero_f);

        // +inf
        lget(b, 0);
        b.push(0x44);
        b.extend_from_slice(&f64::INFINITY.to_le_bytes());
        b.extend_from_slice(&[0x61, 0x04, 0x40]);
        emit_static(b, inf);

        // -inf
        lget(b, 0);
        b.push(0x44);
        b.extend_from_slice(&f64::NEG_INFINITY.to_le_bytes());
        b.extend_from_slice(&[0x61, 0x04, 0x40]);
        emit_static(b, ninf);

        // buf = alloc(48), pos = 0
        c_i32(b, 48);
        call(b, FN_ALLOC);
        lset(b, 1);
        c_i32(b, 0);
        lset(b, 2);

        // if val < 0.0 { buf[0] = '-'; pos = 1; val = -val; }
        lget(b, 0);
        b.push(0x44);
        b.extend_from_slice(&0.0f64.to_le_bytes());
        b.extend_from_slice(&[0x63, 0x04, 0x40]);
        lget(b, 1);
        c_i32(b, b'-' as i64);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        c_i32(b, 1);
        lset(b, 2);
        lget(b, 0);
        b.push(0x9a); // f64.neg
        lset(b, 0);
        b.push(0x0b);

        // ipart = trunc(val), fpart = trunc((val - ipart) * 1e6 + 0.5)
        lget(b, 0);
        b.push(0xb0);
        lset(b, 8);
        lget(b, 0);
        lget(b, 8);
        b.push(0xb9);
        b.push(0xa1);
        b.push(0x44);
        b.extend_from_slice(&1_000_000.0f64.to_le_bytes());
        b.push(0xa2);
        b.push(0x44);
        b.extend_from_slice(&0.5f64.to_le_bytes());
        b.push(0xa0);
        b.push(0xb0);
        lset(b, 9);

        // carry rounding overflow from fractional digits into ipart
        lget(b, 9);
        c_i64(b, 1_000_000);
        b.extend_from_slice(&[0x59, 0x04, 0x40]);
        lget(b, 9);
        c_i64(b, 1_000_000);
        b.push(0x7d);
        lset(b, 9);
        lget(b, 8);
        c_i64(b, 1);
        b.push(0x7c);
        lset(b, 8);
        b.push(0x0b);

        // append i64_to_str(ipart) into buf[pos..]
        lget(b, 8);
        call(b, FN_I64_TO_STR);
        lset(b, 10);
        unpack_str(b, 10, 3, 4);
        c_i32(b, 0);
        lset(b, 5);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 5);
        lget(b, 4);
        b.extend_from_slice(&[0x4e, 0x0d, 0x01]);
        lget(b, 1);
        lget(b, 2);
        b.push(0x6a);
        lget(b, 5);
        b.push(0x6a);
        lget(b, 3);
        lget(b, 5);
        b.extend_from_slice(&[0x6a, 0x2d, 0x00, 0x00, 0x3a, 0x00, 0x00]);
        lget(b, 5);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 5);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        lget(b, 2);
        lget(b, 4);
        b.push(0x6a);
        lset(b, 2);

        // buf[pos] = '.'; pos += 1;
        lget(b, 1);
        lget(b, 2);
        b.push(0x6a);
        c_i32(b, b'.' as i64);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        lget(b, 2);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 2);

        // write 6 fractional digits backward from pos+5 down to pos
        lget(b, 2);
        c_i32(b, 6);
        b.push(0x6a);
        lset(b, 6);
        b.extend_from_slice(&[0x03, 0x40]);
        lget(b, 6);
        c_i32(b, 1);
        b.push(0x6b);
        lset(b, 6);
        lget(b, 1);
        lget(b, 6);
        b.push(0x6a);
        lget(b, 9);
        c_i64(b, 10);
        b.push(0x81);
        b.push(0xa7);
        c_i32(b, b'0' as i64);
        b.extend_from_slice(&[0x6a, 0x3a, 0x00, 0x00]);
        lget(b, 9);
        c_i64(b, 10);
        b.push(0x7f);
        lset(b, 9);
        lget(b, 6);
        lget(b, 2);
        b.extend_from_slice(&[0x4a, 0x0d, 0x00, 0x0b]);

        // trim trailing '0's keeping at least 1 digit after '.'
        lget(b, 2);
        c_i32(b, 6);
        b.push(0x6a);
        lset(b, 7);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 7);
        lget(b, 2);
        c_i32(b, 1);
        b.push(0x6a);
        b.extend_from_slice(&[0x4c, 0x0d, 0x01]);
        lget(b, 1);
        lget(b, 7);
        c_i32(b, 1);
        b.push(0x6b);
        b.extend_from_slice(&[0x6a, 0x2d, 0x00, 0x00]);
        c_i32(b, b'0' as i64);
        b.extend_from_slice(&[0x47, 0x0d, 0x01]);
        lget(b, 7);
        c_i32(b, 1);
        b.push(0x6b);
        lset(b, 7);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        pack_str(b, 1, 7);
    })
}

pub(crate) fn emit_pqc_hmac_sha3_256_helper() -> Vec<u8> {
    // 0:key(i64), 1:msg(i64) -> i64 hex digest
    // i32 locals: 2:kp, 3:kl, 4:mp, 5:ml, 6:kblk, 7:in_buf, 8:out_buf, 9:i, 10:ihash, 11:ohash
    emit_fn(10, 0, |b| {
        unpack_str(b, 0, 2, 3);
        unpack_str(b, 1, 4, 5);
        c_i32(b, 136);
        call(b, FN_ALLOC);
        lset(b, 6);
        // zero kblk[0..136]
        c_i32(b, 0);
        lset(b, 9);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 9);
        c_i32(b, 136);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 6);
        lget(b, 9);
        b.push(0x6a);
        c_i32(b, 0);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        lget(b, 9);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 9);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        // if kl > 136 { sha3_256(key, kl, kblk, 32) } else { memcpy(kblk, kp, kl) }
        lget(b, 3);
        c_i32(b, 136);
        b.push(0x4b);
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 2);
        lget(b, 3);
        c_i32(b, 0x06);
        lget(b, 6);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);
        b.push(0x05);
        emit_memcpy(b, 6, None, 2, 3, 9);
        b.push(0x0b);

        // inner = alloc(136 + ml); inner[0..136] = kblk[i] ^ 0x36; copy msg
        c_i32(b, 136);
        lget(b, 5);
        b.push(0x6a);
        call(b, FN_ALLOC);
        lset(b, 7);
        c_i32(b, 0);
        lset(b, 9);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 9);
        c_i32(b, 136);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 7);
        lget(b, 9);
        b.push(0x6a);
        lget(b, 6);
        lget(b, 9);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        c_i32(b, 0x36);
        b.push(0x73);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        lget(b, 9);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 9);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        c_i32(b, 136);
        lset(b, 10);
        emit_memcpy(b, 7, Some(10), 4, 5, 9);
        c_i32(b, 32);
        call(b, FN_ALLOC);
        lset(b, 10);
        lget(b, 7);
        c_i32(b, 136);
        lget(b, 5);
        b.push(0x6a);
        c_i32(b, 0x06);
        lget(b, 10);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        // outer = alloc(168); outer[0..136] = kblk[i] ^ 0x5c; outer[136..168] = ihash
        c_i32(b, 168);
        call(b, FN_ALLOC);
        lset(b, 8);
        c_i32(b, 0);
        lset(b, 9);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 9);
        c_i32(b, 136);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 8);
        lget(b, 9);
        b.push(0x6a);
        lget(b, 6);
        lget(b, 9);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        c_i32(b, 0x5c);
        b.push(0x73);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        lget(b, 9);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 9);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        c_i32(b, 136);
        lset(b, 11);
        c_i32(b, 32);
        lset(b, 3);
        emit_memcpy(b, 8, Some(11), 10, 3, 9);

        c_i32(b, 32);
        call(b, FN_ALLOC);
        lset(b, 11);
        lget(b, 8);
        c_i32(b, 168);
        c_i32(b, 0x06);
        lget(b, 11);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);
        pack_str(b, 11, 3);
        call(b, FN_TO_HEX);
    })
}

pub(crate) fn emit_str_slice_helper() -> Vec<u8> {
    // 0:s(i64), 1:start(i64), 2:end(i64) -> i64
    // i32 locals: 3:p, 4:l, 5:st, 6:en, 7:np, 8:nl
    emit_fn(6, 0, |b| {
        unpack_str(b, 0, 3, 4);
        lget(b, 1);
        c_i64(b, 0);
        b.push(0x53); // start < 0
        lget(b, 2);
        lget(b, 1);
        b.push(0x53); // end < start
        b.push(0x72);
        lget(b, 2);
        lget(b, 4);
        b.push(0xad);
        b.push(0x55); // end > len
        b.push(0x72);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);

        lget(b, 1);
        b.push(0xa7);
        lset(b, 5);
        lget(b, 2);
        b.push(0xa7);
        lset(b, 6);
        lget(b, 3);
        lget(b, 5);
        b.push(0x6a);
        lset(b, 7);
        lget(b, 6);
        lget(b, 5);
        b.push(0x6b);
        lset(b, 8);
        pack_str(b, 7, 8);
    })
}

pub(crate) fn emit_str_index_of_helper() -> Vec<u8> {
    // 0:hay(i64), 1:needle(i64) -> i64
    // i32 locals: 2:hp, 3:hl, 4:np, 5:nl, 6:i, 7:j, 8:ok, 9:lim
    emit_fn(8, 0, |b| {
        unpack_str(b, 0, 2, 3);
        unpack_str(b, 1, 4, 5);
        lget(b, 5);
        b.push(0x45);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i64(b, 0);
        b.push(0x0f);
        b.push(0x0b);
        lget(b, 5);
        lget(b, 3);
        b.push(0x4b);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i64(b, -1);
        b.push(0x0f);
        b.push(0x0b);

        lget(b, 3);
        lget(b, 5);
        b.push(0x6b);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 9);
        c_i32(b, 0);
        lset(b, 6);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 6);
        lget(b, 9);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        c_i32(b, 1);
        lset(b, 8);
        c_i32(b, 0);
        lset(b, 7);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 7);
        lget(b, 5);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 2);
        lget(b, 6);
        b.push(0x6a);
        lget(b, 7);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lget(b, 4);
        lget(b, 7);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x47]);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 0);
        lset(b, 8);
        b.extend_from_slice(&[0x0c, 0x02, 0x0b]);
        lget(b, 7);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 7);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        lget(b, 8);
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 6);
        b.push(0xad);
        b.push(0x0f);
        b.push(0x0b);
        lget(b, 6);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 6);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        c_i64(b, -1);
    })
}

pub(crate) fn emit_bytes_get_helper() -> Vec<u8> {
    // 0:bytes(i64), 1:idx(i64) -> i64
    // i32 locals: 2:p, 3:l, 4:i
    emit_fn(3, 0, |b| {
        unpack_str(b, 0, 2, 3);
        lget(b, 1);
        c_i64(b, 0);
        b.push(0x53);
        lget(b, 1);
        lget(b, 3);
        b.push(0xad);
        b.push(0x5a); // idx >=u len
        b.push(0x72);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);
        lget(b, 1);
        b.push(0xa7);
        lset(b, 4);
        lget(b, 2);
        lget(b, 4);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0xad]);
    })
}

pub(crate) fn emit_bytes_from_hex_helper() -> Vec<u8> {
    // 0:hex(i64) -> i64 decoded bytes (traps exit 101 if odd len or invalid hex)
    // i32 locals: 1:p, 2:l, 3:i, 4:c, 5:ok
    emit_fn(5, 0, |b| {
        unpack_str(b, 0, 1, 2);
        lget(b, 2);
        c_i32(b, 1);
        b.push(0x71); // i32.and
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);

        c_i32(b, 0);
        lset(b, 3);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 3);
        lget(b, 2);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 1);
        lget(b, 3);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lset(b, 4);
        // ('0' <= c <= '9') | ('a' <= c <= 'f') | ('A' <= c <= 'F')
        lget(b, 4);
        c_i32(b, b'0' as i64);
        b.push(0x4f);
        lget(b, 4);
        c_i32(b, b'9' as i64);
        b.push(0x4d);
        b.push(0x71);
        lget(b, 4);
        c_i32(b, b'a' as i64);
        b.push(0x4f);
        lget(b, 4);
        c_i32(b, b'f' as i64);
        b.push(0x4d);
        b.push(0x71);
        b.push(0x72);
        lget(b, 4);
        c_i32(b, b'A' as i64);
        b.push(0x4f);
        lget(b, 4);
        c_i32(b, b'F' as i64);
        b.push(0x4d);
        b.push(0x71);
        b.push(0x72);
        lset(b, 5);
        lget(b, 5);
        b.push(0x45); // i32.eqz
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);

        lget(b, 3);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 3);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        lget(b, 0);
        call(b, FN_FROM_HEX);
    })
}

pub(crate) fn emit_bytes_to_str_helper() -> Vec<u8> {
    // 0:bytes(i64) -> i64 packed str (validates basic UTF-8 lead/continuation structure)
    // i32 locals: 1:p, 2:l, 3:i, 4:c, 5:need, 6:j
    emit_fn(6, 0, |b| {
        unpack_str(b, 0, 1, 2);
        c_i32(b, 0);
        lset(b, 3);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 3);
        lget(b, 2);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 1);
        lget(b, 3);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lset(b, 4);

        // ASCII (< 0x80): fast advance
        lget(b, 4);
        c_i32(b, 0x80);
        b.push(0x49);
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 3);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 3);
        b.extend_from_slice(&[0x0c, 0x01]);
        b.push(0x05);
        // Determine UTF-8 sequence total len in `need` (2, 3, or 4; else trap 101)
        lget(b, 4);
        c_i32(b, 0xc2);
        b.push(0x4f);
        lget(b, 4);
        c_i32(b, 0xdf);
        b.push(0x4d);
        b.push(0x71);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 2);
        lset(b, 5);
        b.push(0x05);
        lget(b, 4);
        c_i32(b, 0xe0);
        b.push(0x4f);
        lget(b, 4);
        c_i32(b, 0xef);
        b.push(0x4d);
        b.push(0x71);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 3);
        lset(b, 5);
        b.push(0x05);
        lget(b, 4);
        c_i32(b, 0xf0);
        b.push(0x4f);
        lget(b, 4);
        c_i32(b, 0xf4);
        b.push(0x4d);
        b.push(0x71);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 4);
        lset(b, 5);
        b.push(0x05);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.extend_from_slice(&[0x0b, 0x0b, 0x0b]);

        // Check bounds: i + need <= l
        lget(b, 3);
        lget(b, 5);
        b.push(0x6a);
        lget(b, 2);
        b.push(0x4b);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);

        // Verify continuation bytes j = 1..need
        c_i32(b, 1);
        lset(b, 6);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 6);
        lget(b, 5);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 1);
        lget(b, 3);
        b.push(0x6a);
        lget(b, 6);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        c_i32(b, 0xc0);
        b.push(0x71);
        c_i32(b, 0x80);
        b.push(0x47);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);
        lget(b, 6);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 6);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        lget(b, 3);
        lget(b, 5);
        b.push(0x6a);
        lset(b, 3);
        b.push(0x0b);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        lget(b, 0);
    })
}

pub(crate) fn emit_str_prefix_suffix_helper(is_suffix: bool) -> Vec<u8> {
    // 0:s(i64), 1:pat(i64) -> i64 (0 or 1)
    // i32 locals: 2:sp, 3:sl, 4:pp, 5:pl, 6:i, 7:off
    emit_fn(6, 0, |b| {
        unpack_str(b, 0, 2, 3);
        unpack_str(b, 1, 4, 5);
        lget(b, 5);
        lget(b, 3);
        b.push(0x4b); // pl > sl
        b.extend_from_slice(&[0x04, 0x40]);
        c_i64(b, 0);
        b.push(0x0f);
        b.push(0x0b);

        if is_suffix {
            lget(b, 3);
            lget(b, 5);
            b.push(0x6b);
            lset(b, 7);
        } else {
            c_i32(b, 0);
            lset(b, 7);
        }

        c_i32(b, 0);
        lset(b, 6);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 6);
        lget(b, 5);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 2);
        lget(b, 7);
        b.push(0x6a);
        lget(b, 6);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lget(b, 4);
        lget(b, 6);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x47]);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i64(b, 0);
        b.push(0x0f);
        b.push(0x0b);
        lget(b, 6);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 6);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        c_i64(b, 1);
    })
}

pub(crate) fn emit_str_replace_helper() -> Vec<u8> {
    // 0:s(i64), 1:from(i64), 2:to(i64) -> i64
    // i32 locals: 3:sp, 4:sl, 5:fp, 6:fl, 7:tp, 8:tl, 9:pos, 10:j, 11:cnt, 12:ok, 13:out, 14:w, 15:out_len
    emit_fn(13, 0, |b| {
        unpack_str(b, 0, 3, 4);
        unpack_str(b, 1, 5, 6);
        unpack_str(b, 2, 7, 8);
        lget(b, 6);
        b.push(0x45); // fl == 0
        lget(b, 6);
        lget(b, 4);
        b.push(0x4b); // fl > sl
        b.push(0x72);
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 0);
        b.push(0x0f);
        b.push(0x0b);

        // Pass 1: count non-overlapping occurrences
        c_i32(b, 0);
        lset(b, 9);
        c_i32(b, 0);
        lset(b, 11);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 9);
        lget(b, 6);
        b.push(0x6a);
        lget(b, 4);
        b.push(0x4b); // pos + fl > sl
        b.extend_from_slice(&[0x0d, 0x01]);

        c_i32(b, 1);
        lset(b, 12);
        c_i32(b, 0);
        lset(b, 10);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 10);
        lget(b, 6);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 3);
        lget(b, 9);
        b.push(0x6a);
        lget(b, 10);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lget(b, 5);
        lget(b, 10);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x47]);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 0);
        lset(b, 12);
        b.extend_from_slice(&[0x0c, 0x02, 0x0b]);
        lget(b, 10);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 10);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        lget(b, 12);
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 11);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 11);
        lget(b, 9);
        lget(b, 6);
        b.push(0x6a);
        lset(b, 9);
        b.push(0x05);
        lget(b, 9);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 9);
        b.push(0x0b);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        lget(b, 11);
        b.push(0x45); // cnt == 0
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 0);
        b.push(0x0f);
        b.push(0x0b);

        // out_len = sl + cnt * tl - cnt * fl
        lget(b, 4);
        lget(b, 11);
        lget(b, 8);
        b.push(0x6c);
        b.push(0x6a);
        lget(b, 11);
        lget(b, 6);
        b.push(0x6c);
        b.push(0x6b);
        b.push(0x22);
        write_uleb(b, 15);
        call(b, FN_ALLOC);
        lset(b, 13);

        // Pass 2: build replaced string
        c_i32(b, 0);
        lset(b, 9);
        c_i32(b, 0);
        lset(b, 14);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 9);
        lget(b, 4);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);

        c_i32(b, 0);
        lset(b, 12);
        lget(b, 9);
        lget(b, 6);
        b.push(0x6a);
        lget(b, 4);
        b.push(0x4d); // pos + fl <= sl
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 1);
        lset(b, 12);
        c_i32(b, 0);
        lset(b, 10);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 10);
        lget(b, 6);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 3);
        lget(b, 9);
        b.push(0x6a);
        lget(b, 10);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lget(b, 5);
        lget(b, 10);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x47]);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 0);
        lset(b, 12);
        b.extend_from_slice(&[0x0c, 0x02, 0x0b]);
        lget(b, 10);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 10);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        b.push(0x0b);

        lget(b, 12);
        b.extend_from_slice(&[0x04, 0x40]);
        emit_memcpy(b, 13, Some(14), 7, 8, 10);
        lget(b, 14);
        lget(b, 8);
        b.push(0x6a);
        lset(b, 14);
        lget(b, 9);
        lget(b, 6);
        b.push(0x6a);
        lset(b, 9);
        b.push(0x05);
        lget(b, 13);
        lget(b, 14);
        b.push(0x6a);
        lget(b, 3);
        lget(b, 9);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x3a, 0x00, 0x00]);
        lget(b, 14);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 14);
        lget(b, 9);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 9);
        b.push(0x0b);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        pack_str(b, 13, 15);
    })
}

pub(crate) fn emit_json_set_helper() -> Vec<u8> {
    // 0:obj(i64), 1:key(i64), 2:raw_val(i64) -> i64 updated JSON object
    // i32 locals: 3:op, 4:oend, 5:p, 6:qkp, 7:qkl, 8:vp, 9:vl, 10:ks, 11:ke, 12:evs, 13:eve,
    //             14:i, 15:eq, 16:out, 17:out_len, 18:tmp, 19:rem
    // i64 locals: 20:qkey
    emit_fn(17, 1, |b| {
        // Validate both obj and raw_val
        lget(b, 0);
        call(b, FN_JSON_VALIDATE);
        lget(b, 2);
        call(b, FN_JSON_VALIDATE);
        b.push(0x83); // i64.and
        b.push(0x50); // eqz
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);

        unpack_str(b, 0, 3, 4);
        lget(b, 3);
        lget(b, 4);
        b.push(0x6a);
        lset(b, 4); // oend = op + ol

        // Trim raw_val into (vp, vl)
        unpack_str(b, 2, 8, 9);
        lget(b, 8);
        lget(b, 9);
        b.push(0x6a);
        lset(b, 18); // raw_end
        lget(b, 8);
        lget(b, 18);
        call(b, FN_JSON_SKIP_WS);
        lset(b, 8); // trimmed v_start
        lget(b, 8);
        lget(b, 18);
        call(b, FN_JSON_PARSE_VAL);
        lget(b, 8);
        b.push(0x6b);
        lset(b, 9); // vl = v_end - v_start

        lget(b, 1);
        call(b, FN_JSON_QUOTE);
        lset(b, 20);
        unpack_str(b, 20, 6, 7);

        lget(b, 3);
        lget(b, 4);
        call(b, FN_JSON_SKIP_WS);
        lset(b, 5);
        lget(b, 5);
        lget(b, 4);
        b.push(0x4f);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);
        lget(b, 5);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        c_i32(b, b'{' as i64);
        b.push(0x47);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);

        lget(b, 5);
        c_i32(b, 1);
        b.push(0x6a);
        lget(b, 4);
        call(b, FN_JSON_SKIP_WS);
        lset(b, 5);

        // Empty object `{}` case
        lget(b, 5);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        c_i32(b, b'}' as i64);
        b.push(0x46);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 3);
        lget(b, 7);
        b.push(0x6a);
        lget(b, 9);
        b.push(0x6a);
        b.push(0x22);
        write_uleb(b, 17);
        call(b, FN_ALLOC);
        lset(b, 16);
        lget(b, 16);
        c_i32(b, b'{' as i64);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        c_i32(b, 1);
        lset(b, 18);
        emit_memcpy(b, 16, Some(18), 6, 7, 14);
        lget(b, 16);
        c_i32(b, 1);
        b.push(0x6a);
        lget(b, 7);
        b.push(0x6a);
        b.push(0x22);
        write_uleb(b, 18);
        c_i32(b, b':' as i64);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        lget(b, 18);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 18);
        emit_memcpy(b, 16, Some(18), 8, 9, 14);
        lget(b, 16);
        lget(b, 17);
        c_i32(b, 1);
        b.push(0x6b);
        b.push(0x6a);
        c_i32(b, b'}' as i64);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        pack_str(b, 16, 17);
        b.push(0x0f);
        b.push(0x0b);

        // Scan fields for matching quoted key
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 5);
        lget(b, 4);
        call(b, FN_JSON_SKIP_WS);
        lset(b, 10); // k_start
        lget(b, 10);
        lget(b, 4);
        call(b, FN_JSON_PARSE_VAL);
        lset(b, 11); // k_end
        lget(b, 11);
        lget(b, 4);
        call(b, FN_JSON_SKIP_WS);
        c_i32(b, 1);
        b.push(0x6a);
        lget(b, 4);
        call(b, FN_JSON_SKIP_WS);
        lset(b, 12); // ev_start
        lget(b, 12);
        lget(b, 4);
        call(b, FN_JSON_PARSE_VAL);
        lset(b, 13); // ev_end

        c_i32(b, 0);
        lset(b, 15);
        lget(b, 11);
        lget(b, 10);
        b.push(0x6b);
        lget(b, 7);
        b.push(0x46); // k_len == qkl
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 1);
        lset(b, 15);
        c_i32(b, 0);
        lset(b, 14);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 14);
        lget(b, 7);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 10);
        lget(b, 14);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lget(b, 6);
        lget(b, 14);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00, 0x47]);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 0);
        lset(b, 15);
        b.extend_from_slice(&[0x0c, 0x02, 0x0b]);
        lget(b, 14);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 14);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        b.push(0x0b);

        // Matched: replace [evs..eve] with raw_val
        lget(b, 15);
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 12);
        lget(b, 3);
        b.push(0x6b);
        lset(b, 18); // prefix_len = evs - op
        lget(b, 4);
        lget(b, 13);
        b.push(0x6b);
        lset(b, 19); // suffix_len = oend - eve
        lget(b, 18);
        lget(b, 9);
        b.push(0x6a);
        lget(b, 19);
        b.push(0x6a);
        b.push(0x22);
        write_uleb(b, 17);
        call(b, FN_ALLOC);
        lset(b, 16);
        emit_memcpy(b, 16, None, 3, 18, 14);
        emit_memcpy(b, 16, Some(18), 8, 9, 14);
        lget(b, 18);
        lget(b, 9);
        b.push(0x6a);
        lset(b, 18);
        emit_memcpy(b, 16, Some(18), 13, 19, 14);
        pack_str(b, 16, 17);
        b.push(0x0f);
        b.push(0x0b);

        lget(b, 13);
        lget(b, 4);
        call(b, FN_JSON_SKIP_WS);
        lset(b, 5);
        lget(b, 5);
        lget(b, 4);
        b.push(0x49);
        lget(b, 5);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        c_i32(b, b',' as i64);
        b.push(0x46);
        b.push(0x71);
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 5);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 5);
        b.extend_from_slice(&[0x0c, 0x01]);
        b.push(0x05);
        b.extend_from_slice(&[0x0c, 0x02]);
        b.extend_from_slice(&[0x0b, 0x0b, 0x0b]);

        // Not found: insert `,qkey:val` before `}` at `p`
        lget(b, 5);
        lget(b, 3);
        b.push(0x6b);
        lset(b, 18); // prefix_len = p - op
        lget(b, 4);
        lget(b, 5);
        b.push(0x6b);
        lset(b, 19); // suffix_len = oend - p
        lget(b, 18);
        c_i32(b, 2);
        b.push(0x6a);
        lget(b, 7);
        b.push(0x6a);
        lget(b, 9);
        b.push(0x6a);
        lget(b, 19);
        b.push(0x6a);
        b.push(0x22);
        write_uleb(b, 17);
        call(b, FN_ALLOC);
        lset(b, 16);
        emit_memcpy(b, 16, None, 3, 18, 14);
        lget(b, 16);
        lget(b, 18);
        b.push(0x6a);
        c_i32(b, b',' as i64);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        lget(b, 18);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 18);
        emit_memcpy(b, 16, Some(18), 6, 7, 14);
        lget(b, 18);
        lget(b, 7);
        b.push(0x6a);
        lset(b, 18);
        lget(b, 16);
        lget(b, 18);
        b.push(0x6a);
        c_i32(b, b':' as i64);
        b.extend_from_slice(&[0x3a, 0x00, 0x00]);
        lget(b, 18);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 18);
        emit_memcpy(b, 16, Some(18), 8, 9, 14);
        lget(b, 18);
        lget(b, 9);
        b.push(0x6a);
        lset(b, 18);
        emit_memcpy(b, 16, Some(18), 5, 19, 14);
        pack_str(b, 16, 17);
    })
}

pub(crate) fn emit_vec_pop_helper() -> Vec<u8> {
    // 0:vec(i64) -> i64 popped value (traps exit 101 if empty)
    // i32 locals: 1:h, 2:buf
    // i64 locals: 3:new_len
    emit_fn(2, 1, |b| {
        lget(b, 0);
        b.push(0xa7);
        lset(b, 1);
        lget(b, 1);
        b.extend_from_slice(&[0x29, 0x03, 0x00]); // len
        b.push(0x22);
        write_uleb(b, 3);
        b.push(0x50); // len == 0
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);

        lget(b, 3);
        c_i64(b, 1);
        b.push(0x7d); // sub
        lset(b, 3);
        lget(b, 1);
        lget(b, 3);
        b.extend_from_slice(&[0x37, 0x03, 0x00]); // store new_len

        lget(b, 1);
        b.extend_from_slice(&[0x29, 0x03, 0x10]); // buf ptr
        b.push(0xa7);
        lget(b, 3);
        b.push(0xa7);
        c_i32(b, 8);
        b.push(0x6c);
        b.push(0x6a);
        b.extend_from_slice(&[0x29, 0x03, 0x00]);
    })
}

pub(crate) fn emit_fors_node_helper(node_pfx: u32) -> Vec<u8> {
    // 0:pk_seed, 1:tree, 2:lvl, 3:idx, 4:left, 5:right, 6:out (all i32) -> ()
    // i32 locals: 7:buf, 8:pfx, 9:len, 10:i, 11:dst
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 5);
    b.push(0x7f);

    c_i32(&mut b, 113);
    call(&mut b, FN_ALLOC);
    lset(&mut b, 7);
    c_i32(&mut b, node_pfx as i64);
    lset(&mut b, 8);
    c_i32(&mut b, 14);
    lset(&mut b, 9);
    emit_memcpy(&mut b, 7, None, 8, 9, 10);

    lget(&mut b, 7);
    c_i32(&mut b, 14);
    b.push(0x6a);
    lset(&mut b, 11);
    c_i32(&mut b, 32);
    lset(&mut b, 9);
    emit_memcpy(&mut b, 11, None, 0, 9, 10);

    lget(&mut b, 7);
    lget(&mut b, 1);
    b.extend_from_slice(&[0x3a, 0x00, 46]);
    lget(&mut b, 7);
    lget(&mut b, 2);
    b.extend_from_slice(&[0x3a, 0x00, 47]);
    lget(&mut b, 7);
    lget(&mut b, 3);
    b.extend_from_slice(&[0x3a, 0x00, 48]);

    lget(&mut b, 7);
    c_i32(&mut b, 49);
    b.push(0x6a);
    lset(&mut b, 11);
    emit_memcpy(&mut b, 11, None, 4, 9, 10);

    lget(&mut b, 7);
    c_i32(&mut b, 81);
    b.push(0x6a);
    lset(&mut b, 11);
    emit_memcpy(&mut b, 11, None, 5, 9, 10);

    lget(&mut b, 7);
    c_i32(&mut b, 113);
    c_i32(&mut b, 0x06);
    lget(&mut b, 6);
    c_i32(&mut b, 32);
    call(&mut b, FN_KECCAK_SPONGE);
    b.push(0x1a);
    b.push(0x0b);
    b
}

pub(crate) fn emit_fors_tree_helper(leaf_pfx: u32, pub_pfx: u32) -> Vec<u8> {
    // 0:sk_seed, 1:pk_seed, 2:tree, 3:target_idx, 4:out_root32, 5:out_auth128 (all i32) -> ()
    // i32 locals: 6:cur, 7:nxt, 8:leaf_in, 9:pub_in, 10:idx, 11:lvl, 12:cnt,
    //             13:half, 14:tmp, 15:len, 16:tidx, 17:sib, 18:dst
    let mut b = Vec::new();
    write_uleb(&mut b, 1);
    write_uleb(&mut b, 13);
    b.push(0x7f);

    c_i32(&mut b, 512);
    call(&mut b, FN_ALLOC);
    lset(&mut b, 6);
    c_i32(&mut b, 512);
    call(&mut b, FN_ALLOC);
    lset(&mut b, 7);
    c_i32(&mut b, 80);
    call(&mut b, FN_ALLOC);
    lset(&mut b, 8);
    c_i32(&mut b, 77);
    call(&mut b, FN_ALLOC);
    lset(&mut b, 9);

    c_i32(&mut b, leaf_pfx as i64);
    lset(&mut b, 14);
    c_i32(&mut b, 14);
    lset(&mut b, 15);
    emit_memcpy(&mut b, 8, None, 14, 15, 10);
    c_i32(&mut b, 14);
    lset(&mut b, 18);
    c_i32(&mut b, 32);
    lset(&mut b, 15);
    emit_memcpy(&mut b, 8, Some(18), 0, 15, 10);
    c_i32(&mut b, 46);
    lset(&mut b, 18);
    emit_memcpy(&mut b, 8, Some(18), 1, 15, 10);
    lget(&mut b, 8);
    lget(&mut b, 2);
    b.extend_from_slice(&[0x3a, 0x00, 78]);

    c_i32(&mut b, pub_pfx as i64);
    lset(&mut b, 14);
    c_i32(&mut b, 13);
    lset(&mut b, 15);
    emit_memcpy(&mut b, 9, None, 14, 15, 10);
    c_i32(&mut b, 13);
    lset(&mut b, 18);
    c_i32(&mut b, 32);
    lset(&mut b, 15);
    emit_memcpy(&mut b, 9, Some(18), 1, 15, 10);

    c_i32(&mut b, 0);
    lset(&mut b, 10);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    lget(&mut b, 10);
    c_i32(&mut b, 16);
    b.push(0x4f);
    b.extend_from_slice(&[0x0d, 0x01]);
    lget(&mut b, 8);
    lget(&mut b, 10);
    b.extend_from_slice(&[0x3a, 0x00, 79]);
    lget(&mut b, 8);
    c_i32(&mut b, 80);
    c_i32(&mut b, 0x06);
    lget(&mut b, 9);
    c_i32(&mut b, 45);
    b.push(0x6a);
    c_i32(&mut b, 32);
    call(&mut b, FN_KECCAK_SPONGE);
    b.push(0x1a);
    lget(&mut b, 9);
    c_i32(&mut b, 77);
    c_i32(&mut b, 0x06);
    lget(&mut b, 6);
    lget(&mut b, 10);
    c_i32(&mut b, 5);
    b.push(0x74);
    b.push(0x6a);
    c_i32(&mut b, 32);
    call(&mut b, FN_KECCAK_SPONGE);
    b.push(0x1a);
    lget(&mut b, 10);
    c_i32(&mut b, 1);
    b.push(0x6a);
    lset(&mut b, 10);
    b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    lget(&mut b, 3);
    lset(&mut b, 16);
    c_i32(&mut b, 16);
    lset(&mut b, 12);
    c_i32(&mut b, 0);
    lset(&mut b, 11);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    lget(&mut b, 11);
    c_i32(&mut b, 4);
    b.push(0x4f);
    b.extend_from_slice(&[0x0d, 0x01]);

    lget(&mut b, 16);
    c_i32(&mut b, 0);
    b.push(0x4e);
    b.extend_from_slice(&[0x04, 0x40]);
    lget(&mut b, 6);
    lget(&mut b, 16);
    c_i32(&mut b, 1);
    b.push(0x73);
    c_i32(&mut b, 5);
    b.push(0x74);
    b.push(0x6a);
    lset(&mut b, 17);
    lget(&mut b, 5);
    lget(&mut b, 11);
    c_i32(&mut b, 5);
    b.push(0x74);
    b.push(0x6a);
    lset(&mut b, 18);
    c_i32(&mut b, 32);
    lset(&mut b, 15);
    emit_memcpy(&mut b, 18, None, 17, 15, 10);
    lget(&mut b, 16);
    c_i32(&mut b, 1);
    b.push(0x76);
    lset(&mut b, 16);
    b.push(0x0b);

    lget(&mut b, 12);
    c_i32(&mut b, 1);
    b.push(0x76);
    lset(&mut b, 13);
    c_i32(&mut b, 0);
    lset(&mut b, 10);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    lget(&mut b, 10);
    lget(&mut b, 13);
    b.push(0x4f);
    b.extend_from_slice(&[0x0d, 0x01]);
    lget(&mut b, 1);
    lget(&mut b, 2);
    lget(&mut b, 11);
    c_i32(&mut b, 1);
    b.push(0x6a);
    lget(&mut b, 10);
    lget(&mut b, 6);
    lget(&mut b, 10);
    c_i32(&mut b, 6);
    b.push(0x74);
    b.push(0x6a);
    b.push(0x22);
    write_uleb(&mut b, 14);
    lget(&mut b, 14);
    c_i32(&mut b, 32);
    b.push(0x6a);
    lget(&mut b, 7);
    lget(&mut b, 10);
    c_i32(&mut b, 5);
    b.push(0x74);
    b.push(0x6a);
    call(&mut b, FN_FORS_NODE);
    lget(&mut b, 10);
    c_i32(&mut b, 1);
    b.push(0x6a);
    lset(&mut b, 10);
    b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    lget(&mut b, 6);
    lset(&mut b, 14);
    lget(&mut b, 7);
    lset(&mut b, 6);
    lget(&mut b, 14);
    lset(&mut b, 7);
    lget(&mut b, 13);
    lset(&mut b, 12);
    lget(&mut b, 11);
    c_i32(&mut b, 1);
    b.push(0x6a);
    lset(&mut b, 11);
    b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

    c_i32(&mut b, 32);
    lset(&mut b, 15);
    emit_memcpy(&mut b, 4, None, 6, 15, 10);
    b.push(0x0b);
    b
}

pub(crate) fn emit_pqc_sign_sk_helper() -> Vec<u8> {
    // 0:seed(i64) -> i64 128-hex sk
    // i32 locals: 1:sp, 2:sl, 3:sk, 4:len
    emit_fn(4, 0, |b| {
        unpack_str(b, 0, 1, 2);
        c_i32(b, 64);
        call(b, FN_ALLOC);
        lset(b, 3);
        lget(b, 1);
        lget(b, 2);
        c_i32(b, 0x1f);
        lget(b, 3);
        c_i32(b, 64);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);
        c_i32(b, 64);
        lset(b, 4);
        pack_str(b, 3, 4);
        call(b, FN_TO_HEX);
    })
}

pub(crate) fn emit_pqc_sign_pk_helper(root_pfx: u32) -> Vec<u8> {
    // 0:seed(i64) -> i64 128-hex pk
    // i32 locals: 1:sp, 2:sl, 3:sk64, 4:pk_seed, 5:roots, 6:tree, 7:tmp, 8:len, 9:i, 10:pk64
    emit_fn(10, 0, |b| {
        unpack_str(b, 0, 1, 2);
        c_i32(b, 64);
        call(b, FN_ALLOC);
        lset(b, 3);
        lget(b, 1);
        lget(b, 2);
        c_i32(b, 0x1f);
        lget(b, 3);
        c_i32(b, 64);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);
        lget(b, 3);
        c_i32(b, 32);
        b.push(0x6a);
        lset(b, 4);

        c_i32(b, 1038);
        call(b, FN_ALLOC);
        lset(b, 5);
        c_i32(b, root_pfx as i64);
        lset(b, 7);
        c_i32(b, 14);
        lset(b, 8);
        emit_memcpy(b, 5, None, 7, 8, 9);

        c_i32(b, 0);
        lset(b, 6);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 6);
        c_i32(b, 32);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 3);
        lget(b, 4);
        lget(b, 6);
        c_i32(b, -1);
        lget(b, 5);
        c_i32(b, 14);
        b.push(0x6a);
        lget(b, 6);
        c_i32(b, 5);
        b.push(0x74);
        b.push(0x6a);
        c_i32(b, 0);
        call(b, FN_FORS_TREE);
        lget(b, 6);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 6);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        c_i32(b, 64);
        call(b, FN_ALLOC);
        lset(b, 10);
        c_i32(b, 32);
        lset(b, 8);
        emit_memcpy(b, 10, None, 4, 8, 9);
        lget(b, 5);
        c_i32(b, 1038);
        c_i32(b, 0x06);
        lget(b, 10);
        c_i32(b, 32);
        b.push(0x6a);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        c_i32(b, 64);
        lset(b, 8);
        pack_str(b, 10, 8);
        call(b, FN_TO_HEX);
    })
}

pub(crate) fn emit_pqc_sign_helper(leaf_pfx: u32, msg_pfx: u32) -> Vec<u8> {
    // 0:sk_hex(i64), 1:msg(i64) -> i64 hex signature
    // i32 locals: 2:skp, 3:skl, 4:mp, 5:ml, 6:pk_seed, 7:msg_in, 8:indices,
    //             9:sig, 10:leaf_in, 11:tree, 12:lidx, 13:slot, 14:dummy32, 15:tmp, 16:len, 17:i
    // i64 locals: 18:sk_b
    emit_fn(16, 1, |b| {
        lget(b, 0);
        call(b, FN_FROM_HEX);
        lset(b, 18);
        unpack_str(b, 18, 2, 3);
        lget(b, 3);
        c_i32(b, 64);
        b.push(0x47);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);

        unpack_str(b, 1, 4, 5);
        lget(b, 2);
        c_i32(b, 32);
        b.push(0x6a);
        lset(b, 6);

        c_i32(b, 45);
        lget(b, 5);
        b.push(0x6a);
        call(b, FN_ALLOC);
        lset(b, 7);
        c_i32(b, msg_pfx as i64);
        lset(b, 15);
        c_i32(b, 13);
        lset(b, 16);
        emit_memcpy(b, 7, None, 15, 16, 17);
        c_i32(b, 13);
        lset(b, 15);
        c_i32(b, 32);
        lset(b, 16);
        emit_memcpy(b, 7, Some(15), 6, 16, 17);
        c_i32(b, 45);
        lset(b, 15);
        emit_memcpy(b, 7, Some(15), 4, 5, 17);

        c_i32(b, 16);
        call(b, FN_ALLOC);
        lset(b, 8);
        lget(b, 7);
        c_i32(b, 45);
        lget(b, 5);
        b.push(0x6a);
        c_i32(b, 0x1f);
        lget(b, 8);
        c_i32(b, 16);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        c_i32(b, 5120);
        call(b, FN_ALLOC);
        lset(b, 9);
        c_i32(b, 32);
        call(b, FN_ALLOC);
        lset(b, 14);
        c_i32(b, 80);
        call(b, FN_ALLOC);
        lset(b, 10);
        c_i32(b, leaf_pfx as i64);
        lset(b, 15);
        c_i32(b, 14);
        lset(b, 16);
        emit_memcpy(b, 10, None, 15, 16, 17);
        c_i32(b, 14);
        lset(b, 15);
        c_i32(b, 32);
        lset(b, 16);
        emit_memcpy(b, 10, Some(15), 2, 16, 17);
        c_i32(b, 46);
        lset(b, 15);
        emit_memcpy(b, 10, Some(15), 6, 16, 17);

        c_i32(b, 0);
        lset(b, 11);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 11);
        c_i32(b, 32);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);

        lget(b, 8);
        lget(b, 11);
        c_i32(b, 1);
        b.push(0x76);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lset(b, 15);
        lget(b, 15);
        c_i32(b, 15);
        b.push(0x71);
        lget(b, 15);
        c_i32(b, 4);
        b.push(0x76);
        lget(b, 11);
        c_i32(b, 1);
        b.push(0x71);
        b.push(0x45);
        b.push(0x1b);
        lset(b, 12);

        lget(b, 9);
        lget(b, 11);
        c_i32(b, 160);
        b.push(0x6c);
        b.push(0x6a);
        lset(b, 13);

        lget(b, 10);
        lget(b, 11);
        b.extend_from_slice(&[0x3a, 0x00, 78]);
        lget(b, 10);
        lget(b, 12);
        b.extend_from_slice(&[0x3a, 0x00, 79]);
        lget(b, 10);
        c_i32(b, 80);
        c_i32(b, 0x06);
        lget(b, 13);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        lget(b, 2);
        lget(b, 6);
        lget(b, 11);
        lget(b, 12);
        lget(b, 14);
        lget(b, 13);
        c_i32(b, 32);
        b.push(0x6a);
        call(b, FN_FORS_TREE);

        lget(b, 11);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 11);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        c_i32(b, 5120);
        lset(b, 16);
        pack_str(b, 9, 16);
        call(b, FN_TO_HEX);
    })
}

pub(crate) fn emit_pqc_sign_verify_helper(pub_pfx: u32, root_pfx: u32, msg_pfx: u32) -> Vec<u8> {
    // 0:pk_hex(i64), 1:msg(i64), 2:sig_hex(i64) -> i64 (0 or 1)
    // i32 locals: 3:pkp, 4:sigp, 5:mp, 6:ml, 7:pk_root, 8:msg_in, 9:indices,
    //             10:roots, 11:pub_in, 12:cur, 13:tree, 14:lvl, 15:idx, 16:base,
    //             17:sib, 18:cand, 19:tmp, 20:len, 21:i
    // i64 locals: 22:pk_b, 23:sig_b, 24:p1, 25:p2
    emit_fn(19, 4, |b| {
        unpack_str(b, 0, 19, 20);
        unpack_str(b, 2, 16, 17);
        lget(b, 20);
        c_i32(b, 128);
        b.push(0x47);
        lget(b, 17);
        c_i32(b, 10240);
        b.push(0x47);
        b.push(0x72);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i64(b, 0);
        b.push(0x0f);
        b.push(0x0b);

        lget(b, 0);
        call(b, FN_FROM_HEX);
        lset(b, 22);
        unpack_str(b, 22, 3, 20);
        lget(b, 2);
        call(b, FN_FROM_HEX);
        lset(b, 23);
        unpack_str(b, 23, 4, 20);
        unpack_str(b, 1, 5, 6);

        lget(b, 3);
        c_i32(b, 32);
        b.push(0x6a);
        lset(b, 7);

        c_i32(b, 45);
        lget(b, 6);
        b.push(0x6a);
        call(b, FN_ALLOC);
        lset(b, 8);
        c_i32(b, msg_pfx as i64);
        lset(b, 19);
        c_i32(b, 13);
        lset(b, 20);
        emit_memcpy(b, 8, None, 19, 20, 21);
        c_i32(b, 13);
        lset(b, 19);
        c_i32(b, 32);
        lset(b, 20);
        emit_memcpy(b, 8, Some(19), 3, 20, 21);
        c_i32(b, 45);
        lset(b, 19);
        emit_memcpy(b, 8, Some(19), 5, 6, 21);

        c_i32(b, 16);
        call(b, FN_ALLOC);
        lset(b, 9);
        lget(b, 8);
        c_i32(b, 45);
        lget(b, 6);
        b.push(0x6a);
        c_i32(b, 0x1f);
        lget(b, 9);
        c_i32(b, 16);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        c_i32(b, 1038);
        call(b, FN_ALLOC);
        lset(b, 10);
        c_i32(b, root_pfx as i64);
        lset(b, 19);
        c_i32(b, 14);
        lset(b, 20);
        emit_memcpy(b, 10, None, 19, 20, 21);

        c_i32(b, 77);
        call(b, FN_ALLOC);
        lset(b, 11);
        c_i32(b, pub_pfx as i64);
        lset(b, 19);
        c_i32(b, 13);
        lset(b, 20);
        emit_memcpy(b, 11, None, 19, 20, 21);
        c_i32(b, 13);
        lset(b, 19);
        c_i32(b, 32);
        lset(b, 20);
        emit_memcpy(b, 11, Some(19), 3, 20, 21);

        c_i32(b, 32);
        call(b, FN_ALLOC);
        lset(b, 12);
        c_i32(b, 0);
        lset(b, 13);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 13);
        c_i32(b, 32);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);

        lget(b, 4);
        lget(b, 13);
        c_i32(b, 160);
        b.push(0x6c);
        b.push(0x6a);
        lset(b, 16);

        c_i32(b, 45);
        lset(b, 19);
        c_i32(b, 32);
        lset(b, 20);
        emit_memcpy(b, 11, Some(19), 16, 20, 21);
        lget(b, 11);
        c_i32(b, 77);
        c_i32(b, 0x06);
        lget(b, 12);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        lget(b, 9);
        lget(b, 13);
        c_i32(b, 1);
        b.push(0x76);
        b.push(0x6a);
        b.extend_from_slice(&[0x2d, 0x00, 0x00]);
        lset(b, 19);
        lget(b, 19);
        c_i32(b, 15);
        b.push(0x71);
        lget(b, 19);
        c_i32(b, 4);
        b.push(0x76);
        lget(b, 13);
        c_i32(b, 1);
        b.push(0x71);
        b.push(0x45);
        b.push(0x1b);
        lset(b, 15);

        c_i32(b, 0);
        lset(b, 14);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 14);
        c_i32(b, 4);
        b.push(0x4f);
        b.extend_from_slice(&[0x0d, 0x01]);
        lget(b, 16);
        lget(b, 14);
        c_i32(b, 1);
        b.push(0x6a);
        c_i32(b, 5);
        b.push(0x74);
        b.push(0x6a);
        lset(b, 17);

        lget(b, 3);
        lget(b, 13);
        lget(b, 14);
        c_i32(b, 1);
        b.push(0x6a);
        lget(b, 15);
        c_i32(b, 1);
        b.push(0x76);
        lget(b, 12);
        lget(b, 17);
        lget(b, 15);
        c_i32(b, 1);
        b.push(0x71);
        b.push(0x45);
        b.push(0x1b);
        lget(b, 17);
        lget(b, 12);
        lget(b, 15);
        c_i32(b, 1);
        b.push(0x71);
        b.push(0x45);
        b.push(0x1b);
        lget(b, 12);
        call(b, FN_FORS_NODE);

        lget(b, 15);
        c_i32(b, 1);
        b.push(0x76);
        lset(b, 15);
        lget(b, 14);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 14);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        c_i32(b, 14);
        lget(b, 13);
        c_i32(b, 5);
        b.push(0x74);
        b.push(0x6a);
        lset(b, 19);
        c_i32(b, 32);
        lset(b, 20);
        emit_memcpy(b, 10, Some(19), 12, 20, 21);

        lget(b, 13);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 13);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        c_i32(b, 32);
        call(b, FN_ALLOC);
        lset(b, 18);
        lget(b, 10);
        c_i32(b, 1038);
        c_i32(b, 0x06);
        lget(b, 18);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        c_i32(b, 32);
        lset(b, 20);
        pack_str(b, 18, 20);
        lset(b, 24);
        pack_str(b, 7, 20);
        lset(b, 25);
        lget(b, 24);
        lget(b, 25);
        call(b, FN_PQC_CT_EQ);
    })
}

/// Checked signed 64-bit arithmetic (`op`: 0=add, 1=sub, 2=mul, 3=div, 4=rem) matching `[RT-03]`.
pub(crate) fn emit_i64_checked_op_helper(
    op: u8,
    overflow: (u32, u32),
    zero: (u32, u32),
) -> Vec<u8> {
    // 0:a(i64), 1:b(i64) -> i64; extra i64 local: 2:res
    emit_fn(0, 1, |b| match op {
        0 => {
            lget(b, 0);
            lget(b, 1);
            b.push(0x7c); // add
            b.extend_from_slice(&[0x22, 0x02]); // tee 2
            b.push(0x1a);
            lget(b, 0);
            lget(b, 2);
            b.push(0x85);
            lget(b, 1);
            lget(b, 2);
            b.push(0x85);
            b.push(0x83);
            c_i64(b, 0);
            b.extend_from_slice(&[0x53, 0x04, 0x40]);
            crate::wasm32::emit_panic(b, overflow);
            b.push(0x0b);
            lget(b, 2);
        }
        1 => {
            lget(b, 0);
            lget(b, 1);
            b.push(0x7d); // sub
            b.extend_from_slice(&[0x22, 0x02]);
            b.push(0x1a);
            lget(b, 0);
            lget(b, 1);
            b.push(0x85);
            lget(b, 0);
            lget(b, 2);
            b.push(0x85);
            b.push(0x83);
            c_i64(b, 0);
            b.extend_from_slice(&[0x53, 0x04, 0x40]);
            crate::wasm32::emit_panic(b, overflow);
            b.push(0x0b);
            lget(b, 2);
        }
        2 => {
            lget(b, 0);
            b.push(0x50);
            lget(b, 1);
            b.push(0x50);
            b.extend_from_slice(&[0x72, 0x04, 0x40]);
            c_i64(b, 0);
            b.extend_from_slice(&[0x0f, 0x0b]);

            lget(b, 0);
            c_i64(b, i64::MIN);
            b.push(0x51);
            lget(b, 1);
            c_i64(b, -1);
            b.push(0x51);
            b.push(0x71);
            lget(b, 0);
            c_i64(b, -1);
            b.push(0x51);
            lget(b, 1);
            c_i64(b, i64::MIN);
            b.push(0x51);
            b.push(0x71);
            b.extend_from_slice(&[0x72, 0x04, 0x40]);
            crate::wasm32::emit_panic(b, overflow);
            b.push(0x0b);

            lget(b, 0);
            lget(b, 1);
            b.push(0x7e); // mul
            b.extend_from_slice(&[0x22, 0x02]);
            lget(b, 0);
            b.push(0x7f); // res / a
            lget(b, 1);
            b.extend_from_slice(&[0x52, 0x04, 0x40]);
            crate::wasm32::emit_panic(b, overflow);
            b.push(0x0b);
            lget(b, 2);
        }
        _ => {
            lget(b, 1);
            b.extend_from_slice(&[0x50, 0x04, 0x40]); // if b == 0
            crate::wasm32::emit_panic(b, zero);
            b.push(0x0b);
            lget(b, 0);
            c_i64(b, i64::MIN);
            b.push(0x51);
            lget(b, 1);
            c_i64(b, -1);
            b.push(0x51);
            b.extend_from_slice(&[0x71, 0x04, 0x40]); // if a == MIN && b == -1
            crate::wasm32::emit_panic(b, overflow);
            b.push(0x0b);
            lget(b, 0);
            lget(b, 1);
            b.push(if op == 3 { 0x7f } else { 0x81 });
        }
    })
}
