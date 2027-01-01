//! Pure-WASM (`wasm32-wasip1`) ML-KEM-512 (Module-LWE `n=256, q=3329, k=2`)
//! Fujisaki-Okamoto IND-CCA2 post-quantum KEM primitives (`#![forbid(unsafe_code)]`).

use crate::wasm32::{
    write_uleb, FN_ALLOC, FN_FROM_HEX, FN_KECCAK_SPONGE, FN_KEM_ENCRYPT_DET, FN_KEM_ENC_DEC_12,
    FN_KEM_KEYPAIR, FN_KEM_POLY_MAC, FN_KEM_SAMPLE_POLY, FN_PQC_CT_EQ, FN_PROC_EXIT, FN_TO_HEX,
};
use crate::wasm32_pqc::{
    c_i32, c_i64, call, emit_fn, emit_memcpy, lget, lset, pack_str, unpack_str,
};

const Q: i64 = 3329;

fn ltee(b: &mut Vec<u8>, idx: u32) {
    b.push(0x22);
    write_uleb(b, idx);
}

fn load8_u(b: &mut Vec<u8>, offset: u32) {
    b.extend_from_slice(&[0x2d, 0x00]);
    write_uleb(b, offset);
}

fn store8(b: &mut Vec<u8>, offset: u32) {
    b.extend_from_slice(&[0x3a, 0x00]);
    write_uleb(b, offset);
}

fn load16_u(b: &mut Vec<u8>, offset: u32) {
    b.extend_from_slice(&[0x2f, 0x01]);
    write_uleb(b, offset);
}

fn store16(b: &mut Vec<u8>, offset: u32) {
    b.extend_from_slice(&[0x3b, 0x01]);
    write_uleb(b, offset);
}

fn load32_u(b: &mut Vec<u8>, offset: u32) {
    b.extend_from_slice(&[0x28, 0x02]);
    write_uleb(b, offset);
}

fn load64(b: &mut Vec<u8>, offset: u32) {
    b.extend_from_slice(&[0x29, 0x03]);
    write_uleb(b, offset);
}

fn store64(b: &mut Vec<u8>, offset: u32) {
    b.extend_from_slice(&[0x37, 0x03]);
    write_uleb(b, offset);
}

fn emit_zero_bytes(b: &mut Vec<u8>, ptr_loc: u32, len: i64, idx_loc: u32) {
    c_i32(b, 0);
    lset(b, idx_loc);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    lget(b, idx_loc);
    c_i32(b, len);
    b.extend_from_slice(&[0x4f, 0x0d, 0x01]);
    lget(b, ptr_loc);
    lget(b, idx_loc);
    b.push(0x6a);
    c_i32(b, 0);
    store8(b, 0);
    lget(b, idx_loc);
    c_i32(b, 1);
    b.push(0x6a);
    lset(b, idx_loc);
    b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
}

fn emit_sha3_256(b: &mut Vec<u8>, in_ptr_loc: u32, in_len: i64, out_ptr_loc: u32) {
    lget(b, in_ptr_loc);
    c_i32(b, in_len);
    c_i32(b, 0x06);
    lget(b, out_ptr_loc);
    c_i32(b, 32);
    call(b, FN_KECCAK_SPONGE);
    b.push(0x1a);
}

fn emit_loop_const(b: &mut Vec<u8>, idx_loc: u32, limit: i64, body: impl FnOnce(&mut Vec<u8>)) {
    c_i32(b, 0);
    lset(b, idx_loc);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    lget(b, idx_loc);
    c_i32(b, limit);
    b.extend_from_slice(&[0x4f, 0x0d, 0x01]);
    body(b);
    lget(b, idx_loc);
    c_i32(b, 1);
    b.push(0x6a);
    lset(b, idx_loc);
    b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
}

/// `dst[0..256] = (dst + a * b) mod (X^256 + 1, 3329)`.
pub(crate) fn emit_kem_poly_mac_helper() -> Vec<u8> {
    // 0:dst, 1:a, 2:b -> ()
    // i32 locals: 3:i, 4:j, 5:acc (512 * i64 = 4096 bytes)
    // i64 locals: 6:ai, 7:sum
    emit_fn(3, 2, |b| {
        c_i32(b, 4096);
        call(b, FN_ALLOC);
        lset(b, 5);
        emit_loop_const(b, 3, 512, |b| {
            lget(b, 5);
            lget(b, 3);
            c_i32(b, 3);
            b.push(0x74);
            b.push(0x6a);
            c_i64(b, 0);
            store64(b, 0);
        });

        emit_loop_const(b, 3, 256, |b| {
            lget(b, 1);
            lget(b, 3);
            c_i32(b, 1);
            b.push(0x74);
            b.push(0x6a);
            load16_u(b, 0);
            b.push(0xad); // i64.extend_i32_u
            lset(b, 6);

            emit_loop_const(b, 4, 256, |b| {
                let push_slot = |b: &mut Vec<u8>| {
                    lget(b, 5);
                    lget(b, 3);
                    lget(b, 4);
                    b.push(0x6a);
                    c_i32(b, 3);
                    b.push(0x74);
                    b.push(0x6a);
                };
                push_slot(b);
                push_slot(b);
                load64(b, 0);
                lget(b, 6);
                lget(b, 2);
                lget(b, 4);
                c_i32(b, 1);
                b.push(0x74);
                b.push(0x6a);
                load16_u(b, 0);
                b.push(0xad);
                b.push(0x7e); // mul
                b.push(0x7c); // add
                store64(b, 0);
            });
        });

        // Reduce mod (X^256 + 1, Q) and accumulate into dst[0..256]
        emit_loop_const(b, 3, 256, |b| {
            // diff = acc[i] - acc[i + 256]
            lget(b, 5);
            lget(b, 3);
            c_i32(b, 3);
            b.push(0x74);
            b.push(0x6a);
            load64(b, 0);
            lget(b, 5);
            lget(b, 3);
            c_i32(b, 256);
            b.push(0x6a);
            c_i32(b, 3);
            b.push(0x74);
            b.push(0x6a);
            load64(b, 0);
            b.push(0x7d); // sub
            c_i64(b, Q);
            b.push(0x81); // i64.rem_s
            lset(b, 7);

            lget(b, 7);
            c_i64(b, 0);
            b.extend_from_slice(&[0x53, 0x04, 0x40]); // if sum < 0
            lget(b, 7);
            c_i64(b, Q);
            b.push(0x7c);
            lset(b, 7);
            b.push(0x0b);

            // dst[i] = (dst[i] + rem) % Q
            lget(b, 0);
            lget(b, 3);
            c_i32(b, 1);
            b.push(0x74);
            b.push(0x6a);
            lget(b, 0);
            lget(b, 3);
            c_i32(b, 1);
            b.push(0x74);
            b.push(0x6a);
            load16_u(b, 0);
            b.push(0xad);
            lget(b, 7);
            b.push(0x7c);
            c_i64(b, Q);
            b.push(0x82); // rem_u
            b.push(0xa7); // wrap_i64
            store16(b, 0);
        });
    })
}

/// Samples a polynomial:
/// - `kind == 0`: uniform mod 3329 from `SHAKE256(seed[32] || na || nb, 1080)`
/// - `kind == 2 | 3`: centered binomial distribution (`eta = kind`) from `SHAKE256(seed || na, 64*eta)`
pub(crate) fn emit_kem_sample_poly_helper() -> Vec<u8> {
    // 0:dst, 1:seed, 2:seed_len, 3:na, 4:nb, 5:kind -> ()
    // i32 locals: 6:in_buf, 7:stream, 8:k, 9:pos, 10:b0, 11:b1, 12:b2, 13:t, 14:j, 15:a, 16:c
    emit_fn(11, 0, |b| {
        lget(b, 5);
        b.extend_from_slice(&[0x45, 0x04, 0x40]); // if kind == 0
        c_i32(b, 34);
        call(b, FN_ALLOC);
        lset(b, 6);
        c_i32(b, 32);
        lset(b, 8);
        emit_memcpy(b, 6, None, 1, 8, 9);
        lget(b, 6);
        lget(b, 3);
        store8(b, 32);
        lget(b, 6);
        lget(b, 4);
        store8(b, 33);
        c_i32(b, 1080);
        call(b, FN_ALLOC);
        lset(b, 7);
        lget(b, 6);
        c_i32(b, 34);
        c_i32(b, 0x1f);
        lget(b, 7);
        c_i32(b, 1080);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        c_i32(b, 0);
        lset(b, 8); // k = 0
        c_i32(b, 0);
        lset(b, 9); // pos = 0
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 8);
        c_i32(b, 256);
        b.push(0x4f); // k >= 256
        lget(b, 9);
        c_i32(b, 1078);
        b.push(0x4f); // pos + 2 >= 1080
        b.push(0x72);
        b.extend_from_slice(&[0x0d, 0x01]);

        lget(b, 7);
        lget(b, 9);
        b.push(0x6a);
        load8_u(b, 0);
        lset(b, 10);
        lget(b, 7);
        lget(b, 9);
        b.push(0x6a);
        load8_u(b, 1);
        lset(b, 11);
        lget(b, 7);
        lget(b, 9);
        b.push(0x6a);
        load8_u(b, 2);
        lset(b, 12);
        lget(b, 9);
        c_i32(b, 3);
        b.push(0x6a);
        lset(b, 9);

        // d1 = b0 | ((b1 & 0x0f) << 8)
        lget(b, 10);
        lget(b, 11);
        c_i32(b, 0x0f);
        b.push(0x71);
        c_i32(b, 8);
        b.push(0x74);
        b.push(0x72);
        ltee(b, 15);
        c_i32(b, Q);
        b.extend_from_slice(&[0x49, 0x04, 0x40]);
        lget(b, 0);
        lget(b, 8);
        c_i32(b, 1);
        b.push(0x74);
        b.push(0x6a);
        lget(b, 15);
        store16(b, 0);
        lget(b, 8);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 8);
        b.push(0x0b);

        // d2 = (b1 >> 4) | (b2 << 4)
        lget(b, 11);
        c_i32(b, 4);
        b.push(0x76);
        lget(b, 12);
        c_i32(b, 4);
        b.push(0x74);
        b.push(0x72);
        ltee(b, 15);
        lget(b, 8);
        c_i32(b, 256);
        b.push(0x49);
        lget(b, 15);
        c_i32(b, Q);
        b.push(0x49);
        b.push(0x71);
        b.extend_from_slice(&[0x04, 0x40]);
        lget(b, 0);
        lget(b, 8);
        c_i32(b, 1);
        b.push(0x74);
        b.push(0x6a);
        lget(b, 15);
        store16(b, 0);
        lget(b, 8);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 8);
        b.push(0x0b);

        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
        b.push(0x0f); // return
        b.push(0x0b); // end if kind == 0

        // CBD (eta = kind in {2, 3})
        lget(b, 2);
        c_i32(b, 1);
        b.push(0x6a);
        call(b, FN_ALLOC);
        lset(b, 6);
        emit_memcpy(b, 6, None, 1, 2, 9);
        lget(b, 6);
        lget(b, 2);
        b.push(0x6a);
        lget(b, 3);
        store8(b, 0);
        lget(b, 5);
        c_i32(b, 64);
        b.push(0x6c);
        ltee(b, 10); // prf_len
        call(b, FN_ALLOC);
        lset(b, 7);
        lget(b, 6);
        lget(b, 2);
        c_i32(b, 1);
        b.push(0x6a);
        c_i32(b, 0x1f);
        lget(b, 7);
        lget(b, 10);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        lget(b, 5);
        c_i32(b, 2);
        b.extend_from_slice(&[0x46, 0x04, 0x40]); // if eta == 2
        emit_loop_const(b, 8, 32, |b| {
            lget(b, 7);
            lget(b, 8);
            c_i32(b, 2);
            b.push(0x74);
            b.push(0x6a);
            load32_u(b, 0);
            ltee(b, 13);
            c_i32(b, 0x5555_5555);
            b.push(0x71);
            lget(b, 13);
            c_i32(b, 1);
            b.push(0x76);
            c_i32(b, 0x5555_5555);
            b.push(0x71);
            b.push(0x6a);
            lset(b, 13); // d

            emit_loop_const(b, 14, 8, |b| {
                // a = (d >> (4*j)) & 3, b = (d >> (4*j + 2)) & 3
                lget(b, 13);
                lget(b, 14);
                c_i32(b, 2);
                b.push(0x74);
                b.push(0x76);
                c_i32(b, 3);
                b.push(0x71);
                lget(b, 13);
                lget(b, 14);
                c_i32(b, 2);
                b.push(0x74);
                c_i32(b, 2);
                b.push(0x6a);
                b.push(0x76);
                c_i32(b, 3);
                b.push(0x71);
                b.push(0x6b);
                lset(b, 16);
                lget(b, 16);
                c_i32(b, 0);
                b.extend_from_slice(&[0x48, 0x04, 0x40]);
                lget(b, 16);
                c_i32(b, Q);
                b.push(0x6a);
                lset(b, 16);
                b.push(0x0b);

                lget(b, 0);
                lget(b, 8);
                c_i32(b, 3);
                b.push(0x74);
                lget(b, 14);
                b.push(0x6a);
                c_i32(b, 1);
                b.push(0x74);
                b.push(0x6a);
                lget(b, 16);
                store16(b, 0);
            });
        });
        b.push(0x05); // else (eta == 3)
        emit_loop_const(b, 8, 64, |b| {
            // t = stream[3*k] | (stream[3*k+1] << 8) | (stream[3*k+2] << 16)
            lget(b, 7);
            lget(b, 8);
            c_i32(b, 3);
            b.push(0x6c);
            b.push(0x6a);
            ltee(b, 9);
            load8_u(b, 0);
            lget(b, 9);
            load8_u(b, 1);
            c_i32(b, 8);
            b.push(0x74);
            b.push(0x72);
            lget(b, 9);
            load8_u(b, 2);
            c_i32(b, 16);
            b.push(0x74);
            b.push(0x72);
            ltee(b, 13);

            c_i32(b, 0x0024_9249);
            b.push(0x71);
            lget(b, 13);
            c_i32(b, 1);
            b.push(0x76);
            c_i32(b, 0x0024_9249);
            b.push(0x71);
            b.push(0x6a);
            lget(b, 13);
            c_i32(b, 2);
            b.push(0x76);
            c_i32(b, 0x0024_9249);
            b.push(0x71);
            b.push(0x6a);
            lset(b, 13); // d

            emit_loop_const(b, 14, 4, |b| {
                lget(b, 13);
                lget(b, 14);
                c_i32(b, 6);
                b.push(0x6c);
                b.push(0x76);
                c_i32(b, 7);
                b.push(0x71);
                lget(b, 13);
                lget(b, 14);
                c_i32(b, 6);
                b.push(0x6c);
                c_i32(b, 3);
                b.push(0x6a);
                b.push(0x76);
                c_i32(b, 7);
                b.push(0x71);
                b.push(0x6b);
                lset(b, 16);
                lget(b, 16);
                c_i32(b, 0);
                b.extend_from_slice(&[0x48, 0x04, 0x40]);
                lget(b, 16);
                c_i32(b, Q);
                b.push(0x6a);
                lset(b, 16);
                b.push(0x0b);

                lget(b, 0);
                lget(b, 8);
                c_i32(b, 2);
                b.push(0x74);
                lget(b, 14);
                b.push(0x6a);
                c_i32(b, 1);
                b.push(0x74);
                b.push(0x6a);
                lget(b, 16);
                store16(b, 0);
            });
        });
        b.push(0x0b);
    })
}

/// 12-bit polynomial codec: `decode == 0` encodes `poly -> buf (384B)`, `decode != 0` decodes `buf -> poly`.
pub(crate) fn emit_kem_enc_dec_12_helper() -> Vec<u8> {
    // 0:poly, 1:buf, 2:decode -> ()
    // i32 locals: 3:i, 4:a, 5:b, 6:c, 7:pi, 8:bi
    emit_fn(6, 0, |b| {
        emit_loop_const(b, 3, 128, |b| {
            lget(b, 0);
            lget(b, 3);
            c_i32(b, 2);
            b.push(0x74);
            b.push(0x6a);
            lset(b, 7); // poly + 4*i
            lget(b, 1);
            lget(b, 3);
            c_i32(b, 3);
            b.push(0x6c);
            b.push(0x6a);
            lset(b, 8); // buf + 3*i

            lget(b, 2);
            b.extend_from_slice(&[0x45, 0x04, 0x40]); // encode
            lget(b, 7);
            load16_u(b, 0);
            lset(b, 4);
            lget(b, 7);
            load16_u(b, 2);
            lset(b, 5);

            lget(b, 8);
            lget(b, 4);
            c_i32(b, 0xff);
            b.push(0x71);
            store8(b, 0);

            lget(b, 8);
            lget(b, 4);
            c_i32(b, 8);
            b.push(0x76);
            c_i32(b, 0x0f);
            b.push(0x71);
            lget(b, 5);
            c_i32(b, 0x0f);
            b.push(0x71);
            c_i32(b, 4);
            b.push(0x74);
            b.push(0x72);
            store8(b, 1);

            lget(b, 8);
            lget(b, 5);
            c_i32(b, 4);
            b.push(0x76);
            c_i32(b, 0xff);
            b.push(0x71);
            store8(b, 2);

            b.push(0x05); // decode
            lget(b, 8);
            load8_u(b, 0);
            lset(b, 4);
            lget(b, 8);
            load8_u(b, 1);
            lset(b, 5);
            lget(b, 8);
            load8_u(b, 2);
            lset(b, 6);

            lget(b, 7);
            lget(b, 4);
            lget(b, 5);
            c_i32(b, 0x0f);
            b.push(0x71);
            c_i32(b, 8);
            b.push(0x74);
            b.push(0x72);
            c_i32(b, Q);
            b.push(0x70);
            store16(b, 0);

            lget(b, 7);
            lget(b, 5);
            c_i32(b, 4);
            b.push(0x76);
            lget(b, 6);
            c_i32(b, 4);
            b.push(0x74);
            b.push(0x72);
            c_i32(b, Q);
            b.push(0x70);
            store16(b, 2);
            b.push(0x0b);
        });
    })
}

/// Deterministic ML-KEM-512 encryption (`pk[800]`, `m[32]`, `r_seed[32]` -> `ct[768]`).
pub(crate) fn emit_kem_encrypt_det_helper() -> Vec<u8> {
    // 0:pk, 1:m, 2:r_seed, 3:ct_out -> ()
    // Workspace: 8 * 512 = 4096B:
    //   0:t0, 512:t1, 1024:r0, 1536:r1, 2048:u0, 2560:u1, 3072:v, 3584:aij
    // i32 locals: 4:ws, 5:i, 6:c0, 7:c1, 8:c2, 9:c3, 10:src, 11:dst
    emit_fn(8, 0, |b| {
        c_i32(b, 4096);
        call(b, FN_ALLOC);
        lset(b, 4);

        // t0 = decode_12(pk[0..384]), t1 = decode_12(pk[384..768])
        lget(b, 4);
        lget(b, 0);
        c_i32(b, 1);
        call(b, FN_KEM_ENC_DEC_12);
        lget(b, 4);
        c_i32(b, 512);
        b.push(0x6a);
        lget(b, 0);
        c_i32(b, 384);
        b.push(0x6a);
        c_i32(b, 1);
        call(b, FN_KEM_ENC_DEC_12);

        // r0, r1 (eta=3), u0=e1_0, u1=e1_1, v=e2 (eta=2)
        for (off, nonce, eta) in [
            (1024i64, 0i64, 3i64),
            (1536, 1, 3),
            (2048, 2, 2),
            (2560, 3, 2),
            (3072, 4, 2),
        ] {
            lget(b, 4);
            c_i32(b, off);
            b.push(0x6a);
            lget(b, 2);
            c_i32(b, 32);
            c_i32(b, nonce);
            c_i32(b, eta);
            c_i32(b, eta);
            call(b, FN_KEM_SAMPLE_POLY);
        }

        // u = A^T * r + e1
        let rho_loc = 10u32;
        lget(b, 0);
        c_i32(b, 768);
        b.push(0x6a);
        lset(b, rho_loc);

        for (ui, uoff) in [(0i64, 2048i64), (1, 2560)] {
            for (rj, roff) in [(0i64, 1024i64), (1, 1536)] {
                lget(b, 4);
                c_i32(b, 3584);
                b.push(0x6a);
                lget(b, rho_loc);
                c_i32(b, 32);
                c_i32(b, rj);
                c_i32(b, ui);
                c_i32(b, 0);
                call(b, FN_KEM_SAMPLE_POLY);

                lget(b, 4);
                c_i32(b, uoff);
                b.push(0x6a);
                lget(b, 4);
                c_i32(b, 3584);
                b.push(0x6a);
                lget(b, 4);
                c_i32(b, roff);
                b.push(0x6a);
                call(b, FN_KEM_POLY_MAC);
            }
        }

        // v += msg_to_poly(m)
        emit_loop_const(b, 5, 256, |b| {
            lget(b, 1);
            lget(b, 5);
            c_i32(b, 3);
            b.push(0x76);
            b.push(0x6a);
            load8_u(b, 0);
            lget(b, 5);
            c_i32(b, 7);
            b.push(0x71);
            b.push(0x76);
            c_i32(b, 1);
            b.push(0x71);
            b.extend_from_slice(&[0x04, 0x40]);
            lget(b, 4);
            c_i32(b, 3072);
            b.push(0x6a);
            lget(b, 5);
            c_i32(b, 1);
            b.push(0x74);
            b.push(0x6a);
            ltee(b, 11);
            lget(b, 11);
            load16_u(b, 0);
            c_i32(b, 1665);
            b.push(0x6a);
            c_i32(b, Q);
            b.push(0x70);
            store16(b, 0);
            b.push(0x0b);
        });

        // v += t0*r0 + t1*r1
        for (toff, roff) in [(0i64, 1024i64), (512, 1536)] {
            lget(b, 4);
            c_i32(b, 3072);
            b.push(0x6a);
            lget(b, 4);
            if toff != 0 {
                c_i32(b, toff);
                b.push(0x6a);
            }
            lget(b, 4);
            c_i32(b, roff);
            b.push(0x6a);
            call(b, FN_KEM_POLY_MAC);
        }

        // encode_u10(u0 -> ct+0), encode_u10(u1 -> ct+320)
        for (uoff, coff) in [(2048i64, 0i64), (2560, 320)] {
            emit_loop_const(b, 5, 64, |b| {
                lget(b, 4);
                c_i32(b, uoff);
                b.push(0x6a);
                lget(b, 5);
                c_i32(b, 3);
                b.push(0x74);
                b.push(0x6a);
                lset(b, 10);

                for (k, dst) in [(0u32, 6u32), (2, 7), (4, 8), (6, 9)] {
                    lget(b, 10);
                    load16_u(b, k);
                    c_i32(b, 10);
                    b.push(0x74);
                    c_i32(b, 1664);
                    b.push(0x6a);
                    c_i32(b, Q);
                    b.push(0x6e); // div_u
                    c_i32(b, 1023);
                    b.push(0x71);
                    lset(b, dst);
                }

                lget(b, 3);
                c_i32(b, coff);
                b.push(0x6a);
                lget(b, 5);
                c_i32(b, 5);
                b.push(0x6c);
                b.push(0x6a);
                lset(b, 11);

                lget(b, 11);
                lget(b, 6);
                c_i32(b, 0xff);
                b.push(0x71);
                store8(b, 0);

                lget(b, 11);
                lget(b, 6);
                c_i32(b, 8);
                b.push(0x76);
                c_i32(b, 0x03);
                b.push(0x71);
                lget(b, 7);
                c_i32(b, 0x3f);
                b.push(0x71);
                c_i32(b, 2);
                b.push(0x74);
                b.push(0x72);
                store8(b, 1);

                lget(b, 11);
                lget(b, 7);
                c_i32(b, 6);
                b.push(0x76);
                c_i32(b, 0x0f);
                b.push(0x71);
                lget(b, 8);
                c_i32(b, 0x0f);
                b.push(0x71);
                c_i32(b, 4);
                b.push(0x74);
                b.push(0x72);
                store8(b, 2);

                lget(b, 11);
                lget(b, 8);
                c_i32(b, 4);
                b.push(0x76);
                c_i32(b, 0x3f);
                b.push(0x71);
                lget(b, 9);
                c_i32(b, 0x03);
                b.push(0x71);
                c_i32(b, 6);
                b.push(0x74);
                b.push(0x72);
                store8(b, 3);

                lget(b, 11);
                lget(b, 9);
                c_i32(b, 2);
                b.push(0x76);
                c_i32(b, 0xff);
                b.push(0x71);
                store8(b, 4);
            });
        }

        // encode_v4(v -> ct + 640)
        emit_loop_const(b, 5, 128, |b| {
            lget(b, 4);
            c_i32(b, 3072);
            b.push(0x6a);
            lget(b, 5);
            c_i32(b, 2);
            b.push(0x74);
            b.push(0x6a);
            lset(b, 10);

            for (k, dst) in [(0u32, 6u32), (2, 7)] {
                lget(b, 10);
                load16_u(b, k);
                c_i32(b, 4);
                b.push(0x74);
                c_i32(b, 1664);
                b.push(0x6a);
                c_i32(b, Q);
                b.push(0x6e);
                c_i32(b, 15);
                b.push(0x71);
                lset(b, dst);
            }
            lget(b, 3);
            lget(b, 5);
            b.push(0x6a);
            lget(b, 6);
            lget(b, 7);
            c_i32(b, 4);
            b.push(0x74);
            b.push(0x72);
            store8(b, 640);
        });

        // Zero ephemeral r/e workspace
        emit_zero_bytes(b, 4, 4096, 5);
    })
}

/// Derives ML-KEM-512 `(pk[800], sk[1632])` from `seed`.
pub(crate) fn emit_kem_keypair_helper() -> Vec<u8> {
    // 0:seed, 1:seed_len, 2:pk_out, 3:sk_out -> ()
    // exp = 96B (rho, sigma, z); ws = 2560B (s0, s1, t0, t1, aij)
    // i32 locals: 4:exp, 5:ws, 6:sigma, 7:tmp, 8:len, 9:i
    emit_fn(6, 0, |b| {
        c_i32(b, 96);
        call(b, FN_ALLOC);
        lset(b, 4);
        lget(b, 0);
        lget(b, 1);
        c_i32(b, 0x1f);
        lget(b, 4);
        c_i32(b, 96);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        lget(b, 4);
        c_i32(b, 32);
        b.push(0x6a);
        lset(b, 6);

        c_i32(b, 2560);
        call(b, FN_ALLOC);
        lset(b, 5);

        // s0, s1, t0=e0, t1=e1 (eta=3)
        for (off, nonce) in [(0i64, 0i64), (512, 1), (1024, 2), (1536, 3)] {
            lget(b, 5);
            if off != 0 {
                c_i32(b, off);
                b.push(0x6a);
            }
            lget(b, 6);
            c_i32(b, 32);
            c_i32(b, nonce);
            c_i32(b, 0);
            c_i32(b, 3);
            call(b, FN_KEM_SAMPLE_POLY);
        }

        for (row, toff) in [(0i64, 1024i64), (1, 1536)] {
            for (col, soff) in [(0i64, 0i64), (1, 512)] {
                lget(b, 5);
                c_i32(b, 2048);
                b.push(0x6a);
                lget(b, 4);
                c_i32(b, 32);
                c_i32(b, row);
                c_i32(b, col);
                c_i32(b, 0);
                call(b, FN_KEM_SAMPLE_POLY);

                lget(b, 5);
                c_i32(b, toff);
                b.push(0x6a);
                lget(b, 5);
                c_i32(b, 2048);
                b.push(0x6a);
                lget(b, 5);
                if soff != 0 {
                    c_i32(b, soff);
                    b.push(0x6a);
                }
                call(b, FN_KEM_POLY_MAC);
            }
        }

        // pk_out: encode_12(t0), encode_12(t1), rho[32]
        lget(b, 5);
        c_i32(b, 1024);
        b.push(0x6a);
        lget(b, 2);
        c_i32(b, 0);
        call(b, FN_KEM_ENC_DEC_12);
        lget(b, 5);
        c_i32(b, 1536);
        b.push(0x6a);
        lget(b, 2);
        c_i32(b, 384);
        b.push(0x6a);
        c_i32(b, 0);
        call(b, FN_KEM_ENC_DEC_12);

        lget(b, 2);
        c_i32(b, 768);
        b.push(0x6a);
        lset(b, 7);
        c_i32(b, 32);
        lset(b, 8);
        emit_memcpy(b, 7, None, 4, 8, 9);

        // sk_out: encode_12(s0), encode_12(s1), pk_out[800], sha3_256(pk_out), z[32]
        lget(b, 5);
        lget(b, 3);
        c_i32(b, 0);
        call(b, FN_KEM_ENC_DEC_12);
        lget(b, 5);
        c_i32(b, 512);
        b.push(0x6a);
        lget(b, 3);
        c_i32(b, 384);
        b.push(0x6a);
        c_i32(b, 0);
        call(b, FN_KEM_ENC_DEC_12);

        lget(b, 3);
        c_i32(b, 768);
        b.push(0x6a);
        lset(b, 7);
        c_i32(b, 800);
        lset(b, 8);
        emit_memcpy(b, 7, None, 2, 8, 9);

        lget(b, 2);
        c_i32(b, 800);
        c_i32(b, 0x06);
        lget(b, 3);
        c_i32(b, 1568);
        b.push(0x6a);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        lget(b, 4);
        c_i32(b, 64);
        b.push(0x6a);
        lset(b, 6);
        lget(b, 3);
        c_i32(b, 1600);
        b.push(0x6a);
        lset(b, 7);
        c_i32(b, 32);
        lset(b, 8);
        emit_memcpy(b, 7, None, 6, 8, 9);

        emit_zero_bytes(b, 4, 96, 9);
        emit_zero_bytes(b, 5, 2560, 9);
    })
}

pub(crate) fn emit_pqc_kem_key_helper(return_sk: bool) -> Vec<u8> {
    // 0:seed(i64) -> i64 hex string
    // i32 locals: 1:sp, 2:sl, 3:pk, 4:sk, 5:len, 6:i
    emit_fn(6, 0, |b| {
        unpack_str(b, 0, 1, 2);
        c_i32(b, 800);
        call(b, FN_ALLOC);
        lset(b, 3);
        c_i32(b, 1632);
        call(b, FN_ALLOC);
        lset(b, 4);
        lget(b, 1);
        lget(b, 2);
        lget(b, 3);
        lget(b, 4);
        call(b, FN_KEM_KEYPAIR);
        if return_sk {
            c_i32(b, 1632);
            lset(b, 5);
            pack_str(b, 4, 5);
        } else {
            c_i32(b, 800);
            lset(b, 5);
            pack_str(b, 3, 5);
        }
        call(b, FN_TO_HEX);
        emit_zero_bytes(b, 4, 1632, 6);
    })
}

pub(crate) fn emit_pqc_kem_encaps_helper() -> Vec<u8> {
    // 0:pk_hex(i64), 1:seed(i64) -> i64 "<ct_hex>:<ss_hex>"
    // i32 locals: 2:pkp, 3:pkl, 4:sp, 5:sl, 6:m, 7:fo, 8:kr, 9:ct, 10:ss_in, 11:ss,
    //             12:cthp, 13:cthl, 14:sshp, 15:sshl, 16:out, 17:olen, 18:i, 19:dst
    // i64 locals: 20:tmp
    emit_fn(18, 1, |b| {
        lget(b, 0);
        call(b, FN_FROM_HEX);
        lset(b, 20);
        unpack_str(b, 20, 2, 3);
        lget(b, 3);
        c_i32(b, 800);
        b.extend_from_slice(&[0x47, 0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);

        unpack_str(b, 1, 4, 5);
        c_i32(b, 32);
        call(b, FN_ALLOC);
        lset(b, 6); // m
        lget(b, 4);
        lget(b, 5);
        c_i32(b, 0x06);
        lget(b, 6);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        // fo = m[32] || sha3_256(pk)[32]
        c_i32(b, 64);
        call(b, FN_ALLOC);
        lset(b, 7);
        c_i32(b, 32);
        lset(b, 17);
        emit_memcpy(b, 7, None, 6, 17, 18);
        lget(b, 7);
        c_i32(b, 32);
        b.push(0x6a);
        lset(b, 19);
        lget(b, 2);
        c_i32(b, 800);
        c_i32(b, 0x06);
        lget(b, 19);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        // kr = shake256(fo, 64): k_bar=kr[0..32], r_seed=kr[32..64]
        c_i32(b, 64);
        call(b, FN_ALLOC);
        lset(b, 8);
        lget(b, 7);
        c_i32(b, 64);
        c_i32(b, 0x1f);
        lget(b, 8);
        c_i32(b, 64);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        c_i32(b, 768);
        call(b, FN_ALLOC);
        lset(b, 9);
        lget(b, 2);
        lget(b, 6);
        lget(b, 8);
        c_i32(b, 32);
        b.push(0x6a);
        lget(b, 9);
        call(b, FN_KEM_ENCRYPT_DET);

        // ss_in = k_bar || sha3_256(ct)
        c_i32(b, 64);
        call(b, FN_ALLOC);
        lset(b, 10);
        emit_memcpy(b, 10, None, 8, 17, 18);
        lget(b, 10);
        c_i32(b, 32);
        b.push(0x6a);
        lset(b, 19);
        lget(b, 9);
        c_i32(b, 768);
        c_i32(b, 0x06);
        lget(b, 19);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        c_i32(b, 32);
        call(b, FN_ALLOC);
        lset(b, 11);
        emit_sha3_256(b, 10, 64, 11);

        // format "<ct_hex>:<ss_hex>"
        c_i32(b, 768);
        lset(b, 17);
        pack_str(b, 9, 17);
        call(b, FN_TO_HEX);
        lset(b, 20);
        unpack_str(b, 20, 12, 13);

        c_i32(b, 32);
        lset(b, 17);
        pack_str(b, 11, 17);
        call(b, FN_TO_HEX);
        lset(b, 20);
        unpack_str(b, 20, 14, 15);

        lget(b, 13);
        c_i32(b, 1);
        b.push(0x6a);
        lget(b, 15);
        b.push(0x6a);
        ltee(b, 17);
        call(b, FN_ALLOC);
        lset(b, 16);
        emit_memcpy(b, 16, None, 12, 13, 18);
        lget(b, 16);
        lget(b, 13);
        b.push(0x6a);
        c_i32(b, b':' as i64);
        store8(b, 0);
        lget(b, 13);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 19);
        emit_memcpy(b, 16, Some(19), 14, 15, 18);

        emit_zero_bytes(b, 6, 32, 18);
        emit_zero_bytes(b, 7, 64, 18);
        emit_zero_bytes(b, 8, 64, 18);
        emit_zero_bytes(b, 10, 64, 18);
        emit_zero_bytes(b, 11, 32, 18);

        pack_str(b, 16, 17);
    })
}

pub(crate) fn emit_pqc_kem_split_helper(second: bool) -> Vec<u8> {
    // 0:bundle(i64) -> i64
    // i32 locals: 1:bp, 2:bl, 3:i, 4:out, 5:olen, 6:src
    emit_fn(6, 0, |b| {
        unpack_str(b, 0, 1, 2);
        c_i32(b, 0);
        lset(b, 3);
        b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        lget(b, 3);
        lget(b, 2);
        b.extend_from_slice(&[0x4f, 0x0d, 0x01]);
        lget(b, 1);
        lget(b, 3);
        b.push(0x6a);
        load8_u(b, 0);
        c_i32(b, b':' as i64);
        b.extend_from_slice(&[0x46, 0x04, 0x40]);
        if second {
            lget(b, 1);
            lget(b, 3);
            b.push(0x6a);
            c_i32(b, 1);
            b.push(0x6a);
            lset(b, 6);
            lget(b, 2);
            lget(b, 3);
            b.push(0x6b);
            c_i32(b, 1);
            b.push(0x6b);
            lset(b, 5);
        } else {
            lget(b, 1);
            lset(b, 6);
            lget(b, 3);
            lset(b, 5);
        }
        lget(b, 5);
        call(b, FN_ALLOC);
        lset(b, 4);
        emit_memcpy(b, 4, None, 6, 5, 3);
        pack_str(b, 4, 5);
        b.push(0x0f);
        b.push(0x0b);
        lget(b, 3);
        c_i32(b, 1);
        b.push(0x6a);
        lset(b, 3);
        b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);

        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        c_i64(b, 0);
    })
}

pub(crate) fn emit_pqc_kem_decaps_helper() -> Vec<u8> {
    // 0:sk_hex(i64), 1:ct_hex(i64) -> i64 shared secret hex
    // ws = 3072B: 0:s0, 512:s1, 1024:u0, 1536:u1, 2048:v, 2560:inner
    // aux = 1024B:
    //   0:m_prime(32), 32:fo_in(64), 96:kr(64), 160:ct_prime(768),
    //   928:ct_hash(32), 960:ok_ss(32), 992:rej_ss(32)
    // i32 locals: 2:skp, 3:skl, 4:ctp, 5:ctl, 6:ws, 7:aux, 8:i, 9:src, 10:dst,
    //             11:b0, 12:b1, 13:b2, 14:b3, 15:b4, 16:diff, 17:mask, 18:ss
    // i64 locals: 19:tmp, 20:sk_packed, 21:ct_packed
    emit_fn(17, 3, |b| {
        lget(b, 0);
        call(b, FN_FROM_HEX);
        lset(b, 20);
        unpack_str(b, 20, 2, 3);

        lget(b, 1);
        call(b, FN_FROM_HEX);
        lset(b, 21);
        unpack_str(b, 21, 4, 5);

        lget(b, 3);
        c_i32(b, 1632);
        b.push(0x47);
        lget(b, 5);
        c_i32(b, 768);
        b.push(0x47);
        b.push(0x72);
        b.extend_from_slice(&[0x04, 0x40]);
        c_i32(b, 101);
        call(b, FN_PROC_EXIT);
        b.push(0x0b);

        c_i32(b, 3072);
        call(b, FN_ALLOC);
        lset(b, 6);
        emit_zero_bytes(b, 6, 3072, 8);

        c_i32(b, 1024);
        call(b, FN_ALLOC);
        lset(b, 7);
        emit_zero_bytes(b, 7, 1024, 8);

        // decode s0, s1
        lget(b, 6);
        lget(b, 2);
        c_i32(b, 1);
        call(b, FN_KEM_ENC_DEC_12);
        lget(b, 6);
        c_i32(b, 512);
        b.push(0x6a);
        lget(b, 2);
        c_i32(b, 384);
        b.push(0x6a);
        c_i32(b, 1);
        call(b, FN_KEM_ENC_DEC_12);

        // decode u0, u1 (10-bit decompress)
        for (coff, uoff) in [(0i64, 1024i64), (320, 1536)] {
            emit_loop_const(b, 8, 64, |b| {
                lget(b, 4);
                if coff != 0 {
                    c_i32(b, coff);
                    b.push(0x6a);
                }
                lget(b, 8);
                c_i32(b, 5);
                b.push(0x6c);
                b.push(0x6a);
                lset(b, 9);
                for (off, dst) in [(0u32, 11u32), (1, 12), (2, 13), (3, 14), (4, 15)] {
                    lget(b, 9);
                    load8_u(b, off);
                    lset(b, dst);
                }

                lget(b, 6);
                c_i32(b, uoff);
                b.push(0x6a);
                lget(b, 8);
                c_i32(b, 3);
                b.push(0x74);
                b.push(0x6a);
                lset(b, 10);

                // c0 = b0 | ((b1 & 0x03) << 8)
                lget(b, 11);
                lget(b, 12);
                c_i32(b, 0x03);
                b.push(0x71);
                c_i32(b, 8);
                b.push(0x74);
                b.push(0x72);
                c_i32(b, Q);
                b.push(0x6c);
                c_i32(b, 512);
                b.push(0x6a);
                c_i32(b, 10);
                b.push(0x76);
                lset(b, 16);
                lget(b, 10);
                lget(b, 16);
                store16(b, 0);

                // c1 = (b1 >> 2) | ((b2 & 0x0f) << 6)
                lget(b, 12);
                c_i32(b, 2);
                b.push(0x76);
                lget(b, 13);
                c_i32(b, 0x0f);
                b.push(0x71);
                c_i32(b, 6);
                b.push(0x74);
                b.push(0x72);
                c_i32(b, Q);
                b.push(0x6c);
                c_i32(b, 512);
                b.push(0x6a);
                c_i32(b, 10);
                b.push(0x76);
                lset(b, 16);
                lget(b, 10);
                lget(b, 16);
                store16(b, 2);

                // c2 = (b2 >> 4) | ((b3 & 0x3f) << 4)
                lget(b, 13);
                c_i32(b, 4);
                b.push(0x76);
                lget(b, 14);
                c_i32(b, 0x3f);
                b.push(0x71);
                c_i32(b, 4);
                b.push(0x74);
                b.push(0x72);
                c_i32(b, Q);
                b.push(0x6c);
                c_i32(b, 512);
                b.push(0x6a);
                c_i32(b, 10);
                b.push(0x76);
                lset(b, 16);
                lget(b, 10);
                lget(b, 16);
                store16(b, 4);

                // c3 = (b3 >> 6) | (b4 << 2)
                lget(b, 14);
                c_i32(b, 6);
                b.push(0x76);
                lget(b, 15);
                c_i32(b, 2);
                b.push(0x74);
                b.push(0x72);
                c_i32(b, Q);
                b.push(0x6c);
                c_i32(b, 512);
                b.push(0x6a);
                c_i32(b, 10);
                b.push(0x76);
                lset(b, 16);
                lget(b, 10);
                lget(b, 16);
                store16(b, 6);
            });
        }

        // decode v4 (ct[640..768] -> v[2048])
        emit_loop_const(b, 8, 128, |b| {
            lget(b, 4);
            lget(b, 8);
            b.push(0x6a);
            load8_u(b, 640);
            lset(b, 11);

            lget(b, 6);
            c_i32(b, 2048);
            b.push(0x6a);
            lget(b, 8);
            c_i32(b, 2);
            b.push(0x74);
            b.push(0x6a);
            lset(b, 10);

            lget(b, 10);
            lget(b, 11);
            c_i32(b, 0x0f);
            b.push(0x71);
            c_i32(b, Q);
            b.push(0x6c);
            c_i32(b, 8);
            b.push(0x6a);
            c_i32(b, 4);
            b.push(0x76);
            store16(b, 0);

            lget(b, 10);
            lget(b, 11);
            c_i32(b, 4);
            b.push(0x76);
            c_i32(b, Q);
            b.push(0x6c);
            c_i32(b, 8);
            b.push(0x6a);
            c_i32(b, 4);
            b.push(0x76);
            store16(b, 2);
        });

        // inner = s0*u0 + s1*u1
        for (soff, uoff) in [(0i64, 1024i64), (512, 1536)] {
            lget(b, 6);
            c_i32(b, 2560);
            b.push(0x6a);
            lget(b, 6);
            if soff != 0 {
                c_i32(b, soff);
                b.push(0x6a);
            }
            lget(b, 6);
            c_i32(b, uoff);
            b.push(0x6a);
            call(b, FN_KEM_POLY_MAC);
        }

        // m_prime (aux+0..32) = poly_to_msg(v - inner)
        emit_loop_const(b, 8, 256, |b| {
            lget(b, 6);
            lget(b, 8);
            c_i32(b, 1);
            b.push(0x74);
            b.push(0x6a);
            ltee(b, 9);
            load16_u(b, 2048);
            c_i32(b, Q);
            b.push(0x6a);
            lget(b, 9);
            load16_u(b, 2560);
            b.push(0x6b);
            c_i32(b, Q);
            b.push(0x70);
            c_i32(b, 1);
            b.push(0x74);
            c_i32(b, 1664);
            b.push(0x6a);
            c_i32(b, Q);
            b.push(0x6e);
            c_i32(b, 1);
            b.push(0x71);
            lset(b, 11);

            lget(b, 7);
            lget(b, 8);
            c_i32(b, 3);
            b.push(0x76);
            b.push(0x6a);
            ltee(b, 10);
            lget(b, 10);
            load8_u(b, 0);
            lget(b, 11);
            lget(b, 8);
            c_i32(b, 7);
            b.push(0x71);
            b.push(0x74);
            b.push(0x72);
            store8(b, 0);
        });

        // fo_in (aux+32..96) = m_prime || sk[1568..1600]
        lget(b, 7);
        c_i32(b, 32);
        b.push(0x6a);
        lset(b, 10);
        c_i32(b, 32);
        lset(b, 11);
        emit_memcpy(b, 10, None, 7, 11, 8);
        lget(b, 2);
        c_i32(b, 1568);
        b.push(0x6a);
        lset(b, 9);
        lget(b, 7);
        c_i32(b, 64);
        b.push(0x6a);
        lset(b, 10);
        emit_memcpy(b, 10, None, 9, 11, 8);

        // kr (aux+96..160) = shake256(fo_in, 64)
        lget(b, 7);
        c_i32(b, 32);
        b.push(0x6a);
        c_i32(b, 64);
        c_i32(b, 0x1f);
        lget(b, 7);
        c_i32(b, 96);
        b.push(0x6a);
        c_i32(b, 64);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        // ct_prime (aux+160..928) = encrypt_det(sk+768, m_prime, kr+32)
        lget(b, 2);
        c_i32(b, 768);
        b.push(0x6a);
        lget(b, 7);
        lget(b, 7);
        c_i32(b, 128);
        b.push(0x6a);
        lget(b, 7);
        c_i32(b, 160);
        b.push(0x6a);
        call(b, FN_KEM_ENCRYPT_DET);

        // ct_hash (aux+928..960) = sha3_256(ct, 768)
        lget(b, 4);
        c_i32(b, 768);
        c_i32(b, 0x06);
        lget(b, 7);
        c_i32(b, 928);
        b.push(0x6a);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        // valid = ct_eq(ct, ct_prime) via packed check or XOR accumulation (constant-time)
        c_i32(b, 0);
        lset(b, 16); // diff accumulator
        emit_loop_const(b, 8, 768, |b| {
            lget(b, 16);
            lget(b, 4);
            lget(b, 8);
            b.push(0x6a);
            load8_u(b, 0);
            lget(b, 7);
            lget(b, 8);
            b.push(0x6a);
            load8_u(b, 160);
            b.push(0x73); // xor
            b.push(0x72); // or
            lset(b, 16);
        });
        // mask = if diff == 0 { 0xff } else { 0x00 } (0 - (diff == 0)) & 0xff
        c_i32(b, 0);
        lget(b, 16);
        b.push(0x45); // eqz
        b.push(0x6b);
        c_i32(b, 0xff);
        b.push(0x71);
        lset(b, 17);

        // Reuse fo_in (aux+32..96) as hash buffer:
        // ok_ss (aux+960) = sha3_256(k_bar_prime (aux+96..128) || ct_hash (aux+928..960))
        lget(b, 7);
        c_i32(b, 96);
        b.push(0x6a);
        lset(b, 9);
        lget(b, 7);
        c_i32(b, 32);
        b.push(0x6a);
        lset(b, 10);
        c_i32(b, 32);
        lset(b, 11);
        emit_memcpy(b, 10, None, 9, 11, 8);

        lget(b, 7);
        c_i32(b, 928);
        b.push(0x6a);
        lset(b, 9);
        lget(b, 7);
        c_i32(b, 64);
        b.push(0x6a);
        lset(b, 10);
        emit_memcpy(b, 10, None, 9, 11, 8);

        lget(b, 7);
        c_i32(b, 32);
        b.push(0x6a);
        c_i32(b, 64);
        c_i32(b, 0x06);
        lget(b, 7);
        c_i32(b, 960);
        b.push(0x6a);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        // rej_ss (aux+992) = sha3_256(z (sk+1600..1632) || ct_hash)
        lget(b, 2);
        c_i32(b, 1600);
        b.push(0x6a);
        lset(b, 9);
        lget(b, 7);
        c_i32(b, 32);
        b.push(0x6a);
        lset(b, 10);
        emit_memcpy(b, 10, None, 9, 11, 8);

        lget(b, 7);
        c_i32(b, 32);
        b.push(0x6a);
        c_i32(b, 64);
        c_i32(b, 0x06);
        lget(b, 7);
        c_i32(b, 992);
        b.push(0x6a);
        c_i32(b, 32);
        call(b, FN_KECCAK_SPONGE);
        b.push(0x1a);

        // Constant-time select into ss[32]
        c_i32(b, 32);
        call(b, FN_ALLOC);
        lset(b, 18);
        emit_loop_const(b, 8, 32, |b| {
            lget(b, 18);
            lget(b, 8);
            b.push(0x6a);
            lget(b, 7);
            lget(b, 8);
            b.push(0x6a);
            load8_u(b, 960);
            lget(b, 17);
            b.push(0x71);
            lget(b, 7);
            lget(b, 8);
            b.push(0x6a);
            load8_u(b, 992);
            lget(b, 17);
            c_i32(b, 0xff);
            b.push(0x73);
            b.push(0x71);
            b.push(0x72);
            store8(b, 0);
        });

        c_i32(b, 32);
        lset(b, 11);
        pack_str(b, 18, 11);
        call(b, FN_TO_HEX);
        lset(b, 19);

        emit_zero_bytes(b, 2, 1632, 8);
        emit_zero_bytes(b, 6, 3072, 8);
        emit_zero_bytes(b, 7, 1024, 8);
        emit_zero_bytes(b, 18, 32, 8);
        let _ = FN_PQC_CT_EQ;
        lget(b, 19);
    })
}
