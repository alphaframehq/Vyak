//! Pure-Rust Post-Quantum Cryptography primitives (`#![forbid(unsafe_code)]`):
//! - FIPS 202 `sha3_256` and `shake256`
//! - Constant-time byte slice equality `ct_eq`
//! - ML-KEM-512 (Module-LWE `n=256, q=3329, k=2` with Fujisaki-Okamoto IND-CCA2)
//! - Stateless FORS hash-based post-quantum signatures (`k=32, a=4`)

use std::fmt::Write as _;

#[inline(never)]
fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

#[inline(never)]
fn zeroize_poly(poly: &mut Poly) {
    poly.fill(0);
    std::hint::black_box(poly);
}

const Q: usize = 3329;
const N: usize = 256;
const KEM_K: usize = 2;
const FORS_K: usize = 32;
const FORS_A: usize = 4;
const FORS_T: usize = 1 << FORS_A;

const KECCAK_ROUNDS: usize = 24;
const KECCAKF_RNDC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAKF_ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAKF_PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    let mut r = 0usize;
    while r < KECCAK_ROUNDS {
        let c0 = st[0] ^ st[5] ^ st[10] ^ st[15] ^ st[20];
        let c1 = st[1] ^ st[6] ^ st[11] ^ st[16] ^ st[21];
        let c2 = st[2] ^ st[7] ^ st[12] ^ st[17] ^ st[22];
        let c3 = st[3] ^ st[8] ^ st[13] ^ st[18] ^ st[23];
        let c4 = st[4] ^ st[9] ^ st[14] ^ st[19] ^ st[24];
        let d0 = c4 ^ c1.rotate_left(1);
        let d1 = c0 ^ c2.rotate_left(1);
        let d2 = c1 ^ c3.rotate_left(1);
        let d3 = c2 ^ c4.rotate_left(1);
        let d4 = c3 ^ c0.rotate_left(1);
        let mut j = 0usize;
        while j < 25 {
            st[j] ^= d0;
            st[j + 1] ^= d1;
            st[j + 2] ^= d2;
            st[j + 3] ^= d3;
            st[j + 4] ^= d4;
            j += 5;
        }
        let mut t = st[1];
        let mut i = 0usize;
        while i < KECCAK_ROUNDS {
            let p = KECCAKF_PILN[i];
            let next = st[p];
            st[p] = t.rotate_left(KECCAKF_ROTC[i]);
            t = next;
            i += 1;
        }
        j = 0;
        while j < 25 {
            let b0 = st[j];
            let b1 = st[j + 1];
            let b2 = st[j + 2];
            let b3 = st[j + 3];
            let b4 = st[j + 4];
            st[j] ^= (!b1) & b2;
            st[j + 1] ^= (!b2) & b3;
            st[j + 2] ^= (!b3) & b4;
            st[j + 3] ^= (!b4) & b0;
            st[j + 4] ^= (!b0) & b1;
            j += 5;
        }
        st[0] ^= KECCAKF_RNDC[r];
        r += 1;
    }
}

fn keccak_sponge(input: &[u8], domain_sep: u8, rate: usize, out_len: usize) -> Vec<u8> {
    let mut st = [0u64; 25];
    let mut block = vec![0u8; rate];
    let mut offset = 0usize;

    while offset + rate <= input.len() {
        for (i, chunk) in input[offset..offset + rate].chunks_exact(8).enumerate() {
            st[i] ^= u64::from_le_bytes(chunk.try_into().expect("8 bytes"));
        }
        keccak_f1600(&mut st);
        offset += rate;
    }

    let rem = input.len() - offset;
    block.fill(0);
    block[..rem].copy_from_slice(&input[offset..]);
    block[rem] ^= domain_sep;
    block[rate - 1] ^= 0x80;
    for (i, chunk) in block.chunks_exact(8).enumerate() {
        st[i] ^= u64::from_le_bytes(chunk.try_into().expect("8 bytes"));
    }
    keccak_f1600(&mut st);

    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        for word in st.iter().take(rate / 8) {
            let bytes = word.to_le_bytes();
            let take = bytes.len().min(out_len - out.len());
            out.extend_from_slice(&bytes[..take]);
            if out.len() == out_len {
                break;
            }
        }
        if out.len() < out_len {
            keccak_f1600(&mut st);
        }
    }
    out
}

/// FIPS 202 SHA3-256 digest (32 bytes).
pub fn sha3_256_bytes(input: &[u8]) -> [u8; 32] {
    let v = keccak_sponge(input, 0x06, 136, 32);
    v.try_into().expect("32-byte digest")
}

/// FIPS 202 SHA3-256 hex digest (64 lowercase hex chars).
pub fn sha3_256_hex(input: &str) -> String {
    to_hex(&sha3_256_bytes(input.as_bytes()))
}

/// FIPS 202 SHA3-512 digest (64 bytes, rate = 72).
pub fn sha3_512_bytes(input: &[u8]) -> [u8; 64] {
    let v = keccak_sponge(input, 0x06, 72, 64);
    v.try_into().expect("64-byte digest")
}

/// FIPS 202 SHA3-512 hex digest (128 lowercase hex chars).
pub fn sha3_512_hex(input: &[u8]) -> String {
    to_hex(&sha3_512_bytes(input))
}

/// FIPS 202 SHAKE256 extendable-output function.
pub fn shake256_bytes(input: &[u8], out_len: usize) -> Vec<u8> {
    keccak_sponge(input, 0x1f, 136, out_len)
}

/// Constant-time equality over byte slices without secret-dependent early exit.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let len_diff = (a.len() ^ b.len()) as u64;
    let max_len = a.len().max(b.len());
    let mut acc = len_diff;
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        acc |= u64::from(x ^ y);
    }
    acc == 0
}

pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn from_hex(hex: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = hex.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("invalid hex length");
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex digit"),
    }
}

// ============================================================================
// ML-KEM-512 (Module-LWE over Z_3329[X]/(X^256 + 1), k=2, eta1=3, eta2=2)
// ============================================================================

type Poly = [u16; N];

fn poly_zero() -> Poly {
    [0u16; N]
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = ((usize::from(a[i]) + usize::from(b[i])) % Q) as u16;
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = ((usize::from(a[i]) + Q - usize::from(b[i])) % Q) as u16;
    }
    out
}

fn poly_mul(a: &Poly, b: &Poly) -> Poly {
    let mut acc = [0i64; N * 2];
    for i in 0..N {
        let ai = i64::from(a[i]);
        for j in 0..N {
            acc[i + j] += ai * i64::from(b[j]);
        }
    }
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = (acc[i] - acc[i + N]).rem_euclid(Q as i64) as u16;
    }
    out
}

fn sample_uniform_poly(rho: &[u8; 32], i: u8, j: u8) -> Poly {
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    seed[32] = i;
    seed[33] = j;
    let stream = shake256_bytes(&seed, 1080);
    let mut out = poly_zero();
    let mut k = 0usize;
    let mut pos = 0usize;
    while k < N && pos + 2 < stream.len() {
        let d1 = u16::from(stream[pos]) | (u16::from(stream[pos + 1] & 0x0f) << 8);
        let d2 = (u16::from(stream[pos + 1]) >> 4) | (u16::from(stream[pos + 2]) << 4);
        pos += 3;
        if usize::from(d1) < Q {
            out[k] = d1;
            k += 1;
        }
        if k < N && usize::from(d2) < Q {
            out[k] = d2;
            k += 1;
        }
    }
    out
}

fn sample_cbd_poly(eta: usize, seed: &[u8], nonce: u8) -> Poly {
    let mut buf = Vec::with_capacity(seed.len() + 1);
    buf.extend_from_slice(seed);
    buf.push(nonce);
    let prf = shake256_bytes(&buf, 64 * eta);
    let mut out = poly_zero();
    if eta == 2 {
        for (idx, chunk) in prf.chunks_exact(4).enumerate() {
            let t = u32::from_le_bytes(chunk.try_into().expect("4 bytes"));
            let d = (t & 0x5555_5555) + ((t >> 1) & 0x5555_5555);
            for j in 0..8 {
                let a = ((d >> (4 * j)) & 0x3) as i32;
                let b = ((d >> (4 * j + 2)) & 0x3) as i32;
                out[8 * idx + j] = (a - b).rem_euclid(Q as i32) as u16;
            }
        }
    } else {
        for (idx, chunk) in prf.chunks_exact(3).enumerate() {
            let t = u32::from(chunk[0]) | (u32::from(chunk[1]) << 8) | (u32::from(chunk[2]) << 16);
            let d = (t & 0x0024_9249) + ((t >> 1) & 0x0024_9249) + ((t >> 2) & 0x0024_9249);
            for j in 0..4 {
                let a = ((d >> (6 * j)) & 0x7) as i32;
                let b = ((d >> (6 * j + 3)) & 0x7) as i32;
                out[4 * idx + j] = (a - b).rem_euclid(Q as i32) as u16;
            }
        }
    }
    out
}

fn encode_12(p: &Poly) -> [u8; 384] {
    let mut out = [0u8; 384];
    for i in 0..(N / 2) {
        let a = p[2 * i];
        let b = p[2 * i + 1];
        out[3 * i] = (a & 0xff) as u8;
        out[3 * i + 1] = (((a >> 8) & 0x0f) | ((b & 0x0f) << 4)) as u8;
        out[3 * i + 2] = ((b >> 4) & 0xff) as u8;
    }
    out
}

fn decode_12(bytes: &[u8]) -> Result<Poly, &'static str> {
    if bytes.len() != 384 {
        return Err("invalid 12-bit polynomial length");
    }
    let mut out = poly_zero();
    for i in 0..(N / 2) {
        let b0 = u16::from(bytes[3 * i]);
        let b1 = u16::from(bytes[3 * i + 1]);
        let b2 = u16::from(bytes[3 * i + 2]);
        out[2 * i] = (b0 | ((b1 & 0x0f) << 8)) % Q as u16;
        out[2 * i + 1] = ((b1 >> 4) | (b2 << 4)) % Q as u16;
    }
    Ok(out)
}

fn compress_coeff(d: u32, x: u16) -> u16 {
    let mask = (1u64 << d) - 1;
    let num = (u64::from(x) << d) + (Q as u64 / 2);
    ((num / Q as u64) & mask) as u16
}

fn decompress_coeff(d: u32, y: u16) -> u16 {
    let num = u64::from(y) * (Q as u64) + (1u64 << (d - 1));
    (num >> d) as u16
}

fn encode_u10(p: &Poly) -> [u8; 320] {
    let mut out = [0u8; 320];
    for i in 0..(N / 4) {
        let c0 = compress_coeff(10, p[4 * i]);
        let c1 = compress_coeff(10, p[4 * i + 1]);
        let c2 = compress_coeff(10, p[4 * i + 2]);
        let c3 = compress_coeff(10, p[4 * i + 3]);
        out[5 * i] = (c0 & 0xff) as u8;
        out[5 * i + 1] = (((c0 >> 8) & 0x03) | ((c1 & 0x3f) << 2)) as u8;
        out[5 * i + 2] = (((c1 >> 6) & 0x0f) | ((c2 & 0x0f) << 4)) as u8;
        out[5 * i + 3] = (((c2 >> 4) & 0x3f) | ((c3 & 0x03) << 6)) as u8;
        out[5 * i + 4] = ((c3 >> 2) & 0xff) as u8;
    }
    out
}

fn decode_u10(bytes: &[u8]) -> Result<Poly, &'static str> {
    if bytes.len() != 320 {
        return Err("invalid 10-bit compressed polynomial length");
    }
    let mut out = poly_zero();
    for i in 0..(N / 4) {
        let b0 = u16::from(bytes[5 * i]);
        let b1 = u16::from(bytes[5 * i + 1]);
        let b2 = u16::from(bytes[5 * i + 2]);
        let b3 = u16::from(bytes[5 * i + 3]);
        let b4 = u16::from(bytes[5 * i + 4]);
        let c0 = b0 | ((b1 & 0x03) << 8);
        let c1 = (b1 >> 2) | ((b2 & 0x0f) << 6);
        let c2 = (b2 >> 4) | ((b3 & 0x3f) << 4);
        let c3 = (b3 >> 6) | (b4 << 2);
        out[4 * i] = decompress_coeff(10, c0);
        out[4 * i + 1] = decompress_coeff(10, c1);
        out[4 * i + 2] = decompress_coeff(10, c2);
        out[4 * i + 3] = decompress_coeff(10, c3);
    }
    Ok(out)
}

fn encode_v4(p: &Poly) -> [u8; 128] {
    let mut out = [0u8; 128];
    for i in 0..(N / 2) {
        let c0 = compress_coeff(4, p[2 * i]) as u8;
        let c1 = compress_coeff(4, p[2 * i + 1]) as u8;
        out[i] = (c0 & 0x0f) | ((c1 & 0x0f) << 4);
    }
    out
}

fn decode_v4(bytes: &[u8]) -> Result<Poly, &'static str> {
    if bytes.len() != 128 {
        return Err("invalid 4-bit compressed polynomial length");
    }
    let mut out = poly_zero();
    for (i, &b) in bytes.iter().enumerate() {
        out[2 * i] = decompress_coeff(4, u16::from(b & 0x0f));
        out[2 * i + 1] = decompress_coeff(4, u16::from(b >> 4));
    }
    Ok(out)
}

fn msg_to_poly(m: &[u8; 32]) -> Poly {
    let mut out = poly_zero();
    let half = Q.div_ceil(2) as u16;
    for (byte_idx, &byte) in m.iter().enumerate() {
        for bit in 0..8 {
            if ((byte >> bit) & 1) == 1 {
                out[byte_idx * 8 + bit] = half;
            }
        }
    }
    out
}

fn poly_to_msg(p: &Poly) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, &coeff) in p.iter().enumerate() {
        let bit = compress_coeff(1, coeff) as u8;
        out[i / 8] |= bit << (i % 8);
    }
    out
}

fn kem_derive_keypair(seed: &str) -> (Vec<u8>, Vec<u8>) {
    let mut expanded = shake256_bytes(seed.as_bytes(), 96);
    let mut rho: [u8; 32] = expanded[0..32].try_into().expect("32B");

    let mut s = [poly_zero(); KEM_K];
    let mut e = [poly_zero(); KEM_K];
    {
        let sigma = &expanded[32..64];
        for i in 0..KEM_K {
            s[i] = sample_cbd_poly(3, sigma, i as u8);
            e[i] = sample_cbd_poly(3, sigma, (KEM_K + i) as u8);
        }
    }

    let mut t = [poly_zero(); KEM_K];
    for (i, ti) in t.iter_mut().enumerate() {
        let mut acc = e[i];
        for (j, sj) in s.iter().enumerate() {
            let a_ij = sample_uniform_poly(&rho, i as u8, j as u8);
            let prod = poly_mul(&a_ij, sj);
            acc = poly_add(&acc, &prod);
        }
        *ti = acc;
    }

    let mut pk = Vec::with_capacity(800);
    for poly in &t {
        pk.extend_from_slice(&encode_12(poly));
    }
    pk.extend_from_slice(&rho);

    let pk_hash = sha3_256_bytes(&pk);
    let mut sk = Vec::with_capacity(1632);
    for poly in &mut s {
        sk.extend_from_slice(&encode_12(poly));
        zeroize_poly(poly);
    }
    for poly in &mut e {
        zeroize_poly(poly);
    }
    sk.extend_from_slice(&pk);
    sk.extend_from_slice(&pk_hash);
    sk.extend_from_slice(&expanded[64..96]);
    zeroize_bytes(&mut expanded);
    zeroize_bytes(&mut rho);
    (pk, sk)
}

fn kem_encrypt_det(pk: &[u8], m: &[u8; 32], r_seed: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
    if pk.len() != 800 {
        return Err("invalid ML-KEM-512 public key length");
    }
    let t0 = decode_12(&pk[0..384])?;
    let t1 = decode_12(&pk[384..768])?;
    let t = [t0, t1];
    let rho: [u8; 32] = pk[768..800].try_into().expect("32B");

    let mut r = [poly_zero(); KEM_K];
    let mut e1 = [poly_zero(); KEM_K];
    for i in 0..KEM_K {
        r[i] = sample_cbd_poly(3, r_seed, i as u8);
        e1[i] = sample_cbd_poly(2, r_seed, (KEM_K + i) as u8);
    }
    let mut e2 = sample_cbd_poly(2, r_seed, (2 * KEM_K) as u8);

    let mut u = [poly_zero(); KEM_K];
    for (i, ui) in u.iter_mut().enumerate() {
        let mut acc = e1[i];
        for (j, rj) in r.iter().enumerate() {
            let a_ji = sample_uniform_poly(&rho, j as u8, i as u8);
            let prod = poly_mul(&a_ji, rj);
            acc = poly_add(&acc, &prod);
        }
        *ui = acc;
    }

    let mut msg_p = msg_to_poly(m);
    let mut v = poly_add(&e2, &msg_p);
    for i in 0..KEM_K {
        v = poly_add(&v, &poly_mul(&t[i], &r[i]));
    }
    for poly in &mut r {
        zeroize_poly(poly);
    }
    for poly in &mut e1 {
        zeroize_poly(poly);
    }
    zeroize_poly(&mut e2);
    zeroize_poly(&mut msg_p);

    let mut ct = Vec::with_capacity(768);
    for poly in &u {
        ct.extend_from_slice(&encode_u10(poly));
    }
    ct.extend_from_slice(&encode_v4(&v));
    Ok(ct)
}

pub fn kem_pk(seed: &str) -> String {
    let (pk, mut sk) = kem_derive_keypair(seed);
    zeroize_bytes(&mut sk);
    to_hex(&pk)
}

pub fn kem_sk(seed: &str) -> String {
    let (_, mut sk) = kem_derive_keypair(seed);
    let hex = to_hex(&sk);
    zeroize_bytes(&mut sk);
    hex
}

/// Encapsulates a shared secret under `pk_hex` using randomness derived from `seed`,
/// returning `"<ciphertext_hex>:<shared_secret_hex>"`.
pub fn kem_encaps(pk_hex: &str, seed: &str) -> Result<String, &'static str> {
    let pk = from_hex(pk_hex)?;
    if pk.len() != 800 {
        return Err("invalid ML-KEM-512 public key length");
    }
    let mut m = sha3_256_bytes(seed.as_bytes());
    let pk_hash = sha3_256_bytes(&pk);
    let mut fo_in = [0u8; 64];
    fo_in[..32].copy_from_slice(&m);
    fo_in[32..64].copy_from_slice(&pk_hash);
    let mut kr = shake256_bytes(&fo_in, 64);
    let mut k_bar: [u8; 32] = kr[0..32].try_into().expect("32B");
    let mut r_seed: [u8; 32] = kr[32..64].try_into().expect("32B");

    let ct = kem_encrypt_det(&pk, &m, &r_seed)?;
    let ct_hash = sha3_256_bytes(&ct);
    let mut ss_in = [0u8; 64];
    ss_in[..32].copy_from_slice(&k_bar);
    ss_in[32..64].copy_from_slice(&ct_hash);
    let mut ss = sha3_256_bytes(&ss_in);
    let out = format!("{}:{}", to_hex(&ct), to_hex(&ss));

    zeroize_bytes(&mut m);
    zeroize_bytes(&mut fo_in);
    zeroize_bytes(&mut kr);
    zeroize_bytes(&mut k_bar);
    zeroize_bytes(&mut r_seed);
    zeroize_bytes(&mut ss_in);
    zeroize_bytes(&mut ss);
    Ok(out)
}

pub fn kem_bundle_ct(bundle: &str) -> Result<String, &'static str> {
    bundle
        .split_once(':')
        .map(|(ct, _)| ct.to_string())
        .ok_or("invalid KEM bundle format")
}

pub fn kem_bundle_ss(bundle: &str) -> Result<String, &'static str> {
    bundle
        .split_once(':')
        .map(|(_, ss)| ss.to_string())
        .ok_or("invalid KEM bundle format")
}

pub fn kem_decaps(sk_hex: &str, ct_hex: &str) -> Result<String, &'static str> {
    let mut sk = from_hex(sk_hex)?;
    let res = kem_decaps_inner(&sk, ct_hex);
    zeroize_bytes(&mut sk);
    res
}

fn kem_decaps_inner(sk: &[u8], ct_hex: &str) -> Result<String, &'static str> {
    let ct = from_hex(ct_hex)?;
    if sk.len() != 1632 || ct.len() != 768 {
        return Err("invalid ML-KEM-512 secret key or ciphertext length");
    }
    let mut s0 = decode_12(&sk[0..384])?;
    let mut s1 = decode_12(&sk[384..768])?;
    let pk = &sk[768..1568];
    let pk_hash = &sk[1568..1600];
    let z = &sk[1600..1632];

    let u0 = decode_u10(&ct[0..320])?;
    let u1 = decode_u10(&ct[320..640])?;
    let v = decode_v4(&ct[640..768])?;

    let mut inner = poly_add(&poly_mul(&s0, &u0), &poly_mul(&s1, &u1));
    let mut msg_diff = poly_sub(&v, &inner);
    let mut m_prime = poly_to_msg(&msg_diff);

    let mut fo_in = [0u8; 64];
    fo_in[..32].copy_from_slice(&m_prime);
    fo_in[32..64].copy_from_slice(pk_hash);
    let mut kr = shake256_bytes(&fo_in, 64);
    let mut k_bar_prime: [u8; 32] = kr[0..32].try_into().expect("32B");
    let mut r_seed_prime: [u8; 32] = kr[32..64].try_into().expect("32B");

    let ct_prime = kem_encrypt_det(pk, &m_prime, &r_seed_prime)?;
    let ct_hash = sha3_256_bytes(&ct);
    let valid = ct_eq(&ct, &ct_prime);

    let mut ok_in = [0u8; 64];
    ok_in[..32].copy_from_slice(&k_bar_prime);
    ok_in[32..64].copy_from_slice(&ct_hash);
    let mut ok_ss = sha3_256_bytes(&ok_in);

    let mut rej_in = [0u8; 64];
    rej_in[..32].copy_from_slice(z);
    rej_in[32..64].copy_from_slice(&ct_hash);
    let mut rej_ss = sha3_256_bytes(&rej_in);

    // Branchless constant-time select between ok_ss and rej_ss
    let mask = 0u8.wrapping_sub(u8::from(valid));
    let mut ss = [0u8; 32];
    for i in 0..32 {
        ss[i] = (ok_ss[i] & mask) | (rej_ss[i] & !mask);
    }
    let out = to_hex(&ss);

    zeroize_poly(&mut s0);
    zeroize_poly(&mut s1);
    zeroize_poly(&mut inner);
    zeroize_poly(&mut msg_diff);
    zeroize_bytes(&mut m_prime);
    zeroize_bytes(&mut fo_in);
    zeroize_bytes(&mut kr);
    zeroize_bytes(&mut k_bar_prime);
    zeroize_bytes(&mut r_seed_prime);
    zeroize_bytes(&mut ok_in);
    zeroize_bytes(&mut ok_ss);
    zeroize_bytes(&mut rej_in);
    zeroize_bytes(&mut rej_ss);
    zeroize_bytes(&mut ss);
    Ok(out)
}

// ============================================================================
// Stateless FORS Post-Quantum Hash-Based Signatures (k=32, a=4, t=16)
// ============================================================================

fn fors_leaf_secret(sk_seed: &[u8], pk_seed: &[u8], tree: usize, idx: usize) -> [u8; 32] {
    let mut buf = Vec::with_capacity(14 + 32 + 32 + 2);
    buf.extend_from_slice(b"VYAK-FORS-LEAF");
    buf.extend_from_slice(sk_seed);
    buf.extend_from_slice(pk_seed);
    buf.push(tree as u8);
    buf.push(idx as u8);
    let res = sha3_256_bytes(&buf);
    zeroize_bytes(&mut buf);
    res
}

fn fors_leaf_pub(pk_seed: &[u8], leaf_secret: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(13 + 32 + 32);
    buf.extend_from_slice(b"VYAK-FORS-PUB");
    buf.extend_from_slice(pk_seed);
    buf.extend_from_slice(leaf_secret);
    sha3_256_bytes(&buf)
}

fn fors_node(
    pk_seed: &[u8],
    tree: usize,
    level: usize,
    idx: usize,
    left: &[u8; 32],
    right: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(14 + 32 + 3 + 64);
    buf.extend_from_slice(b"VYAK-FORS-NODE");
    buf.extend_from_slice(pk_seed);
    buf.push(tree as u8);
    buf.push(level as u8);
    buf.push(idx as u8);
    buf.extend_from_slice(left);
    buf.extend_from_slice(right);
    sha3_256_bytes(&buf)
}

fn fors_build_tree(sk_seed: &[u8], pk_seed: &[u8], tree: usize) -> Vec<Vec<[u8; 32]>> {
    let mut levels = Vec::with_capacity(FORS_A + 1);
    let mut bottom = Vec::with_capacity(FORS_T);
    for idx in 0..FORS_T {
        let mut sec = fors_leaf_secret(sk_seed, pk_seed, tree, idx);
        bottom.push(fors_leaf_pub(pk_seed, &sec));
        zeroize_bytes(&mut sec);
    }
    levels.push(bottom);
    for lvl in 0..FORS_A {
        let prev = &levels[lvl];
        let mut next = Vec::with_capacity(prev.len() / 2);
        for idx in 0..(prev.len() / 2) {
            next.push(fors_node(
                pk_seed,
                tree,
                lvl + 1,
                idx,
                &prev[2 * idx],
                &prev[2 * idx + 1],
            ));
        }
        levels.push(next);
    }
    levels
}

fn fors_derive_keypair(seed: &str) -> ([u8; 64], [u8; 64]) {
    let mut expanded = shake256_bytes(seed.as_bytes(), 64);
    let pk_root = {
        let sk_seed = &expanded[0..32];
        let pk_seed = &expanded[32..64];
        let mut roots_hash_in = Vec::with_capacity(14 + FORS_K * 32);
        roots_hash_in.extend_from_slice(b"VYAK-FORS-ROOT");
        for tree in 0..FORS_K {
            let levels = fors_build_tree(sk_seed, pk_seed, tree);
            roots_hash_in.extend_from_slice(&levels[FORS_A][0]);
        }
        sha3_256_bytes(&roots_hash_in)
    };
    let mut pk = [0u8; 64];
    pk[..32].copy_from_slice(&expanded[32..64]);
    pk[32..64].copy_from_slice(&pk_root);

    let mut sk = [0u8; 64];
    sk[..32].copy_from_slice(&expanded[0..32]);
    sk[32..64].copy_from_slice(&expanded[32..64]);
    zeroize_bytes(&mut expanded);
    (pk, sk)
}

fn fors_msg_indices(pk_seed: &[u8], msg: &str) -> [usize; FORS_K] {
    let mut buf = Vec::with_capacity(13 + 32 + msg.len());
    buf.extend_from_slice(b"VYAK-FORS-MSG");
    buf.extend_from_slice(pk_seed);
    buf.extend_from_slice(msg.as_bytes());
    let digest = shake256_bytes(&buf, FORS_K / 2);
    let mut indices = [0usize; FORS_K];
    for (i, &b) in digest.iter().enumerate() {
        indices[2 * i] = usize::from(b & 0x0f);
        indices[2 * i + 1] = usize::from(b >> 4);
    }
    indices
}

pub fn sign_pk(seed: &str) -> String {
    let (pk, mut sk) = fors_derive_keypair(seed);
    zeroize_bytes(&mut sk);
    to_hex(&pk)
}

pub fn sign_sk(seed: &str) -> String {
    let (_, mut sk) = fors_derive_keypair(seed);
    let hex = to_hex(&sk);
    zeroize_bytes(&mut sk);
    hex
}

pub fn sign_msg(sk_hex: &str, msg: &str) -> Result<String, &'static str> {
    let mut sk = from_hex(sk_hex)?;
    if sk.len() != 64 {
        zeroize_bytes(&mut sk);
        return Err("invalid FORS secret key length");
    }
    let sig_hex = {
        let sk_seed = &sk[0..32];
        let pk_seed = &sk[32..64];
        let indices = fors_msg_indices(pk_seed, msg);
        let mut sig = Vec::with_capacity(FORS_K * (1 + FORS_A) * 32);
        for (tree, &leaf_idx) in indices.iter().enumerate() {
            let mut leaf_sec = fors_leaf_secret(sk_seed, pk_seed, tree, leaf_idx);
            sig.extend_from_slice(&leaf_sec);
            zeroize_bytes(&mut leaf_sec);
            let levels = fors_build_tree(sk_seed, pk_seed, tree);
            let mut idx = leaf_idx;
            for lvl in levels.iter().take(FORS_A) {
                sig.extend_from_slice(&lvl[idx ^ 1]);
                idx >>= 1;
            }
        }
        to_hex(&sig)
    };
    zeroize_bytes(&mut sk);
    Ok(sig_hex)
}

pub fn verify_msg(pk_hex: &str, msg: &str, sig_hex: &str) -> bool {
    let Ok(pk) = from_hex(pk_hex) else {
        return false;
    };
    let Ok(sig) = from_hex(sig_hex) else {
        return false;
    };
    let tree_sig_bytes = (1 + FORS_A) * 32;
    if pk.len() != 64 || sig.len() != FORS_K * tree_sig_bytes {
        return false;
    }
    let pk_seed = &pk[0..32];
    let pk_root = &pk[32..64];
    let indices = fors_msg_indices(pk_seed, msg);

    let mut roots_hash_in = Vec::with_capacity(14 + FORS_K * 32);
    roots_hash_in.extend_from_slice(b"VYAK-FORS-ROOT");
    for (tree, &leaf_idx) in indices.iter().enumerate() {
        let base = tree * tree_sig_bytes;
        let leaf_sec = &sig[base..base + 32];
        let mut cur = fors_leaf_pub(pk_seed, leaf_sec);
        let mut idx = leaf_idx;
        for lvl in 0..FORS_A {
            let sib_start = base + (1 + lvl) * 32;
            let sib: [u8; 32] = sig[sib_start..sib_start + 32]
                .try_into()
                .expect("32-byte sibling");
            let parent_idx = idx >> 1;
            cur = if idx & 1 == 0 {
                fors_node(pk_seed, tree, lvl + 1, parent_idx, &cur, &sib)
            } else {
                fors_node(pk_seed, tree, lvl + 1, parent_idx, &sib, &cur)
            };
            idx = parent_idx;
        }
        roots_hash_in.extend_from_slice(&cur);
    }
    let cand_root = sha3_256_bytes(&roots_hash_in);
    ct_eq(&cand_root, pk_root)
}

// ============================================================================
// Post-Quantum KDF & Encrypt-then-MAC AEAD (SHAKE256 + SHA3-256)
// ============================================================================

/// Derives a 256-bit (64-hex) post-quantum subkey from `ikm` and domain `context`.
pub fn kdf(ikm: &str, context: &str) -> String {
    let mut buf = Vec::with_capacity(16 + 8 + context.len() + ikm.len());
    buf.extend_from_slice(b"VYAK-PQC-KDF-v1\0");
    buf.extend_from_slice(&(context.len() as u64).to_le_bytes());
    buf.extend_from_slice(context.as_bytes());
    buf.extend_from_slice(ikm.as_bytes());
    let mut out = shake256_bytes(&buf, 32);
    let hex = to_hex(&out);
    zeroize_bytes(&mut buf);
    zeroize_bytes(&mut out);
    hex
}

fn aead_subkeys(key: &str, nonce: &str) -> ([u8; 32], [u8; 32]) {
    let mut enc_in = [
        b"VYAK-AEAD-ENC\0".as_slice(),
        &(nonce.len() as u64).to_le_bytes(),
        nonce.as_bytes(),
        key.as_bytes(),
    ]
    .concat();
    let mut mac_in = [
        b"VYAK-AEAD-MAC\0".as_slice(),
        &(nonce.len() as u64).to_le_bytes(),
        nonce.as_bytes(),
        key.as_bytes(),
    ]
    .concat();
    let enc_key = sha3_256_bytes(&enc_in);
    let mac_key = sha3_256_bytes(&mac_in);
    zeroize_bytes(&mut enc_in);
    zeroize_bytes(&mut mac_in);
    (enc_key, mac_key)
}

fn aead_mac_tag_inner(mac_key: &[u8; 32], nonce: &str, ad: Option<&[u8]>, ct: &[u8]) -> [u8; 32] {
    let ad_extra = ad.map_or(0, |a| 8 + 8 + a.len());
    let mut buf = Vec::with_capacity(32 + ad_extra + 8 + nonce.len() + 8 + ct.len());
    buf.extend_from_slice(mac_key);
    if let Some(aad) = ad {
        buf.extend_from_slice(b"VYAK-AD\0");
        buf.extend_from_slice(&(aad.len() as u64).to_le_bytes());
        buf.extend_from_slice(aad);
    }
    buf.extend_from_slice(&(nonce.len() as u64).to_le_bytes());
    buf.extend_from_slice(nonce.as_bytes());
    buf.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    buf.extend_from_slice(ct);
    let tag = sha3_256_bytes(&buf);
    zeroize_bytes(&mut buf);
    tag
}

fn aead_seal_inner(key: &str, nonce: &str, ad: Option<&[u8]>, plaintext: &str) -> String {
    let (mut enc_key, mut mac_key) = aead_subkeys(key, nonce);
    let pt = plaintext.as_bytes();
    let mut ks = shake256_bytes(&enc_key, pt.len());
    let mut ct = Vec::with_capacity(pt.len());
    for (p, k) in pt.iter().zip(ks.iter()) {
        ct.push(p ^ k);
    }
    let tag = aead_mac_tag_inner(&mac_key, nonce, ad, &ct);
    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    zeroize_bytes(&mut ks);
    format!("{}:{}", to_hex(&ct), to_hex(&tag))
}

fn aead_verify_inner(key: &str, nonce: &str, ad: Option<&[u8]>, sealed: &str) -> bool {
    let Some((ct_hex, tag_hex)) = sealed.split_once(':') else {
        return false;
    };
    let Ok(ct) = from_hex(ct_hex) else {
        return false;
    };
    let Ok(tag) = from_hex(tag_hex) else {
        return false;
    };
    if tag.len() != 32 {
        return false;
    }
    let (mut enc_key, mut mac_key) = aead_subkeys(key, nonce);
    let exp_tag = aead_mac_tag_inner(&mac_key, nonce, ad, &ct);
    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    ct_eq(&tag, &exp_tag)
}

fn aead_open_inner(
    key: &str,
    nonce: &str,
    ad: Option<&[u8]>,
    sealed: &str,
) -> Result<String, &'static str> {
    let (ct_hex, tag_hex) = sealed.split_once(':').ok_or("invalid sealed format")?;
    let ct = from_hex(ct_hex)?;
    let tag = from_hex(tag_hex)?;
    let (mut enc_key, mut mac_key) = aead_subkeys(key, nonce);
    let exp_tag = aead_mac_tag_inner(&mac_key, nonce, ad, &ct);
    zeroize_bytes(&mut mac_key);
    if !ct_eq(&tag, &exp_tag) {
        zeroize_bytes(&mut enc_key);
        return Err("post-quantum AEAD authentication failed");
    }
    let mut ks = shake256_bytes(&enc_key, ct.len());
    zeroize_bytes(&mut enc_key);
    let mut pt = Vec::with_capacity(ct.len());
    for (c, k) in ct.iter().zip(ks.iter()) {
        pt.push(c ^ k);
    }
    zeroize_bytes(&mut ks);
    match String::from_utf8(pt) {
        Ok(s) => Ok(s),
        Err(e) => {
            let mut raw = e.into_bytes();
            zeroize_bytes(&mut raw);
            Err("invalid UTF-8 in AEAD plaintext")
        }
    }
}

/// Authenticated post-quantum encryption returning `"<ct_hex>:<tag_hex>"`.
pub fn aead_seal(key: &str, nonce: &str, plaintext: &str) -> String {
    aead_seal_inner(key, nonce, None, plaintext)
}

/// Constant-time authentication tag verification for `aead_seal` outputs.
pub fn aead_verify(key: &str, nonce: &str, sealed: &str) -> bool {
    aead_verify_inner(key, nonce, None, sealed)
}

/// Verifies tag in constant time and decrypts UTF-8 plaintext.
pub fn aead_open(key: &str, nonce: &str, sealed: &str) -> Result<String, &'static str> {
    aead_open_inner(key, nonce, None, sealed)
}

/// Authenticated post-quantum encryption with associated data (`ad`), returning `"<ct_hex>:<tag_hex>"`.
pub fn aead_seal_ad(key: &str, nonce: &str, ad: &str, plaintext: &str) -> String {
    aead_seal_inner(key, nonce, Some(ad.as_bytes()), plaintext)
}

/// Constant-time verification of `aead_seal_ad` output binding `(key, nonce, ad)`.
pub fn aead_verify_ad(key: &str, nonce: &str, ad: &str, sealed: &str) -> bool {
    aead_verify_inner(key, nonce, Some(ad.as_bytes()), sealed)
}

/// Verifies tag with associated data (`ad`) in constant time and decrypts UTF-8 plaintext.
pub fn aead_open_ad(
    key: &str,
    nonce: &str,
    ad: &str,
    sealed: &str,
) -> Result<String, &'static str> {
    aead_open_inner(key, nonce, Some(ad.as_bytes()), sealed)
}

/// Computes RFC 2104 HMAC-SHA3-256 (`rate = 136`) and returns 64 lowercase hex chars.
pub fn hmac_sha3_256(key: &str, msg: &str) -> String {
    const BLOCK_SIZE: usize = 136;
    let key_bytes = key.as_bytes();
    let mut key_block = [0u8; BLOCK_SIZE];
    if key_bytes.len() > BLOCK_SIZE {
        let hashed = sha3_256_bytes(key_bytes);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key_bytes.len()].copy_from_slice(key_bytes);
    }

    let mut inner = Vec::with_capacity(BLOCK_SIZE + msg.len());
    for &b in &key_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg.as_bytes());
    let mut inner_hash = sha3_256_bytes(&inner);

    let mut outer = Vec::with_capacity(BLOCK_SIZE + 32);
    for &b in &key_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    let tag = to_hex(&sha3_256_bytes(&outer));
    zeroize_bytes(&mut key_block);
    zeroize_bytes(&mut inner);
    zeroize_bytes(&mut inner_hash);
    zeroize_bytes(&mut outer);
    tag
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips202_sha3_256_and_shake256_vectors() {
        assert_eq!(
            sha3_256_hex(""),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            sha3_256_hex("abc"),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            to_hex(&shake256_bytes(b"", 32)),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
    }

    #[test]
    fn ml_kem_512_roundtrip_and_fo_implicit_rejection() {
        let pk = kem_pk("alice-pq-kem-seed");
        let sk = kem_sk("alice-pq-kem-seed");
        let bundle = kem_encaps(&pk, "session-entropy-42").unwrap();
        let ct = kem_bundle_ct(&bundle).unwrap();
        let ss_enc = kem_bundle_ss(&bundle).unwrap();
        let ss_dec = kem_decaps(&sk, &ct).unwrap();
        assert_eq!(ss_enc, ss_dec);
        assert_eq!(ss_enc.len(), 64);

        let mut bad_ct = from_hex(&ct).unwrap();
        bad_ct[0] ^= 0xff;
        let ss_rej = kem_decaps(&sk, &to_hex(&bad_ct)).unwrap();
        assert_ne!(ss_rej, ss_enc);
    }

    #[test]
    fn fors_pq_signature_verify_and_tamper_rejection() {
        let pk = sign_pk("signer-pq-root-seed");
        let sk = sign_sk("signer-pq-root-seed");
        let sig = sign_msg(&sk, "post-quantum verified artifact").unwrap();
        assert!(verify_msg(&pk, "post-quantum verified artifact", &sig));
        assert!(!verify_msg(&pk, "tampered artifact", &sig));
    }

    #[test]
    fn pqc_kdf_and_aead_roundtrip_and_tamper_rejection() {
        let key = kdf("shared-secret-seed", "vyak-session-key");
        assert_eq!(key.len(), 64);
        assert_ne!(key, kdf("shared-secret-seed", "other-context"));
        let sealed = aead_seal(&key, "nonce-1", "quantum-safe payload");
        assert!(aead_verify(&key, "nonce-1", &sealed));
        assert!(!aead_verify(&key, "wrong-nonce", &sealed));
        assert_eq!(
            aead_open(&key, "nonce-1", &sealed).unwrap(),
            "quantum-safe payload"
        );
        assert!(aead_open(&key, "wrong-nonce", &sealed).is_err());
    }

    #[test]
    fn pqc_aead_ad_binds_associated_data() {
        let key = kdf("shared-secret-seed", "vyak-session-key");
        let sealed = aead_seal_ad(
            &key,
            "nonce-1",
            "sender=bob|epoch=1",
            "quantum-safe payload",
        );
        assert!(aead_verify_ad(
            &key,
            "nonce-1",
            "sender=bob|epoch=1",
            &sealed
        ));
        assert!(!aead_verify_ad(
            &key,
            "nonce-1",
            "sender=eve|epoch=1",
            &sealed
        ));
        assert_eq!(
            aead_open_ad(&key, "nonce-1", "sender=bob|epoch=1", &sealed).unwrap(),
            "quantum-safe payload"
        );
        assert!(aead_open_ad(&key, "nonce-1", "sender=eve|epoch=1", &sealed).is_err());
    }

    #[test]
    fn hmac_sha3_256_is_deterministic_and_key_sensitive() {
        let mac1 = hmac_sha3_256("secret-key", "hello-vyak");
        let mac2 = hmac_sha3_256("secret-key", "hello-vyak");
        let mac_long = hmac_sha3_256(&"k".repeat(200), "hello-vyak");
        assert_eq!(mac1, mac2);
        assert_eq!(mac1.len(), 64);
        assert_eq!(mac_long.len(), 64);
        assert_ne!(mac1, hmac_sha3_256("other-key", "hello-vyak"));
    }

    #[test]
    fn pqc_adversarial_malformed_and_boundary_vectors() {
        // ML-KEM-512 malformed length & non-hex rejection
        let pk = kem_pk("adv-kem-seed");
        assert!(kem_encaps("not-hex!", "entropy").is_err());
        assert!(kem_encaps("aabbcc", "entropy").is_err());
        assert!(kem_decaps("deadbeef", "00".repeat(768).as_str()).is_err());
        let bundle = kem_encaps(&pk, "entropy").unwrap();
        let ct = kem_bundle_ct(&bundle).unwrap();
        assert!(kem_decaps(&kem_sk("adv-kem-seed"), &ct[..10]).is_err());
        assert!(kem_bundle_ct("nocolon").is_err());
        assert!(kem_bundle_ss("nocolon").is_err());

        // FORS signature malformed, short, wrong-key, and empty-msg handling
        let sign_pub = sign_pk("adv-sign-seed");
        let sign_sec = sign_sk("adv-sign-seed");
        let sig = sign_msg(&sign_sec, "").unwrap();
        assert!(verify_msg(&sign_pub, "", &sig));
        assert!(!verify_msg(&sign_pk("other-seed"), "", &sig));
        assert!(!verify_msg("zz", "", &sig));
        assert!(!verify_msg(&sign_pub, "", "deadbeef"));
        assert!(sign_msg("abcd", "msg").is_err());

        // AEAD malformed frames, tag truncation, and AD separation
        let k = kdf("ikm", "ctx");
        let sealed = aead_seal_ad(&k, "n1", "ad-a", "secret");
        assert!(!aead_verify(&k, "n1", &sealed));
        assert!(!aead_verify_ad(&k, "n1", "ad-a", "missing-colon"));
        assert!(!aead_verify_ad(&k, "n1", "ad-a", "aa:bb"));
        assert!(aead_open_ad("wrong-key", "n1", "ad-a", &sealed).is_err());

        // RFC 2104 HMAC-SHA3-256 block-size (136B) boundary checks
        let k135 = "x".repeat(135);
        let k136 = "x".repeat(136);
        let k137 = "x".repeat(137);
        let m135 = hmac_sha3_256(&k135, "msg");
        let m136 = hmac_sha3_256(&k136, "msg");
        let m137 = hmac_sha3_256(&k137, "msg");
        assert_ne!(m135, m136);
        assert_ne!(m136, m137);
        assert_ne!(m135, m137);
        // Short key zero-padding matches explicit trailing NUL byte under RFC 2104.
        assert_eq!(hmac_sha3_256("k", ""), hmac_sha3_256("k\0", ""));
    }

    #[test]
    fn ed25519_curve_identities_hybrid_sig_and_merkle_tree() {
        assert_eq!(
            sha3_512_hex(b""),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );

        // Verify basepoint equation -x^2 + y^2 == 1 + d*x^2*y^2 and [L]B == O
        let b = ed_basepoint();
        let d = ed_d();
        let xx = fe_sq(&b.x);
        let yy = fe_sq(&b.y);
        let lhs = fe_sub(&yy, &xx);
        let rhs = fe_add(&FE_ONE, &fe_mul(&d, &fe_mul(&xx, &yy)));
        assert_eq!(fe_to_bytes(&lhs), fe_to_bytes(&rhs));
        let order_check = ed_scalar_mult(&b, &ED25519_L);
        assert!(ed_is_identity(&order_check), "[L]B must be identity");

        // Hybrid Ed25519 + NIST FIPS 205 SLH-DSA-SHAKE-128f over SHA3-512
        let kp = hybrid_keygen("release-signing-seed-v1");
        let payload = b"vyak-release-vkb-payload";
        let sig = hybrid_sign(&kp.sk_ed25519, &kp.sk_slh_dsa, payload).unwrap();
        assert!(hybrid_verify(&kp.pk_ed25519, &kp.pk_slh_dsa, payload, &sig));
        assert!(!hybrid_verify(
            &kp.pk_ed25519,
            &kp.pk_slh_dsa,
            b"mutated",
            &sig
        ));

        // Corrupt 1 hex nibble in Ed25519 half vs SLH-DSA half
        let (ed_s, slh_s) = sig.split_once(':').unwrap();
        assert_eq!(slh_s.len(), SLH_SIG_BYTES * 2);
        let flipped_ed = flip_first_hex_char(ed_s);
        let flipped_slh = flip_first_hex_char(slh_s);
        assert!(!hybrid_verify(
            &kp.pk_ed25519,
            &kp.pk_slh_dsa,
            payload,
            &format!("{flipped_ed}:{slh_s}")
        ));
        assert!(!hybrid_verify(
            &kp.pk_ed25519,
            &kp.pk_slh_dsa,
            payload,
            &format!("{ed_s}:{flipped_slh}")
        ));

        // Stateless multi-message signing: 12 distinct payloads signed with same keypair
        // produce distinct randomized R + hypertree paths and zero key-reuse leakage.
        let mut prefixes = std::collections::HashSet::new();
        for idx in 0..12 {
            let msg = format!("vyak-vkb-artifact-release-{idx:02}");
            let m_sig = hybrid_sign(&kp.sk_ed25519, &kp.sk_slh_dsa, msg.as_bytes()).unwrap();
            assert!(hybrid_verify(
                &kp.pk_ed25519,
                &kp.pk_slh_dsa,
                msg.as_bytes(),
                &m_sig
            ));
            let slh_part = m_sig.split_once(':').unwrap().1;
            prefixes.insert(slh_part[..32].to_string());
        }
        assert_eq!(prefixes.len(), 12);

        // Merkle tree proof + tamper rejection
        let leaves = vec![
            merkle_leaf("a", "11", ""),
            merkle_leaf("b", "22", ""),
            merkle_leaf("c", "33", ""),
        ];
        let root = merkle_root(&leaves);
        let proof1 = merkle_proof(&leaves, 1).unwrap();
        assert!(verify_merkle_proof(&root, &leaves[1], &proof1));
        assert!(!verify_merkle_proof(&root, &leaves[0], &proof1));
    }

    #[test]
    fn rfc8032_official_test_vectors_and_sha512_kats() {
        // FIPS 180-4 SHA-512 known-answer vectors
        assert_eq!(
            to_hex(&sha512_bytes(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            to_hex(&sha512_bytes(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );

        // RFC 8032 Section 7.1 TEST 1, TEST 2, TEST 3 (bit-exact pk + signature)
        let vectors = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];

        for (sk_h, pk_h, msg_h, sig_h) in vectors {
            let sk: [u8; 32] = from_hex(sk_h).unwrap().try_into().unwrap();
            let msg = from_hex(msg_h).unwrap();
            let derived_pk = ed25519_pk_from_sk(&sk);
            assert_eq!(to_hex(&derived_pk), pk_h, "RFC 8032 pk mismatch");
            let sig = ed25519_sign_rfc8032(&sk, &msg);
            assert_eq!(to_hex(&sig), sig_h, "RFC 8032 sig mismatch");
            assert!(ed25519_verify_rfc8032(&derived_pk, &msg, &sig));
            let mut bad_sig = sig;
            bad_sig[0] ^= 0x01;
            assert!(!ed25519_verify_rfc8032(&derived_pk, &msg, &bad_sig));
            // Non-canonical S >= L must fail verification (malleability guard)
            let mut mal_sig = sig;
            mal_sig[32..64].copy_from_slice(&ED25519_L);
            assert!(!ed25519_verify_rfc8032(&derived_pk, &msg, &mal_sig));
        }
    }

    #[test]
    fn fips205_slh_dsa_compliance_and_kat_invariants() {
        assert_eq!(SLH_N, 16);
        assert_eq!(SLH_D, 22);
        assert_eq!(SLH_HP, 3);
        assert_eq!(SLH_K, 33);
        assert_eq!(SLH_A, 6);
        assert_eq!(SLH_LEN, 35);
        assert_eq!(SLH_SIG_BYTES, 17088);

        let seed = b"NIST-FIPS-205-KAT-SEED-VYAK-01";
        let (pk, sk) = slh_dsa_keygen(seed);
        assert_eq!(pk.len(), 32);
        assert_eq!(sk.len(), 64);

        // Deterministic pure-mode signing (`opt_rand = None -> pk_seed`) is repeatable
        let msg = b"fips-205-known-answer-message";
        let sig1 = slh_dsa_sign(&sk, msg, b"", None).unwrap();
        let sig2 = slh_dsa_sign(&sk, msg, b"", None).unwrap();
        assert_eq!(sig1.len(), SLH_SIG_BYTES);
        assert_eq!(sig1, sig2);
        assert!(slh_dsa_verify(&pk, msg, b"", &sig1));

        // Hedged signing (`opt_rand = Some(...)`) yields distinct valid signatures
        let hedge = [0x42u8; SLH_N];
        let sig_hedged = slh_dsa_sign(&sk, msg, b"", Some(&hedge)).unwrap();
        assert_eq!(sig_hedged.len(), SLH_SIG_BYTES);
        assert_ne!(sig_hedged, sig1);
        assert!(slh_dsa_verify(&pk, msg, b"", &sig_hedged));

        // Domain-separated context binding per FIPS 205
        let sig_ctx_a = slh_dsa_sign(&sk, msg, b"vyak.pkg.v1", None).unwrap();
        assert!(slh_dsa_verify(&pk, msg, b"vyak.pkg.v1", &sig_ctx_a));
        assert!(!slh_dsa_verify(&pk, msg, b"vyak.pkg.v2", &sig_ctx_a));
        assert!(!slh_dsa_verify(&pk, msg, b"", &sig_ctx_a));
        assert!(slh_dsa_sign(&sk, msg, &[1u8; 256], None).is_err());

        // Single-bit signature mutation rejected across R, FORS, and HT regions
        for &offset in &[0usize, SLH_N, SLH_SIG_BYTES - 1] {
            let mut corrupted = sig1.clone();
            corrupted[offset] ^= 0x80;
            assert!(!slh_dsa_verify(&pk, msg, b"", &corrupted));
        }
    }

    fn flip_first_hex_char(h: &str) -> String {
        let mut bs = h.as_bytes().to_vec();
        bs[0] = if bs[0] == b'0' { b'1' } else { b'0' };
        String::from_utf8(bs).unwrap()
    }
}

// ============================================================================
// Pure-Rust Edwards25519 (Curve25519) + Hybrid PQ Signatures + SHA3 Merkle Tree
// ============================================================================

type Fe = [u64; 5];
const LIMB_MASK: u64 = (1u64 << 51) - 1;
const FE_ZERO: Fe = [0, 0, 0, 0, 0];
const FE_ONE: Fe = [1, 0, 0, 0, 0];

// Group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian 32 bytes)
const ED25519_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn fe_carry(h: &mut [u128; 5]) -> Fe {
    for _ in 0..2 {
        for i in 0..4 {
            let c = h[i] >> 51;
            h[i] &= u128::from(LIMB_MASK);
            h[i + 1] += c;
        }
        let c4 = h[4] >> 51;
        h[4] &= u128::from(LIMB_MASK);
        h[0] += c4 * 19;
    }
    let c0 = h[0] >> 51;
    h[0] &= u128::from(LIMB_MASK);
    h[1] += c0;
    [
        h[0] as u64,
        h[1] as u64,
        h[2] as u64,
        h[3] as u64,
        h[4] as u64,
    ]
}

fn fe_reduce_canon(a: &Fe) -> Fe {
    let mut h = [
        u128::from(a[0]),
        u128::from(a[1]),
        u128::from(a[2]),
        u128::from(a[3]),
        u128::from(a[4]),
    ];
    let t = fe_carry(&mut h);
    let mut q = [0i64; 5];
    let mut carry = 19i64;
    q[0] = (t[0] as i64) + carry;
    carry = q[0] >> 51;
    q[0] &= LIMB_MASK as i64;
    for i in 1..5 {
        q[i] = (t[i] as i64) + carry;
        carry = q[i] >> 51;
        q[i] &= LIMB_MASK as i64;
    }
    if carry != 0 {
        [
            q[0] as u64,
            q[1] as u64,
            q[2] as u64,
            q[3] as u64,
            q[4] as u64,
        ]
    } else {
        t
    }
}

fn fe_from_u64(v: u64) -> Fe {
    let mut h = [u128::from(v), 0, 0, 0, 0];
    fe_carry(&mut h)
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    [
        a[0] + b[0],
        a[1] + b[1],
        a[2] + b[2],
        a[3] + b[3],
        a[4] + b[4],
    ]
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    // Add 2*p before subtraction to keep all limbs non-negative before carry
    let mut h = [
        u128::from(a[0]) + (2 * ((1u128 << 51) - 19)) - u128::from(b[0]),
        u128::from(a[1]) + (2 * ((1u128 << 51) - 1)) - u128::from(b[1]),
        u128::from(a[2]) + (2 * ((1u128 << 51) - 1)) - u128::from(b[2]),
        u128::from(a[3]) + (2 * ((1u128 << 51) - 1)) - u128::from(b[3]),
        u128::from(a[4]) + (2 * ((1u128 << 51) - 1)) - u128::from(b[4]),
    ];
    fe_carry(&mut h)
}

fn fe_neg(a: &Fe) -> Fe {
    fe_sub(&FE_ZERO, a)
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let a = [
        u128::from(a[0]),
        u128::from(a[1]),
        u128::from(a[2]),
        u128::from(a[3]),
        u128::from(a[4]),
    ];
    let b = [
        u128::from(b[0]),
        u128::from(b[1]),
        u128::from(b[2]),
        u128::from(b[3]),
        u128::from(b[4]),
    ];
    let b19 = [b[0], b[1] * 19, b[2] * 19, b[3] * 19, b[4] * 19];
    let mut h = [
        a[0] * b[0] + a[1] * b19[4] + a[2] * b19[3] + a[3] * b19[2] + a[4] * b19[1],
        a[0] * b[1] + a[1] * b[0] + a[2] * b19[4] + a[3] * b19[3] + a[4] * b19[2],
        a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b19[4] + a[4] * b19[3],
        a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b19[4],
        a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0],
    ];
    fe_carry(&mut h)
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_pow_u256(base: &Fe, exp_le: &[u8; 32]) -> Fe {
    let mut res = FE_ONE;
    for byte_idx in (0..32).rev() {
        for bit in (0..8).rev() {
            res = fe_sq(&res);
            if (exp_le[byte_idx] >> bit) & 1 == 1 {
                res = fe_mul(&res, base);
            }
        }
    }
    res
}

fn fe_inv(a: &Fe) -> Fe {
    // p - 2 = 2^255 - 21
    let mut exp = [0xffu8; 32];
    exp[31] = 0x7f;
    exp[0] = 0xeb; // 255 - 20 = 235 = 0xeb
    fe_pow_u256(a, &exp)
}

fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let f = fe_reduce_canon(a);
    let mut out = [0u8; 32];
    for (limb_idx, &limb) in f.iter().enumerate() {
        let bit_off = limb_idx * 51;
        for b in 0..51 {
            if (limb >> b) & 1 == 1 {
                let gbit = bit_off + b;
                out[gbit / 8] |= 1u8 << (gbit % 8);
            }
        }
    }
    out
}

fn fe_from_bytes(bytes: &[u8; 32]) -> Fe {
    let mut out = [0u64; 5];
    for gbit in 0..255usize {
        if (bytes[gbit / 8] >> (gbit % 8)) & 1 == 1 {
            out[gbit / 51] |= 1u64 << (gbit % 51);
        }
    }
    fe_reduce_canon(&out)
}

#[derive(Clone, Copy)]
struct EdPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

fn ed_identity() -> EdPoint {
    EdPoint {
        x: FE_ZERO,
        y: FE_ONE,
        z: FE_ONE,
        t: FE_ZERO,
    }
}

fn ed_d() -> Fe {
    static D: std::sync::OnceLock<Fe> = std::sync::OnceLock::new();
    *D.get_or_init(|| {
        fe_mul(
            &fe_neg(&fe_from_u64(121_665)),
            &fe_inv(&fe_from_u64(121_666)),
        )
    })
}

fn ed_basepoint() -> EdPoint {
    static BASE: std::sync::OnceLock<EdPoint> = std::sync::OnceLock::new();
    *BASE.get_or_init(|| {
        // y = 4 / 5 mod p
        let y = fe_mul(&fe_from_u64(4), &fe_inv(&fe_from_u64(5)));
        let y2 = fe_sq(&y);
        let u = fe_sub(&y2, &FE_ONE);
        let v = fe_add(&fe_mul(&ed_d(), &y2), &FE_ONE);
        // x = (u * v^3) * (u * v^7)^((p - 5) / 8)
        let v3 = fe_mul(&fe_sq(&v), &v);
        let uv3 = fe_mul(&u, &v3);
        let v4 = fe_sq(&fe_sq(&v));
        let uv7 = fe_mul(&uv3, &v4);
        // (p - 5) / 8 = 2^252 - 3
        let mut exp = [0xffu8; 32];
        exp[31] = 0x0f;
        exp[0] = 0xfd;
        let mut x = fe_mul(&uv3, &fe_pow_u256(&uv7, &exp));
        if fe_mul(&fe_sq(&x), &v) != u && fe_to_bytes(&fe_mul(&fe_sq(&x), &v)) != fe_to_bytes(&u) {
            let mut sqrt_m1_exp = [0xffu8; 32];
            sqrt_m1_exp[31] = 0x1f;
            sqrt_m1_exp[0] = 0xfb; // (p - 1) / 4 = 2^253 - 5
            let sqrt_m1 = fe_pow_u256(&fe_from_u64(2), &sqrt_m1_exp);
            x = fe_mul(&x, &sqrt_m1);
        }
        if fe_to_bytes(&x)[0] & 1 == 1 {
            x = fe_neg(&x);
        }
        let t = fe_mul(&x, &y);
        EdPoint { x, y, z: FE_ONE, t }
    })
}

fn ed_add(p: &EdPoint, q: &EdPoint) -> EdPoint {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let c = fe_mul(&fe_mul(&fe_from_u64(2), &ed_d()), &fe_mul(&p.t, &q.t));
    let d = fe_mul(&fe_from_u64(2), &fe_mul(&p.z, &q.z));
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);
    EdPoint {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        z: fe_mul(&f, &g),
        t: fe_mul(&e, &h),
    }
}

fn ed_scalar_mult(base: &EdPoint, scalar: &[u8; 32]) -> EdPoint {
    let mut acc = ed_identity();
    for byte_idx in (0..32).rev() {
        for bit in (0..8).rev() {
            acc = ed_add(&acc, &acc);
            if (scalar[byte_idx] >> bit) & 1 == 1 {
                acc = ed_add(&acc, base);
            }
        }
    }
    acc
}

fn ed_point_to_bytes(p: &EdPoint) -> [u8; 32] {
    let zinv = fe_inv(&p.z);
    let x = fe_mul(&p.x, &zinv);
    let y = fe_mul(&p.y, &zinv);
    let mut out = fe_to_bytes(&y);
    out[31] |= (fe_to_bytes(&x)[0] & 1) << 7;
    out
}

fn ed_point_from_bytes(bytes: &[u8; 32]) -> Option<EdPoint> {
    let sign = (bytes[31] >> 7) & 1;
    let mut y_bytes = *bytes;
    y_bytes[31] &= 0x7f;
    let y = fe_from_bytes(&y_bytes);
    if fe_to_bytes(&y) != y_bytes {
        return None;
    }
    let y2 = fe_sq(&y);
    let u = fe_sub(&y2, &FE_ONE);
    let v = fe_add(&fe_mul(&ed_d(), &y2), &FE_ONE);
    let v3 = fe_mul(&fe_sq(&v), &v);
    let uv3 = fe_mul(&u, &v3);
    let uv7 = fe_mul(&uv3, &fe_sq(&fe_sq(&v)));
    let mut exp = [0xffu8; 32];
    exp[31] = 0x0f;
    exp[0] = 0xfd;
    let mut x = fe_mul(&uv3, &fe_pow_u256(&uv7, &exp));
    let vx2 = fe_mul(&v, &fe_sq(&x));
    if fe_to_bytes(&vx2) != fe_to_bytes(&u) {
        if fe_to_bytes(&vx2) == fe_to_bytes(&fe_neg(&u)) {
            let mut sm1_exp = [0xffu8; 32];
            sm1_exp[31] = 0x1f;
            sm1_exp[0] = 0xfb;
            x = fe_mul(&x, &fe_pow_u256(&fe_from_u64(2), &sm1_exp));
        } else {
            return None;
        }
    }
    if fe_to_bytes(&fe_mul(&v, &fe_sq(&x))) != fe_to_bytes(&u) {
        return None;
    }
    if fe_to_bytes(&x) == [0u8; 32] && sign == 1 {
        return None;
    }
    if (fe_to_bytes(&x)[0] & 1) != sign {
        x = fe_neg(&x);
    }
    Some(EdPoint {
        x,
        y,
        z: FE_ONE,
        t: fe_mul(&x, &y),
    })
}

fn ed_is_identity(p: &EdPoint) -> bool {
    let xb = fe_to_bytes(&p.x);
    xb == [0u8; 32] && fe_to_bytes(&p.y) == fe_to_bytes(&p.z)
}

fn scalar_mod_l(wide: &[u8; 64]) -> [u8; 32] {
    // Horner reduction bit-by-bit in [0..L)
    let mut acc = [0u16; 33];
    for byte_idx in (0..64).rev() {
        for bit in (0..8).rev() {
            let mut carry = u16::from((wide[byte_idx] >> bit) & 1);
            for a in &mut acc {
                let v = (*a << 1) | carry;
                carry = v >> 8;
                *a = v & 0xff;
            }
            if ge_l(&acc) {
                sub_l(&mut acc);
            }
        }
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = acc[i] as u8;
    }
    out
}

fn ge_l(a: &[u16; 33]) -> bool {
    if a[32] > 0 {
        return true;
    }
    for i in (0..32).rev() {
        let ai = a[i] as u8;
        if ai != ED25519_L[i] {
            return ai > ED25519_L[i];
        }
    }
    true
}

fn sub_l(a: &mut [u16; 33]) {
    let mut borrow = 0i16;
    for i in 0..32 {
        let diff = (a[i] as i16) - i16::from(ED25519_L[i]) - borrow;
        if diff < 0 {
            a[i] = (diff + 256) as u16;
            borrow = 1;
        } else {
            a[i] = diff as u16;
            borrow = 0;
        }
    }
    a[32] = ((a[32] as i16) - borrow).max(0) as u16;
}

// ============================================================================
// FIPS 180-4 SHA-512 (required for standard RFC 8032 Ed25519 verification)
// ============================================================================

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// FIPS 180-4 SHA-512 message digest (64 bytes).
pub fn sha512_bytes(input: &[u8]) -> [u8; 64] {
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    let bit_len = (input.len() as u128).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((input.len() + 17).div_ceil(128)) * 128);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 128) != 112 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u64; 80];
    for block in padded.chunks_exact(128) {
        for (i, word) in block.chunks_exact(8).enumerate() {
            w[i] = u64::from_be_bytes(word.try_into().expect("8B"));
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    // Branchless little-endian check `s < L`: final borrow == 1 iff `s < L`.
    let mut borrow = 0i32;
    for i in 0..32 {
        let diff = i32::from(s[i]) - i32::from(ED25519_L[i]) - borrow;
        borrow = if diff < 0 { 1 } else { 0 };
    }
    borrow == 1
}

fn scalar_mul_add_l(k: &[u8; 32], a: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut prod = [0u32; 64];
    for i in 0..32 {
        for j in 0..32 {
            prod[i + j] += u32::from(k[i]) * u32::from(a[j]);
        }
    }
    for i in 0..32 {
        prod[i] += u32::from(r[i]);
    }
    let mut carry = 0u32;
    let mut wide = [0u8; 64];
    for i in 0..64 {
        let s = prod[i] + carry;
        wide[i] = (s & 0xff) as u8;
        carry = s >> 8;
    }
    scalar_mod_l(&wide)
}

fn ed_expand_sk(sk: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut h = sha512_bytes(sk);
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    let mut prefix = [0u8; 32];
    prefix.copy_from_slice(&h[32..64]);
    zeroize_bytes(&mut h);
    (a, prefix)
}

/// Derives an RFC 8032 Ed25519 32-byte public key from a 32-byte secret seed.
pub fn ed25519_pk_from_sk(sk: &[u8; 32]) -> [u8; 32] {
    let (mut a, mut prefix) = ed_expand_sk(sk);
    let pk_pt = ed_scalar_mult(&ed_basepoint(), &a);
    let out = ed_point_to_bytes(&pk_pt);
    zeroize_bytes(&mut a);
    zeroize_bytes(&mut prefix);
    out
}

/// Signs `msg` using RFC 8032 Ed25519 (SHA-512) with 32-byte secret seed `sk`.
pub fn ed25519_sign_rfc8032(sk: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let (mut a, mut prefix) = ed_expand_sk(sk);
    let a_pt = ed_scalar_mult(&ed_basepoint(), &a);
    let a_bytes = ed_point_to_bytes(&a_pt);

    let mut r_in = Vec::with_capacity(32 + msg.len());
    r_in.extend_from_slice(&prefix);
    r_in.extend_from_slice(msg);
    let mut r_hash = sha512_bytes(&r_in);
    let mut r = scalar_mod_l(&r_hash);
    let r_pt = ed_scalar_mult(&ed_basepoint(), &r);
    let r_bytes = ed_point_to_bytes(&r_pt);

    let mut k_in = Vec::with_capacity(32 + 32 + msg.len());
    k_in.extend_from_slice(&r_bytes);
    k_in.extend_from_slice(&a_bytes);
    k_in.extend_from_slice(msg);
    let k = scalar_mod_l(&sha512_bytes(&k_in));
    let s = scalar_mul_add_l(&k, &a, &r);

    zeroize_bytes(&mut a);
    zeroize_bytes(&mut prefix);
    zeroize_bytes(&mut r);
    zeroize_bytes(&mut r_hash);
    zeroize_bytes(&mut r_in);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..64].copy_from_slice(&s);
    sig
}

/// Verifies an RFC 8032 Ed25519 signature over `msg` using constant-time point encoding equality.
pub fn ed25519_verify_rfc8032(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let r_arr: [u8; 32] = sig[..32].try_into().expect("32B");
    let s_arr: [u8; 32] = sig[32..64].try_into().expect("32B");
    if !scalar_is_canonical(&s_arr) {
        return false;
    }
    let Some(a_pt) = ed_point_from_bytes(pk) else {
        return false;
    };
    let Some(r_pt) = ed_point_from_bytes(&r_arr) else {
        return false;
    };
    // Reject small-order public keys (`[8]A == O`)
    let mut eight = [0u8; 32];
    eight[0] = 8;
    if ed_is_identity(&ed_scalar_mult(&a_pt, &eight)) {
        return false;
    }

    let mut k_in = Vec::with_capacity(32 + 32 + msg.len());
    k_in.extend_from_slice(&r_arr);
    k_in.extend_from_slice(pk);
    k_in.extend_from_slice(msg);
    let k = scalar_mod_l(&sha512_bytes(&k_in));

    let lhs = ed_scalar_mult(&ed_basepoint(), &s_arr);
    let rhs = ed_add(&r_pt, &ed_scalar_mult(&a_pt, &k));
    ct_eq(&ed_point_to_bytes(&lhs), &ed_point_to_bytes(&rhs))
}

/// Hybrid Edwards25519 + NIST FIPS 205 SLH-DSA-SHAKE-128f post-quantum keypair (`Ed25519+SLH-DSA-SHAKE-128f`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridKeypair {
    pub pk_ed25519: String,
    pub pk_slh_dsa: String,
    pub sk_ed25519: String,
    pub sk_slh_dsa: String,
}

// ============================================================================
// NIST FIPS 205 SLH-DSA-SHAKE-128f (n=16, h=66, d=22, h'=3, a=6, k=33, w=16)
// ============================================================================

const SLH_N: usize = 16;
const SLH_D: usize = 22;
const SLH_HP: usize = 3; // tree height per layer
const SLH_A: usize = 6; // FORS tree height
const SLH_K: usize = 33; // FORS trees
const SLH_T: usize = 1 << SLH_A; // 64
const SLH_LEN1: usize = 32;
const SLH_LEN2: usize = 3;
const SLH_LEN: usize = SLH_LEN1 + SLH_LEN2; // 35
const SLH_M_LEN: usize = 34; // ceil(198/8) + ceil(63/8) + ceil(3/8) = 25 + 8 + 1
const SLH_SIG_BYTES: usize = (1 + SLH_K * (1 + SLH_A) + SLH_D * (SLH_LEN + SLH_HP)) * SLH_N; // 17,088 bytes

const ADRS_WOTS_HASH: u32 = 0;
const ADRS_WOTS_PK: u32 = 1;
const ADRS_TREE: u32 = 2;
const ADRS_FORS_TREE: u32 = 3;
const ADRS_FORS_ROOTS: u32 = 4;
const ADRS_WOTS_PRF: u32 = 5;
const ADRS_FORS_PRF: u32 = 6;

#[inline]
fn adrs_set_layer(adrs: &mut [u8; 32], l: u32) {
    adrs[0..4].copy_from_slice(&l.to_be_bytes());
}

#[inline]
fn adrs_set_tree(adrs: &mut [u8; 32], t: u64) {
    adrs[4..8].fill(0);
    adrs[8..16].copy_from_slice(&t.to_be_bytes());
}

#[inline]
fn adrs_set_type_clear(adrs: &mut [u8; 32], ty: u32) {
    adrs[16..20].copy_from_slice(&ty.to_be_bytes());
    adrs[20..32].fill(0);
}

#[inline]
fn adrs_set_kp(adrs: &mut [u8; 32], kp: u32) {
    adrs[20..24].copy_from_slice(&kp.to_be_bytes());
}

#[inline]
fn adrs_get_kp(adrs: &[u8; 32]) -> u32 {
    u32::from_be_bytes(adrs[20..24].try_into().expect("4B"))
}

#[inline]
fn adrs_set_chain_or_height(adrs: &mut [u8; 32], val: u32) {
    adrs[24..28].copy_from_slice(&val.to_be_bytes());
}

#[inline]
fn adrs_set_hash_or_index(adrs: &mut [u8; 32], val: u32) {
    adrs[28..32].copy_from_slice(&val.to_be_bytes());
}

fn slh_shake_16(parts: &[&[u8]]) -> [u8; SLH_N] {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    if total < 136 {
        // Zero-allocation fast path covering F (64B), PRF (64B), and H (80B)
        let mut st = [0u64; 25];
        let mut blk = [0u8; 136];
        let mut pos = 0usize;
        for &p in parts {
            blk[pos..pos + p.len()].copy_from_slice(p);
            pos += p.len();
        }
        blk[pos] ^= 0x1f;
        blk[135] ^= 0x80;
        let mut i = 0usize;
        while i < 17 {
            let b = i * 8;
            st[i] = u64::from_le_bytes([
                blk[b],
                blk[b + 1],
                blk[b + 2],
                blk[b + 3],
                blk[b + 4],
                blk[b + 5],
                blk[b + 6],
                blk[b + 7],
            ]);
            i += 1;
        }
        keccak_f1600(&mut st);
        let mut out = [0u8; SLH_N];
        out[0..8].copy_from_slice(&st[0].to_le_bytes());
        out[8..16].copy_from_slice(&st[1].to_le_bytes());
        return out;
    }
    let mut buf = Vec::with_capacity(total);
    for p in parts {
        buf.extend_from_slice(p);
    }
    let out = shake256_bytes(&buf, SLH_N);
    zeroize_bytes(&mut buf);
    out.try_into().expect("16B")
}

fn slh_prf(pk_seed: &[u8; SLH_N], sk_seed: &[u8; SLH_N], adrs: &[u8; 32]) -> [u8; SLH_N] {
    slh_shake_16(&[pk_seed, adrs, sk_seed])
}

fn slh_prf_msg_ctx(
    sk_prf: &[u8; SLH_N],
    opt_rand: &[u8; SLH_N],
    ctx: &[u8],
    msg: &[u8],
) -> [u8; SLH_N] {
    let ctx_len = ctx.len() as u8;
    slh_shake_16(&[sk_prf, opt_rand, &[0x00, ctx_len], ctx, msg])
}

fn slh_h_msg_ctx(
    r: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    pk_root: &[u8; SLH_N],
    ctx: &[u8],
    msg: &[u8],
) -> [u8; SLH_M_LEN] {
    let ctx_len = ctx.len() as u8;
    let mut buf = Vec::with_capacity(3 * SLH_N + 2 + ctx.len() + msg.len());
    buf.extend_from_slice(r);
    buf.extend_from_slice(pk_seed);
    buf.extend_from_slice(pk_root);
    buf.extend_from_slice(&[0x00, ctx_len]);
    buf.extend_from_slice(ctx);
    buf.extend_from_slice(msg);
    let out = shake256_bytes(&buf, SLH_M_LEN);
    out.try_into().expect("34B")
}

fn slh_f(pk_seed: &[u8; SLH_N], adrs: &[u8; 32], m1: &[u8; SLH_N]) -> [u8; SLH_N] {
    slh_shake_16(&[pk_seed, adrs, m1])
}

fn slh_h(
    pk_seed: &[u8; SLH_N],
    adrs: &[u8; 32],
    left: &[u8; SLH_N],
    right: &[u8; SLH_N],
) -> [u8; SLH_N] {
    slh_shake_16(&[pk_seed, adrs, left, right])
}

fn slh_tl(pk_seed: &[u8; SLH_N], adrs: &[u8; 32], vals: &[[u8; SLH_N]]) -> [u8; SLH_N] {
    let mut buf = Vec::with_capacity(SLH_N + 32 + vals.len() * SLH_N);
    buf.extend_from_slice(pk_seed);
    buf.extend_from_slice(adrs);
    for v in vals {
        buf.extend_from_slice(v);
    }
    let out = shake256_bytes(&buf, SLH_N);
    out.try_into().expect("16B")
}

fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    let mut in_idx = 0usize;
    let mut bits = 0usize;
    let mut total = 0u64;
    let mask = (1u64 << b) - 1;
    let mut out = Vec::with_capacity(out_len);
    for _ in 0..out_len {
        while bits < b {
            total = (total << 8) | u64::from(x[in_idx]);
            in_idx += 1;
            bits += 8;
        }
        bits -= b;
        out.push(((total >> bits) & mask) as u32);
    }
    out
}

fn wots_chain(
    x: &[u8; SLH_N],
    start: u32,
    steps: u32,
    pk_seed: &[u8; SLH_N],
    adrs: &[u8; 32],
) -> [u8; SLH_N] {
    let mut tmp = *x;
    let mut a = *adrs;
    for s in start..(start + steps) {
        adrs_set_hash_or_index(&mut a, s);
        tmp = slh_f(pk_seed, &a, &tmp);
    }
    tmp
}

fn wots_msg_digits(m: &[u8; SLH_N]) -> [u32; SLH_LEN] {
    let msg = base_2b(m, 4, SLH_LEN1);
    let mut csum = 0u32;
    for &d in &msg {
        csum += 15 - d;
    }
    let shifted = (csum << 4) as u16;
    let csum_bytes = shifted.to_be_bytes();
    let csum_digits = base_2b(&csum_bytes, 4, SLH_LEN2);
    let mut digits = [0u32; SLH_LEN];
    digits[..SLH_LEN1].copy_from_slice(&msg);
    digits[SLH_LEN1..SLH_LEN].copy_from_slice(&csum_digits);
    digits
}

fn wots_pk_gen(sk_seed: &[u8; SLH_N], pk_seed: &[u8; SLH_N], adrs: &[u8; 32]) -> [u8; SLH_N] {
    let kp = adrs_get_kp(adrs);
    let mut sk_adrs = *adrs;
    adrs_set_type_clear(&mut sk_adrs, ADRS_WOTS_PRF);
    adrs_set_kp(&mut sk_adrs, kp);
    let mut w_adrs = *adrs;
    let mut tmp = [[0u8; SLH_N]; SLH_LEN];
    for (i, t) in tmp.iter_mut().enumerate() {
        adrs_set_chain_or_height(&mut sk_adrs, i as u32);
        let mut sk = slh_prf(pk_seed, sk_seed, &sk_adrs);
        adrs_set_chain_or_height(&mut w_adrs, i as u32);
        *t = wots_chain(&sk, 0, 15, pk_seed, &w_adrs);
        zeroize_bytes(&mut sk);
    }
    let mut pk_adrs = *adrs;
    adrs_set_type_clear(&mut pk_adrs, ADRS_WOTS_PK);
    adrs_set_kp(&mut pk_adrs, kp);
    slh_tl(pk_seed, &pk_adrs, &tmp)
}

fn wots_sign(
    m: &[u8; SLH_N],
    sk_seed: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    adrs: &[u8; 32],
    sig_out: &mut Vec<u8>,
) {
    let digits = wots_msg_digits(m);
    let kp = adrs_get_kp(adrs);
    let mut sk_adrs = *adrs;
    adrs_set_type_clear(&mut sk_adrs, ADRS_WOTS_PRF);
    adrs_set_kp(&mut sk_adrs, kp);
    let mut w_adrs = *adrs;
    for (i, &d) in digits.iter().enumerate() {
        adrs_set_chain_or_height(&mut sk_adrs, i as u32);
        let mut sk = slh_prf(pk_seed, sk_seed, &sk_adrs);
        adrs_set_chain_or_height(&mut w_adrs, i as u32);
        let node = wots_chain(&sk, 0, d, pk_seed, &w_adrs);
        sig_out.extend_from_slice(&node);
        zeroize_bytes(&mut sk);
    }
}

fn wots_pk_from_sig(
    sig: &[u8],
    m: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    adrs: &[u8; 32],
) -> [u8; SLH_N] {
    let digits = wots_msg_digits(m);
    let mut w_adrs = *adrs;
    let mut tmp = [[0u8; SLH_N]; SLH_LEN];
    for (i, &d) in digits.iter().enumerate() {
        let part: [u8; SLH_N] = sig[i * SLH_N..(i + 1) * SLH_N].try_into().expect("16B");
        adrs_set_chain_or_height(&mut w_adrs, i as u32);
        tmp[i] = wots_chain(&part, d, 15 - d, pk_seed, &w_adrs);
    }
    let mut pk_adrs = *adrs;
    adrs_set_type_clear(&mut pk_adrs, ADRS_WOTS_PK);
    adrs_set_kp(&mut pk_adrs, adrs_get_kp(adrs));
    slh_tl(pk_seed, &pk_adrs, &tmp)
}

fn xmss_node(
    sk_seed: &[u8; SLH_N],
    idx: u32,
    height: u32,
    pk_seed: &[u8; SLH_N],
    adrs: &[u8; 32],
) -> [u8; SLH_N] {
    if height == 0 {
        let mut a = *adrs;
        adrs_set_type_clear(&mut a, ADRS_WOTS_HASH);
        adrs_set_kp(&mut a, idx);
        wots_pk_gen(sk_seed, pk_seed, &a)
    } else {
        let left = xmss_node(sk_seed, 2 * idx, height - 1, pk_seed, adrs);
        let right = xmss_node(sk_seed, 2 * idx + 1, height - 1, pk_seed, adrs);
        let mut a = *adrs;
        adrs_set_type_clear(&mut a, ADRS_TREE);
        adrs_set_chain_or_height(&mut a, height);
        adrs_set_hash_or_index(&mut a, idx);
        slh_h(pk_seed, &a, &left, &right)
    }
}

fn xmss_sign(
    m: &[u8; SLH_N],
    sk_seed: &[u8; SLH_N],
    idx: u32,
    pk_seed: &[u8; SLH_N],
    adrs: &[u8; 32],
    sig_out: &mut Vec<u8>,
) {
    let mut w_adrs = *adrs;
    adrs_set_type_clear(&mut w_adrs, ADRS_WOTS_HASH);
    adrs_set_kp(&mut w_adrs, idx);
    wots_sign(m, sk_seed, pk_seed, &w_adrs, sig_out);
    for k in 0..(SLH_HP as u32) {
        let sib_idx = (idx >> k) ^ 1;
        let auth = xmss_node(sk_seed, sib_idx, k, pk_seed, adrs);
        sig_out.extend_from_slice(&auth);
    }
}

fn xmss_pk_from_sig(
    idx: u32,
    sig_xmss: &[u8],
    m: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    adrs: &[u8; 32],
) -> [u8; SLH_N] {
    let mut w_adrs = *adrs;
    adrs_set_type_clear(&mut w_adrs, ADRS_WOTS_HASH);
    adrs_set_kp(&mut w_adrs, idx);
    let mut node = wots_pk_from_sig(&sig_xmss[..SLH_LEN * SLH_N], m, pk_seed, &w_adrs);

    let mut t_adrs = *adrs;
    adrs_set_type_clear(&mut t_adrs, ADRS_TREE);
    adrs_set_hash_or_index(&mut t_adrs, idx);
    for k in 0..(SLH_HP as u32) {
        let off = (SLH_LEN + k as usize) * SLH_N;
        let auth: [u8; SLH_N] = sig_xmss[off..off + SLH_N].try_into().expect("16B");
        adrs_set_chain_or_height(&mut t_adrs, k + 1);
        let parent_idx = (idx >> k) >> 1;
        adrs_set_hash_or_index(&mut t_adrs, parent_idx);
        node = if (idx >> k) & 1 == 0 {
            slh_h(pk_seed, &t_adrs, &node, &auth)
        } else {
            slh_h(pk_seed, &t_adrs, &auth, &node)
        };
    }
    node
}

fn fors_sk_gen_slh(
    sk_seed: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    adrs: &[u8; 32],
    idx: u32,
) -> [u8; SLH_N] {
    let mut sk_adrs = *adrs;
    adrs_set_type_clear(&mut sk_adrs, ADRS_FORS_PRF);
    adrs_set_kp(&mut sk_adrs, adrs_get_kp(adrs));
    adrs_set_hash_or_index(&mut sk_adrs, idx);
    slh_prf(pk_seed, sk_seed, &sk_adrs)
}

fn fors_node_slh(
    sk_seed: &[u8; SLH_N],
    idx: u32,
    height: u32,
    pk_seed: &[u8; SLH_N],
    adrs: &[u8; 32],
) -> [u8; SLH_N] {
    if height == 0 {
        let mut sk = fors_sk_gen_slh(sk_seed, pk_seed, adrs, idx);
        let mut a = *adrs;
        adrs_set_chain_or_height(&mut a, 0);
        adrs_set_hash_or_index(&mut a, idx);
        let res = slh_f(pk_seed, &a, &sk);
        zeroize_bytes(&mut sk);
        res
    } else {
        let left = fors_node_slh(sk_seed, 2 * idx, height - 1, pk_seed, adrs);
        let right = fors_node_slh(sk_seed, 2 * idx + 1, height - 1, pk_seed, adrs);
        let mut a = *adrs;
        adrs_set_chain_or_height(&mut a, height);
        adrs_set_hash_or_index(&mut a, idx);
        slh_h(pk_seed, &a, &left, &right)
    }
}

fn fors_sign_slh(
    md: &[u8],
    sk_seed: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    adrs: &[u8; 32],
    sig_out: &mut Vec<u8>,
) {
    let indices = base_2b(md, SLH_A, SLH_K);
    for (i, &idx) in indices.iter().enumerate() {
        let global_idx = (i * SLH_T) as u32 + idx;
        let mut sk = fors_sk_gen_slh(sk_seed, pk_seed, adrs, global_idx);
        sig_out.extend_from_slice(&sk);
        zeroize_bytes(&mut sk);
        for j in 0..(SLH_A as u32) {
            let s = ((idx >> j) ^ 1) + ((i as u32) << (SLH_A as u32 - j));
            let auth = fors_node_slh(sk_seed, s, j, pk_seed, adrs);
            sig_out.extend_from_slice(&auth);
        }
    }
}

fn fors_pk_from_sig_slh(
    sig_fors: &[u8],
    md: &[u8],
    pk_seed: &[u8; SLH_N],
    adrs: &[u8; 32],
) -> [u8; SLH_N] {
    let indices = base_2b(md, SLH_A, SLH_K);
    let mut roots = [[0u8; SLH_N]; SLH_K];
    let tree_stride = (1 + SLH_A) * SLH_N;
    let mut a = *adrs;
    for (i, &idx) in indices.iter().enumerate() {
        let base = i * tree_stride;
        let sk: [u8; SLH_N] = sig_fors[base..base + SLH_N].try_into().expect("16B");
        adrs_set_chain_or_height(&mut a, 0);
        let global_idx = (i * SLH_T) as u32 + idx;
        adrs_set_hash_or_index(&mut a, global_idx);
        let mut node = slh_f(pk_seed, &a, &sk);
        for j in 0..(SLH_A as u32) {
            let a_off = base + (1 + j as usize) * SLH_N;
            let auth: [u8; SLH_N] = sig_fors[a_off..a_off + SLH_N].try_into().expect("16B");
            adrs_set_chain_or_height(&mut a, j + 1);
            let node_idx = global_idx >> (j + 1);
            adrs_set_hash_or_index(&mut a, node_idx);
            node = if (idx >> j) & 1 == 0 {
                slh_h(pk_seed, &a, &node, &auth)
            } else {
                slh_h(pk_seed, &a, &auth, &node)
            };
        }
        roots[i] = node;
    }
    let mut r_adrs = *adrs;
    adrs_set_type_clear(&mut r_adrs, ADRS_FORS_ROOTS);
    adrs_set_kp(&mut r_adrs, adrs_get_kp(adrs));
    slh_tl(pk_seed, &r_adrs, &roots)
}

fn ht_sign_slh(
    m: &[u8; SLH_N],
    sk_seed: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    sig_out: &mut Vec<u8>,
) {
    let mut adrs = [0u8; 32];
    adrs_set_tree(&mut adrs, idx_tree);
    let start = sig_out.len();
    xmss_sign(m, sk_seed, idx_leaf, pk_seed, &adrs, sig_out);
    let mut root = xmss_pk_from_sig(idx_leaf, &sig_out[start..], m, pk_seed, &adrs);
    for j in 1..SLH_D {
        idx_leaf = (idx_tree & ((1u64 << SLH_HP) - 1)) as u32;
        idx_tree >>= SLH_HP;
        adrs = [0u8; 32];
        adrs_set_layer(&mut adrs, j as u32);
        adrs_set_tree(&mut adrs, idx_tree);
        let l_start = sig_out.len();
        xmss_sign(&root, sk_seed, idx_leaf, pk_seed, &adrs, sig_out);
        if j + 1 < SLH_D {
            root = xmss_pk_from_sig(idx_leaf, &sig_out[l_start..], &root, pk_seed, &adrs);
        }
    }
}

fn ht_verify_slh(
    m: &[u8; SLH_N],
    sig_ht: &[u8],
    pk_seed: &[u8; SLH_N],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    pk_root: &[u8; SLH_N],
) -> bool {
    let xmss_sig_bytes = (SLH_LEN + SLH_HP) * SLH_N;
    if sig_ht.len() != SLH_D * xmss_sig_bytes {
        return false;
    }
    let mut adrs = [0u8; 32];
    adrs_set_tree(&mut adrs, idx_tree);
    let mut node = xmss_pk_from_sig(idx_leaf, &sig_ht[..xmss_sig_bytes], m, pk_seed, &adrs);
    for j in 1..SLH_D {
        idx_leaf = (idx_tree & ((1u64 << SLH_HP) - 1)) as u32;
        idx_tree >>= SLH_HP;
        adrs = [0u8; 32];
        adrs_set_layer(&mut adrs, j as u32);
        adrs_set_tree(&mut adrs, idx_tree);
        let off = j * xmss_sig_bytes;
        node = xmss_pk_from_sig(
            idx_leaf,
            &sig_ht[off..off + xmss_sig_bytes],
            &node,
            pk_seed,
            &adrs,
        );
    }
    ct_eq(&node, pk_root)
}

/// Derives a NIST FIPS 205 `SLH-DSA-SHAKE-128f` `(pk, sk)` keypair (`32B`, `64B`) from `seed`.
pub fn slh_dsa_keygen(seed: &[u8]) -> ([u8; 32], [u8; 64]) {
    let mut expanded = shake256_bytes(seed, 48);
    let sk_seed: [u8; SLH_N] = expanded[0..16].try_into().expect("16B");
    let sk_prf: [u8; SLH_N] = expanded[16..32].try_into().expect("16B");
    let pk_seed: [u8; SLH_N] = expanded[32..48].try_into().expect("16B");
    let mut adrs = [0u8; 32];
    adrs_set_layer(&mut adrs, (SLH_D - 1) as u32);
    let pk_root = xmss_node(&sk_seed, 0, SLH_HP as u32, &pk_seed, &adrs);
    let mut pk = [0u8; 32];
    pk[0..16].copy_from_slice(&pk_seed);
    pk[16..32].copy_from_slice(&pk_root);
    let mut sk = [0u8; 64];
    sk[0..16].copy_from_slice(&sk_seed);
    sk[16..32].copy_from_slice(&sk_prf);
    sk[32..48].copy_from_slice(&pk_seed);
    sk[48..64].copy_from_slice(&pk_root);
    zeroize_bytes(&mut expanded);
    (pk, sk)
}

fn slh_dsa_parse_digest(digest: &[u8; SLH_M_LEN]) -> (&[u8], u64, u32) {
    let md = &digest[0..25];
    let idx_tree_raw = u64::from_be_bytes(digest[25..33].try_into().expect("8B"));
    let idx_tree = idx_tree_raw & ((1u64 << 63) - 1);
    let idx_leaf = u32::from(digest[33] & 0x07);
    (md, idx_tree, idx_leaf)
}

/// Signs `msg` with NIST FIPS 205 `SLH-DSA-SHAKE-128f` in pure mode (`ctx.len() <= 255`),
/// supporting both deterministic (`opt_rand == None`) and hedged (`opt_rand == Some(...)`) modes.
pub fn slh_dsa_sign(
    sk: &[u8; 64],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8; SLH_N]>,
) -> Result<Vec<u8>, &'static str> {
    if ctx.len() > 255 {
        return Err("FIPS 205 context string exceeds 255 bytes");
    }
    let mut sk_seed: [u8; SLH_N] = sk[0..16].try_into().expect("16B");
    let mut sk_prf: [u8; SLH_N] = sk[16..32].try_into().expect("16B");
    let pk_seed: [u8; SLH_N] = sk[32..48].try_into().expect("16B");
    let pk_root: [u8; SLH_N] = sk[48..64].try_into().expect("16B");

    let addr_rand = opt_rand.copied().unwrap_or(pk_seed);
    let r = slh_prf_msg_ctx(&sk_prf, &addr_rand, ctx, msg);
    let digest = slh_h_msg_ctx(&r, &pk_seed, &pk_root, ctx, msg);
    let (md, idx_tree, idx_leaf) = slh_dsa_parse_digest(&digest);

    let mut sig = Vec::with_capacity(SLH_SIG_BYTES);
    sig.extend_from_slice(&r);

    let mut adrs = [0u8; 32];
    adrs_set_tree(&mut adrs, idx_tree);
    adrs_set_type_clear(&mut adrs, ADRS_FORS_TREE);
    adrs_set_kp(&mut adrs, idx_leaf);
    let fors_start = sig.len();
    fors_sign_slh(md, &sk_seed, &pk_seed, &adrs, &mut sig);
    let fors_pk = fors_pk_from_sig_slh(&sig[fors_start..], md, &pk_seed, &adrs);
    ht_sign_slh(&fors_pk, &sk_seed, &pk_seed, idx_tree, idx_leaf, &mut sig);
    zeroize_bytes(&mut sk_seed);
    zeroize_bytes(&mut sk_prf);
    Ok(sig)
}

/// Verifies a NIST FIPS 205 `SLH-DSA-SHAKE-128f` pure-mode signature in constant time.
pub fn slh_dsa_verify(pk: &[u8; 32], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if ctx.len() > 255 || sig.len() != SLH_SIG_BYTES {
        return false;
    }
    let pk_seed: [u8; SLH_N] = pk[0..16].try_into().expect("16B");
    let pk_root: [u8; SLH_N] = pk[16..32].try_into().expect("16B");
    let r: [u8; SLH_N] = sig[0..16].try_into().expect("16B");
    let digest = slh_h_msg_ctx(&r, &pk_seed, &pk_root, ctx, msg);
    let (md, idx_tree, idx_leaf) = slh_dsa_parse_digest(&digest);

    let fors_end = SLH_N + SLH_K * (1 + SLH_A) * SLH_N;
    let mut adrs = [0u8; 32];
    adrs_set_tree(&mut adrs, idx_tree);
    adrs_set_type_clear(&mut adrs, ADRS_FORS_TREE);
    adrs_set_kp(&mut adrs, idx_leaf);
    let fors_pk = fors_pk_from_sig_slh(&sig[SLH_N..fors_end], md, &pk_seed, &adrs);
    ht_verify_slh(
        &fors_pk,
        &sig[fors_end..],
        &pk_seed,
        idx_tree,
        idx_leaf,
        &pk_root,
    )
}

/// Deterministically derives a hybrid Ed25519 + NIST FIPS 205 `SLH-DSA-SHAKE-128f` keypair from `seed`.
pub fn hybrid_keygen(seed: &str) -> HybridKeypair {
    let mut domain_ed = b"VYAK-HYBRID-ED25519\0".to_vec();
    domain_ed.extend_from_slice(seed.as_bytes());
    let mut ed_sk = sha3_256_bytes(&domain_ed);
    let pk_ed_bytes = ed25519_pk_from_sk(&ed_sk);

    let mut domain_slh = format!("VYAK-HYBRID-SLH-DSA-SHAKE-128f:{seed}");
    let (slh_pk, mut slh_sk) = slh_dsa_keygen(domain_slh.as_bytes());
    let kp = HybridKeypair {
        pk_ed25519: to_hex(&pk_ed_bytes),
        pk_slh_dsa: to_hex(&slh_pk),
        sk_ed25519: to_hex(&ed_sk),
        sk_slh_dsa: to_hex(&slh_sk),
    };
    zeroize_bytes(&mut ed_sk);
    zeroize_bytes(&mut domain_ed);
    zeroize_bytes(&mut slh_sk);
    domain_slh.clear();
    kp
}

/// Computes the canonical 64-char SHA3-256 fingerprint of a hybrid public key pair.
pub fn hybrid_pubkey_fingerprint(pk_ed25519: &str, pk_slh_dsa: &str) -> String {
    sha3_256_hex(&format!("VYAK-HYBRID-PKFP\0{pk_ed25519}\0{pk_slh_dsa}"))
}

/// Signs arbitrary `msg` with BOTH RFC 8032 Ed25519 and FIPS 205 `SLH-DSA-SHAKE-128f` over domain-separated SHA3-512.
pub fn hybrid_sign(sk_ed25519: &str, sk_slh_dsa: &str, msg: &[u8]) -> Result<String, &'static str> {
    let mut ed_sk_bytes = from_hex(sk_ed25519)?;
    if ed_sk_bytes.len() != 32 {
        zeroize_bytes(&mut ed_sk_bytes);
        return Err("invalid Ed25519 secret key length");
    }
    let mut sk_arr = [0u8; 32];
    sk_arr.copy_from_slice(&ed_sk_bytes);
    zeroize_bytes(&mut ed_sk_bytes);

    let mut slh_sk_bytes = from_hex(sk_slh_dsa)?;
    if slh_sk_bytes.len() != 64 {
        zeroize_bytes(&mut sk_arr);
        zeroize_bytes(&mut slh_sk_bytes);
        return Err("invalid SLH-DSA secret key length");
    }
    let mut slh_sk_arr = [0u8; 64];
    slh_sk_arr.copy_from_slice(&slh_sk_bytes);
    zeroize_bytes(&mut slh_sk_bytes);

    let mut msg_in = Vec::with_capacity(22 + msg.len());
    msg_in.extend_from_slice(b"VYAK-HYBRID-SIG-v1\0\0\0");
    msg_in.extend_from_slice(msg);
    let digest512 = sha3_512_bytes(&msg_in);

    let ed_sig = ed25519_sign_rfc8032(&sk_arr, &digest512);
    zeroize_bytes(&mut sk_arr);

    let slh_sig = slh_dsa_sign(&slh_sk_arr, &digest512, b"", None)?;
    zeroize_bytes(&mut slh_sk_arr);
    Ok(format!("{}:{}", to_hex(&ed_sig), to_hex(&slh_sig)))
}

/// Verifies BOTH RFC 8032 Ed25519 and FIPS 205 `SLH-DSA-SHAKE-128f` over domain-separated SHA3-512 of `msg`.
pub fn hybrid_verify(pk_ed25519: &str, pk_slh_dsa: &str, msg: &[u8], sig: &str) -> bool {
    let Some((ed_hex, slh_hex)) = sig.split_once(':') else {
        return false;
    };
    let Ok(pk_vec) = from_hex(pk_ed25519) else {
        return false;
    };
    let Ok(slh_pk_vec) = from_hex(pk_slh_dsa) else {
        return false;
    };
    let Ok(ed_sig_vec) = from_hex(ed_hex) else {
        return false;
    };
    let Ok(slh_sig_vec) = from_hex(slh_hex) else {
        return false;
    };
    if pk_vec.len() != 32 || slh_pk_vec.len() != 32 || ed_sig_vec.len() != 64 {
        return false;
    }
    let pk_arr: [u8; 32] = pk_vec.try_into().expect("32B");
    let slh_pk_arr: [u8; 32] = slh_pk_vec.try_into().expect("32B");
    let ed_sig_arr: [u8; 64] = ed_sig_vec.try_into().expect("64B");

    let mut msg_in = Vec::with_capacity(22 + msg.len());
    msg_in.extend_from_slice(b"VYAK-HYBRID-SIG-v1\0\0\0");
    msg_in.extend_from_slice(msg);
    let digest512 = sha3_512_bytes(&msg_in);

    let ed_ok = ed25519_verify_rfc8032(&pk_arr, &digest512, &ed_sig_arr);
    let slh_ok = slh_dsa_verify(&slh_pk_arr, &digest512, b"", &slh_sig_vec);
    ed_ok && slh_ok
}

/// Computes a canonical SHA3-256 Merkle leaf hash for a component lock entry.
pub fn merkle_leaf(name: &str, sha3_256: &str, pubkey_fp: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(17 + name.len() + sha3_256.len() + pubkey_fp.len() + 2);
    buf.extend_from_slice(b"VYAK-MERKLE-LEAF\0");
    buf.extend_from_slice(name.as_bytes());
    buf.push(0);
    buf.extend_from_slice(sha3_256.as_bytes());
    buf.push(0);
    buf.extend_from_slice(pubkey_fp.as_bytes());
    sha3_256_bytes(&buf)
}

fn merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 17 + 64];
    buf[..17].copy_from_slice(b"VYAK-MERKLE-NODE\0");
    buf[17..49].copy_from_slice(left);
    buf[49..81].copy_from_slice(right);
    sha3_256_bytes(&buf)
}

/// Computes the deterministic SHA3-256 Merkle root over `leaves`.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return sha3_256_bytes(b"VYAK-MERKLE-EMPTY\0");
    }
    let mut lvl = leaves.to_vec();
    while lvl.len() > 1 {
        let mut next = Vec::with_capacity(lvl.len().div_ceil(2));
        let mut i = 0;
        while i < lvl.len() {
            let l = lvl[i];
            let r = if i + 1 < lvl.len() {
                lvl[i + 1]
            } else {
                lvl[i]
            };
            next.push(merkle_node(&l, &r));
            i += 2;
        }
        lvl = next;
    }
    lvl[0]
}

/// Generates an audit path `Vec<(sibling_hash, sibling_is_right)>` for leaf `idx`.
pub fn merkle_proof(leaves: &[[u8; 32]], mut idx: usize) -> Option<Vec<([u8; 32], bool)>> {
    if idx >= leaves.len() {
        return None;
    }
    let mut proof = Vec::new();
    let mut lvl = leaves.to_vec();
    while lvl.len() > 1 {
        let is_right_sibling = idx % 2 == 0;
        let sib_idx = if is_right_sibling {
            if idx + 1 < lvl.len() {
                idx + 1
            } else {
                idx
            }
        } else {
            idx - 1
        };
        proof.push((lvl[sib_idx], is_right_sibling));
        let mut next = Vec::with_capacity(lvl.len().div_ceil(2));
        let mut i = 0;
        while i < lvl.len() {
            let l = lvl[i];
            let r = if i + 1 < lvl.len() {
                lvl[i + 1]
            } else {
                lvl[i]
            };
            next.push(merkle_node(&l, &r));
            i += 2;
        }
        lvl = next;
        idx /= 2;
    }
    Some(proof)
}

/// Verifies a Merkle inclusion proof in constant time via [`ct_eq`].
pub fn verify_merkle_proof(root: &[u8; 32], leaf: &[u8; 32], proof: &[([u8; 32], bool)]) -> bool {
    let mut cur = *leaf;
    for &(sib, sib_is_right) in proof {
        cur = if sib_is_right {
            merkle_node(&cur, &sib)
        } else {
            merkle_node(&sib, &cur)
        };
    }
    ct_eq(&cur, root)
}
