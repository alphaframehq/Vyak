# Security, Hybrid PQ Signing & Sealed Enclave Deployment Guide

## 1. Hybrid Keypair Generation & Signed `.vkb` Releases

```bash
# Generate hybrid Ed25519 + NIST FIPS 205 SLH-DSA post-quantum keys
vk keygen --pq -o release_key --json

# Build sealed zero-metadata VKB artifact with control-flow flattening
vk pkg pack examples/pq_secure_chat --sealed -o app.sealed.vkb --json

# Sign VKB artifact using hybrid private key over SHA3-512
vk pkg sign app.sealed.vkb --key release_key.sec.json -o app.signed.vkb --json

# Verify offline using public key + Merkle lockfile
vk pkg verify app.signed.vkb --pubkey release_key.pub.json --json
```

## 2. Constant-Time `@secret` Code Patterns

```vyak
import "std/pqc";

@cap(net)
sutra derive_session(@secret master:karana: str, peer_pk:karana: str) -> @secret str {
    let @secret shared: str = net_kem_encaps(peer_pk:karana, master:karana);
    phala pqc_kdf(shared:karana, "session-v1":karana);
}
```

- Using `@secret` values in `yadi`/`chakra`/`match` conditions triggers `E_SEC01_SECRET_BRANCH`.
- Using `@secret` values as array/`Vec` indices triggers `E_SEC02_SECRET_INDEX`.
- Passing `@secret` values to `println`/`write_file` triggers `E_SEC03_SECRET_LEAK`.

## 3. Remote Attestation Simulation (`vk attest`)

```bash
# Measure VKB artifact and produce a simulated TEE quote bound to a fresh nonce
vk attest app.signed.vkb --nonce cafe0102 --out quote.json --json

# Verify quote against expected measurement and nonce
vk attest app.signed.vkb --nonce cafe0102 --verify-quote quote.json --json
```
