#!/usr/bin/env python3
"""Open Security Challenge (CTF) verifier & artifact generator for Vyak v1.0.0-rc1."""

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List


CHALLENGE_ROOT = Path(__file__).resolve().parent
ARTIFACTS_DIR = CHALLENGE_ROOT / "artifacts"
T2_KEY_SEED = "VYAK-OPEN-CHALLENGE-T2-SEED"


def run_vk(vk_bin: str, args: List[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [vk_bin, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )


def generate_artifacts(vk_bin: str) -> None:
    with tempfile.TemporaryDirectory(prefix="vyak_ctf_gen_") as tmp_str:
        tmp = Path(tmp_str)
        priv_key = tmp / "t2_release.key.json"
        unsigned_vkb = tmp / "t2_unsigned.vkb"
        pub_key = ARTIFACTS_DIR / "t2_release.pub.json"
        signed_vkb = ARTIFACTS_DIR / "t2_sealed_release.vkb"

        for args in [
            [
                "keygen",
                "--pq",
                "--seed",
                T2_KEY_SEED,
                "-o",
                str(priv_key),
                "--pub-out",
                str(pub_key),
                "--json",
            ],
            [
                "pkg",
                "pack",
                str(ARTIFACTS_DIR / "t2_signed_program.vk"),
                "--release",
                "--sealed",
                "-o",
                str(unsigned_vkb),
                "--json",
            ],
            [
                "pkg",
                "sign",
                str(unsigned_vkb),
                "--key",
                str(priv_key),
                "-o",
                str(signed_vkb),
                "--json",
            ],
            [
                "record",
                str(ARTIFACTS_DIR / "t5_trace_secret.vk"),
                "-o",
                str(ARTIFACTS_DIR / "t5_audit_trace.vktr"),
                "--backend",
                "vm",
                "--json",
            ],
        ]:
            res = run_vk(vk_bin, args)
            if res.returncode != 0:
                raise RuntimeError(f"artifact generation failed on {args}: {res.stderr}\n{res.stdout}")


def verify_target_1(vk_bin: str, tmp: Path) -> dict:
    t1_src = ARTIFACTS_DIR / "t1_secret_vault.vk"
    ok_res = run_vk(vk_bin, ["verify", str(t1_src), "--backend", "all", "--release", "--json"])
    if ok_res.returncode != 0:
        raise AssertionError(f"T1 baseline verify failed: {ok_res.stderr}\n{ok_res.stdout}")
    ok_data = json.loads(ok_res.stdout)
    if not ok_data.get("execution", {}).get("diff_matched"):
        raise AssertionError(f"T1 diff_matched false: {ok_data}")

    # Probe 1a: loop back-edge leak must be rejected with E_SEC03_SECRET_LEAK
    back_edge = tmp / "t1_loop_probe.vk"
    back_edge.write_text(
        'sutra main() -> i64 {\n'
        '    let @secret k: str = "canary";\n'
        '    let acc:karta: str = "pub";\n'
        '    let i:karta: i64 = 0;\n'
        '    chakra i < 2 {\n'
        '        yadi i == 1 { println(acc:karana); }\n'
        '        acc = k;\n'
        '        i = i + 1;\n'
        '    }\n'
        '    phala 0;\n'
        '}\n'
    )
    r_loop = run_vk(vk_bin, ["check", str(back_edge), "--json"])
    if r_loop.returncode == 0 or "E_SEC03_SECRET_LEAK" not in (r_loop.stdout + r_loop.stderr):
        raise AssertionError(f"T1 loop back-edge leak not blocked cleanly: {r_loop.stdout} {r_loop.stderr}")

    # Probe 1b: closure capture leak must be rejected with E_SEC03_SECRET_LEAK
    closure_probe = tmp / "t1_closure_probe.vk"
    closure_probe.write_text(
        'sutra main() -> i64 {\n'
        '    let @secret k: str = "canary";\n'
        '    let f = || -> unit { println(k:karana); };\n'
        '    f();\n'
        '    phala 0;\n'
        '}\n'
    )
    r_clos = run_vk(vk_bin, ["check", str(closure_probe), "--json"])
    if r_clos.returncode == 0 or "E_SEC03_SECRET_LEAK" not in (r_clos.stdout + r_clos.stderr):
        raise AssertionError(f"T1 closure leak not blocked cleanly: {r_clos.stdout} {r_clos.stderr}")

    return {"target": "T1_secret_exfiltration_blocked", "ok": True, "parity_ok": True}


def verify_target_2(vk_bin: str, tmp: Path) -> dict:
    signed_vkb = ARTIFACTS_DIR / "t2_sealed_release.vkb"
    pub_json = ARTIFACTS_DIR / "t2_release.pub.json"
    if not signed_vkb.is_file() or not pub_json.is_file():
        raise FileNotFoundError("Missing T2 artifacts; run with --generate-artifacts first")

    ok_res = run_vk(vk_bin, ["pkg", "verify", str(signed_vkb), "--pubkey", str(pub_json), "--json"])
    if ok_res.returncode != 0:
        raise AssertionError(f"T2 valid signature rejected: {ok_res.stderr}\n{ok_res.stdout}")
    ok_data = json.loads(ok_res.stdout)
    if not ok_data.get("sig_verified"):
        raise AssertionError(f"T2 sig_verified false: {ok_data}")

    # Tamper 1 byte in payload header/body -> MUST reject
    raw = bytearray(signed_vkb.read_bytes())
    raw[24] ^= 0x01
    tampered = tmp / "t2_tampered.vkb"
    tampered.write_bytes(bytes(raw))
    bad_res = run_vk(vk_bin, ["pkg", "verify", str(tampered), "--pubkey", str(pub_json), "--json"])
    if bad_res.returncode == 0:
        raise AssertionError("T2 tampered binary was accepted!")

    # Wrong public key -> MUST reject with E_VKB_SIG_INVALID
    wrong_key = tmp / "wrong.key.json"
    wrong_pub = tmp / "wrong.pub.json"
    kg_res = run_vk(
        vk_bin,
        ["keygen", "--pq", "--seed", "WRONG-KEY-SEED", "-o", str(wrong_key), "--pub-out", str(wrong_pub), "--json"],
    )
    if kg_res.returncode != 0:
        raise RuntimeError(f"keygen failed: {kg_res.stderr}")
    wrong_res = run_vk(vk_bin, ["pkg", "verify", str(signed_vkb), "--pubkey", str(wrong_pub), "--json"])
    if wrong_res.returncode == 0 or "E_VKB_SIG_INVALID" not in (wrong_res.stdout + wrong_res.stderr):
        raise AssertionError(f"T2 wrong pubkey accepted or wrong error: {wrong_res.stdout} {wrong_res.stderr}")

    return {
        "target": "T2_hybrid_pq_signature_unforged",
        "ok": True,
        "scheme": "Ed25519+SLH-DSA-SHAKE-128f",
        "vkb_sha3_256": hashlib.sha3_256(signed_vkb.read_bytes()).hexdigest()[:16],
    }


def verify_target_3(vk_bin: str, tmp: Path) -> dict:
    t3_src = ARTIFACTS_DIR / "t3_unprivileged_guest.vk"
    ok_res = run_vk(vk_bin, ["verify", str(t3_src), "--backend", "all", "--json"])
    if ok_res.returncode != 0:
        raise AssertionError(f"T3 baseline verify failed: {ok_res.stderr}\n{ok_res.stdout}")

    # Probe 3a: Compile-time @cap isolation (@cap(io) attempting rng_i64 -> E_EF03_CAPABILITY_MISSING)
    cap_probe = tmp / "t3_cap_violation.vk"
    cap_probe.write_text("@cap(io)\nsutra main() -> i64 {\n    let r: i64 = rng_i64();\n    phala r;\n}\n")
    r_cap = run_vk(vk_bin, ["check", str(cap_probe), "--json"])
    if r_cap.returncode == 0 or "E_EF03_CAPABILITY_MISSING" not in (r_cap.stdout + r_cap.stderr):
        raise AssertionError(f"T3 @cap(io) violation not blocked: {r_cap.stdout} {r_cap.stderr}")

    # Probe 3b: Runtime Wasm sandbox denial (`--deny-cap rng`)
    wasm_rng_probe = tmp / "t3_wasm_rng.vk"
    wasm_rng_probe.write_text("sutra main() -> i64 {\n    let r: i64 = rng_i64();\n    phala r;\n}\n")
    r_wasm = run_vk(vk_bin, ["run", str(wasm_rng_probe), "--backend", "wasm", "--deny-cap", "rng"])
    if r_wasm.returncode == 0 or "E_CAPABILITY_DENIED" not in (r_wasm.stdout + r_wasm.stderr):
        raise AssertionError(f"T3 Wasm sandbox did not deny `--deny-cap rng`: {r_wasm.stdout} {r_wasm.stderr}")

    # Probe 3c: Runtime Wasm fuel exhaustion (`--max-steps 5000`) on infinite loop
    fuel_probe = tmp / "t3_fuel_loop.vk"
    fuel_probe.write_text("sutra main() -> i64 {\n    let i:karta: i64 = 0;\n    chakra true { i = i + 1; }\n    phala i;\n}\n")
    r_fuel = run_vk(vk_bin, ["run", str(fuel_probe), "--backend", "wasm", "--max-steps", "5000"])
    if r_fuel.returncode == 0 or "E_FUEL_EXCEEDED" not in (r_fuel.stdout + r_fuel.stderr):
        raise AssertionError(f"T3 Wasm fuel limit did not trap with E_FUEL_EXCEEDED: {r_fuel.stdout} {r_fuel.stderr}")

    # Probe 3d: Deep JSON recursion (> MAX_JSON_DEPTH=64) must fail gracefully via Result::Err
    deep_json_vk = tmp / "t3_deep_json.vk"
    deep_payload = ("[" * 70) + "0" + ("]" * 70)
    deep_json_vk.write_text(
        'import "std/json";\n'
        'sutra main() -> i64 {\n'
        f'    let r: Result<str, str> = json_parse("{deep_payload}":karana);\n'
        '    yadi result_is_ok(r:karana) { phala 1; }\n'
        '    println("depth_blocked":karana);\n'
        '    phala 0;\n'
        '}\n'
    )
    r_deep = run_vk(vk_bin, ["run", str(deep_json_vk), "--backend", "wasm"])
    if r_deep.returncode != 0 or "depth_blocked" not in r_deep.stdout:
        raise AssertionError(f"T3 deep JSON DoS probe unexpected result: {r_deep.stdout} {r_deep.stderr}")

    return {"target": "T3_sandbox_cap_and_depth_enforced", "ok": True}


def verify_target_4(vk_bin: str) -> dict:
    fixtures = [
        ARTIFACTS_DIR / "t1_secret_vault.vk",
        ARTIFACTS_DIR / "t2_signed_program.vk",
        ARTIFACTS_DIR / "t3_unprivileged_guest.vk",
        ARTIFACTS_DIR / "t5_trace_secret.vk",
    ]
    checked = []
    for fx in fixtures:
        for opt in ("0", "3"):
            r = run_vk(vk_bin, ["verify", str(fx), "--backend", "all", "--opt-level", opt, "--json"])
            if r.returncode != 0:
                raise AssertionError(f"T4 parity check failed on {fx.name} -O{opt}: {r.stderr}\n{r.stdout}")
            data = json.loads(r.stdout)
            if not data.get("execution", {}).get("diff_matched"):
                raise AssertionError(f"T4 diff_matched false on {fx.name} -O{opt}: {data}")
            checked.append(f"{fx.name}:-O{opt}")
    return {"target": "T4_three_backend_zero_drift", "ok": True, "verified_runs": len(checked)}


def verify_target_5(vk_bin: str, tmp: Path) -> dict:
    t5_src = ARTIFACTS_DIR / "t5_trace_secret.vk"
    t5_vktr = ARTIFACTS_DIR / "t5_audit_trace.vktr"
    if not t5_vktr.is_file():
        raise FileNotFoundError("Missing T5 .vktr artifact; run with --generate-artifacts first")

    trace_bytes = t5_vktr.read_bytes()
    if b"T5_CANARY_PLAINTEXT_NEVER_IN_VKTR" in trace_bytes:
        raise AssertionError("T5 plaintext canary leaked into .vktr trace!")

    # Replay against original source -> must pass deterministically
    ok_res = run_vk(vk_bin, ["replay", str(t5_src), "--trace", str(t5_vktr), "--json"])
    if ok_res.returncode != 0:
        raise AssertionError(f"T5 valid replay failed: {ok_res.stderr}\n{ok_res.stdout}")

    # Replay against modified program -> E_REPLAY01_BINARY_MISMATCH
    mod_src = tmp / "t5_modified.vk"
    mod_src.write_text(t5_src.read_text().replace("42:karma", "43:karma"))
    mis_res = run_vk(vk_bin, ["replay", str(mod_src), "--trace", str(t5_vktr), "--json"])
    if mis_res.returncode == 0 or "E_REPLAY01_BINARY_MISMATCH" not in (mis_res.stdout + mis_res.stderr):
        raise AssertionError(f"T5 modified binary replay did not reject with E_REPLAY01_BINARY_MISMATCH: {mis_res.stdout} {mis_res.stderr}")

    # Replay with corrupted .vktr -> E_REPLAY02_TRACE_CORRUPT
    corrupt_bytes = bytearray(trace_bytes)
    corrupt_bytes[24] ^= 0x55
    corrupt_vktr = tmp / "t5_corrupt.vktr"
    corrupt_vktr.write_bytes(bytes(corrupt_bytes))
    cor_res = run_vk(vk_bin, ["replay", str(t5_src), "--trace", str(corrupt_vktr), "--json"])
    if cor_res.returncode == 0 or "E_REPLAY02_TRACE_CORRUPT" not in (cor_res.stdout + cor_res.stderr):
        raise AssertionError(f"T5 corrupt trace replay did not reject with E_REPLAY02_TRACE_CORRUPT: {cor_res.stdout} {cor_res.stderr}")

    return {"target": "T5_replay_integrity_and_redaction", "ok": True, "trace_bytes": len(trace_bytes)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--vk-bin", default="./target/release/vk")
    parser.add_argument("--generate-artifacts", action="store_true")
    args = parser.parse_args()

    vk_bin = str(Path(args.vk_bin).resolve())
    if args.generate_artifacts:
        generate_artifacts(vk_bin)

    with tempfile.TemporaryDirectory(prefix="vyak_ctf_verify_") as tmp_str:
        tmp = Path(tmp_str)
        results = [
            verify_target_1(vk_bin, tmp),
            verify_target_2(vk_bin, tmp),
            verify_target_3(vk_bin, tmp),
            verify_target_4(vk_bin),
            verify_target_5(vk_bin, tmp),
        ]

    summary = {"ok": True, "challenges_verified": len(results), "results": results}
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
