#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::process::Command;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut s = String::with_capacity(digest.len() * 2);
    for b in digest {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[test]
fn differential_vm_vs_cranelift_native_zero_mismatches() {
    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("conformance");

    let mut fixtures: Vec<PathBuf> = std::fs::read_dir(&fixtures_dir)
        .expect("read fixtures dir")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("vk"))
        .collect();
    fixtures.sort();
    assert!(!fixtures.is_empty(), "expected conformance .vk fixtures");

    let out_dir = std::env::temp_dir().join(format!("vyak_diff_{}", std::process::id()));
    std::fs::create_dir_all(&out_dir).expect("create temp diff dir");

    let mut records = Vec::new();
    let mut mismatch_count = 0usize;

    for vk_path in &fixtures {
        let name = vk_path
            .file_name()
            .and_then(|s| s.to_str())
            .expect("fixture filename");
        let src = std::fs::read_to_string(vk_path).expect("read fixture");

        let vm_out = vyak_vm::run_source(name, &src)
            .unwrap_or_else(|e| panic!("VM compile failed for {name}: {e}"));

        let bin_path = out_dir
            .join(name)
            .with_extension(std::env::consts::EXE_EXTENSION);
        vyak_codegen_cranelift::compile_source_to_binary(name, &src, &bin_path)
            .unwrap_or_else(|e| panic!("Cranelift compile failed for {name}: {e}"));

        let bin_bytes = std::fs::read(&bin_path).expect("read native binary");
        let native_sha = sha256_hex(&bin_bytes);

        let native_run = Command::new(&bin_path)
            .output()
            .unwrap_or_else(|e| panic!("failed to run native binary {name}: {e}"));
        let native_exit = native_run.status.code().unwrap_or(-1);
        let native_stdout = String::from_utf8_lossy(&native_run.stdout).to_string();

        let matched = vm_out.exit_code == native_exit && vm_out.stdout == native_stdout;
        if !matched {
            mismatch_count += 1;
        }
        assert_eq!(
            vm_out.exit_code,
            native_exit,
            "exit code mismatch for {name}: vm={} native={native_exit} stderr={}",
            vm_out.exit_code,
            String::from_utf8_lossy(&native_run.stderr)
        );
        assert_eq!(
            vm_out.stdout, native_stdout,
            "stdout mismatch for {name}: vm={:?} native={:?}",
            vm_out.stdout, native_stdout
        );

        records.push((name.to_string(), native_exit, native_sha, matched));
    }

    let _ = std::fs::remove_dir_all(&out_dir);

    if let Ok(prov_out) = std::env::var("VYAK_PROVENANCE_OUT") {
        let mut json = String::from("{\n  \"mismatch_count\": ");
        json.push_str(&mismatch_count.to_string());
        json.push_str(",\n  \"fixtures\": [\n");
        for (i, (name, exit_code, sha, matched)) in records.iter().enumerate() {
            if i > 0 {
                json.push_str(",\n");
            }
            json.push_str(&format!(
                "    {{\"name\": \"{name}\", \"exit_code\": {exit_code}, \"native_sha256\": \"{sha}\", \"matched\": {matched}}}"
            ));
        }
        json.push_str("\n  ]\n}\n");
        if let Some(parent) = PathBuf::from(&prov_out).parent() {
            std::fs::create_dir_all(parent).expect("create provenance parent dir");
        }
        std::fs::write(&prov_out, json).expect("write backend_provenance.json");
    }

    assert_eq!(mismatch_count, 0);
}

#[test]
fn differential_vm_vs_native_vs_wasm_zero_mismatches() {
    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("conformance");

    let mut fixtures: Vec<PathBuf> = std::fs::read_dir(&fixtures_dir)
        .expect("read fixtures dir")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("vk"))
        .collect();
    fixtures.sort();

    let out_dir = std::env::temp_dir().join(format!("vyak_diff_wasm_{}", std::process::id()));
    std::fs::create_dir_all(&out_dir).expect("create temp diff dir");

    for vk_path in &fixtures {
        let name = vk_path
            .file_name()
            .and_then(|s| s.to_str())
            .expect("fixture filename");
        let src = std::fs::read_to_string(vk_path).expect("read fixture");

        let vm_out =
            vyak_vm::run_source(name, &src).unwrap_or_else(|e| panic!("VM failed for {name}: {e}"));

        let wasm = vyak_codegen_llvm::compile_source_to_wasm32(name, &src)
            .unwrap_or_else(|e| panic!("WASM compile failed for {name}: {e}"));
        vyak_codegen_llvm::validate_wasm32_module(&wasm)
            .unwrap_or_else(|e| panic!("WASM validate failed for {name}: {e}"));
        let wasm_out = vyak_codegen_llvm::execute_wasm32_wasip1(&wasm)
            .unwrap_or_else(|e| panic!("WASM exec failed for {name}: {e}"));

        assert_eq!(
            vm_out.exit_code, wasm_out.exit_code,
            "exit code mismatch (vm vs wasm) for {name}: stderr={}",
            wasm_out.stderr
        );
        assert_eq!(
            vm_out.stdout, wasm_out.stdout,
            "stdout mismatch (vm vs wasm) for {name}:\nvm={:?}\nwasm={:?}",
            vm_out.stdout, wasm_out.stdout
        );
    }

    let _ = std::fs::remove_dir_all(&out_dir);
}
