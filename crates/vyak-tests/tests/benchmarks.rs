#![forbid(unsafe_code)]

use std::path::PathBuf;

#[test]
fn benchmark_suite_measures_frontend_vm_and_native() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("conformance")
        .join("01_arith_and_loops.vk");

    let mut out = Vec::new();
    let mut err = Vec::new();
    let rc = vyak_cli::run_cli(
        &[
            "vk".to_string(),
            "bench".to_string(),
            fixture.display().to_string(),
            "--iters".to_string(),
            "5".to_string(),
        ],
        &mut out,
        &mut err,
    );
    assert_eq!(rc, 0, "bench failed: {}", String::from_utf8_lossy(&err));
    let report = String::from_utf8(out).unwrap();
    assert!(report.contains("frontend="));
    assert!(report.contains("vm="));
    assert!(report.contains("native_compile="));
    assert!(report.contains("native_run="));
}
