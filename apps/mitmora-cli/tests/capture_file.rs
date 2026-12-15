use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn reads_and_writes_mitmproxy_files_offline() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/mitmproxy/mitmproxy_export.mitm");
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("copy.mitm");
    let data_dir = temp.path().join("profile");
    let args = [
        PathBuf::from("run"),
        "-r".into(),
        fixture,
        "-w".into(),
        target.clone(),
        "--data-dir".into(),
        data_dir.clone(),
    ];
    let mut cli = Command::new(env!("CARGO_BIN_EXE_mitmora"));
    cli.args(args);
    let output = cli.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = String::from_utf8(output.stdout).unwrap();
    assert!(output.contains("mitmora.test/compressed"));
    assert!(output.contains("DNS"));
    assert!(!data_dir.exists());
    let data = std::fs::read(&target).unwrap();
    let expected = include_bytes!("../../../tests/fixtures/mitmproxy/mitmora_export.mitm");
    assert_eq!(data, expected);

    let output = cli.output().unwrap();
    assert!(!output.status.success());
    assert_eq!(std::fs::read(&target).unwrap(), data);
}
