use std::path::Path;
use std::process::Command;

fn cli(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mitmora"));
    command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("APPDATA", home.join("roaming"));
    command
}

#[test]
fn cert_path_reports_the_user_profile_without_creating_it() {
    let home = tempfile::tempdir().unwrap();
    let expected = if cfg!(windows) {
        home.path().join("roaming").join("Mitmora")
    } else {
        home.path().join(".mitmora")
    };
    let output = cli(home.path()).args(["cert", "path"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        expected.to_string_lossy()
    );
    assert!(!expected.exists());
}

#[test]
fn explicit_profile_queries_do_not_initialize_a_ca() {
    let home = tempfile::tempdir().unwrap();
    let profile = home.path().join("custom profile");
    let output = cli(home.path())
        .args(["cert", "path", "--data-dir"])
        .arg(&profile)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        profile.to_string_lossy()
    );
    assert!(!profile.exists());

    let listing = cli(home.path())
        .args(["plugin", "list", "--data-dir"])
        .arg(&profile)
        .output()
        .unwrap();
    assert!(listing.status.success(), "{listing:?}");
    assert!(!profile.join("mitmproxy-ca.pem").exists());
}
