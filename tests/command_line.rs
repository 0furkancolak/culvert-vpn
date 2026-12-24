//! Runs the real binary, without root.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

fn culvert_vpn(arguments: &[&str], directory: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_culvert-vpn")).args(arguments).current_dir(directory).output().unwrap()
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

#[test]
fn genkey_writes_a_private_file_and_pubkey_agrees() {
    let directory = tempfile::tempdir().unwrap();
    let generated = culvert_vpn(&["genkey", "a.key"], directory.path());
    assert!(generated.status.success());

    let key_file = directory.path().join("a.key");
    assert_eq!(fs::metadata(&key_file).unwrap().permissions().mode() & 0o777, 0o600);
    let private_key = fs::read_to_string(&key_file).unwrap();
    assert!(!text(&generated.stdout).contains(private_key.trim()));

    let shown = culvert_vpn(&["pubkey", "a.key"], directory.path());
    assert_eq!(shown.stdout, generated.stdout);
}

#[test]
fn genkey_refuses_to_replace_a_key() {
    let directory = tempfile::tempdir().unwrap();
    culvert_vpn(&["genkey", "a.key"], directory.path());
    let before = fs::read(directory.path().join("a.key")).unwrap();
    let second = culvert_vpn(&["genkey", "a.key"], directory.path());
    assert!(!second.status.success());
    assert!(text(&second.stderr).contains("File exists"));
    assert_eq!(fs::read(directory.path().join("a.key")).unwrap(), before);
}

#[test]
fn run_explains_a_missing_or_broken_config() {
    let directory = tempfile::tempdir().unwrap();
    let missing = culvert_vpn(&["run", "none.toml"], directory.path());
    assert_eq!(missing.status.code(), Some(1));
    assert!(text(&missing.stderr).contains("cannot read none.toml"));

    fs::write(directory.path().join("broken.toml"), "[interface\n").unwrap();
    let broken = culvert_vpn(&["run", "broken.toml"], directory.path());
    assert_eq!(broken.status.code(), Some(1));
    assert!(text(&broken.stderr).contains("line 1"));
}

#[test]
fn help_goes_to_stdout_and_usage_errors_to_stderr() {
    let directory = tempfile::tempdir().unwrap();
    assert!(text(&culvert_vpn(&["--help"], directory.path()).stdout).contains("genkey"));
    let wrong = culvert_vpn(&["dance"], directory.path());
    assert!(!wrong.status.success());
    assert!(text(&wrong.stderr).contains("unknown command"));
}
