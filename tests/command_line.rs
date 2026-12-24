//! Runs the real binary, without root.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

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

#[test]
fn a_private_key_given_as_the_key_path_is_not_printed() {
    let directory = tempfile::tempdir().unwrap();
    let public_key = culvert_vpn(&["genkey", "a.key"], directory.path()).stdout;
    let secret = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
    let config = format!(
        "[interface]\nprivate_key_file = \"{secret}\"\naddress = \"10.7.0.1/24\"\n\
         [[peer]]\npublic_key = \"{}\"\nallowed_ips = [\"10.7.0.2\"]\n",
        text(&public_key).trim()
    );
    fs::write(directory.path().join("peer.toml"), config).unwrap();
    let output = culvert_vpn(&["run", "peer.toml"], directory.path());
    let message = text(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(message.contains("private_key_file") && !message.contains(secret), "{message}");
}

#[test]
fn closed_stderr_does_not_cause_a_panic() {
    let directory = tempfile::tempdir().unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let status = Command::new(env!("CARGO_BIN_EXE_culvert-vpn"))
        .args(["run", "none.toml"])
        .current_dir(directory.path())
        .stdin(Stdio::null())
        .stderr(writer)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
}

#[test]
fn own_public_key_is_refused_before_an_interface_is_created() {
    let directory = tempfile::tempdir().unwrap();
    let public_key = culvert_vpn(&["genkey", "a.key"], directory.path()).stdout;
    let config = format!(
        "[interface]\nprivate_key_file = \"a.key\"\naddress = \"10.7.0.1/24\"\nlisten = \"127.0.0.1:0\"\n\
         [[peer]]\npublic_key = \"{}\"\nallowed_ips = [\"10.7.0.2\"]\n",
        text(&public_key).trim()
    );
    fs::write(directory.path().join("peer.toml"), config).unwrap();
    let output = culvert_vpn(&["run", "peer.toml"], directory.path());
    assert_eq!(text(&output.stderr), "error: a peer has this device's own public key\n");
}

#[test]
fn version_is_printed() {
    let directory = tempfile::tempdir().unwrap();
    for option in ["--version", "-V"] {
        let output = culvert_vpn(&[option], directory.path());
        assert!(output.status.success());
        assert_eq!(text(&output.stdout), concat!("culvert-vpn ", env!("CARGO_PKG_VERSION"), "\n"));
    }
}

#[test]
fn every_command_shows_help_and_refuses_unknown_options() {
    let directory = tempfile::tempdir().unwrap();
    for command in ["genkey", "pubkey", "run"] {
        for option in ["--help", "-h"] {
            let output = culvert_vpn(&[command, option], directory.path());
            assert!(output.status.success(), "{command} {option}");
            assert!(text(&output.stdout).contains("Usage:"));
        }
        let output = culvert_vpn(&[command, "--verbose"], directory.path());
        assert!(text(&output.stderr).contains("unknown option"), "{command}");
    }
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0, "an option became a file");
}
