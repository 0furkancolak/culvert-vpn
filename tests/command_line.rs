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
    for command in ["genkey", "pubkey", "genpsk", "init", "check", "run", "status"] {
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

#[test]
fn init_creates_two_devices_that_pass_the_check() {
    let directory = tempfile::tempdir().unwrap();
    let created = culvert_vpn(&["init", "home", "vpn.example.com:7000"], directory.path());
    let instructions = text(&created.stdout);
    assert!(created.status.success(), "{}", text(&created.stderr));
    assert!(instructions.contains("home/second"), "{instructions}");

    let folder = directory.path().join("home");
    assert_eq!(fs::metadata(&folder).unwrap().permissions().mode() & 0o777, 0o700);
    for device in ["first", "second"] {
        let private_key = fs::read_to_string(folder.join(device).join("private.key")).unwrap();
        assert!(!instructions.contains(private_key.trim()), "a private key was printed");
        let checked = culvert_vpn(&["check", &format!("home/{device}/culvert.toml")], directory.path());
        assert!(checked.status.success(), "{}", text(&checked.stderr));
        assert!(!text(&checked.stdout).contains(private_key.trim()), "a private key was printed");
    }
}

#[test]
fn init_keeps_an_existing_folder_and_leaves_nothing_after_an_error() {
    let directory = tempfile::tempdir().unwrap();
    fs::create_dir(directory.path().join("home")).unwrap();
    fs::write(directory.path().join("home/notes"), "keep").unwrap();
    let existing = culvert_vpn(&["init", "home", "192.0.2.1:7000"], directory.path());
    assert!(text(&existing.stderr).contains("File exists"));
    assert_eq!(fs::read_dir(directory.path().join("home")).unwrap().count(), 1);

    let inside_tunnel = culvert_vpn(&["init", "new", "10.77.0.1:7000"], directory.path());
    assert!(text(&inside_tunnel.stderr).contains("inside allowed_ips"));
    assert!(!directory.path().join("new").exists());
}

#[test]
fn check_explains_what_is_wrong() {
    let directory = tempfile::tempdir().unwrap();
    assert!(culvert_vpn(&["init", "home", "192.0.2.1:7000"], directory.path()).status.success());
    let check = || culvert_vpn(&["check", "home/first/culvert.toml"], directory.path());
    let summary = check();
    assert!(text(&summary.stdout).contains("0.0.0.0:7000"), "{}", text(&summary.stdout));

    let key_file = directory.path().join("home/first/private.key");
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(text(&check().stderr).contains("chmod 600"));
    fs::copy(directory.path().join("home/second/private.key"), &key_file).unwrap();
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(text(&check().stderr).contains("own public key"));
    assert_eq!(check().status.code(), Some(1));
}

#[test]
fn added_device_fits_after_the_shown_lines_are_pasted() {
    let directory = tempfile::tempdir().unwrap();
    let vpn = |arguments: &[&str]| culvert_vpn(arguments, directory.path());
    let created =
        vpn(&["init", "home", "192.0.2.1:7000", "--devices", "3", "--network", "10.81.0.0/24", "--ipv6"]);
    assert!(created.status.success(), "{}", text(&created.stderr));
    assert!(text(&created.stdout).contains("home/device-3") && text(&created.stdout).contains("ip_forward"));

    let added = vpn(&["add-device", "home/first/culvert.toml", "home/phone", "192.0.2.1:7000"]);
    let output = text(&added.stdout);
    assert!(added.status.success(), "{}", text(&added.stderr));
    let private_key = fs::read_to_string(directory.path().join("home/phone/private.key")).unwrap();
    assert!(!output.contains(private_key.trim()), "a private key was printed");
    let block = &output[output.find("[[peer]]").unwrap()..];
    assert!(block.contains("name = \"phone\"") && block.contains("10.81.0.4/32"), "{block}");

    let config_file = directory.path().join("home/first/culvert.toml");
    let extended = fs::read_to_string(&config_file).unwrap() + "\n" + block;
    fs::write(&config_file, extended).unwrap();
    for config in ["home/first/culvert.toml", "home/phone/culvert.toml"] {
        assert!(vpn(&["check", config]).status.success(), "{config}");
    }
}

#[test]
fn wireguard_config_goes_in_and_out_without_showing_keys() {
    let directory = tempfile::tempdir().unwrap();
    let vpn = |arguments: &[&str]| culvert_vpn(arguments, directory.path());
    assert!(vpn(&["init", "home", "192.0.2.1:7000"]).status.success());
    assert!(vpn(&["genpsk", "home/second/shared.key"]).status.success());
    let config_file = directory.path().join("home/second/culvert.toml");
    let config = fs::read_to_string(&config_file).unwrap() + "preshared_key_file = \"shared.key\"\n";
    fs::write(&config_file, config).unwrap();
    let secrets = ["private.key", "shared.key"]
        .map(|file| fs::read_to_string(directory.path().join("home/second").join(file)).unwrap());
    let shows_secret = |output: &Output| {
        let shown = format!("{}{}", text(&output.stdout), text(&output.stderr));
        secrets.iter().any(|secret| shown.contains(secret.trim()))
    };

    let exported = vpn(&["export", "home/second/culvert.toml", "phone.conf"]);
    assert!(exported.status.success() && !shows_secret(&exported), "{}", text(&exported.stderr));
    let exported_file = directory.path().join("phone.conf");
    assert_eq!(fs::metadata(&exported_file).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(fs::read_to_string(&exported_file).unwrap().contains(secrets[1].trim()));
    assert!(!vpn(&["export", "home/second/culvert.toml", "phone.conf"]).status.success(), "overwritten");

    let picture = vpn(&["export", "home/second/culvert.toml", "phone.svg", "--qr"]);
    assert!(picture.status.success() && !shows_secret(&picture), "{}", text(&picture.stderr));
    let picture_file = directory.path().join("phone.svg");
    assert_eq!(fs::metadata(&picture_file).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(fs::read_to_string(&picture_file).unwrap().contains("<svg"));

    let imported = vpn(&["import", "phone.conf", "copy"]);
    assert!(imported.status.success() && !shows_secret(&imported), "{}", text(&imported.stderr));
    let copied_key = fs::read_to_string(directory.path().join("copy/private.key")).unwrap();
    assert_eq!(copied_key, secrets[0]);
    assert!(vpn(&["check", "copy/culvert.toml"]).status.success());
}

#[test]
fn hosts_lines_and_service_description_are_only_printed() {
    let directory = tempfile::tempdir().unwrap();
    let vpn = |arguments: &[&str]| culvert_vpn(arguments, directory.path());
    assert!(vpn(&["init", "home", "192.0.2.1:7000", "--network", "10.81.0.0/24"]).status.success());
    let hosts = vpn(&["hosts", "home/second/culvert.toml"]);
    assert_eq!(text(&hosts.stdout), "10.81.0.1\tfirst\n");
    let service = vpn(&["launchd", "home/first/culvert.toml"]);
    let config_file = directory.path().canonicalize().unwrap().join("home/first/culvert.toml");
    assert!(text(&service.stdout).contains(config_file.to_str().unwrap()), "{}", text(&service.stdout));
}

#[test]
fn completion_script_works_in_bash() {
    let directory = tempfile::tempdir().unwrap();
    let script = culvert_vpn(&["completions", "bash"], directory.path());
    let trial = format!(
        "{}\nCOMP_WORDS=(culvert-vpn status --); COMP_CWORD=2; _culvert_vpn; echo \"${{COMPREPLY[*]}}\"",
        text(&script.stdout)
    );
    let output = Command::new("bash").args(["-c", &trial]).output().unwrap();
    assert!(text(&output.stdout).contains("--json"), "{}", text(&output.stderr));
}
