use super::*;

fn parse_words(words: &[&str]) -> Result<Command> {
    parse(words.iter().map(OsString::from))
}

#[test]
fn recognizes_every_command() {
    let path = PathBuf::from("file");
    assert_eq!(parse_words(&["genkey", "file"]).unwrap(), Command::GenerateKey { key_file: path.clone() });
    assert_eq!(parse_words(&["pubkey", "file"]).unwrap(), Command::ShowPublicKey { key_file: path.clone() });
    assert_eq!(
        parse_words(&["run", "file"]).unwrap(),
        Command::RunPeer { config_file: path, log_file: None }
    );
    assert_eq!(parse_words(&["--help"]).unwrap(), Command::Help);
}

#[test]
fn rejects_missing_extra_and_unknown_arguments() {
    for words in
        [&[][..], &["run"], &["genkey", "a", "b"], &["connect", "a"], &["run", "-x"], &["--version", "a"]]
    {
        let message = parse_words(words).unwrap_err().to_string();
        assert!(message.contains("Usage:"), "no usage text for {words:?}");
    }
}

#[test]
fn status_takes_an_interface_and_json_in_any_order() {
    let status = |interface: Option<&str>, format| Command::ShowStatus {
        interface: interface.map(str::to_owned),
        format,
    };
    assert_eq!(parse_words(&["status"]).unwrap(), status(None, StatusFormat::Text));
    assert_eq!(parse_words(&["status", "--json"]).unwrap(), status(None, StatusFormat::Json));
    for words in [["status", "vpn0", "--json"], ["status", "--json", "vpn0"]] {
        assert_eq!(parse_words(&words).unwrap(), status(Some("vpn0"), StatusFormat::Json));
    }
    for words in [&["status", "vpn0", "vpn1"][..], &["status", "--xml"]] {
        assert!(parse_words(words).is_err());
    }
}

#[test]
fn init_needs_a_folder_and_a_usable_endpoint() {
    let parsed = parse_words(&["init", "home", "vpn.example.com:51820"]).unwrap();
    let endpoint: Endpoint = "vpn.example.com:51820".parse().unwrap();
    let expected = NetworkRequest {
        folder: "home".into(),
        endpoint: endpoint.clone(),
        device_count: 2,
        networks: vec![],
        ipv6: Ipv6Choice::OnlyIfRequested,
    };
    assert_eq!(parsed, Command::CreateNetwork(expected));
    for words in [&["init", "home"][..], &["init", "home", "vpn.example.com"], &["init", "a", "b:1", "c"]] {
        assert!(parse_words(words).is_err(), "{words:?}");
    }
}

#[test]
fn init_accepts_a_device_count_and_networks() {
    let words =
        ["init", "home", "a:1", "--devices", "5", "--network", "10.9.0.0/24", "--network", "fd09::/64"];
    let Command::CreateNetwork(request) = parse_words(&words).unwrap() else { panic!("wrong command") };
    assert_eq!((request.device_count, request.networks.len()), (5, 2));
    for (option, value) in [("--devices", "many"), ("--network", "10.9"), ("--network", "10.9.0.0/33")] {
        let message = parse_words(&["init", "home", "a:1", option, value]).unwrap_err().to_string();
        assert!(message.starts_with(option), "{message}");
    }
}

#[test]
fn running_in_the_background_needs_a_log_file() {
    let words = ["run", "a.toml", "--background", "--log-file", "vpn.log"];
    let expected = Command::RunInBackground { config_file: "a.toml".into(), log_file: "vpn.log".into() };
    assert_eq!(parse_words(&words).unwrap(), expected);
    let message = parse_words(&["run", "a.toml", "--background"]).unwrap_err().to_string();
    assert!(message.contains("needs --log-file"), "{message}");
}

#[test]
fn a_wrong_command_line_shows_only_the_help_that_matters() {
    for command in COMMANDS {
        let usage = usage_of(command.name);
        assert!(usage.trim_start().starts_with(command.name), "no usage for {}", command.name);
    }
    let message = parse_words(&["init", "folder", "no-port"]).unwrap_err().to_string();
    assert!(
        message.contains("init <new-folder> <host:port>") && message.contains("--devices N"),
        "{message}"
    );
    assert!(!message.contains("add-device") && message.lines().count() < 12, "{message}");
    let message = parse_words(&["bogus"]).unwrap_err().to_string();
    assert!(message.contains("bogus") && message.lines().count() < 6, "{message}");
}
