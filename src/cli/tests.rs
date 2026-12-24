use super::*;

fn parse_words(words: &[&str]) -> Result<Command> {
    parse(words.iter().map(OsString::from))
}

#[test]
fn recognizes_every_command() {
    let path = PathBuf::from("file");
    assert_eq!(parse_words(&["genkey", "file"]).unwrap(), Command::GenerateKey { key_file: path.clone() });
    assert_eq!(parse_words(&["pubkey", "file"]).unwrap(), Command::ShowPublicKey { key_file: path.clone() });
    assert_eq!(parse_words(&["run", "file"]).unwrap(), Command::RunPeer { config_file: path });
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
    let endpoint = "vpn.example.com:51820".parse().unwrap();
    assert_eq!(parsed, Command::CreateExample { folder: "home".into(), endpoint });
    for words in [&["init", "home"][..], &["init", "home", "vpn.example.com"], &["init", "a", "b:1", "c"]] {
        assert!(parse_words(words).is_err(), "{words:?}");
    }
}
