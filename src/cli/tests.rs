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
