use std::path::PathBuf;

use tempfile::TempDir;

use super::*;
use crate::private_files::HOW_TO_FIX;
use crate::private_files::tests::share_with_everyone;

fn key_path() -> (TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("private.key");
    (directory, path)
}

fn write_private(path: &Path, text: &str) {
    private_files::create_file(path).unwrap().write_all(text.as_bytes()).unwrap();
}

#[test]
fn saved_key_is_private_and_loads_back() {
    let (_directory, path) = key_path();
    let key = generate();
    save_private_key(&path, &key).unwrap();

    assert!(!private_files::is_open_to_others(&File::open(&path).unwrap()).unwrap());
    assert_eq!(load_private_key(&path).unwrap().to_bytes(), key.to_bytes());
}

#[test]
fn existing_file_is_not_overwritten() {
    let (_directory, path) = key_path();
    fs::write(&path, "precious").unwrap();
    assert!(save_private_key(&path, &generate()).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "precious");
}

#[test]
fn key_readable_by_others_is_refused() {
    let (_directory, path) = key_path();
    save_private_key(&path, &generate()).unwrap();
    share_with_everyone(&path);
    let message = load_private_key(&path).err().unwrap().to_string();
    assert!(message.contains(HOW_TO_FIX), "{message}");
}

#[test]
fn malformed_key_files_are_refused_without_showing_their_content() {
    let too_short = BASE64_STANDARD.encode([7; 31]);
    let too_long = BASE64_STANDARD.encode([7; 2000]);
    for text in ["", "not base64!", &too_short, &too_long] {
        let (_directory, path) = key_path();
        write_private(&path, text);
        let message = format!("{:#}", load_private_key(&path).err().unwrap());
        assert!(text.is_empty() || !message.contains(text), "{message}");
    }
}

#[test]
fn public_key_survives_encoding() {
    let public_key = public_key_of(&generate());
    assert_eq!(parse_public_key(&encode_public_key(&public_key)).unwrap(), public_key);
}

#[test]
fn matches_the_rfc_7748_key_pair() {
    let private_key = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
    let public_key = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
    let (_directory, path) = key_path();
    write_private(&path, private_key);
    let loaded = load_private_key(&path).unwrap();
    assert_eq!(encode_public_key(&public_key_of(&loaded)), public_key);
}
