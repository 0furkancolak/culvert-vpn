use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result, anyhow, ensure};
use base64::prelude::{BASE64_STANDARD, Engine};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand_core::OsRng;
use serde::{Deserialize, Deserializer};
use zeroize::{Zeroize, Zeroizing};

const KEY_LENGTH: usize = 32;
const PRIVATE_KEY_MODE: u32 = 0o600;
const GROUP_AND_OTHER_BITS: u32 = 0o077;
const MAX_KEY_FILE_SIZE: u64 = 1024;
const SHORT_NAME_LENGTH: usize = 8;

pub fn generate() -> StaticSecret {
    StaticSecret::random_from_rng(OsRng)
}

pub fn public_key_of(private_key: &StaticSecret) -> PublicKey {
    PublicKey::from(private_key)
}

pub fn encode_public_key(key: &PublicKey) -> String {
    BASE64_STANDARD.encode(key.as_bytes())
}

/// A prefix of the public key, enough to tell peers apart in log lines.
pub fn short_name(key: &PublicKey) -> String {
    encode_public_key(key).chars().take(SHORT_NAME_LENGTH).collect()
}

/// Writes the key to a new file. An existing file is never overwritten.
pub fn save_private_key(path: &Path, key: &StaticSecret) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_KEY_MODE)
        .open(path)
        .context("cannot create the private key file")?;
    write_key(&mut file, key).with_context(|| {
        // A half-written file would block the next attempt, and it holds no usable key.
        let _ = fs::remove_file(path);
        "cannot write the private key file"
    })
}

fn write_key(file: &mut File, key: &StaticSecret) -> std::io::Result<()> {
    let bytes = Zeroizing::new(key.to_bytes());
    let mut text = Zeroizing::new(BASE64_STANDARD.encode(bytes.as_slice()));
    text.push('\n');
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

/// Errors leave the path out, because it may be a private key put in the wrong place.
pub fn load_private_key(path: &Path) -> Result<StaticSecret> {
    let file = File::open(path).context("cannot open the private key file")?;
    let mode = file.metadata()?.permissions().mode();
    ensure!(
        mode & GROUP_AND_OTHER_BITS == 0,
        "the private key file is accessible by other users, fix it with chmod 600"
    );

    let mut text = Zeroizing::new(String::new());
    file.take(MAX_KEY_FILE_SIZE).read_to_string(&mut text).context("cannot read the private key file")?;
    let mut bytes = decode_key(text.trim()).context("the private key file does not contain a valid key")?;
    let key = StaticSecret::from(bytes);
    bytes.zeroize();
    Ok(key)
}

pub fn parse_public_key(text: &str) -> Result<PublicKey> {
    decode_key(text).map(PublicKey::from)
}

/// The error never repeats the text, because it may be a private key put in the wrong place.
fn decode_key(text: &str) -> Result<[u8; KEY_LENGTH]> {
    let invalid = || anyhow!("a key must be {KEY_LENGTH} bytes encoded as base64");
    let bytes = Zeroizing::new(BASE64_STANDARD.decode(text).map_err(|_| invalid())?);
    bytes.as_slice().try_into().map_err(|_| invalid())
}

pub fn deserialize_public_key<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PublicKey, D::Error> {
    let text = String::deserialize(deserializer)?;
    parse_public_key(&text).map_err(serde::de::Error::custom)
}

#[cfg(test)]
mod tests;
