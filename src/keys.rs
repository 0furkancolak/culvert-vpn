use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result, anyhow, ensure};
use base64::prelude::{BASE64_STANDARD, Engine};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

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
    shorten(&encode_public_key(key))
}

pub fn shorten(encoded_key: &str) -> String {
    encoded_key.chars().take(SHORT_NAME_LENGTH).collect()
}

/// A secret that two devices share in addition to their key pairs.
#[derive(Clone)]
pub struct SharedKey(Zeroizing<[u8; KEY_LENGTH]>);

impl SharedKey {
    pub fn to_bytes(&self) -> [u8; KEY_LENGTH] {
        *self.0
    }
}

impl fmt::Debug for SharedKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SharedKey(hidden)")
    }
}

pub fn generate_shared() -> SharedKey {
    let mut bytes = Zeroizing::new([0; KEY_LENGTH]);
    OsRng.fill_bytes(bytes.as_mut_slice());
    SharedKey(bytes)
}

/// Writes the key to a new file. An existing file is never overwritten.
pub fn save_private_key(path: &Path, key: &StaticSecret) -> Result<()> {
    save_secret_text(path, &encode_secret(&Zeroizing::new(key.to_bytes())))
        .context("cannot save the private key file")
}

pub fn save_shared_key(path: &Path, key: &SharedKey) -> Result<()> {
    save_secret_text(path, &encode_secret(&key.0)).context("cannot save the preshared key file")
}

pub fn encode_secret(bytes: &Zeroizing<[u8; KEY_LENGTH]>) -> Zeroizing<String> {
    Zeroizing::new(BASE64_STANDARD.encode(bytes.as_slice()))
}

/// Writes a text that only the owner may read to a new file.
pub fn save_secret_text(path: &Path, text: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_KEY_MODE)
        .open(path)
        .context("cannot create the file")?;
    writeln!(file, "{}", text.trim_end()).and_then(|()| file.sync_all()).with_context(|| {
        // A half-written file would block the next attempt, and it holds no usable key.
        let _ = fs::remove_file(path);
        "cannot write the file"
    })
}

pub fn load_private_key(path: &Path) -> Result<StaticSecret> {
    load_secret(path, "private key").map(|bytes| StaticSecret::from(*bytes))
}

pub fn load_shared_key(path: &Path) -> Result<SharedKey> {
    load_secret(path, "preshared key").map(SharedKey)
}

/// Errors leave the path out, because it may be a key put in the wrong place.
fn load_secret(path: &Path, kind: &str) -> Result<Zeroizing<[u8; KEY_LENGTH]>> {
    let file = File::open(path).with_context(|| format!("cannot open the {kind} file"))?;
    let mode = file.metadata()?.permissions().mode();
    ensure!(
        mode & GROUP_AND_OTHER_BITS == 0,
        "the {kind} file is accessible by other users, fix it with chmod 600"
    );
    let mut text = Zeroizing::new(String::new());
    file.take(MAX_KEY_FILE_SIZE)
        .read_to_string(&mut text)
        .with_context(|| format!("cannot read the {kind} file"))?;
    parse_secret(&text).with_context(|| format!("the {kind} file does not contain a valid key"))
}

pub fn parse_shared_key(text: &str) -> Result<SharedKey> {
    parse_secret(text).map(SharedKey)
}

pub fn parse_secret(text: &str) -> Result<Zeroizing<[u8; KEY_LENGTH]>> {
    decode_key(text.trim()).map(Zeroizing::new)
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
