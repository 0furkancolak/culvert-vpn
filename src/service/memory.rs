//! Remembers where peers were last seen, so that a restarted device can call them back.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use boringtun::x25519::PublicKey;

use crate::{keys, log};

const MAX_FILE_SIZE: u64 = 1024 * 1024;
/// Enough of the public key to tell the devices of one computer apart.
const NAME_BYTES: usize = 8;

type Endpoints = Vec<(PublicKey, SocketAddr)>;

/// Lives in the directory of the status sockets, which only the owner can open.
pub struct EndpointMemory {
    path: PathBuf,
    saved: Endpoints,
}

impl EndpointMemory {
    pub fn new(directory: &Path, own_key: &PublicKey) -> Self {
        let name: String =
            own_key.as_bytes().iter().take(NAME_BYTES).map(|byte| format!("{byte:02x}")).collect();
        Self { path: directory.join(format!("{name}.peers")), saved: Endpoints::new() }
    }

    /// Nothing is known after the first start, and a damaged file is worth no more than that.
    pub fn load(&self) -> Endpoints {
        self.read().unwrap_or_default()
    }

    fn read(&self) -> Result<Endpoints> {
        let mut text = String::new();
        File::open(&self.path)?.take(MAX_FILE_SIZE).read_to_string(&mut text)?;
        let endpoints: BTreeMap<String, SocketAddr> = serde_json::from_str(&text)?;
        endpoints.into_iter().map(|(key, address)| Ok((keys::parse_public_key(&key)?, address))).collect()
    }

    /// Writes the file if something changed. A failure is reported once per change.
    pub fn save(&mut self, endpoints: &[(PublicKey, SocketAddr)]) {
        if self.saved == endpoints {
            return;
        }
        self.saved = endpoints.to_vec();
        if let Err(error) = self.write(endpoints) {
            log::line(format_args!("cannot remember the peers' addresses: {error:#}"));
        }
    }

    fn write(&self, endpoints: &[(PublicKey, SocketAddr)]) -> Result<()> {
        let endpoints: BTreeMap<String, SocketAddr> =
            endpoints.iter().map(|(key, address)| (keys::encode_public_key(key), *address)).collect();
        // A crash while writing must not leave half a file.
        let unfinished = self.path.with_extension("new");
        fs::write(&unfinished, serde_json::to_vec(&endpoints)?)?;
        fs::rename(&unfinished, &self.path).with_context(|| self.path.display().to_string())
    }
}

#[cfg(test)]
mod tests;
