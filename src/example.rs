//! Example configs and keys for two devices, ready to run.

use std::fs::{self, DirBuilder};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use anyhow::{Context, Result};
use boringtun::x25519::{PublicKey, StaticSecret};

use crate::config::Config;
use crate::endpoint::Endpoint;
use crate::keys;

pub const FIRST_DEVICE: &str = "first";
pub const SECOND_DEVICE: &str = "second";
pub const CONFIG_FILE: &str = "culvert.toml";
const KEY_FILE: &str = "private.key";
const FIRST_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const SECOND_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const OWNER_ONLY: u32 = 0o700;
/// The system chooses a free port.
const ANY_PORT: u16 = 0;

struct Device {
    folder: &'static str,
    private_key: StaticSecret,
    config: String,
}

/// Creates `folder` with one folder per device in it. The first device is reached at `endpoint`.
pub fn create(folder: &Path, endpoint: &Endpoint) -> Result<()> {
    let devices = design(endpoint);
    for device in &devices {
        Config::parse(&device.config).context("this address cannot be used")?;
    }
    create_private_directory(folder)?;
    devices.iter().try_for_each(|device| device.write_into(folder)).inspect_err(|_| {
        // The folder is new, so everything in it was written here.
        let _ = fs::remove_dir_all(folder);
    })
}

fn design(endpoint: &Endpoint) -> [Device; 2] {
    let (first_key, second_key) = (keys::generate(), keys::generate());
    let first_config = first_config(endpoint, &keys::public_key_of(&second_key));
    let second_config = second_config(endpoint, &keys::public_key_of(&first_key));
    [
        Device { folder: FIRST_DEVICE, private_key: first_key, config: first_config },
        Device { folder: SECOND_DEVICE, private_key: second_key, config: second_config },
    ]
}

impl Device {
    fn write_into(&self, parent: &Path) -> Result<()> {
        let folder = parent.join(self.folder);
        create_private_directory(&folder)?;
        keys::save_private_key(&folder.join(KEY_FILE), &self.private_key)?;
        let config_file = folder.join(CONFIG_FILE);
        fs::write(&config_file, &self.config)
            .with_context(|| format!("cannot write {}", config_file.display()))
    }
}

fn create_private_directory(path: &Path) -> Result<()> {
    DirBuilder::new()
        .mode(OWNER_ONLY)
        .create(path)
        .with_context(|| format!("cannot create {}", path.display()))
}

fn first_config(endpoint: &Endpoint, peer_key: &PublicKey) -> String {
    let listen = listen_address(endpoint, endpoint.port());
    format!(
        "# The first device. The other device reaches it at {endpoint}.\n\
         {interface}\n\
         [[peer]]\n\
         public_key = \"{peer_key}\"\n\
         allowed_ips = [\"{SECOND_IP}/32\"]\n",
        interface = interface_section(FIRST_IP, listen),
        peer_key = keys::encode_public_key(peer_key),
    )
}

fn second_config(endpoint: &Endpoint, peer_key: &PublicKey) -> String {
    let listen = listen_address(endpoint, ANY_PORT);
    format!(
        "# The second device. It connects to the first one.\n\
         {interface}\n\
         [[peer]]\n\
         public_key = \"{peer_key}\"\n\
         allowed_ips = [\"{FIRST_IP}/32\"]\n\
         endpoint = \"{endpoint}\"\n\
         # Keeps the way open through a home router.\n\
         keepalive_seconds = 25\n",
        interface = interface_section(SECOND_IP, listen),
        peer_key = keys::encode_public_key(peer_key),
    )
}

fn interface_section(address: Ipv4Addr, listen: SocketAddr) -> String {
    format!(
        "[interface]\n\
         private_key_file = \"{KEY_FILE}\"\n\
         address = \"{address}/24\"\n\
         listen = \"{listen}\"\n"
    )
}

/// Every address of the device, in the family of the endpoint. A loopback endpoint is a trial on
/// one machine, which needs no open port.
fn listen_address(endpoint: &Endpoint, port: u16) -> SocketAddr {
    let ip = match endpoint {
        Endpoint::Address(address) if address.ip().is_loopback() => address.ip(),
        Endpoint::Address(address) if address.is_ipv6() => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        Endpoint::Address(_) | Endpoint::Name(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    SocketAddr::new(ip, port)
}

#[cfg(test)]
mod tests;
