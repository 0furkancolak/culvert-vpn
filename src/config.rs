use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU16;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, ensure};
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Deserializer};

use crate::endpoint::{Endpoint, check_address};
use crate::ip_net::IpNet;
use crate::keys::{self, SharedKey, deserialize_public_key, short_name};

mod addresses;

const MAX_CONFIG_SIZE: u64 = 64 * 1024;
const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51820);
const DEFAULT_MTU: u16 = 1420;
const MTU_RANGE: RangeInclusive<u16> = 576..=9000;
/// IPv6 does not work on links with a smaller MTU.
const MIN_IPV6_MTU: u16 = 1280;
const MAX_INTERFACE_NAME_LENGTH: usize = 15;
const MAX_DEVICE_NAME_LENGTH: usize = 32;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub interface: InterfaceConfig,
    #[serde(rename = "peer")]
    pub peers: Vec<PeerConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConfig {
    pub private_key_file: PathBuf,
    #[serde(rename = "address", deserialize_with = "addresses::deserialize")]
    pub addresses: Vec<IpNet>,
    #[serde(default = "default_listen", deserialize_with = "deserialize_socket_address")]
    pub listen: SocketAddr,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    pub name: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// What people call the device. Used in the output and as its host name.
    pub name: Option<String>,
    #[serde(deserialize_with = "deserialize_public_key")]
    pub public_key: PublicKey,
    pub allowed_ips: Vec<IpNet>,
    #[serde(default, deserialize_with = "deserialize_endpoint")]
    pub endpoint: Option<Endpoint>,
    pub keepalive_seconds: Option<NonZeroU16>,
    pub preshared_key_file: Option<PathBuf>,
    /// Read from `preshared_key_file` when the config is loaded.
    #[serde(skip)]
    pub preshared_key: Option<SharedKey>,
}

impl PeerConfig {
    /// The device name, or the start of its public key.
    pub fn label(&self) -> String {
        self.name.clone().unwrap_or_else(|| short_name(&self.public_key))
    }

    fn load_shared_key(&mut self, directory: &Path) -> Result<()> {
        if let Some(file) = &mut self.preshared_key_file {
            *file = directory.join(&file);
            self.preshared_key = Some(keys::load_shared_key(file).context("cannot use preshared_key_file")?);
        }
        Ok(())
    }
}

/// A device cannot be its own peer. This is usually the wrong public key pasted into the file.
pub fn reject_own_key(peers: &[PeerConfig], own_key: &PublicKey) -> Result<()> {
    ensure!(peers.iter().all(|peer| peer.public_key != *own_key), "a peer has this device's own public key");
    Ok(())
}

fn default_listen() -> SocketAddr {
    DEFAULT_LISTEN
}

fn deserialize_socket_address<'de, D: Deserializer<'de>>(deserializer: D) -> Result<SocketAddr, D::Error> {
    String::deserialize(deserializer)?.parse().map_err(|_| {
        serde::de::Error::custom(
            "expected an IP address and a port, such as 192.0.2.1:51820 or [2001:db8::1]:51820, \
             host names are only supported in endpoint",
        )
    })
}

fn deserialize_endpoint<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Endpoint>, D::Error> {
    String::deserialize(deserializer)?.parse().map(Some).map_err(serde::de::Error::custom)
}

fn default_mtu() -> u16 {
    DEFAULT_MTU
}

impl Config {
    /// Reads and validates a file. Relative key paths are resolved against the file's directory.
    pub fn load(path: &Path) -> Result<Self> {
        let text = read_limited(path).with_context(|| format!("cannot read {}", path.display()))?;
        let mut config = Self::parse(&text).with_context(|| format!("invalid config {}", path.display()))?;
        let directory = path.parent().unwrap_or(Path::new(""));
        config.interface.private_key_file = directory.join(&config.interface.private_key_file);
        for peer in &mut config.peers {
            peer.load_shared_key(directory).with_context(|| format!("peer {}", peer.label()))?;
        }
        Ok(config)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text).map_err(|error| describe_toml_error(&error, text))?;
        config.validate()?;
        Ok(config)
    }

    pub fn allowed_networks(&self) -> impl Iterator<Item = IpNet> + '_ {
        self.peers.iter().flat_map(|peer| &peer.allowed_ips).map(IpNet::network)
    }

    fn validate(&self) -> Result<()> {
        self.interface.validate()?;
        ensure!(!self.peers.is_empty(), "at least one [[peer]] is required");
        self.validate_peers_are_distinct()?;
        for peer in &self.peers {
            self.validate_peer(peer).with_context(|| format!("peer {}", short_name(&peer.public_key)))?;
        }
        Ok(())
    }

    fn validate_peers_are_distinct(&self) -> Result<()> {
        for (position, peer) in self.peers.iter().enumerate() {
            let repeated = self.peers[..position].iter().any(|earlier| earlier.public_key == peer.public_key);
            ensure!(!repeated, "peer {} is listed twice", short_name(&peer.public_key));
        }
        let names: Vec<_> =
            self.peers.iter().filter_map(|peer| peer.name.as_ref()).map(|name| name.to_lowercase()).collect();
        for (position, name) in names.iter().enumerate() {
            ensure!(!names[..position].contains(name), "device name {name:?} is used twice");
        }
        let networks: Vec<IpNet> = self.allowed_networks().collect();
        for (position, network) in networks.iter().enumerate() {
            ensure!(!networks[..position].contains(network), "allowed IP {network} is listed twice");
        }
        Ok(())
    }

    fn validate_peer(&self, peer: &PeerConfig) -> Result<()> {
        ensure!(!peer.allowed_ips.is_empty(), "allowed_ips must not be empty");
        ensure!(
            peer.allowed_ips.iter().all(|net| net.prefix() > 0),
            "routing all traffic (a /0 network) is not supported"
        );
        peer.name.as_deref().map_or(Ok(()), validate_device_name)?;
        self.reject_own_addresses(peer)?;
        ensure!(
            peer.keepalive_seconds.is_none() || peer.endpoint.is_some(),
            "keepalive_seconds needs an endpoint"
        );
        peer.endpoint.as_ref().map_or(Ok(()), |endpoint| self.validate_endpoint(endpoint))
    }

    fn reject_own_addresses(&self, peer: &PeerConfig) -> Result<()> {
        for own_address in self.interface.addresses.iter().map(|net| IpNet::host(net.address())) {
            ensure!(
                !peer.allowed_ips.contains(&own_address),
                "allowed_ips contains {own_address}, which is this device's own address, \
                 write the peer's address instead"
            );
        }
        Ok(())
    }

    /// A host name can only be checked further once it is looked up, while the tunnel runs.
    fn validate_endpoint(&self, endpoint: &Endpoint) -> Result<()> {
        ensure!(endpoint.port() != 0, "endpoint {endpoint} has no usable port");
        match endpoint {
            Endpoint::Name(_) => Ok(()),
            Endpoint::Address(address) => check_address(*address, self.interface.listen, |ip| {
                self.allowed_networks().any(|net| net.contains(ip))
            }),
        }
    }
}

impl InterfaceConfig {
    fn validate(&self) -> Result<()> {
        ensure!(
            MTU_RANGE.contains(&self.mtu),
            "mtu must be between {} and {}",
            MTU_RANGE.start(),
            MTU_RANGE.end()
        );
        ensure!(
            self.addresses.iter().all(|net| net.address().is_ipv4()) || self.mtu >= MIN_IPV6_MTU,
            "an IPv6 address needs an mtu of at least {MIN_IPV6_MTU}"
        );
        self.name.as_deref().map_or(Ok(()), validate_interface_name)
    }
}

/// The name is passed to system tools, so it must not look like an option or contain a path.
fn validate_interface_name(name: &str) -> Result<()> {
    let valid_length = (1..=MAX_INTERFACE_NAME_LENGTH).contains(&name.len());
    let valid_start = name.starts_with(|first: char| first.is_ascii_alphabetic());
    let valid_characters = name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte));
    ensure!(
        valid_length && valid_start && valid_characters,
        "interface name must start with a letter and have at most {MAX_INTERFACE_NAME_LENGTH} letters, digits, - or _"
    );
    Ok(())
}

/// The name also has to work as a host name, and must not carry control characters to a terminal.
pub fn validate_device_name(name: &str) -> Result<()> {
    let is_valid = (1..=MAX_DEVICE_NAME_LENGTH).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    ensure!(
        is_valid,
        "a device name must have 1 to {MAX_DEVICE_NAME_LENGTH} letters, digits or - and must not start or end with -"
    );
    Ok(())
}

pub fn read_limited(path: &Path) -> Result<String> {
    let mut text = String::new();
    File::open(path)?.take(MAX_CONFIG_SIZE + 1).read_to_string(&mut text)?;
    ensure!(text.len() as u64 <= MAX_CONFIG_SIZE, "file is larger than {MAX_CONFIG_SIZE} bytes");
    Ok(text)
}

/// The library's own message quotes the faulty line, which may hold a private key pasted by mistake.
fn describe_toml_error(error: &toml::de::Error, text: &str) -> anyhow::Error {
    let line =
        error.span().and_then(|span| text.get(..span.start)).map(|before| before.matches('\n').count() + 1);
    let message = hide_quoted_value(error.message());
    match line {
        Some(line) => anyhow!("line {line}: {message}"),
        None => anyhow!("{message}"),
    }
}

/// Type errors repeat the value they found, for example `invalid type: string "..."`.
fn hide_quoted_value(message: &str) -> String {
    match (message.find('"'), message.rfind('"')) {
        (Some(open), Some(close)) if open < close => format!("{}...{}", &message[..=open], &message[close..]),
        _ => message.to_owned(),
    }
}

/// Reads a config and its keys, and checks everything that needs no interface.
pub fn load(config_file: &Path) -> Result<(Config, StaticSecret)> {
    let config = Config::load(config_file)?;
    let private_key =
        keys::load_private_key(&config.interface.private_key_file).context("cannot use private_key_file")?;
    reject_own_key(&config.peers, &keys::public_key_of(&private_key))?;
    Ok((config, private_key))
}

#[cfg(test)]
mod tests;
