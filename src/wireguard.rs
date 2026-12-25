//! Reads and writes the config format of the WireGuard tools and apps.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result, bail};
use boringtun::x25519::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::config::{Config, PeerConfig};
use crate::endpoint::Endpoint;
use crate::example::KEY_FILE;
use crate::ip_net::IpNet;
use crate::keys::{self, SharedKey};

mod reader;

use reader::{Section, Setting, read_settings};

/// A WireGuard config translated into this program's files.
pub struct Import {
    pub config: String,
    pub private_key: StaticSecret,
    /// File names and contents.
    pub shared_keys: Vec<(String, SharedKey)>,
    /// Settings that this program does not have.
    pub ignored: Vec<String>,
}

#[derive(Default)]
struct Interface {
    private_key: Option<StaticSecret>,
    addresses: Vec<IpNet>,
    port: u16,
    mtu: Option<u16>,
}

#[derive(Default)]
struct Peer {
    public_key: Option<PublicKey>,
    shared_key: Option<SharedKey>,
    allowed_ips: Vec<IpNet>,
    endpoint: Option<Endpoint>,
    keepalive: Option<u16>,
}

/// Errors name the line and never its content, which may be a key.
pub fn import(text: &str) -> Result<Import> {
    let mut interface = Interface::default();
    let mut peers: Vec<Peer> = Vec::new();
    let mut ignored = Vec::new();
    for setting in read_settings(text)? {
        let is_known = match setting.section {
            Section::Interface => interface.apply(&setting),
            Section::Peer(position) => {
                peers.resize_with(peers.len().max(position + 1), Peer::default);
                peers[position].apply(&setting)
            }
        }
        .with_context(|| format!("line {}: {}", setting.line, setting.name))?;
        if !is_known {
            ignored.push(setting.name.to_owned());
        }
    }
    let private_key = interface.private_key.take().context("PrivateKey is missing")?;
    let mut shared_keys = Vec::new();
    let mut config = interface.to_toml(listen_family(&peers));
    for peer in &peers {
        config += &peer.to_toml(&mut shared_keys)?;
    }
    Config::parse(&config).context("this config needs something that culvert-vpn does not support")?;
    Ok(Import { config, private_key, shared_keys, ignored })
}

/// WireGuard listens on every address of both families, this program on one family.
fn listen_family(peers: &[Peer]) -> IpAddr {
    let is_ipv6 = |peer: &Peer| matches!(peer.endpoint, Some(Endpoint::Address(SocketAddr::V6(_))));
    if peers.iter().any(is_ipv6) { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() }
}

impl Interface {
    /// Returns whether the setting exists in this program.
    fn apply(&mut self, setting: &Setting) -> Result<bool> {
        match setting.name.to_ascii_lowercase().as_str() {
            "privatekey" => self.private_key = Some(StaticSecret::from(*keys::parse_secret(setting.value)?)),
            "address" => self.addresses.extend(parse_networks(setting.value)?),
            "listenport" => self.port = parse_number(setting.value)?,
            "mtu" => self.mtu = Some(parse_number(setting.value)?),
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn to_toml(&self, listen: IpAddr) -> String {
        let listen = SocketAddr::new(listen, self.port);
        let mtu = self.mtu.map(|mtu| format!("mtu = {mtu}\n")).unwrap_or_default();
        format!(
            "[interface]\nprivate_key_file = \"{KEY_FILE}\"\naddress = [{}]\nlisten = \"{listen}\"\n{mtu}",
            quoted_list(&self.addresses)
        )
    }
}

impl Peer {
    fn apply(&mut self, setting: &Setting) -> Result<bool> {
        match setting.name.to_ascii_lowercase().as_str() {
            "publickey" => self.public_key = Some(keys::parse_public_key(setting.value)?),
            "presharedkey" => self.shared_key = Some(keys::parse_shared_key(setting.value)?),
            "allowedips" => self.allowed_ips.extend(parse_networks(setting.value)?),
            "endpoint" => {
                self.endpoint =
                    Some(setting.value.parse().map_err(|expected: &str| anyhow::anyhow!(expected))?);
            }
            "persistentkeepalive" if setting.value.eq_ignore_ascii_case("off") => self.keepalive = None,
            "persistentkeepalive" => {
                self.keepalive = Some(parse_number(setting.value)?).filter(|seconds| *seconds > 0);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn to_toml(&self, shared_keys: &mut Vec<(String, SharedKey)>) -> Result<String> {
        let public_key = self.public_key.as_ref().context("a [Peer] has no PublicKey")?;
        let mut text = format!(
            "\n[[peer]]\npublic_key = \"{}\"\nallowed_ips = [{}]\n",
            keys::encode_public_key(public_key),
            quoted_list(&self.allowed_ips)
        );
        if let Some(endpoint) = &self.endpoint {
            text += &format!("endpoint = \"{endpoint}\"\n");
        }
        // Keepalive only works towards a known address here.
        if let Some(seconds) = self.keepalive.filter(|_| self.endpoint.is_some()) {
            text += &format!("keepalive_seconds = {seconds}\n");
        }
        if let Some(key) = &self.shared_key {
            let file = format!("preshared-{}.key", shared_keys.len() + 1);
            text += &format!("preshared_key_file = \"{file}\"\n");
            shared_keys.push((file, key.clone()));
        }
        Ok(text)
    }
}

fn parse_networks(value: &str) -> Result<Vec<IpNet>> {
    value.split(',').map(str::trim).filter(|part| !part.is_empty()).map(str::parse).collect()
}

fn parse_number(value: &str) -> Result<u16> {
    match value.parse() {
        Ok(number) => Ok(number),
        Err(_) => bail!("expected a number up to {}", u16::MAX),
    }
}

fn quoted_list(networks: &[IpNet]) -> String {
    networks.iter().map(|network| format!("\"{network}\"")).collect::<Vec<_>>().join(", ")
}

/// The config for WireGuard's own tools and apps. It contains the private key.
pub fn export(config: &Config, private_key: &StaticSecret) -> Zeroizing<String> {
    let interface = &config.interface;
    let mut text = Zeroizing::new(format!(
        "[Interface]\nPrivateKey = {}\nAddress = {}\nMTU = {}\n",
        *keys::encode_secret(&Zeroizing::new(private_key.to_bytes())),
        crate::service::join(&interface.addresses),
        interface.mtu
    ));
    if interface.listen.port() != 0 {
        text.push_str(&format!("ListenPort = {}\n", interface.listen.port()));
    }
    for peer in &config.peers {
        text.push_str(&export_peer(peer));
    }
    text
}

fn export_peer(peer: &PeerConfig) -> Zeroizing<String> {
    let mut text = Zeroizing::new("\n[Peer]\n".to_owned());
    if let Some(name) = &peer.name {
        text.push_str(&format!("# {name}\n"));
    }
    text.push_str(&format!("PublicKey = {}\n", keys::encode_public_key(&peer.public_key)));
    if let Some(key) = &peer.preshared_key {
        text.push_str(&format!("PresharedKey = {}\n", *keys::encode_secret(&Zeroizing::new(key.to_bytes()))));
    }
    text.push_str(&format!("AllowedIPs = {}\n", crate::service::join(&peer.allowed_ips)));
    if let Some(endpoint) = &peer.endpoint {
        text.push_str(&format!("Endpoint = {endpoint}\n"));
    }
    if let Some(seconds) = peer.keepalive_seconds {
        text.push_str(&format!("PersistentKeepalive = {seconds}\n"));
    }
    text
}

#[cfg(test)]
mod tests;
