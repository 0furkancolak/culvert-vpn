//! Ready to run configs and keys: for a new network, or for one more device in an existing one.
//!
//! The devices form a star. The first one has a known address and all others connect to it.

use std::fs::{self, DirBuilder};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use boringtun::x25519::{PublicKey, StaticSecret};

use crate::config::Config;
use crate::endpoint::Endpoint;
use crate::ip_net::IpNet;
use crate::keys::{self, SharedKey};

pub mod networks;

pub const CONFIG_FILE: &str = "culvert.toml";
pub const KEY_FILE: &str = "private.key";
const OWNER_ONLY: u32 = 0o700;
/// The system chooses a free port.
const ANY_PORT: u16 = 0;
const DEVICE_COUNT: RangeInclusive<u32> = 2..=100;
const FIRST_HOST_NUMBER: u32 = 1;
/// Bounds the search for a free address in a large network.
const MAX_HOST_NUMBER: u32 = 65_535;

/// A new network.
pub struct Plan {
    pub endpoint: Endpoint,
    pub device_count: u32,
    pub networks: Vec<IpNet>,
}

pub struct Device {
    /// Also the name of its folder.
    pub name: String,
    private_key: StaticSecret,
    config: String,
}

pub struct Addition {
    pub device: Device,
    /// What the existing device's config needs in addition.
    pub peer_block: String,
}

/// Creates `folder` with one folder per device in it, and returns the devices' names.
pub fn create_network(folder: &Path, plan: &Plan) -> Result<Vec<String>> {
    let devices = design(plan)?;
    create_private_directory(folder)?;
    devices.iter().try_for_each(|device| device.write_to(&folder.join(&device.name))).inspect_err(|_| {
        // The folder is new, so everything in it was written here.
        let _ = fs::remove_dir_all(folder);
    })?;
    Ok(devices.into_iter().map(|device| device.name).collect())
}

/// Creates `folder` for a new device that connects to the device with the config `text`.
pub fn create_addition(
    text: &str,
    hub_key: &PublicKey,
    endpoint: &Endpoint,
    folder: &Path,
) -> Result<Addition> {
    let name = folder.file_name().and_then(|name| name.to_str()).context("the new folder needs a name")?;
    let addition = design_addition(text, hub_key, endpoint, name)?;
    addition.device.write_to(folder)?;
    Ok(addition)
}

fn design(plan: &Plan) -> Result<Vec<Device>> {
    ensure!(
        DEVICE_COUNT.contains(&plan.device_count),
        "the number of devices must be between {} and {}",
        DEVICE_COUNT.start(),
        DEVICE_COUNT.end()
    );
    let hub_key = keys::generate();
    let hub_public_key = keys::public_key_of(&hub_key);
    let mut hub_config = format!(
        "# The first device. The others reach it at {}.\n{}",
        plan.endpoint,
        interface_section(
            &plan.networks,
            FIRST_HOST_NUMBER,
            listen_address(&plan.endpoint, plan.endpoint.port())
        )?
    );
    let hub = Hub {
        public_key: hub_public_key,
        endpoint: &plan.endpoint,
        networks: &plan.networks,
        addresses: addresses(&plan.networks, FIRST_HOST_NUMBER)?,
    };
    let mut others = Vec::new();
    for number in FIRST_HOST_NUMBER + 1..=plan.device_count {
        let private_key = keys::generate();
        let name = if number == 2 { "second".to_owned() } else { format!("device-{number}") };
        hub_config +=
            &format!("\n{}", peer_block(&name, &keys::public_key_of(&private_key), &plan.networks, number)?);
        let config = leaf_config(&name, number, &hub)?;
        others.push(Device { name, private_key, config });
    }
    Config::parse(&hub_config).context("this address cannot be used")?;
    let hub = Device { name: "first".to_owned(), private_key: hub_key, config: hub_config };
    Ok(std::iter::once(hub).chain(others).collect())
}

fn design_addition(text: &str, hub_key: &PublicKey, endpoint: &Endpoint, name: &str) -> Result<Addition> {
    let existing = Config::parse(text)?;
    let networks = &existing.interface.addresses;
    let number = free_host_number(&existing).context(
        "no free address is left in this device's networks, \
         add-device works on the config of the device that the others connect to",
    )?;
    let private_key = keys::generate();
    let peer_block = peer_block(name, &keys::public_key_of(&private_key), networks, number)?;
    Config::parse(&format!("{text}\n{peer_block}")).context("the new device does not fit this config")?;
    let addresses = networks.iter().map(IpNet::address).collect();
    let config = leaf_config(name, number, &Hub { public_key: *hub_key, endpoint, networks, addresses })?;
    Ok(Addition { device: Device { name: name.to_owned(), private_key, config }, peer_block })
}

/// A number whose address is unused in every network of the device.
fn free_host_number(config: &Config) -> Option<u32> {
    let is_free = |address: IpAddr| {
        config.interface.addresses.iter().all(|own| own.address() != address)
            && config.allowed_networks().all(|allowed| !allowed.contains(address))
    };
    (FIRST_HOST_NUMBER..=MAX_HOST_NUMBER).find(|number| {
        config.interface.addresses.iter().all(|network| network.host_number(*number).is_some_and(is_free))
    })
}

impl Device {
    fn write_to(&self, folder: &Path) -> Result<()> {
        write_device(folder, &self.private_key, &self.config, &[])
    }
}

/// Creates a private folder with a config and its key.
pub fn write_device(
    folder: &Path,
    private_key: &StaticSecret,
    config: &str,
    shared_keys: &[(String, SharedKey)],
) -> Result<()> {
    create_private_directory(folder)?;
    let config_file = folder.join(CONFIG_FILE);
    keys::save_private_key(&folder.join(KEY_FILE), private_key)
        .and_then(|()| {
            shared_keys.iter().try_for_each(|(file, key)| keys::save_shared_key(&folder.join(file), key))?;
            fs::write(&config_file, config).with_context(|| format!("cannot write {}", config_file.display()))
        })
        .inspect_err(|_| {
            let _ = fs::remove_dir_all(folder);
        })
}

fn create_private_directory(path: &Path) -> Result<()> {
    DirBuilder::new()
        .mode(OWNER_ONLY)
        .create(path)
        .with_context(|| format!("cannot create {}", path.display()))
}

/// What the other devices know about the first one.
struct Hub<'a> {
    public_key: PublicKey,
    endpoint: &'a Endpoint,
    networks: &'a [IpNet],
    addresses: Vec<IpAddr>,
}

/// The config of a device that connects to the first one.
fn leaf_config(name: &str, number: u32, hub: &Hub) -> Result<String> {
    let Hub { public_key, endpoint, networks, addresses } = hub;
    let own_addresses = addresses.iter().copied().map(IpNet::host);
    let config = format!(
        "# {name}. It connects to the first device.\n\
         {interface}\n\
         [[peer]]\n\
         name = \"first\"\n\
         public_key = \"{hub_key}\"\n\
         # Its own address, and the whole network because the others are reached through it.\n\
         allowed_ips = [{allowed}]\n\
         endpoint = \"{endpoint}\"\n\
         # Keeps the way open through a home router.\n\
         keepalive_seconds = 25\n",
        interface = interface_section(networks, number, listen_address(endpoint, ANY_PORT))?,
        hub_key = keys::encode_public_key(public_key),
        allowed = quoted_list(own_addresses.chain(networks.iter().map(IpNet::network))),
    );
    Config::parse(&config).context("this address cannot be used")?;
    Ok(config)
}

fn interface_section(networks: &[IpNet], number: u32, listen: SocketAddr) -> Result<String> {
    let addresses: Vec<IpNet> = addresses(networks, number)?
        .into_iter()
        .zip(networks)
        .map(|(address, network)| IpNet::new(address, network.prefix()))
        .collect::<Result<_>>()?;
    Ok(format!(
        "[interface]\nprivate_key_file = \"{KEY_FILE}\"\naddress = [{}]\nlisten = \"{listen}\"\n",
        quoted_list(addresses)
    ))
}

fn peer_block(name: &str, key: &PublicKey, networks: &[IpNet], number: u32) -> Result<String> {
    Ok(format!(
        "[[peer]]\nname = \"{name}\"\npublic_key = \"{}\"\nallowed_ips = [{}]\n",
        keys::encode_public_key(key),
        quoted_list(addresses(networks, number)?.into_iter().map(IpNet::host))
    ))
}

fn addresses(networks: &[IpNet], number: u32) -> Result<Vec<IpAddr>> {
    let address = |network: &IpNet| {
        network.host_number(number).with_context(|| format!("{network} has no room for device {number}"))
    };
    networks.iter().map(address).collect()
}

fn quoted_list(networks: impl IntoIterator<Item = IpNet>) -> String {
    networks.into_iter().map(|network| format!("\"{network}\"")).collect::<Vec<_>>().join(", ")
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
