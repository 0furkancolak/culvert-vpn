//! Commands that create the files of new devices.

use std::path::Path;

use anyhow::{Context, Result, ensure};

use super::print_result;
use crate::cli::{Ipv6Choice, NetworkRequest};
use crate::endpoint::Endpoint;
use crate::example::{self, CONFIG_FILE, Plan, networks};
use crate::ip_net::IpNet;
use crate::routes::{self, Route, find_overlap};
use crate::service::load;
use crate::{config, keys, log};

const IPV4_BY_DEFAULT: &str = "10.77.0.0/24";

pub fn create_network(request: NetworkRequest) -> Result<()> {
    let networks = choose_networks(&request)?;
    let plan = Plan { endpoint: request.endpoint, device_count: request.device_count, networks };
    let names = example::create_network(&request.folder, &plan)?;
    let mut sections = vec![format!("Created configs and keys for {} devices.", names.len())];
    if let Some((first, others)) = names.split_first() {
        sections.push(first_device_instructions(&request.folder.join(first), &plan.endpoint));
        sections.extend(others.iter().map(|name| copy_instructions(name, &request.folder.join(name))));
    }
    if names.len() > 2 {
        sections.push(FORWARDING_NOTE.to_owned());
    }
    print_result(&sections.join("\n\n"))
}

const FORWARDING_NOTE: &str = "\
Every device reaches the first one. They reach each other through it only if the first device
forwards packets, which is off by default:
  Linux: sudo sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  macOS: sudo sysctl -w net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1";

fn choose_networks(request: &NetworkRequest) -> Result<Vec<IpNet>> {
    let routes = routes::list().unwrap_or_else(|error| {
        log::line(format_args!("warning: cannot look for networks in use: {error:#}"));
        Vec::new()
    });
    let mut networks: Vec<IpNet> = request.networks.iter().map(IpNet::network).collect();
    if networks.is_empty() {
        networks.push(
            networks::choose_ipv4(&routes)
                .context("no free private network found, choose one with --network")?,
        );
        let default: IpNet = IPV4_BY_DEFAULT.parse()?;
        if networks != [default] {
            log::line(format_args!("{default} is in use on this device, using {} instead", networks[0]));
        }
    }
    if request.ipv6 == Ipv6Choice::AddRandomNetwork {
        networks.push(networks::random_ipv6().context("cannot create an IPv6 network")?);
    }
    let family_count = |is_ipv4| networks.iter().filter(|net| net.address().is_ipv4() == is_ipv4).count();
    ensure!(
        family_count(true) <= 1 && family_count(false) <= 1,
        "at most one IPv4 and one IPv6 network can be used"
    );
    networks
        .iter()
        .filter_map(|network| find_overlap(&routes, network).map(|route| (network, route)))
        .for_each(warn_about_overlap);
    Ok(networks)
}

fn warn_about_overlap((network, route): (&IpNet, &Route)) {
    log::line(format_args!(
        "warning: {network} overlaps with {route} on this device, choose another one with --network"
    ));
}

fn first_device_instructions(folder: &Path, endpoint: &Endpoint) -> String {
    format!(
        "First device, reached at {endpoint}:\n  \
           sudo culvert-vpn run {}\n  \
           UDP port {} must be open to the other devices.",
        folder.join(CONFIG_FILE).display(),
        endpoint.port(),
    )
}

fn copy_instructions(name: &str, folder: &Path) -> String {
    format!(
        "Device {name}:\n  \
           COPY THIS FOLDER TO IT: {folder}\n  \
           It holds that device's private key, so use a secure way such as scp,\n  \
           and delete it here afterwards. Nothing else needs to be copied.\n  \
           Then run there: sudo culvert-vpn run {name}/{CONFIG_FILE}",
        folder = folder.display(),
    )
}

pub fn add_device(config_file: &Path, folder: &Path, endpoint: &Endpoint) -> Result<()> {
    let (_, private_key) = load(config_file)?;
    let text = config::read_limited(config_file)?;
    let own_key = keys::public_key_of(&private_key);
    let addition = example::create_addition(&text, &own_key, endpoint, folder)?;
    print_result(&format!(
        "{}\n\nADD THIS TO {} ON THIS DEVICE, then run: sudo culvert-vpn reload\n\n{}",
        copy_instructions(&addition.device.name, folder),
        config_file.display(),
        addition.peer_block.trim_end(),
    ))
}
