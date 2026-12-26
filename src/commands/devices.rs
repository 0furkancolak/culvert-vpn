//! Commands that create the files of new devices.

use std::path::{self, Path};

use anyhow::{Context, Result, ensure};
use qrcode::QrCode;
use qrcode::render::svg;
use zeroize::Zeroizing;

use super::print_result;
use crate::cli::{ExportFormat, Ipv6Choice, NetworkRequest};
use crate::config::{Config, load};
use crate::endpoint::Endpoint;
use crate::example::{self, CONFIG_FILE, Plan, networks};
use crate::ip_net::IpNet;
use crate::routes::{self, Route, find_overlap};
use crate::{config, keys, launchd, log, wireguard};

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
    print_instructions(&sections.join("\n\n"))
}

/// Prints what to do next, for the devices that can do it.
fn print_instructions(text: &str) -> Result<()> {
    print_result(text)?;
    if cfg!(windows) {
        // Not on stdout, where the lines to paste into a config come last.
        log::line("note: the sudo commands are for Linux and macOS, Windows cannot open a tunnel yet");
    }
    Ok(())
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

pub fn import(source: &Path, folder: &Path) -> Result<()> {
    let text = config::read_limited(source).with_context(|| format!("cannot read {}", source.display()))?;
    let import = wireguard::import(&text)?;
    example::write_device(folder, &import.private_key, &import.config, &import.shared_keys)?;
    if !import.ignored.is_empty() {
        log::line(format_args!("ignored, not supported here: {}", import.ignored.join(", ")));
    }
    let config_file = folder.join(CONFIG_FILE);
    print_instructions(&format!("Created {0}\nRun it with: sudo culvert-vpn run {0}", config_file.display()))
}

pub fn export(config_file: &Path, target: &Path, format: ExportFormat) -> Result<()> {
    let (config, private_key) = load(config_file)?;
    let text = wireguard::export(&config, &private_key);
    let content = match format {
        ExportFormat::Text => text,
        ExportFormat::QrPicture => qr_picture(&text)?,
    };
    keys::save_secret_text(target, &content).with_context(|| target.display().to_string())?;
    print_result(&format!(
        "Created {}. It contains the device's private key: only you can read it, delete it after use.\n\
         Do not run the same key on two devices at once.",
        target.display()
    ))
}

fn qr_picture(text: &str) -> Result<Zeroizing<String>> {
    let code = QrCode::new(text).context("this config is too long for a QR code")?;
    Ok(Zeroizing::new(code.render::<svg::Color>().build()))
}

/// Lines for `/etc/hosts`. Only named devices with an address of their own can have one.
pub fn print_hosts(config_file: &Path) -> Result<()> {
    let config = Config::load(config_file)?;
    let lines: Vec<String> = config
        .peers
        .iter()
        .filter_map(|peer| peer.name.as_ref().map(|name| (name, peer)))
        .flat_map(|(name, peer)| {
            let addresses = peer.allowed_ips.iter().filter(|network| network.is_single_host());
            addresses.map(move |network| format!("{}\t{name}", network.address()))
        })
        .collect();
    ensure!(!lines.is_empty(), "no [[peer]] has both a name and an address of its own in allowed_ips");
    print_result(&lines.join("\n"))
}

pub fn print_launchd_service(config_file: &Path, log_file: &Path) -> Result<()> {
    ensure!(!cfg!(windows), "launchd is part of macOS, so there is no service definition on Windows");
    load(config_file)?;
    let program = std::env::current_exe().context("cannot find this program's own file")?;
    print_result(&launchd::property_list(&program, &config_file.canonicalize()?, &path::absolute(log_file)?))
}

pub fn add_device(config_file: &Path, folder: &Path, endpoint: &Endpoint) -> Result<()> {
    let (_, private_key) = load(config_file)?;
    let text = config::read_limited(config_file)?;
    let own_key = keys::public_key_of(&private_key);
    let addition = example::create_addition(&text, &own_key, endpoint, folder)?;
    print_instructions(&format!(
        "{}\n\nADD THIS TO {} ON THIS DEVICE, then run: sudo culvert-vpn reload\n\n{}",
        copy_instructions(&addition.device.name, folder),
        config_file.display(),
        addition.peer_block.trim_end(),
    ))
}
