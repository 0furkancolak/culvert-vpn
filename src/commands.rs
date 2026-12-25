use std::io::Write;
use std::net::UdpSocket;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, Result, ensure};
use boringtun::x25519::StaticSecret;
use signal_hook::consts::{SIGINT, SIGTERM};

use crate::cli::{Command, StatusFormat, USAGE};
use crate::config::{Config, PeerConfig, reject_own_key};
use crate::endpoint::Endpoint;
use crate::example::{CONFIG_FILE, FIRST_DEVICE, SECOND_DEVICE};
use crate::ip_net::IpNet;
use crate::status::client::read_all;
use crate::status::server::StatusServer;
use crate::status::text::describe_all;
use crate::tun::SystemTun;
use crate::tunnel::{Environment, Tunnel};
use crate::{example, keys, log, status};

pub fn execute(command: Command) -> Result<()> {
    match command {
        Command::GenerateKey { key_file } => generate_key(&key_file),
        Command::GenerateSharedKey { key_file } => generate_shared_key(&key_file),
        Command::ShowPublicKey { key_file } => show_public_key(&key_file),
        Command::CreateExample { folder, endpoint } => create_example(&folder, &endpoint),
        Command::CheckConfig { config_file } => check_config(&config_file),
        Command::ShowStatus { interface, format } => show_status(interface.as_deref(), format),
        Command::RunPeer { config_file } => run_peer(&config_file),
        Command::Version => print_result(concat!("culvert-vpn ", env!("CARGO_PKG_VERSION"))),
        Command::Help => print_result(USAGE),
    }
}

fn generate_key(key_file: &Path) -> Result<()> {
    let private_key = keys::generate();
    keys::save_private_key(key_file, &private_key)?;
    print_result(&keys::encode_public_key(&keys::public_key_of(&private_key)))
}

fn generate_shared_key(key_file: &Path) -> Result<()> {
    keys::save_shared_key(key_file, &keys::generate_shared())?;
    print_result(&format!(
        "Created {}. Copy it to the other device over a secure channel and set\n\
         preshared_key_file for this pair of devices on both sides.",
        key_file.display()
    ))
}

fn show_public_key(key_file: &Path) -> Result<()> {
    let private_key = keys::load_private_key(key_file)?;
    print_result(&keys::encode_public_key(&keys::public_key_of(&private_key)))
}

fn create_example(folder: &Path, endpoint: &Endpoint) -> Result<()> {
    example::create(folder, endpoint)?;
    let first = folder.join(FIRST_DEVICE).join(CONFIG_FILE);
    let second = folder.join(SECOND_DEVICE);
    print_result(&format!(
        "Created configs and keys for two devices.\n\n\
         First device, reached at {endpoint}:\n  \
           sudo culvert-vpn run {first}\n  \
           UDP port {port} must be open to the other device.\n\n\
         Second device:\n  \
           COPY THIS FOLDER TO IT: {second}\n  \
           It holds that device's private key, so use a secure way such as scp,\n  \
           and delete it here afterwards. Nothing else needs to be copied.\n  \
           Then run there: sudo culvert-vpn run {SECOND_DEVICE}/{CONFIG_FILE}",
        first = first.display(),
        port = endpoint.port(),
        second = second.display(),
    ))
}

fn check_config(config_file: &Path) -> Result<()> {
    let (config, private_key) = load_peer(config_file)?;
    let interface = &config.interface;
    let mut lines = vec![
        format!("{} is valid", config_file.display()),
        format!("  addresses: {}", join(&interface.addresses)),
        format!("  listen: {}", interface.listen),
        format!("  public key: {}", keys::encode_public_key(&keys::public_key_of(&private_key))),
    ];
    lines.extend(config.peers.iter().map(describe_peer));
    print_result(&lines.join("\n"))
}

fn describe_peer(peer: &PeerConfig) -> String {
    let endpoint = match &peer.endpoint {
        None => "none, waits for the peer".to_owned(),
        Some(Endpoint::Address(address)) => address.to_string(),
        Some(name @ Endpoint::Name(_)) => format!("{name} (not looked up)"),
    };
    let key = keys::encode_public_key(&peer.public_key);
    let name = peer.name.as_ref().map(|name| format!("{name} ")).unwrap_or_default();
    format!("  peer {name}{key}\n    allowed IPs: {}\n    endpoint: {endpoint}", join(&peer.allowed_ips))
}

fn load_peer(config_file: &Path) -> Result<(Config, StaticSecret)> {
    let config = Config::load(config_file)?;
    let private_key =
        keys::load_private_key(&config.interface.private_key_file).context("cannot use private_key_file")?;
    reject_own_key(&config.peers, &keys::public_key_of(&private_key))?;
    Ok((config, private_key))
}

fn run_peer(config_file: &Path) -> Result<()> {
    let (config, private_key) = load_peer(config_file)?;
    let stop = stop_on_signals()?;

    let socket = UdpSocket::bind(config.interface.listen)
        .with_context(|| format!("cannot listen on {}", config.interface.listen))?;
    let listening_on = socket.local_addr()?;
    let device = SystemTun::create(&config)?;
    let interface = device.name().to_owned();
    let addresses = &config.interface.addresses;
    log::line(format_args!("interface {interface} is up with address {}", join(addresses)));
    log::line(format_args!("listening on {listening_on}, press Ctrl+C to stop"));

    let mut tunnel = Tunnel::new(device, socket, private_key, &config.peers, Environment::system())?;
    match StatusServer::start(&status::default_directory(), &interface, addresses) {
        Ok(server) => tunnel.serve_status(server),
        Err(error) => log::line(format_args!("the status command will not see this tunnel: {error:#}")),
    }
    tunnel.run(&stop)?;
    log::line("stopped");
    Ok(())
}

fn show_status(interface: Option<&str>, format: StatusFormat) -> Result<()> {
    let mut tunnels = read_all(&status::default_directory())?;
    tunnels.retain(|tunnel| interface.is_none_or(|name| tunnel.interface == name));
    match format {
        StatusFormat::Json => print_result(&serde_json::to_string_pretty(&tunnels)?),
        StatusFormat::Text => {
            ensure!(!tunnels.is_empty(), "no running tunnel found");
            print_result(&describe_all(&tunnels))
        }
    }
}

fn join(networks: &[IpNet]) -> String {
    networks.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

fn print_result(text: &str) -> Result<()> {
    writeln!(std::io::stdout(), "{text}").context("cannot write the result")
}

fn stop_on_signals() -> Result<Arc<AtomicBool>> {
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&stop)).context("cannot install signal handler")?;
    }
    Ok(stop)
}
