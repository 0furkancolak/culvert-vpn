use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, ensure};

use crate::cli::{Command, StatusFormat, USAGE, completions};
use crate::config::PeerConfig;
use crate::endpoint::Endpoint;
use crate::service::{join, load};
use crate::status::client::read_all;
use crate::status::text::describe_all;
use crate::{keys, status};

mod control;
mod devices;

pub fn execute(command: Command) -> Result<()> {
    match command {
        Command::GenerateKey { key_file } => generate_key(&key_file),
        Command::GenerateSharedKey { key_file } => generate_shared_key(&key_file),
        Command::ShowPublicKey { key_file } => show_public_key(&key_file),
        Command::CreateNetwork(request) => devices::create_network(request),
        Command::AddDevice { config_file, folder, endpoint } => {
            devices::add_device(&config_file, &folder, &endpoint)
        }
        Command::CheckConfig { config_file } => check_config(&config_file),
        Command::ShowStatus { interface, format } => show_status(interface.as_deref(), format),
        Command::Import { source, folder } => devices::import(&source, &folder),
        Command::Export { config_file, target, format } => devices::export(&config_file, &target, format),
        Command::PrintHosts { config_file } => devices::print_hosts(&config_file),
        Command::PrintLaunchdService { config_file, log_file } => {
            devices::print_launchd_service(&config_file, &log_file)
        }
        Command::PrintCompletions { shell } => print_result(&completions::script(shell)),
        Command::RunPeer { config_file, log_file } => {
            control::run_in_foreground(&config_file, log_file.as_deref())
        }
        Command::RunInBackground { config_file, log_file } => {
            control::run_in_background(&config_file, &log_file)
        }
        Command::Stop { interface } => control::stop(interface.as_deref()),
        Command::Reload { interface } => control::reload(interface.as_deref()),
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

fn check_config(config_file: &Path) -> Result<()> {
    let (config, private_key) = load(config_file)?;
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

fn print_result(text: &str) -> Result<()> {
    writeln!(std::io::stdout(), "{text}").context("cannot write the result")
}
