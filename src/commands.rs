use std::io::Write;
use std::net::UdpSocket;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, Result};
use signal_hook::consts::{SIGINT, SIGTERM};

use crate::cli::{Command, USAGE};
use crate::config::{Config, reject_own_key};
use crate::tun::SystemTun;
use crate::tunnel::{Environment, Tunnel};
use crate::{keys, log};

pub fn execute(command: Command) -> Result<()> {
    match command {
        Command::GenerateKey { key_file } => generate_key(&key_file),
        Command::ShowPublicKey { key_file } => show_public_key(&key_file),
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

fn show_public_key(key_file: &Path) -> Result<()> {
    let private_key = keys::load_private_key(key_file)?;
    print_result(&keys::encode_public_key(&keys::public_key_of(&private_key)))
}

fn run_peer(config_file: &Path) -> Result<()> {
    let config = Config::load(config_file)?;
    let private_key =
        keys::load_private_key(&config.interface.private_key_file).context("cannot use private_key_file")?;
    reject_own_key(&config.peers, &keys::public_key_of(&private_key))?;
    let stop = stop_on_signals()?;

    let socket = UdpSocket::bind(config.interface.listen)
        .with_context(|| format!("cannot listen on {}", config.interface.listen))?;
    let listening_on = socket.local_addr()?;
    let device = SystemTun::create(&config)?;
    let addresses: Vec<String> = config.interface.addresses.iter().map(ToString::to_string).collect();
    log::line(format_args!("interface {} is up with address {}", device.name(), addresses.join(" and ")));
    log::line(format_args!("listening on {listening_on}, press Ctrl+C to stop"));

    let mut tunnel = Tunnel::new(device, socket, private_key, &config.peers, Environment::system())?;
    tunnel.run(&stop)?;
    log::line("stopped");
    Ok(())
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
