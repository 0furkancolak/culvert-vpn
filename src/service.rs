//! Runs the tunnel of one config until it is told to stop, and applies changes to the config.

use std::io::IsTerminal;
use std::net::UdpSocket;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use boringtun::x25519::{PublicKey, StaticSecret};
use nix::libc;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

use crate::config::{Config, InterfaceConfig, reject_own_key};
use crate::ip_net::IpNet;
use crate::status::server::StatusServer;
use crate::tun::SystemTun;
use crate::tunnel::{Environment, Tunnel};
use crate::{keys, log, status};

mod buffers;
mod memory;
mod route_watch;

use memory::EndpointMemory;
use route_watch::RouteWatch;

const MEMORY_INTERVAL: Duration = Duration::from_secs(1);

/// Reads a config and its keys, and checks everything that needs no interface.
pub fn load(config_file: &Path) -> Result<(Config, StaticSecret)> {
    let config = Config::load(config_file)?;
    let private_key =
        keys::load_private_key(&config.interface.private_key_file).context("cannot use private_key_file")?;
    reject_own_key(&config.peers, &keys::public_key_of(&private_key))?;
    Ok((config, private_key))
}

pub fn run(config_file: &Path) -> Result<()> {
    let (config, private_key) = load(config_file)?;
    let signals = Signals::listen()?;
    let public_key = keys::public_key_of(&private_key);

    let socket = UdpSocket::bind(config.interface.listen)
        .with_context(|| format!("cannot listen on {}", config.interface.listen))?;
    buffers::enlarge_receive_buffer(&socket);
    let listening_on = socket.local_addr()?;
    let device = SystemTun::create(&config)?;
    let interface = device.name().to_owned();
    let addresses = &config.interface.addresses;
    log::line(format_args!("interface {interface} is up with address {}", join(addresses)));
    log::line(format_args!("listening on {listening_on}, press Ctrl+C to stop"));

    let mut tunnel = Tunnel::new(device, socket, private_key, &config.peers, Environment::system())?;
    let directory = status::default_directory();
    match StatusServer::start(&directory, &interface, addresses) {
        Ok(server) => tunnel.serve_status(server),
        Err(error) => log::line(format_args!("the status command will not see this tunnel: {error:#}")),
    }
    let memory = EndpointMemory::new(&directory, &public_key);
    tunnel.recall_endpoints(&memory.load());
    let route_watch = RouteWatch::start(&interface, config.allowed_networks().collect())?;
    let mut service = Service {
        config_file: config_file.to_owned(),
        config,
        public_key,
        interface,
        route_watch,
        memory,
        last_save: Instant::now(),
    };
    tunnel.run_supervised(&signals.stop, |tunnel| service.supervise(tunnel, &signals))?;
    service.memory.save(&tunnel.learned_endpoints());
    log::line("stopped");
    Ok(())
}

pub fn join(networks: &[IpNet]) -> String {
    networks.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

struct Service {
    config_file: PathBuf,
    config: Config,
    public_key: PublicKey,
    interface: String,
    route_watch: RouteWatch,
    memory: EndpointMemory,
    last_save: Instant,
}

impl Service {
    fn supervise(&mut self, tunnel: &mut Tunnel<SystemTun>, signals: &Signals) {
        if signals.hangup.swap(false, Ordering::Relaxed) {
            self.handle_hangup(tunnel, signals);
        }
        if self.last_save.elapsed() >= MEMORY_INTERVAL {
            self.last_save = Instant::now();
            self.memory.save(&tunnel.learned_endpoints());
        }
    }

    /// The same signal asks for a reload and tells that the terminal was closed.
    fn handle_hangup(&mut self, tunnel: &mut Tunnel<SystemTun>, signals: &Signals) {
        if signals.has_lost_terminal() {
            signals.stop.store(true, Ordering::Relaxed);
            return;
        }
        match self.reload(tunnel) {
            Ok(()) => log::line(format_args!("reloaded {}", self.config_file.display())),
            Err(error) => log::line(format_args!("not reloaded, nothing has changed: {error:#}")),
        }
    }

    fn reload(&mut self, tunnel: &mut Tunnel<SystemTun>) -> Result<()> {
        let (next, private_key) = load(&self.config_file)?;
        ensure!(
            keys::public_key_of(&private_key) == self.public_key
                && has_same_interface(&self.config.interface, &next.interface),
            "only [[peer]] sections can change while running, restart to change the key or [interface]"
        );
        SystemTun::replace_routes(&self.interface, &self.config, &next)?;
        if let Err(error) = tunnel.replace_peers(&next.peers) {
            SystemTun::replace_routes(&self.interface, &next, &self.config)?;
            return Err(error);
        }
        self.route_watch.watch(next.allowed_networks().collect());
        self.config = next;
        Ok(())
    }
}

fn has_same_interface(current: &InterfaceConfig, next: &InterfaceConfig) -> bool {
    current.addresses == next.addresses
        && current.listen == next.listen
        && current.mtu == next.mtu
        && current.name == next.name
}

struct Signals {
    stop: Arc<AtomicBool>,
    hangup: Arc<AtomicBool>,
    depends_on_terminal: bool,
}

impl Signals {
    fn listen() -> Result<Self> {
        // Checked before the handlers below replace what `nohup` set up. On macOS it leaves the input
        // on the terminal.
        let depends_on_terminal = is_in_terminal() && !is_ignored(SIGHUP);
        let signals = Self { stop: Arc::default(), hangup: Arc::default(), depends_on_terminal };
        for (signal, flag) in [(SIGINT, &signals.stop), (SIGTERM, &signals.stop), (SIGHUP, &signals.hangup)] {
            signal_hook::flag::register(signal, Arc::clone(flag)).context("cannot install signal handler")?;
        }
        Ok(signals)
    }

    fn has_lost_terminal(&self) -> bool {
        self.depends_on_terminal && (!is_in_terminal() || is_hung_up(&std::io::stdin()))
    }
}

fn is_in_terminal() -> bool {
    std::io::stdin().is_terminal()
}

fn is_ignored(signal: libc::c_int) -> bool {
    // SAFETY: a zeroed `sigaction` is valid, and a null new action only reads the current one.
    unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, std::ptr::null(), &mut current) == 0 && current.sa_sigaction == libc::SIG_IGN
    }
}

/// macOS still calls a closed terminal a terminal, but reports that its other end is gone. Unlike
/// Linux, it reports this only if asked.
fn is_hung_up(terminal: &impl AsFd) -> bool {
    let mut watched = [PollFd::new(terminal.as_fd(), PollFlags::POLLHUP)];
    poll(&mut watched, PollTimeout::ZERO).is_ok()
        && watched[0].revents().is_some_and(|events| events.contains(PollFlags::POLLHUP))
}

#[cfg(test)]
mod tests;
