//! Looks for the usual reasons why a tunnel does not work, and says what to do about them.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boringtun::x25519::PublicKey;

use crate::config::{Config, PeerConfig};
use crate::endpoint::Endpoint;
use crate::ip_net::IpNet;
use crate::resolver::system_lookup;
use crate::status::TunnelStatus;
use crate::status::client::read_all;
use crate::{config, keys, routes, status};

mod diagnosis;
mod mtu;

/// The start of 2026, before this program existed.
const EARLIEST_BELIEVABLE_TIME: Duration = Duration::from_secs(1_767_225_600);
const REFUSAL_PATIENCE: Duration = Duration::from_millis(700);
/// Not a WireGuard message, so the peer drops it without an answer.
const PROBE: &[u8] = &[0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Fine,
    /// Worth knowing, but the tunnel may work.
    Note,
    Problem,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub verdict: Verdict,
    pub text: String,
}

impl Finding {
    fn fine(text: impl Into<String>) -> Self {
        Self { verdict: Verdict::Fine, text: text.into() }
    }

    fn note(text: impl Into<String>) -> Self {
        Self { verdict: Verdict::Note, text: text.into() }
    }

    fn problem(text: impl Into<String>) -> Self {
        Self { verdict: Verdict::Problem, text: text.into() }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mark = match self.verdict {
            Verdict::Fine => " ok ",
            Verdict::Note => "note",
            Verdict::Problem => "FAIL",
        };
        write!(formatter, "[{mark}] {}", self.text)
    }
}

/// Runs all checks and hands over each finding as soon as it is known.
pub fn examine(config_file: &Path, mut report: impl FnMut(Finding)) {
    report(check_clock(SystemTime::now()));
    let (config, private_key) = match config::load(config_file) {
        Ok(loaded) => loaded,
        Err(error) => return report(Finding::problem(format!("{error:#}"))),
    };
    report(Finding::fine("the config is valid and only its owner can read the keys"));

    let tunnel = find_tunnel(&keys::public_key_of(&private_key), &mut report);
    match &tunnel {
        Some(tunnel) => check_routes(&config, &tunnel.interface).into_iter().for_each(&mut report),
        None => report(check_port(config.interface.listen)),
    }
    for peer in &config.peers {
        examine_peer(peer, &config, tunnel.as_ref(), &mut report);
    }
    if let Some(tunnel) = &tunnel {
        diagnosis::explain_drops(&tunnel.traffic.drops).into_iter().for_each(&mut report);
    }
}

fn check_clock(now: SystemTime) -> Finding {
    let is_believable = now.duration_since(UNIX_EPOCH).is_ok_and(|time| time >= EARLIEST_BELIEVABLE_TIME);
    if is_believable {
        return Finding::fine("the clock is plausible");
    }
    Finding::problem("the clock is years behind, peers refuse handshakes that look older than earlier ones")
}

fn find_tunnel(own_key: &PublicKey, report: &mut impl FnMut(Finding)) -> Option<TunnelStatus> {
    let own_key = keys::encode_public_key(own_key);
    match read_all(&status::default_directory()) {
        Ok(tunnels) => {
            let tunnel = tunnels.into_iter().find(|tunnel| tunnel.traffic.public_key == own_key);
            report(match &tunnel {
                Some(tunnel) => Finding::fine(format!("the tunnel runs on interface {}", tunnel.interface)),
                None => {
                    Finding::note("the tunnel is not running, so its routes and handshakes are not checked")
                }
            });
            tunnel
        }
        Err(error) if cfg!(windows) => {
            report(Finding::problem(error.to_string()));
            None
        }
        Err(error) => {
            report(Finding::note(format!("cannot see whether the tunnel runs: {error:#}")));
            None
        }
    }
}

fn check_port(listen: SocketAddr) -> Finding {
    match UdpSocket::bind(listen) {
        Ok(_) => Finding::fine(format!("{listen} is free to listen on")),
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
            Finding::problem(format!("another program already uses {listen}, choose another port in listen"))
        }
        Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => {
            Finding::problem(format!("{listen} is not an address of this device, correct listen"))
        }
        Err(error) => Finding::problem(format!("cannot listen on {listen}: {error}")),
    }
}

fn check_routes(config: &Config, interface: &str) -> Vec<Finding> {
    let routes = match routes::list() {
        Ok(routes) => routes,
        Err(error) => return vec![Finding::note(format!("cannot read the routes: {error:#}"))],
    };
    let allowed: Vec<IpNet> = config.allowed_networks().collect();
    let has_route = |network: &IpNet| {
        routes.iter().any(|route| {
            route.interface == interface
                && route.network.prefix() <= network.prefix()
                && route.network.contains(network.address())
        })
    };
    let missing = allowed.iter().filter(|network| !has_route(network)).map(|network| {
        Finding::problem(format!("no route sends {network} into {interface}, reload or restart the tunnel"))
    });
    let leaks = routes::find_leaks(&routes, &allowed, interface);
    let leaks = leaks.iter().map(|route| {
        Finding::problem(format!("traffic for {route} leaves without the tunnel, remove that route"))
    });
    let findings: Vec<Finding> = missing.chain(leaks).collect();
    if findings.is_empty() { vec![Finding::fine("all routes lead into the tunnel")] } else { findings }
}

fn examine_peer(
    peer: &PeerConfig,
    config: &Config,
    tunnel: Option<&TunnelStatus>,
    report: &mut impl FnMut(Finding),
) {
    let label = peer.label();
    let public_key = keys::encode_public_key(&peer.public_key);
    let status =
        tunnel.and_then(|tunnel| tunnel.traffic.peers.iter().find(|status| status.public_key == public_key));
    let current = status.and_then(|status| status.endpoint.as_ref()?.parse().ok());
    let address = current.or_else(|| find_address(peer, config.interface.listen, report));
    if let Some(address) = address {
        report(check_reachability(&label, address));
        report(mtu::check(&label, address.ip(), config.interface.mtu));
    }
    if let Some(status) = status {
        report(diagnosis::explain_connection(&label, status));
    }
}

/// The address from the config, looked up if it is a name.
fn find_address(
    peer: &PeerConfig,
    listen: SocketAddr,
    report: &mut impl FnMut(Finding),
) -> Option<SocketAddr> {
    let name = match &peer.endpoint {
        None => {
            report(Finding::note(format!("{}: no endpoint, this device waits for it", peer.label())));
            return None;
        }
        Some(Endpoint::Address(address)) => return Some(*address),
        Some(Endpoint::Name(name)) => name,
    };
    let found = match system_lookup()(name) {
        Ok(addresses) => addresses,
        Err(error) => {
            report(Finding::problem(format!("{}: cannot find {name}: {error}", peer.label())));
            return None;
        }
    };
    let usable = found.into_iter().find(|address| address.is_ipv4() == listen.is_ipv4());
    report(match usable {
        Some(address) => Finding::fine(format!("{}: {name} is at {}", peer.label(), address.ip())),
        None => Finding::problem(format!(
            "{}: {name} has no address of the same family as listen {listen}",
            peer.label()
        )),
    });
    usable
}

/// A closed port often answers with an error, an open one never answers a stranger.
fn check_reachability(label: &str, address: SocketAddr) -> Finding {
    match send_probe(address) {
        // Windows calls the same answer a reset.
        Err(error)
            if matches!(error.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset) =>
        {
            Finding::problem(format!(
                "{label}: nothing listens on {address}, start culvert-vpn there or correct the port"
            ))
        }
        Err(error) => Finding::problem(format!("{label}: cannot send to {address}: {error}")),
        Ok(()) => Finding::fine(format!(
            "{label}: packets can be sent to {address} (a firewall on the way would stay unnoticed)"
        )),
    }
}

fn send_probe(address: SocketAddr) -> io::Result<()> {
    let any: IpAddr =
        if address.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((any, 0))?;
    socket.connect(address)?;
    socket.set_read_timeout(Some(REFUSAL_PATIENCE))?;
    socket.send(PROBE)?;
    match socket.recv(&mut [0]) {
        Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => Ok(()),
        result => result.map(|_| ()),
    }
}

#[cfg(test)]
mod tests;
