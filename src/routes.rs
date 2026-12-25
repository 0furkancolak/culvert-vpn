//! Reads the system's routing table to find routes that compete with the tunnel's.

use std::fmt;
use std::process::Command;

use anyhow::{Context, Result, ensure};

use crate::ip_net::IpNet;

mod parse;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub network: IpNet,
    pub interface: String,
}

impl fmt::Display for Route {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} on {}", self.network, self.interface)
    }
}

/// All routes except default routes and those of the loopback interface.
pub fn list() -> Result<Vec<Route>> {
    let mut routes = Vec::new();
    for family in parse::FAMILIES {
        let [program, arguments @ ..] = family.command;
        let output = Command::new(program).args(arguments).output().with_context(|| program.to_owned())?;
        ensure!(output.status.success(), "{program} cannot list the routes");
        routes.extend((family.parse)(&String::from_utf8_lossy(&output.stdout)));
    }
    routes.retain(|route| route.network.prefix() > 0 && !is_loopback(&route.interface));
    Ok(routes)
}

fn is_loopback(interface: &str) -> bool {
    matches!(interface, "lo" | "lo0")
}

/// Routes of other interfaces inside an allowed network. Their traffic would leave unencrypted.
pub fn find_leaks(routes: &[Route], allowed: &[IpNet], tunnel_interface: &str) -> Vec<Route> {
    let is_leak = |route: &&Route| {
        route.interface != tunnel_interface
            && allowed
                .iter()
                .any(|net| net.prefix() <= route.network.prefix() && net.contains(route.network.address()))
    };
    routes.iter().filter(is_leak).cloned().collect()
}

pub fn find_overlap<'a>(routes: &'a [Route], network: &IpNet) -> Option<&'a Route> {
    routes.iter().find(|route| route.network.overlaps(network))
}

#[cfg(test)]
mod tests;
