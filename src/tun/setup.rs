//! Gives an interface its address, MTU and routes with the system's own tools.
//!
//! Both command lists are plain data, so they are tested on every platform.

use std::net::IpAddr;
use std::process::Command;

use anyhow::{Context, Result, ensure};

use crate::config::Config;
use crate::ip_net::IpNet;

#[derive(Debug, PartialEq, Eq)]
pub struct SetupCommand {
    program: &'static str,
    arguments: Vec<String>,
}

impl SetupCommand {
    fn new(program: &'static str, arguments: &[&str]) -> Self {
        Self { program, arguments: arguments.iter().map(|argument| argument.to_string()).collect() }
    }

    /// Runs the command and returns what it printed.
    fn run(&self) -> Result<String> {
        let output =
            Command::new(self.program).args(&self.arguments).output().with_context(|| self.to_string())?;
        ensure!(output.status.success(), "{self}: {}", String::from_utf8_lossy(&output.stderr).trim());
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl std::fmt::Display for SetupCommand {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "`{} {}` failed", self.program, self.arguments.join(" "))
    }
}

pub fn run_all(commands: &[SetupCommand]) -> Result<()> {
    commands.iter().try_for_each(|command| command.run().map(|_| ()))
}

pub fn linux_commands(name: &str, config: &Config) -> Vec<SetupCommand> {
    let addresses = &config.interface.addresses;
    let mtu = config.interface.mtu.to_string();
    let assign = |net: &IpNet| SetupCommand::new("ip", &["address", "add", &net.to_string(), "dev", name]);
    let mut commands: Vec<_> = addresses.iter().map(assign).collect();
    commands.push(SetupCommand::new("ip", &["link", "set", "dev", name, "mtu", &mtu, "up"]));
    // Linux already routes the interface's own networks to it, and refuses the same route twice.
    let routes = config
        .allowed_networks()
        .filter(|network| addresses.iter().all(|address| address.network() != *network));
    commands.extend(routes.map(|network| {
        SetupCommand::new(
            "ip",
            &[ip_version_option(network), "route", "add", &network.to_string(), "dev", name],
        )
    }));
    commands
}

fn ip_version_option(network: IpNet) -> &'static str {
    if network.address().is_ipv4() { "-4" } else { "-6" }
}

pub fn macos_commands(name: &str, config: &Config) -> Vec<SetupCommand> {
    let mtu = config.interface.mtu.to_string();
    let mut commands: Vec<_> =
        config.interface.addresses.iter().map(|address| macos_assign_address(name, *address)).collect();
    commands.push(SetupCommand::new("ifconfig", &[name, "mtu", &mtu, "up"]));
    commands.extend(config.allowed_networks().map(|network| {
        let family = format!("-{}", address_family(network));
        SetupCommand::new("route", &["-q", "-n", "add", &family, &network.to_string(), "-interface", name])
    }));
    commands
}

fn macos_assign_address(name: &str, address: IpNet) -> SetupCommand {
    let host = address.address().to_string();
    let with_prefix = address.to_string();
    let mut arguments = vec![name, address_family(address), &with_prefix];
    if address.address().is_ipv4() {
        // utun is a point-to-point link, so IPv4 also needs a destination address.
        arguments.push(&host);
    }
    arguments.push("alias");
    SetupCommand::new("ifconfig", &arguments)
}

/// Asks macOS where packets for one address of an allowed network really go.
///
/// Its `route add` reports success even when another route is in the way. Without this check
/// packets meant for the tunnel would leave unencrypted through that other route.
#[derive(Debug, PartialEq, Eq)]
pub struct RouteCheck {
    lookup: SetupCommand,
    address: IpAddr,
    network: IpNet,
    interface: String,
}

impl RouteCheck {
    pub fn run(&self) -> Result<()> {
        self.verify(&self.lookup.run()?)
    }

    fn verify(&self, route_output: &str) -> Result<()> {
        let actual = interface_in_route_output(route_output);
        ensure!(
            actual == Some(self.interface.as_str()),
            "traffic for {} in {} would not enter the tunnel, its route uses {}",
            self.address,
            self.network,
            actual.unwrap_or("no interface")
        );
        Ok(())
    }
}

pub fn macos_route_checks(name: &str, config: &Config) -> Vec<RouteCheck> {
    let check = |(network, address): (IpNet, IpAddr)| {
        let family = format!("-{}", address_family(network));
        let lookup = SetupCommand::new("route", &["-n", "get", &family, &address.to_string()]);
        RouteCheck { lookup, address, network, interface: name.to_owned() }
    };
    config.allowed_networks().flat_map(first_and_last_address).map(check).collect()
}

/// Both ends of a network, or its only address. `network` must have its host bits cleared.
fn first_and_last_address(network: IpNet) -> impl Iterator<Item = (IpNet, IpAddr)> {
    let first = network.address();
    let last = Some(network.last_address()).filter(|last| *last != first);
    std::iter::once(first).chain(last).map(move |address| (network, address))
}

fn interface_in_route_output(output: &str) -> Option<&str> {
    output.lines().find_map(|line| line.trim().strip_prefix("interface:")).map(str::trim)
}

fn address_family(network: IpNet) -> &'static str {
    if network.address().is_ipv4() { "inet" } else { "inet6" }
}

#[cfg(test)]
mod tests;
