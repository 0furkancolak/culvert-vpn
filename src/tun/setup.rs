//! Gives an interface its address, MTU and routes with the system's own tools.
//!
//! Both command lists are plain data, so they are tested on every platform.

use std::net::IpAddr;
use std::process::Command;

use anyhow::{Context, Result, ensure};

use crate::config::Config;
use crate::ip_net::IpNet;
use crate::log;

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

/// Whether a route is added to the tunnel or taken away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteAction {
    Add,
    Delete,
}

impl RouteAction {
    fn opposite(self) -> Self {
        match self {
            Self::Add => Self::Delete,
            Self::Delete => Self::Add,
        }
    }
}

pub type RouteCommand = fn(RouteAction, &str, IpNet) -> SetupCommand;

pub fn linux_commands(name: &str, config: &Config) -> Vec<SetupCommand> {
    let addresses = &config.interface.addresses;
    let mtu = config.interface.mtu.to_string();
    let assign = |net: &IpNet| SetupCommand::new("ip", &["address", "add", &net.to_string(), "dev", name]);
    let mut commands: Vec<_> = addresses.iter().map(assign).collect();
    commands.push(SetupCommand::new("ip", &["link", "set", "dev", name, "mtu", &mtu, "up"]));
    commands.extend(
        linux_routed_networks(config)
            .into_iter()
            .map(|network| linux_route_command(RouteAction::Add, name, network)),
    );
    commands
}

/// Linux already routes the interface's own networks to it, and refuses the same route twice.
pub fn linux_routed_networks(config: &Config) -> Vec<IpNet> {
    let is_own = |network: &IpNet| config.interface.addresses.iter().any(|own| own.network() == *network);
    config.allowed_networks().filter(|network| !is_own(network)).collect()
}

pub fn linux_route_command(action: RouteAction, name: &str, network: IpNet) -> SetupCommand {
    let family = if network.address().is_ipv4() { "-4" } else { "-6" };
    let action = match action {
        RouteAction::Add => "add",
        RouteAction::Delete => "delete",
    };
    SetupCommand::new("ip", &[family, "route", action, &network.to_string(), "dev", name])
}

pub fn macos_commands(name: &str, config: &Config) -> Vec<SetupCommand> {
    let mtu = config.interface.mtu.to_string();
    let mut commands: Vec<_> =
        config.interface.addresses.iter().map(|address| macos_assign_address(name, *address)).collect();
    commands.push(SetupCommand::new("ifconfig", &[name, "mtu", &mtu, "up"]));
    commands.extend(
        config.allowed_networks().map(|network| macos_route_command(RouteAction::Add, name, network)),
    );
    commands
}

pub fn macos_route_command(action: RouteAction, name: &str, network: IpNet) -> SetupCommand {
    let family = format!("-{}", address_family(network));
    let action = match action {
        RouteAction::Add => "add",
        RouteAction::Delete => "delete",
    };
    SetupCommand::new("route", &["-q", "-n", action, &family, &network.to_string(), "-interface", name])
}

/// Commands that turn one set of routes into another, each with the command that undoes it.
/// New routes come first, because only adding them is likely to fail.
pub fn route_changes(
    name: &str,
    previous: &[IpNet],
    next: &[IpNet],
    command: RouteCommand,
) -> Vec<(SetupCommand, SetupCommand)> {
    let added = next.iter().filter(|network| !previous.contains(network)).map(|net| (RouteAction::Add, net));
    let removed =
        previous.iter().filter(|network| !next.contains(network)).map(|net| (RouteAction::Delete, net));
    added
        .chain(removed)
        .map(|(action, network)| {
            (command(action, name, *network), command(action.opposite(), name, *network))
        })
        .collect()
}

/// Runs all changes, or none: after a failure the earlier ones are undone.
pub fn apply_route_changes(changes: &[(SetupCommand, SetupCommand)]) -> Result<()> {
    for (position, (change, _)) in changes.iter().enumerate() {
        if let Err(error) = change.run() {
            undo_route_changes(&changes[..position]);
            return Err(error);
        }
    }
    Ok(())
}

pub fn undo_route_changes(changes: &[(SetupCommand, SetupCommand)]) {
    for (_, undo) in changes.iter().rev() {
        if let Err(error) = undo.run() {
            log::line(format_args!("cannot restore a route: {error:#}"));
        }
    }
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

pub fn macos_route_checks(name: &str, networks: &[IpNet]) -> Vec<RouteCheck> {
    let check = |(network, address): (IpNet, IpAddr)| {
        let family = format!("-{}", address_family(network));
        // Without `-host`, an address such as 10.0.0.0 is looked up as the whole network 10.0.0.0/8.
        let lookup = SetupCommand::new("route", &["-n", "get", &family, "-host", &address.to_string()]);
        RouteCheck { lookup, address, network, interface: name.to_owned() }
    };
    networks.iter().copied().flat_map(first_and_last_address).map(check).collect()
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
