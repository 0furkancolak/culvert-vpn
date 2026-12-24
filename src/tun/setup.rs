//! Gives an interface its address, MTU and routes with the system's own tools.
//!
//! Both command lists are plain data, so they are tested on every platform.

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

    fn run(&self) -> Result<()> {
        let output =
            Command::new(self.program).args(&self.arguments).output().with_context(|| self.to_string())?;
        ensure!(output.status.success(), "{self}: {}", String::from_utf8_lossy(&output.stderr).trim());
        Ok(())
    }
}

impl std::fmt::Display for SetupCommand {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "`{} {}` failed", self.program, self.arguments.join(" "))
    }
}

pub fn run_all(commands: &[SetupCommand]) -> Result<()> {
    commands.iter().try_for_each(SetupCommand::run)
}

pub fn linux_commands(name: &str, config: &Config) -> Vec<SetupCommand> {
    let address = config.interface.address;
    let mtu = config.interface.mtu.to_string();
    let mut commands = vec![
        SetupCommand::new("ip", &["address", "add", &address.to_string(), "dev", name]),
        SetupCommand::new("ip", &["link", "set", "dev", name, "mtu", &mtu, "up"]),
    ];
    // Linux already routes the interface's own network to it, and refuses the same route twice.
    let routes = config.allowed_networks().filter(|network| *network != address.network());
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
    let address = config.interface.address;
    let host = address.address().to_string();
    let mtu = config.interface.mtu.to_string();
    let mut assign_address = vec![name, address_family(address)];
    let address = address.to_string();
    assign_address.push(&address);
    if config.interface.address.address().is_ipv4() {
        // utun is a point-to-point link, so IPv4 also needs a destination address.
        assign_address.push(&host);
    }
    assign_address.push("alias");

    let mut commands = vec![
        SetupCommand::new("ifconfig", &assign_address),
        SetupCommand::new("ifconfig", &[name, "mtu", &mtu, "up"]),
    ];
    commands.extend(config.allowed_networks().map(|network| {
        let family = format!("-{}", address_family(network));
        SetupCommand::new("route", &["-q", "-n", "add", &family, &network.to_string(), "-interface", name])
    }));
    commands
}

fn address_family(network: IpNet) -> &'static str {
    if network.address().is_ipv4() { "inet" } else { "inet6" }
}

#[cfg(test)]
mod tests;
