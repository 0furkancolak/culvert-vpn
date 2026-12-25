//! Commands that look at running tunnels and explain problems.

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};

use super::print_result;
use crate::cli::StatusFormat;
use crate::doctor::{self, Verdict};
use crate::ip_net::IpNet;
use crate::status::client::read_all;
use crate::status::text::describe_all;
use crate::status::watch::watch;
use crate::status::{PeerStatus, TunnelStatus, default_directory};

const PING_COUNT: &str = "4";

pub fn show_status(interface: Option<&str>, format: StatusFormat) -> Result<()> {
    if format == StatusFormat::Live {
        return watch(&default_directory(), interface);
    }
    let mut tunnels = read_all(&default_directory())?;
    tunnels.retain(|tunnel| interface.is_none_or(|name| tunnel.interface == name));
    if format == StatusFormat::Json {
        return print_result(&serde_json::to_string_pretty(&tunnels)?);
    }
    ensure!(!tunnels.is_empty(), "no running tunnel found");
    print_result(&describe_all(&tunnels))
}

pub fn examine(config_file: &Path) -> Result<()> {
    let mut problems = 0;
    let mut output = Ok(());
    doctor::examine(config_file, |finding| {
        problems += usize::from(finding.verdict == Verdict::Problem);
        if output.is_ok() {
            output = print_result(&finding.to_string());
        }
    });
    output?;
    ensure!(problems == 0, "problems found: {problems}");
    Ok(())
}

/// Runs the system's `ping` through the tunnel.
pub fn ping(device: &str) -> Result<()> {
    let tunnels = read_all(&default_directory())?;
    ensure!(!tunnels.is_empty(), "no running tunnel found");
    let peer = find_device(&tunnels, device)?;
    let address = own_address(peer).with_context(|| {
        format!("{device} has no single address in allowed_ips, ping its IP address instead")
    })?;
    let program = if address.address().is_ipv4() || cfg!(target_os = "linux") { "ping" } else { "ping6" };
    let status = Command::new(program)
        .args(["-c", PING_COUNT, &address.address().to_string()])
        .status()
        .with_context(|| format!("cannot start {program}"))?;
    if !status.success() {
        bail!("{device} does not answer, `culvert-vpn doctor <config.toml>` looks for the reason");
    }
    Ok(())
}

/// By name, or by the start of the public key.
fn find_device<'a>(tunnels: &'a [TunnelStatus], device: &str) -> Result<&'a PeerStatus> {
    let is_meant = |peer: &&PeerStatus| {
        peer.name.as_ref().is_some_and(|name| name.eq_ignore_ascii_case(device))
            || (!device.is_empty() && peer.public_key.starts_with(device))
    };
    let mut found = tunnels.iter().flat_map(|tunnel| &tunnel.traffic.peers).filter(is_meant);
    let peer = found.next().with_context(|| format!("no running tunnel knows a device called {device}"))?;
    ensure!(found.next().is_none(), "several devices match {device}, use more of the public key");
    Ok(peer)
}

fn own_address(peer: &PeerStatus) -> Option<IpNet> {
    peer.allowed_ips.iter().filter_map(|network| network.parse().ok()).find(IpNet::is_single_host)
}
