//! Measures the largest packet that reaches a peer in one piece, with the system's `ping`.

use std::net::IpAddr;
use std::process::{Command, Stdio};

use super::Finding;

/// The ordinary packet size of Ethernet and the internet.
const USUAL_MTU: u16 = 1500;
/// Links have to carry at least this much.
const SMALLEST_IPV4_MTU: u16 = 576;
const SMALLEST_IPV6_MTU: u16 = 1280;
const IPV4_HEADER: u16 = 20;
const IPV6_HEADER: u16 = 40;
const ICMP_HEADER: u16 = 8;
const UDP_HEADER: u16 = 8;
/// Message header and authentication tag of a WireGuard data message.
const WIREGUARD_OVERHEAD: u16 = 32;

pub fn check(label: &str, address: IpAddr, configured: u16) -> Finding {
    let Some(path_mtu) = measure(address, configured) else {
        return Finding::note(format!("{label}: does not answer ping, so the best mtu is not known"));
    };
    judge(label, address, path_mtu, configured)
}

fn judge(label: &str, address: IpAddr, path_mtu: u16, configured: u16) -> Finding {
    let best = path_mtu - overhead(address);
    if configured > best {
        return Finding::problem(format!(
            "{label}: the way there carries packets of {path_mtu} bytes, set mtu = {best} on both \
             devices or large transfers will hang"
        ));
    }
    Finding::fine(format!("{label}: mtu {configured} fits, up to {best} is possible"))
}

fn overhead(address: IpAddr) -> u16 {
    ip_header(address) + UDP_HEADER + WIREGUARD_OVERHEAD
}

fn ip_header(address: IpAddr) -> u16 {
    if address.is_ipv4() { IPV4_HEADER } else { IPV6_HEADER }
}

/// Never looks above what the config or an ordinary network can use.
fn measure(address: IpAddr, configured: u16) -> Option<u16> {
    let smallest = if address.is_ipv4() { SMALLEST_IPV4_MTU } else { SMALLEST_IPV6_MTU };
    let largest = USUAL_MTU.max(configured + overhead(address));
    largest_passing(smallest, largest, |size| answers_ping(address, size))
}

/// Finds the largest size that passes, if `smallest` does.
fn largest_passing(smallest: u16, largest: u16, mut passes: impl FnMut(u16) -> bool) -> Option<u16> {
    if !passes(smallest) {
        return None;
    }
    if passes(largest) {
        return Some(largest);
    }
    let (mut passing, mut failing) = (smallest, largest);
    while failing - passing > 1 {
        let middle = passing + (failing - passing) / 2;
        if passes(middle) {
            passing = middle;
        } else {
            failing = middle;
        }
    }
    Some(passing)
}

/// Sends one packet of `size` bytes that must not be split on its way.
fn answers_ping(address: IpAddr, size: u16) -> bool {
    let payload = (size - ip_header(address) - ICMP_HEADER).to_string();
    let Some(options) = ping_options(address) else { return false };
    Command::new("ping")
        .args(options)
        .args([&payload, &address.to_string()])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|output| output.status.success() && has_reply(&output.stdout))
}

/// The `ping` of Windows also succeeds when a router answers that it cannot reach the address. Only
/// a real reply has this field, in every language of Windows.
fn has_reply(output: &[u8]) -> bool {
    !cfg!(windows) || String::from_utf8_lossy(output).contains("TTL=")
}

/// The options for a single packet that must not be split. The payload size follows the last one.

#[cfg(target_os = "linux")]
fn ping_options(_address: IpAddr) -> Option<&'static [&'static str]> {
    Some(&["-W", "1", "-M", "do", "-n", "-c", "1", "-s"])
}

/// The IPv6 `ping` of macOS cannot forbid splitting in a way that reports the result.
#[cfg(target_os = "macos")]
fn ping_options(address: IpAddr) -> Option<&'static [&'static str]> {
    address.is_ipv4().then_some(&["-t", "1", "-D", "-n", "-c", "1", "-s"])
}

/// The `ping` of Windows forbids splitting only for IPv4.
#[cfg(windows)]
fn ping_options(address: IpAddr) -> Option<&'static [&'static str]> {
    address.is_ipv4().then_some(&["-n", "1", "-w", "1000", "-f", "-l"])
}

#[cfg(test)]
mod tests;
