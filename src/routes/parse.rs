//! The output of the system's own tools. All formats are parsed and tested on every platform.

use super::Route;
use crate::ip_net::IpNet;

/// How to list the routes of one address family.
pub struct Family {
    pub command: [&'static str; 4],
    pub parse: fn(&str) -> Vec<Route>,
}

#[cfg(target_os = "linux")]
pub const FAMILIES: [Family; 2] = [
    Family { command: ["ip", "-4", "route", "show"], parse: linux },
    Family { command: ["ip", "-6", "route", "show"], parse: linux },
];
#[cfg(target_os = "macos")]
pub const FAMILIES: [Family; 2] = [
    Family { command: ["netstat", "-rn", "-f", "inet"], parse: macos },
    Family { command: ["netstat", "-rn", "-f", "inet6"], parse: macos },
];

/// Interface 1 is the loopback interface on every Windows. The columns are chosen here, because the
/// ordinary output is translated and cut to the width of the window.
#[cfg(windows)]
pub const FAMILIES: [Family; 1] = [Family {
    command: [
        "powershell.exe",
        "-NoProfile",
        "-Command",
        "Get-NetRoute | Where-Object InterfaceIndex -ne 1 | \
         ForEach-Object { $_.DestinationPrefix + ' ' + $_.InterfaceAlias }",
    ],
    parse: windows,
}];

/// Lines such as `10.7.0.0/24 Ethernet 2`.
#[cfg(any(windows, test))]
pub fn windows(output: &str) -> Vec<Route> {
    let parse_line = |line: &str| {
        let (network, interface) = line.trim().split_once(' ')?;
        let network: IpNet = network.parse().ok()?;
        Some(Route { network: network.network(), interface: interface.to_owned() })
    };
    output.lines().filter_map(parse_line).collect()
}

/// Lines such as `10.7.0.0/24 via 192.0.2.1 dev eth0 proto static`.
#[cfg(any(target_os = "linux", test))]
pub fn linux(output: &str) -> Vec<Route> {
    let parse_line = |line: &str| {
        let mut words = line.split_whitespace();
        let network: IpNet = words.next()?.parse().ok()?;
        let interface = words.skip_while(|word| *word != "dev").nth(1)?.to_owned();
        Some(Route { network: network.network(), interface })
    };
    output.lines().filter_map(parse_line).collect()
}

/// A table with the columns Destination, Gateway, Flags, Netif and sometimes Expire.
#[cfg(any(target_os = "macos", test))]
pub fn macos(output: &str) -> Vec<Route> {
    const DESTINATION: usize = 0;
    const INTERFACE: usize = 3;
    let parse_line = |line: &str| {
        let columns: Vec<&str> = line.split_whitespace().collect();
        let network = macos_destination(columns.get(DESTINATION)?)?;
        let interface = columns.get(INTERFACE)?.to_string();
        Some(Route { network: network.network(), interface })
    };
    output.lines().filter_map(parse_line).collect()
}

/// macOS leaves out zero bytes at the end: `10.7/16`, and `192.168.1` for `192.168.1.0/24`.
#[cfg(any(target_os = "macos", test))]
fn macos_destination(text: &str) -> Option<IpNet> {
    const IPV4_BYTES: usize = 4;
    const BITS_PER_BYTE: usize = 8;
    if text.contains(':') {
        return without_zone(text).parse().ok();
    }
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix.to_owned())),
        None => (text, None),
    };
    let given_bytes = address.split('.').count();
    let missing_bytes = IPV4_BYTES.checked_sub(given_bytes)?;
    let prefix = prefix.unwrap_or_else(|| (given_bytes * BITS_PER_BYTE).to_string());
    format!("{address}{}/{prefix}", ".0".repeat(missing_bytes)).parse().ok()
}

/// `fe80::%en0/64` names the interface inside the address.
#[cfg(any(target_os = "macos", test))]
fn without_zone(text: &str) -> String {
    let Some((address, rest)) = text.split_once('%') else { return text.to_owned() };
    let prefix = rest.split_once('/').map(|(_, prefix)| format!("/{prefix}")).unwrap_or_default();
    format!("{address}{prefix}")
}
