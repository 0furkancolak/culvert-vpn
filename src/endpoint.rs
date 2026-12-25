use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use anyhow::{Result, ensure};

const MAX_NAME_LENGTH: usize = 253;
const MAX_LABEL_LENGTH: usize = 63;

/// Where a peer is reached: a fixed address, or a name that is looked up while the tunnel runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Address(SocketAddr),
    Name(HostName),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostName {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn port(&self) -> u16 {
        match self {
            Self::Address(address) => address.port(),
            Self::Name(name) => name.port,
        }
    }
}

impl FromStr for Endpoint {
    type Err = &'static str;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        const EXPECTED: &str = "expected an IP address or a host name, and a port, such as \
             192.0.2.1:51820, [2001:db8::1]:51820 or vpn.example.com:51820";
        if let Ok(address) = text.parse() {
            return Ok(Self::Address(address));
        }
        let (host, port) = text.split_once(':').ok_or(EXPECTED)?;
        let port = port.parse().map_err(|_| EXPECTED)?;
        if !is_host_name(host) {
            return Err(EXPECTED);
        }
        Ok(Self::Name(HostName { host: host.to_owned(), port }))
    }
}

/// Refuses an address that cannot work together with the address this device listens on, or that
/// the tunnel itself would carry.
pub fn check_address(
    endpoint: SocketAddr,
    listen: SocketAddr,
    is_inside_tunnel: impl Fn(IpAddr) -> bool,
) -> Result<()> {
    ensure!(!endpoint.ip().is_unspecified(), "endpoint {endpoint} is not a peer address");
    ensure!(
        listen.is_ipv4() == endpoint.is_ipv4(),
        "endpoint {endpoint} and listen address {listen} must both be IPv4 or both be IPv6"
    );
    ensure!(
        !listen.ip().is_loopback() || endpoint.ip().is_loopback(),
        "endpoint {endpoint} is unreachable while listening on {listen}, \
         set listen to an address of this device or to 0.0.0.0"
    );
    ensure!(
        !is_inside_tunnel(endpoint.ip()),
        "endpoint {endpoint} is inside allowed_ips, the tunnel would carry its own packets"
    );
    Ok(())
}

fn is_host_name(text: &str) -> bool {
    let labels = || text.strip_suffix('.').unwrap_or(text).split('.');
    // A numeric last label means a mistyped IPv4 address, such as 10.7.0.300.
    let is_like_ipv4 =
        labels().next_back().is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()));
    text.len() <= MAX_NAME_LENGTH && labels().all(is_label) && !is_like_ipv4
}

fn is_label(label: &str) -> bool {
    (1..=MAX_LABEL_LENGTH).contains(&label.len())
        && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        && !label.starts_with('-')
        && !label.ends_with('-')
}

impl From<SocketAddr> for Endpoint {
    fn from(address: SocketAddr) -> Self {
        Self::Address(address)
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(address) => address.fmt(formatter),
            Self::Name(name) => name.fmt(formatter),
        }
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.host, self.port)
    }
}

#[cfg(test)]
mod tests;
