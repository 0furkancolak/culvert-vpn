//! Which addresses a new network uses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rand_core::{OsRng, RngCore};

use crate::ip_net::IpNet;
use crate::routes::{Route, find_overlap};

/// `10.77.0.0/24`, or the next one up to `10.99.0.0/24` if this device already uses it.
const CANDIDATES: std::ops::RangeInclusive<u8> = 77..=99;
const IPV4_PREFIX: u8 = 24;
const IPV6_PREFIX: u8 = 64;
/// Networks that start with this byte are for private use, the following 40 bits are random.
const PRIVATE_IPV6_START: u8 = 0xfd;

pub fn choose_ipv4(routes: &[Route]) -> Option<IpNet> {
    CANDIDATES
        .filter_map(|byte| IpNet::new(IpAddr::V4(Ipv4Addr::new(10, byte, 0, 0)), IPV4_PREFIX).ok())
        .find(|network| find_overlap(routes, network).is_none())
}

pub fn random_ipv6() -> Option<IpNet> {
    let mut bytes = [0; 16];
    OsRng.fill_bytes(&mut bytes[1..6]);
    bytes[0] = PRIVATE_IPV6_START;
    IpNet::new(IpAddr::V6(Ipv6Addr::from(bytes)), IPV6_PREFIX).ok()
}
