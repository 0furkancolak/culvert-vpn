use std::net::IpAddr;

use crate::ip_net::IpNet;

/// Position of a peer in the configuration file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerId(pub usize);

/// Maps inner addresses to peers. The same table picks the receiver of an outgoing packet and
/// decides which source addresses a peer may use.
pub struct AllowedIps {
    longest_prefix_first: Vec<(IpNet, PeerId)>,
}

impl AllowedIps {
    pub fn new(entries: impl IntoIterator<Item = (IpNet, PeerId)>) -> Self {
        let mut entries: Vec<_> = entries.into_iter().collect();
        entries.sort_by_key(|(net, _)| std::cmp::Reverse(net.prefix()));
        Self { longest_prefix_first: entries }
    }

    pub fn peer_for(&self, address: IpAddr) -> Option<PeerId> {
        self.longest_prefix_first.iter().find(|(net, _)| net.contains(address)).map(|(_, peer)| *peer)
    }
}

#[cfg(test)]
mod tests;
