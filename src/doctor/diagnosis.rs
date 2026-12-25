//! What the counters of a running tunnel say about a missing connection.

use std::collections::BTreeMap;

use super::Finding;
use crate::status::PeerStatus;
use crate::tunnel::DropReason;

/// What usually causes a kind of dropped packet.
const EXPLANATIONS: [(DropReason, &str); 4] = [
    (
        DropReason::UnknownPeer,
        "a device whose key is not in this config tries to connect, compare public_key with \
         `culvert-vpn pubkey` on that device",
    ),
    (
        DropReason::Invalid,
        "packets could not be decrypted, the other device may have a wrong public_key for this one, \
         or the preshared keys differ",
    ),
    (DropReason::SourceNotAllowed, "a peer sends from an address that is not in its allowed_ips here"),
    (
        DropReason::NoPeerForDestination,
        "packets for addresses that no peer has in its allowed_ips, often harmless multicast",
    ),
];

pub fn explain_connection(label: &str, peer: &PeerStatus) -> Finding {
    match (peer.last_handshake_seconds, &peer.endpoint) {
        (Some(seconds), _) => Finding::fine(format!("{label}: connected, last handshake {seconds} s ago")),
        (None, Some(address)) => Finding::problem(format!(
            "{label}: no handshake with {address}, check that culvert-vpn runs there, that its UDP port \
             is open in the firewall and router, and the public keys on both devices"
        )),
        (None, None) => Finding::problem(format!(
            "{label}: has not connected yet and has no endpoint here, start it there or set endpoint"
        )),
    }
}

pub fn explain_drops(drops: &BTreeMap<String, u64>) -> Vec<Finding> {
    let explain = |(reason, explanation): &(DropReason, &str)| {
        let count = drops.get(&reason.to_string()).filter(|count| **count > 0)?;
        Some(Finding::note(format!("{count} dropped, {reason}: {explanation}")))
    };
    EXPLANATIONS.iter().filter_map(explain).collect()
}

#[cfg(test)]
mod tests;
