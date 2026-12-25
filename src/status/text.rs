//! The status as text for people. `--json` prints the same facts for programs.

use super::{PeerStatus, TrafficStatus, TunnelStatus};

const SECONDS_PER_MINUTE: u64 = 60;
const BYTE_UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
const BYTES_PER_UNIT: f64 = 1024.0;

pub fn describe_all(tunnels: &[TunnelStatus]) -> String {
    tunnels.iter().map(describe).collect::<Vec<_>>().join("\n\n")
}

fn describe(tunnel: &TunnelStatus) -> String {
    let traffic = &tunnel.traffic;
    let mut lines = vec![
        format!("interface {}", tunnel.interface),
        format!("  addresses: {}", tunnel.addresses.join(", ")),
        format!("  public key: {}", traffic.public_key),
        format!("  listening on: {}", traffic.listen),
        format!("  dropped packets: {}", describe_drops(traffic)),
    ];
    lines.extend(traffic.peers.iter().flat_map(describe_peer));
    lines.join("\n")
}

fn describe_peer(peer: &PeerStatus) -> [String; 6] {
    let endpoint = peer.endpoint.as_deref().unwrap_or("not known yet");
    let name = peer.endpoint_name.as_ref().map(|name| format!(" ({name})")).unwrap_or_default();
    let latency = peer.latency_ms.map(|time| format!(", answered in {time} ms")).unwrap_or_default();
    [
        String::new(),
        format!(
            "  peer {}{}",
            peer.name.as_ref().map(|name| format!("{name} ")).unwrap_or_default(),
            peer.public_key
        ),
        format!("    endpoint: {endpoint}{name}"),
        format!("    allowed IPs: {}", peer.allowed_ips.join(", ")),
        format!("    last handshake: {}{latency}", describe_handshake(peer.last_handshake_seconds)),
        format!(
            "    traffic: {} sent, {} received",
            describe_bytes(peer.sent_bytes),
            describe_bytes(peer.received_bytes)
        ),
    ]
}

fn describe_drops(traffic: &TrafficStatus) -> String {
    let reasons: Vec<_> = traffic.drops.iter().map(|(reason, count)| format!("{count} {reason}")).collect();
    if reasons.is_empty() { traffic.dropped_packets.to_string() } else { reasons.join(", ") }
}

pub fn describe_handshake(seconds: Option<u64>) -> String {
    match seconds {
        None => "none, not connected".to_owned(),
        Some(seconds) if seconds < SECONDS_PER_MINUTE => format!("{seconds} s ago"),
        Some(seconds) => {
            format!("{} min {} s ago", seconds / SECONDS_PER_MINUTE, seconds % SECONDS_PER_MINUTE)
        }
    }
}

pub fn describe_bytes(bytes: u64) -> String {
    let mut amount = bytes as f64;
    let mut unit = 0;
    while amount >= BYTES_PER_UNIT && unit + 1 < BYTE_UNITS.len() {
        amount /= BYTES_PER_UNIT;
        unit += 1;
    }
    let decimals = usize::from(unit > 0);
    format!("{amount:.decimals$} {}", BYTE_UNITS[unit])
}

#[cfg(test)]
mod tests;
