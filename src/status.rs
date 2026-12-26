//! What a running tunnel tells `culvert-vpn status` over a local socket.
//!
//! The tunnel answers every connection with one JSON document and reads nothing. The private key
//! is not part of it.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[cfg_attr(unix, path = "status/client/unix.rs")]
#[cfg_attr(windows, path = "status/client/windows.rs")]
pub mod client;
#[cfg(unix)]
pub mod server;
pub mod text;
pub mod watch;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelStatus {
    pub interface: String,
    #[serde(default)]
    pub process_id: u32,
    pub addresses: Vec<String>,
    #[serde(flatten)]
    pub traffic: TrafficStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficStatus {
    pub public_key: String,
    pub listen: String,
    pub dropped_packets: u64,
    /// The same number, split by reason.
    #[serde(default)]
    pub drops: BTreeMap<String, u64>,
    pub peers: Vec<PeerStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerStatus {
    #[serde(default)]
    pub name: Option<String>,
    pub public_key: String,
    /// The address in use now, which may differ from the configured one.
    pub endpoint: Option<String>,
    pub endpoint_name: Option<String>,
    pub allowed_ips: Vec<String>,
    /// Missing if there is no session.
    pub last_handshake_seconds: Option<u64>,
    /// How long the last handshake took to be answered, known only to the side that started it.
    #[serde(default)]
    pub latency_ms: Option<u32>,
    pub sent_bytes: u64,
    pub received_bytes: u64,
}

/// Only root can create files here on both systems.
pub fn default_directory() -> PathBuf {
    PathBuf::from("/var/run/culvert-vpn")
}
