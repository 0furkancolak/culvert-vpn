use std::collections::BTreeMap;
use std::fmt;

use boringtun::noise::errors::WireGuardError;

/// Why a packet was not delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DropReason {
    NoPeerForDestination,
    PeerAddressUnknown,
    UnknownPeer,
    SourceNotAllowed,
    SenderInsideTunnel,
    Replayed,
    Invalid,
    HandshakeLimit,
    SendFailed,
    ReceiveFailed,
}

impl From<WireGuardError> for DropReason {
    fn from(error: WireGuardError) -> Self {
        match error {
            WireGuardError::DuplicateCounter
            | WireGuardError::InvalidCounter
            | WireGuardError::WrongTai64nTimestamp => Self::Replayed,
            _ => Self::Invalid,
        }
    }
}

impl fmt::Display for DropReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NoPeerForDestination => "no peer for the destination",
            Self::PeerAddressUnknown => "peer address not known yet",
            Self::UnknownPeer => "unknown peer",
            Self::SourceNotAllowed => "source address not allowed",
            Self::SenderInsideTunnel => "sender address belongs to the tunnel",
            Self::Replayed => "replayed",
            Self::Invalid => "invalid or not authentic",
            Self::HandshakeLimit => "too many handshakes",
            Self::SendFailed => "send failed",
            Self::ReceiveFailed => "receive failed",
        })
    }
}

/// Counts drops, so that a flood of bad packets becomes one log line instead of thousands.
#[derive(Default)]
pub struct Drops {
    total: BTreeMap<DropReason, u64>,
    unreported: BTreeMap<DropReason, u64>,
}

impl Drops {
    pub fn count(&mut self, reason: DropReason) {
        *self.total.entry(reason).or_default() += 1;
        *self.unreported.entry(reason).or_default() += 1;
    }

    pub fn total(&self, reason: DropReason) -> u64 {
        self.total.get(&reason).copied().unwrap_or(0)
    }

    /// Describes the drops since the previous call.
    pub fn take_report(&mut self) -> Option<String> {
        let recent = std::mem::take(&mut self.unreported);
        let parts: Vec<String> = recent.iter().map(|(reason, count)| format!("{count} {reason}")).collect();
        (!parts.is_empty()).then(|| format!("dropped packets: {}", parts.join(", ")))
    }
}

#[cfg(test)]
mod tests;
