use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};

use super::DropReason;
use crate::config::PeerConfig;
use crate::{keys, log};

/// WireGuard message type of a cookie reply, the only reply sent before the sender is authenticated.
const COOKIE_REPLY_TYPE: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LinkState {
    Waiting,
    Connected,
    TimedOut,
}

/// What an accepted datagram asks for.
pub enum Opened<'a> {
    Nothing,
    Reply(&'a [u8]),
    Packet { packet: &'a [u8], inner_source: IpAddr },
}

pub struct Peer {
    pub public_key: PublicKey,
    name: String,
    protocol: Tunn,
    endpoint: Option<SocketAddr>,
    keeps_alive: bool,
    state: LinkState,
}

impl Peer {
    pub fn new(
        config: &PeerConfig,
        own_key: StaticSecret,
        index: u32,
        handshake_limiter: Arc<RateLimiter>,
    ) -> Self {
        let keepalive = config.keepalive_seconds.map(|seconds| seconds.get());
        Self {
            public_key: config.public_key,
            name: keys::short_name(&config.public_key),
            protocol: Tunn::new(own_key, config.public_key, None, keepalive, index, Some(handshake_limiter)),
            endpoint: config.endpoint,
            keeps_alive: keepalive.is_some(),
            state: LinkState::Waiting,
        }
    }

    pub fn endpoint(&self) -> Option<SocketAddr> {
        self.endpoint
    }

    /// Encrypts an IP packet. Without a session the packet is queued and a handshake is sent instead.
    pub fn seal<'a>(
        &mut self,
        packet: &[u8],
        output: &'a mut [u8],
    ) -> Result<Option<(&'a [u8], SocketAddr)>, DropReason> {
        let endpoint = self.endpoint.ok_or(DropReason::PeerAddressUnknown)?;
        if self.state == LinkState::TimedOut {
            self.state = LinkState::Waiting;
        }
        match self.protocol.encapsulate(packet, output) {
            TunnResult::WriteToNetwork(datagram) => Ok(Some((datagram, endpoint))),
            TunnResult::Err(error) => Err(error.into()),
            _ => Ok(None),
        }
    }

    /// Decrypts a datagram. The peer's address changes only if the datagram proves who sent it.
    pub fn open<'a>(
        &mut self,
        datagram: &[u8],
        sender: SocketAddr,
        output: &'a mut [u8],
    ) -> Result<Opened<'a>, DropReason> {
        let opened = match self.protocol.decapsulate(Some(sender.ip()), datagram, output) {
            TunnResult::Err(error) => return Err(error.into()),
            TunnResult::WriteToNetwork(reply) if is_cookie_reply(reply) => return Ok(Opened::Reply(reply)),
            TunnResult::WriteToNetwork(reply) => Opened::Reply(reply),
            TunnResult::WriteToTunnelV4(packet, source) => {
                Opened::Packet { packet, inner_source: source.into() }
            }
            TunnResult::WriteToTunnelV6(packet, source) => {
                Opened::Packet { packet, inner_source: source.into() }
            }
            TunnResult::Done => Opened::Nothing,
        };
        if !is_cookie_reply(datagram) {
            self.move_to(sender);
            self.note_session();
        }
        Ok(opened)
    }

    /// The next packet that waited for the handshake, encrypted.
    pub fn next_queued<'a>(&mut self, output: &'a mut [u8]) -> Option<(&'a [u8], SocketAddr)> {
        let endpoint = self.endpoint.filter(|_| self.has_session())?;
        match self.protocol.decapsulate(None, &[], output) {
            TunnResult::WriteToNetwork(datagram) => Some((datagram, endpoint)),
            _ => None,
        }
    }

    /// Starts a handshake right away if this side is the one that keeps the connection open.
    pub fn start<'a>(&mut self, output: &'a mut [u8]) -> Option<(&'a [u8], SocketAddr)> {
        let endpoint = self.endpoint.filter(|_| self.keeps_alive)?;
        self.state = LinkState::Waiting;
        match self.protocol.format_handshake_initiation(output, false) {
            TunnResult::WriteToNetwork(datagram) => Some((datagram, endpoint)),
            _ => None,
        }
    }

    /// Handshake retries, key renewal and keepalives that are due now.
    pub fn tick<'a>(&mut self, output: &'a mut [u8]) -> Option<(&'a [u8], SocketAddr)> {
        let is_expired = match self.protocol.update_timers(output) {
            TunnResult::Err(WireGuardError::ConnectionExpired) => true,
            TunnResult::WriteToNetwork(datagram) => {
                // The length ends the borrow of `output`, which `start` below needs again.
                let length = datagram.len();
                return self.endpoint.map(|endpoint| (&output[..length], endpoint));
            }
            _ => false,
        };
        if !is_expired {
            return None;
        }
        self.note_timeout();
        self.start(output)
    }

    fn has_session(&self) -> bool {
        self.protocol.time_since_last_handshake().is_some()
    }

    fn move_to(&mut self, sender: SocketAddr) {
        let previous = self.endpoint.replace(sender);
        if let Some(previous) = previous.filter(|previous| *previous != sender) {
            log::line(format_args!("peer {} moved from {previous} to {sender}", self.name));
        }
    }

    fn note_session(&mut self) {
        if self.state != LinkState::Connected && self.has_session() {
            self.state = LinkState::Connected;
            log::line(format_args!("peer {} connected", self.name));
        }
    }

    fn note_timeout(&mut self) {
        if self.state != LinkState::TimedOut {
            self.state = LinkState::TimedOut;
            log::line(format_args!("peer {} timed out", self.name));
        }
    }
}

fn is_cookie_reply(datagram: &[u8]) -> bool {
    datagram.first() == Some(&COOKIE_REPLY_TYPE)
}
