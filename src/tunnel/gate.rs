use std::net::SocketAddr;
use std::sync::Arc;

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{HandshakeInit, Packet, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};

use super::{DropReason, Link, Peer};
use crate::keys;
use crate::routing::PeerId;

const COOKIE_REPLY_SIZE: usize = 64;
/// Above this rate a sender must prove its address first. Each handshake is counted twice, once to
/// find its peer and once by that peer.
const HANDSHAKE_CHECKS_PER_SECOND: u64 = 100;
/// The protocol library gives each session one byte of the receiver index, the rest is the peer.
const SESSION_INDEX_BITS: u32 = 8;
pub const MAX_PEER_INDEX: u32 = u32::MAX >> SESSION_INDEX_BITS;

/// Finds the peer a datagram belongs to, and slows down handshake floods before any costly work.
pub struct Gate {
    pub private_key: StaticSecret,
    pub public_key: PublicKey,
    pub limiter: Arc<RateLimiter>,
}

impl Gate {
    pub fn new(private_key: StaticSecret) -> Self {
        let public_key = keys::public_key_of(&private_key);
        let limiter = Arc::new(RateLimiter::new(&public_key, HANDSHAKE_CHECKS_PER_SECOND));
        Self { private_key, public_key, limiter }
    }

    pub fn identify(
        &self,
        datagram: &[u8],
        sender: SocketAddr,
        peers: &[Peer],
        link: &mut Link,
    ) -> Result<PeerId, DropReason> {
        let mut cookie = [0; COOKIE_REPLY_SIZE];
        match self.limiter.verify_packet(Some(sender.ip()), datagram, &mut cookie) {
            Ok(packet) => self.find_peer(&packet, peers).ok_or(DropReason::UnknownPeer),
            Err(TunnResult::WriteToNetwork(cookie_reply)) => {
                link.send(cookie_reply, sender);
                Err(DropReason::HandshakeLimit)
            }
            Err(_) => Err(DropReason::Invalid),
        }
    }

    fn find_peer(&self, packet: &Packet, peers: &[Peer]) -> Option<PeerId> {
        let receiver_index = match packet {
            Packet::HandshakeInit(handshake) => return self.find_initiator(handshake, peers),
            Packet::HandshakeResponse(response) => response.receiver_idx,
            Packet::PacketCookieReply(reply) => reply.receiver_idx,
            Packet::PacketData(data) => data.receiver_idx,
        };
        let index = receiver_index >> SESSION_INDEX_BITS;
        peers.iter().position(|peer| peer.index == index).map(PeerId)
    }

    fn find_initiator(&self, handshake: &HandshakeInit, peers: &[Peer]) -> Option<PeerId> {
        let initiator = parse_handshake_anon(&self.private_key, &self.public_key, handshake).ok()?;
        peers.iter().position(|peer| *peer.public_key.as_bytes() == initiator.peer_static_public).map(PeerId)
    }
}
