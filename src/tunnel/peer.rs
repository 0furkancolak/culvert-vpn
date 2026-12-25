use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::anyhow;
use boringtun::noise::errors::WireGuardError;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};

use super::DropReason;
use super::resolver::{Lookup, LookupResult, NameLookup};
use crate::config::PeerConfig;
use crate::endpoint::Endpoint;
use crate::keys::SharedKey;
use crate::status::PeerStatus;
use crate::{keys, log};

/// WireGuard message type of a cookie reply, the only reply sent before the sender is authenticated.
const COOKIE_REPLY_TYPE: u8 = 3;
const HANDSHAKE_INITIATION_TYPE: u8 = 1;

/// A living peer answers within this time whenever it receives something that needs an answer.
const SILENCE_LIMIT: Duration = Duration::from_secs(10);

/// How long a first connection may take before the user is told what to check.
const PATIENCE_FOR_FIRST_ANSWER: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkState {
    Idle,
    Trying { since: Instant },
    Connected,
    TimedOut,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressChange {
    Unchanged,
    Changed,
}

/// What an accepted datagram asks for.
pub enum Opened<'a> {
    Nothing,
    Reply(&'a [u8]),
    Packet { packet: &'a [u8], inner_source: IpAddr },
}

pub struct Peer {
    pub public_key: PublicKey,
    /// Marks datagrams for this peer. It never changes, unlike the position in the config.
    pub index: u32,
    config: PeerConfig,
    /// Names the peer in log lines.
    name: String,
    protocol: Tunn,
    endpoint: Option<SocketAddr>,
    lookup: Option<NameLookup>,
    last_heard: Option<Instant>,
    keeps_alive: bool,
    state: LinkState,
    has_ever_connected: bool,
    was_silence_reported: bool,
}

impl Peer {
    pub fn new(
        config: &PeerConfig,
        own_key: StaticSecret,
        index: u32,
        handshake_limiter: Arc<RateLimiter>,
        lookup: &Lookup,
    ) -> Self {
        let keepalive = config.keepalive_seconds.map(|seconds| seconds.get());
        let (endpoint, lookup) = start_address(config.endpoint.as_ref(), lookup);
        Self {
            public_key: config.public_key,
            index,
            config: config.clone(),
            name: config.label(),
            protocol: Tunn::new(
                own_key,
                config.public_key,
                config.preshared_key.as_ref().map(SharedKey::to_bytes),
                keepalive,
                index,
                Some(handshake_limiter),
            ),
            endpoint,
            lookup,
            last_heard: None,
            keeps_alive: keepalive.is_some(),
            state: LinkState::Idle,
            has_ever_connected: false,
            was_silence_reported: false,
        }
    }

    pub fn endpoint(&self) -> Option<SocketAddr> {
        self.endpoint
    }

    /// Whether the running session can go on under a new config.
    pub fn can_adopt(&self, config: &PeerConfig) -> bool {
        let secret = |config: &PeerConfig| config.preshared_key.as_ref().map(SharedKey::to_bytes);
        self.public_key == config.public_key
            && self.config.keepalive_seconds == config.keepalive_seconds
            && secret(&self.config) == secret(config)
    }

    /// Takes over a new config and keeps the session. Only a new endpoint moves the peer.
    pub fn adopt(&mut self, config: &PeerConfig, lookup: &Lookup) -> AddressChange {
        let is_moving = config.endpoint.is_some() && config.endpoint != self.config.endpoint;
        self.name = config.label();
        self.config = config.clone();
        if is_moving {
            (self.endpoint, self.lookup) = start_address(config.endpoint.as_ref(), lookup);
            return AddressChange::Changed;
        }
        if config.endpoint.is_none() {
            self.lookup = None;
        }
        AddressChange::Unchanged
    }

    /// The address of a peer that is not written in the config.
    pub fn learned_endpoint(&self) -> Option<SocketAddr> {
        self.endpoint.filter(|_| self.config.endpoint.is_none())
    }

    /// Tries an address from an earlier run. The device may be off, so silence is not a mistake.
    pub fn recall_endpoint(&mut self, address: SocketAddr) {
        if self.config.endpoint.is_none() && self.endpoint.is_none() {
            self.endpoint = Some(address);
            self.was_silence_reported = true;
        }
    }

    pub fn status(&self) -> PeerStatus {
        let (last_handshake, sent_bytes, received_bytes, _loss, round_trip) = self.protocol.stats();
        PeerStatus {
            name: self.config.name.clone(),
            public_key: keys::encode_public_key(&self.public_key),
            endpoint: self.endpoint.map(|endpoint| endpoint.to_string()),
            endpoint_name: self.lookup.as_ref().map(|lookup| lookup.name.to_string()),
            allowed_ips: self.config.allowed_ips.iter().map(ToString::to_string).collect(),
            last_handshake_seconds: last_handshake.map(|time| time.as_secs()),
            latency_ms: round_trip,
            sent_bytes: sent_bytes as u64,
            received_bytes: received_bytes as u64,
        }
    }

    /// Encrypts an IP packet. Without a session the packet is queued and a handshake is sent instead.
    pub fn seal<'a>(
        &mut self,
        packet: &[u8],
        output: &'a mut [u8],
    ) -> Result<Option<(&'a [u8], SocketAddr)>, DropReason> {
        let endpoint = self.endpoint.ok_or(DropReason::PeerAddressUnknown)?;
        self.note_attempt();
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
            self.last_heard = Some(Instant::now());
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

    /// Starts a handshake without waiting for traffic, if the peer's address is known. A peer that
    /// still holds a session from before this program restarted would otherwise send into the void.
    pub fn start<'a>(&mut self, output: &'a mut [u8]) -> Option<(&'a [u8], SocketAddr)> {
        let endpoint = self.endpoint?;
        self.note_attempt();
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
                self.look_up_again_if_silent(is_handshake_initiation(&output[..length]));
                return self.endpoint.map(|endpoint| (&output[..length], endpoint));
            }
            _ => false,
        };
        if !is_expired {
            self.take_silence_report(Instant::now()).into_iter().for_each(log::line);
            return None;
        }
        self.take_timeout_report().into_iter().for_each(log::line);
        // Without keepalive the protocol's limit stands, and only new traffic tries again.
        if self.keeps_alive { self.start(output) } else { None }
    }

    /// Starts a new handshake even if the current session still looks fine.
    pub fn renew<'a>(&mut self, output: &'a mut [u8]) -> Option<(&'a [u8], SocketAddr)> {
        let endpoint = self.endpoint?;
        self.note_attempt();
        match self.protocol.format_handshake_initiation(output, true) {
            TunnResult::WriteToNetwork(datagram) => Some((datagram, endpoint)),
            _ => None,
        }
    }

    /// Starts over after a sleep, when neither the session nor the looked up address can be trusted.
    pub fn wake<'a>(&mut self, output: &'a mut [u8]) -> Option<(&'a [u8], SocketAddr)> {
        self.last_heard = None;
        self.lookup.iter_mut().for_each(|lookup| lookup.request_now(Instant::now()));
        self.renew(output)
    }

    /// Takes over the result of a host name lookup, if one just finished.
    pub fn refresh_address(
        &mut self,
        now: Instant,
        check: impl Fn(SocketAddr) -> anyhow::Result<()>,
    ) -> AddressChange {
        let is_alive = self.was_heard_recently(now);
        let Some(lookup) = &mut self.lookup else { return AddressChange::Unchanged };
        let Some(result) = lookup.poll(now) else { return AddressChange::Unchanged };
        let address = match choose_address(result, self.endpoint, check) {
            Ok(address) => address,
            Err(error) => {
                let delay = lookup.retry_later(now).as_secs();
                log::line(format_args!(
                    "peer {}: cannot use {}: {error:#}, trying again in {delay} s",
                    self.name, lookup.name
                ));
                return AddressChange::Unchanged;
            }
        };
        lookup.note_success(now);
        // The peer may have moved by itself meanwhile, which is newer than what the name says.
        if self.endpoint == Some(address) || is_alive {
            return AddressChange::Unchanged;
        }
        log::line(format_args!("peer {}: {} is at {address}", self.name, lookup.name));
        self.endpoint = Some(address);
        AddressChange::Changed
    }

    fn look_up_again_if_silent(&mut self, is_asking_for_handshake: bool) {
        let now = Instant::now();
        if is_asking_for_handshake && !self.was_heard_recently(now) {
            self.lookup.iter_mut().for_each(|lookup| lookup.request(now));
        }
    }

    fn was_heard_recently(&self, now: Instant) -> bool {
        self.last_heard.is_some_and(|heard| now.saturating_duration_since(heard) < SILENCE_LIMIT)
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
            self.has_ever_connected = true;
            log::line(format_args!("peer {} connected", self.name));
        }
    }

    fn note_attempt(&mut self) {
        if matches!(self.state, LinkState::Idle | LinkState::TimedOut) {
            self.state = LinkState::Trying { since: Instant::now() };
        }
    }

    /// Advice for a connection that never worked, given once.
    fn take_silence_report(&mut self, now: Instant) -> Option<String> {
        let LinkState::Trying { since } = self.state else { return None };
        let is_too_early = now.duration_since(since) < PATIENCE_FOR_FIRST_ANSWER;
        if self.has_ever_connected || self.was_silence_reported || is_too_early {
            return None;
        }
        self.was_silence_reported = true;
        let endpoint = self.endpoint?;
        Some(format!(
            "peer {} has not answered at {endpoint} yet, check the public keys on both devices, \
             the endpoint address and port, and firewalls",
            self.name
        ))
    }

    fn take_timeout_report(&mut self) -> Option<String> {
        let previous = std::mem::replace(&mut self.state, LinkState::TimedOut);
        match previous {
            LinkState::Idle | LinkState::TimedOut => None,
            LinkState::Trying { .. } if !self.has_ever_connected => {
                let next_step = if self.keeps_alive { "still trying" } else { "new traffic will try again" };
                Some(format!("peer {} has never answered, {next_step}", self.name))
            }
            LinkState::Trying { .. } | LinkState::Connected => Some(format!("peer {} timed out", self.name)),
        }
    }
}

/// The usable address that follows `current` in the list, so that a silent address is not the only
/// one ever tried.
fn choose_address(
    found: LookupResult,
    current: Option<SocketAddr>,
    check: impl Fn(SocketAddr) -> anyhow::Result<()>,
) -> anyhow::Result<SocketAddr> {
    let mut last_problem = anyhow!("the name has no address");
    let mut usable = Vec::new();
    for address in found? {
        match check(address) {
            Ok(()) => usable.push(address),
            Err(problem) => last_problem = problem,
        }
    }
    let after_current = usable.iter().position(|address| Some(*address) == current).map_or(0, |at| at + 1);
    usable.iter().cycle().nth(after_current).copied().ok_or(last_problem)
}

fn is_handshake_initiation(datagram: &[u8]) -> bool {
    datagram.first() == Some(&HANDSHAKE_INITIATION_TYPE)
}

fn start_address(endpoint: Option<&Endpoint>, lookup: &Lookup) -> (Option<SocketAddr>, Option<NameLookup>) {
    match endpoint {
        Some(Endpoint::Address(address)) => (Some(*address), None),
        Some(Endpoint::Name(name)) => (None, Some(NameLookup::new(name.clone(), Arc::clone(lookup)))),
        None => (None, None),
    }
}

fn is_cookie_reply(datagram: &[u8]) -> bool {
    datagram.first() == Some(&COOKIE_REPLY_TYPE)
}

#[cfg(test)]
mod tests;
