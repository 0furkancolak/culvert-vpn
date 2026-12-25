//! Moves packets between a TUN device and a UDP socket.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use boringtun::x25519::{PublicKey, StaticSecret};

use crate::clock::{Clock, system_clock};
use crate::config::{PeerConfig, reject_own_key};
use crate::endpoint::check_address;
use crate::routing::{AllowedIps, PeerId};
use crate::status::TrafficStatus;
use crate::status::server::StatusServer;
use crate::tun::TunDevice;
use crate::{keys, log};

mod drops;
mod gate;
mod peer;
pub mod resolver;
mod wait;
mod wake;

pub use drops::DropReason;
use drops::Drops;
use gate::{Gate, MAX_PEER_INDEX};
use peer::{AddressChange, Opened, Peer};
use resolver::{Lookup, system_lookup};
use wait::wait_until_readable;
use wake::WakeDetector;

/// Larger than any UDP datagram, so nothing is ever cut off.
const BUFFER_SIZE: usize = 65_536;
/// Room that encryption adds around a packet.
const ENCRYPTION_OVERHEAD: usize = 32;
/// Bounds one turn, so a flood on one side cannot starve the other side or the timers.
const PACKETS_PER_TURN: usize = 64;
const TICK_INTERVAL: Duration = Duration::from_millis(250);
const REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// What the tunnel needs from the operating system besides packets. Tests replace it.
pub struct Environment {
    pub lookup: Lookup,
    pub clock: Clock,
}

impl Environment {
    pub fn system() -> Self {
        Self { lookup: system_lookup(), clock: system_clock() }
    }
}

pub struct Tunnel<D> {
    device: D,
    status_server: Option<StatusServer>,
    listen: SocketAddr,
    link: Link,
    peers: Vec<Peer>,
    next_peer_index: u32,
    has_started: bool,
    lookup: Lookup,
    allowed_ips: AllowedIps,
    gate: Gate,
    wake: WakeDetector,
    clock: Clock,
    input: Box<[u8]>,
    output: Box<[u8]>,
    last_tick: Instant,
    last_report: Instant,
}

impl<D: TunDevice> Tunnel<D> {
    pub fn new(
        device: D,
        socket: UdpSocket,
        private_key: StaticSecret,
        peers: &[PeerConfig],
        environment: Environment,
    ) -> Result<Self> {
        let listen = socket.local_addr().context("the UDP socket has no address")?;
        socket.set_nonblocking(true).context("cannot make the UDP socket non-blocking")?;
        let gate = Gate::new(private_key);
        let mut tunnel = Self {
            device,
            status_server: None,
            listen,
            link: Link { socket, drops: Drops::default() },
            allowed_ips: collect_allowed_ips(&[]),
            peers: Vec::new(),
            next_peer_index: 0,
            has_started: false,
            lookup: environment.lookup,
            gate,
            wake: WakeDetector::new((environment.clock)()),
            clock: environment.clock,
            input: vec![0; BUFFER_SIZE].into(),
            output: vec![0; BUFFER_SIZE].into(),
            last_tick: Instant::now(),
            last_report: Instant::now(),
        };
        tunnel.replace_peers(peers)?;
        Ok(tunnel)
    }

    /// Changes who may use the tunnel. Peers that stay keep their session, and new or moved ones
    /// are contacted. An error leaves everything as it was.
    pub fn replace_peers(&mut self, configs: &[PeerConfig]) -> Result<()> {
        reject_own_key(configs, &self.gate.public_key)?;
        let count = u32::try_from(configs.len()).context("too many peers")?;
        let end = self.next_peer_index.checked_add(count).filter(|end| *end <= MAX_PEER_INDEX);
        end.context("too many peer changes, restart the program")?;

        let mut previous = std::mem::take(&mut self.peers);
        self.allowed_ips = collect_allowed_ips(configs);
        for config in configs {
            let position = previous.iter().position(|peer| peer.can_adopt(config));
            let peer = match position.map(|position| previous.swap_remove(position)) {
                Some(mut peer) => {
                    if peer.adopt(config, &self.lookup) == AddressChange::Changed {
                        self.link.send_if_any(peer.renew(&mut self.output));
                    }
                    peer
                }
                None => {
                    let mut peer = self.create_peer(config);
                    if self.has_started {
                        self.link.send_if_any(peer.start(&mut self.output));
                    }
                    peer
                }
            };
            self.peers.push(peer);
        }
        Ok(())
    }

    fn create_peer(&mut self, config: &PeerConfig) -> Peer {
        let index = self.next_peer_index;
        self.next_peer_index += 1;
        let limiter = Arc::clone(&self.gate.limiter);
        Peer::new(config, self.gate.private_key.clone(), index, limiter, &self.lookup)
    }

    /// Addresses of peers that connected by themselves, for `recall_endpoints` after a restart.
    pub fn learned_endpoints(&self) -> Vec<(PublicKey, SocketAddr)> {
        let learned = |peer: &Peer| Some((peer.public_key, peer.learned_endpoint()?));
        self.peers.iter().filter_map(learned).collect()
    }

    /// A peer that connected before a restart still sends into the old session. Contacting it at
    /// its last address ends that sooner than waiting until it notices.
    pub fn recall_endpoints(&mut self, endpoints: &[(PublicKey, SocketAddr)]) {
        let is_inside_tunnel = |ip| self.allowed_ips.peer_for(ip).is_some();
        for (key, address) in endpoints {
            let is_usable = check_address(*address, self.listen, is_inside_tunnel).is_ok();
            let peer = self.peers.iter_mut().find(|peer| peer.public_key == *key);
            if let Some(peer) = peer.filter(|_| is_usable) {
                peer.recall_endpoint(*address);
            }
        }
    }

    /// Lets `culvert-vpn status` ask this tunnel.
    pub fn serve_status(&mut self, server: StatusServer) {
        self.status_server = Some(server);
    }

    /// Carries packets until `stop` becomes true.
    pub fn run(&mut self, stop: &AtomicBool) -> Result<()> {
        self.run_supervised(stop, |_| {})
    }

    /// Like `run`, and calls `supervise` between packets, at least once per tick.
    pub fn run_supervised(&mut self, stop: &AtomicBool, mut supervise: impl FnMut(&mut Self)) -> Result<()> {
        self.start_handshakes();
        while !stop.load(Ordering::Relaxed) {
            supervise(self);
            self.step(TICK_INTERVAL)?;
        }
        self.report_drops();
        Ok(())
    }

    /// Waits up to `timeout` for packets, then handles them and any due timers.
    pub fn step(&mut self, timeout: Duration) -> Result<()> {
        let ready =
            wait_until_readable(&self.device, &self.link.socket, self.status_server.as_ref(), timeout)?;
        if let Some(gap) = self.wake.observe((self.clock)()) {
            self.reconnect_after_sleep(gap);
        }
        if ready.device {
            self.send_device_packets().context("cannot read from the TUN interface")?;
        }
        if ready.socket {
            self.receive_datagrams();
        }
        if ready.status {
            self.answer_status_request();
        }
        if self.last_tick.elapsed() >= TICK_INTERVAL {
            self.last_tick = Instant::now();
            self.run_timers();
        }
        Ok(())
    }

    /// The other side may have given up on the session and this device may be on another network, so
    /// every known peer gets a new handshake at once.
    fn reconnect_after_sleep(&mut self, gap: Duration) {
        log::line(format_args!("woke up after {} s, reconnecting", gap.as_secs()));
        // The protocol library must notice the passed time first, or it would expire the new handshake.
        self.run_timers();
        for peer in &mut self.peers {
            self.link.send_if_any(peer.wake(&mut self.output));
        }
    }

    pub fn status(&self) -> TrafficStatus {
        TrafficStatus {
            public_key: keys::encode_public_key(&self.gate.public_key),
            listen: self.listen.to_string(),
            dropped_packets: self.link.drops.sum(),
            drops: self.link.drops.by_reason(),
            peers: self.peers.iter().map(Peer::status).collect(),
        }
    }

    fn answer_status_request(&self) {
        if let Some(server) = &self.status_server
            && let Err(error) = server.answer(self.status())
        {
            log::line(format_args!("cannot answer a status request: {error}"));
        }
    }

    pub fn dropped(&self, reason: DropReason) -> u64 {
        self.link.drops.total(reason)
    }

    pub fn peer_endpoint(&self, peer: PeerId) -> Option<SocketAddr> {
        self.peers.get(peer.0).and_then(Peer::endpoint)
    }

    /// Contacts every peer whose address is known.
    pub fn start_handshakes(&mut self) {
        self.has_started = true;
        for peer in &mut self.peers {
            self.link.send_if_any(peer.start(&mut self.output));
        }
    }

    fn send_device_packets(&mut self) -> io::Result<()> {
        for _ in 0..PACKETS_PER_TURN {
            let received = self.device.receive(&mut self.input[..BUFFER_SIZE - ENCRYPTION_OVERHEAD]);
            let Some(length) = ignore_would_block(received)? else { break };
            if let Err(reason) = self.send_packet(length) {
                self.link.drops.count(reason);
            }
        }
        Ok(())
    }

    fn send_packet(&mut self, length: usize) -> Result<(), DropReason> {
        let packet = &self.input[..length];
        let destination = boringtun::noise::Tunn::dst_address(packet).ok_or(DropReason::Invalid)?;
        let peer = self.allowed_ips.peer_for(destination).ok_or(DropReason::NoPeerForDestination)?;
        self.link.send_if_any(self.peers[peer.0].seal(packet, &mut self.output)?);
        Ok(())
    }

    fn receive_datagrams(&mut self) {
        for _ in 0..PACKETS_PER_TURN {
            match ignore_would_block(self.link.socket.recv_from(&mut self.input)) {
                Ok(Some((length, sender))) => {
                    if let Err(reason) = self.receive_datagram(length, sender) {
                        self.link.drops.count_from(sender, reason);
                    }
                }
                Ok(None) => break,
                Err(_) => self.link.drops.count(DropReason::ReceiveFailed),
            }
        }
    }

    fn receive_datagram(&mut self, length: usize, sender: SocketAddr) -> Result<(), DropReason> {
        let datagram = &self.input[..length];
        // Answering such a sender would send encrypted packets back into the tunnel.
        if self.allowed_ips.peer_for(sender.ip()).is_some() {
            return Err(DropReason::SenderInsideTunnel);
        }
        let peer_id = self.gate.identify(datagram, sender, &self.peers, &mut self.link)?;
        let peer = &mut self.peers[peer_id.0];
        match peer.open(datagram, sender, &mut self.output)? {
            Opened::Nothing => {}
            Opened::Reply(reply) => self.link.send(reply, sender),
            Opened::Packet { packet, inner_source } => {
                if self.allowed_ips.peer_for(inner_source) != Some(peer_id) {
                    return Err(DropReason::SourceNotAllowed);
                }
                self.device.send(packet).map_err(|_| DropReason::SendFailed)?;
            }
        }
        while let Some((datagram, endpoint)) = peer.next_queued(&mut self.output) {
            self.link.send(datagram, endpoint);
        }
        Ok(())
    }

    fn run_timers(&mut self) {
        self.gate.limiter.reset_count();
        self.refresh_peer_addresses();
        for peer in &mut self.peers {
            self.link.send_if_any(peer.tick(&mut self.output));
        }
        if self.last_report.elapsed() >= REPORT_INTERVAL {
            self.last_report = Instant::now();
            self.report_drops();
        }
    }

    /// Takes over the results of host name lookups.
    fn refresh_peer_addresses(&mut self) {
        let is_inside_tunnel = |ip| self.allowed_ips.peer_for(ip).is_some();
        let check = |address| check_address(address, self.listen, is_inside_tunnel);
        for peer in &mut self.peers {
            if peer.refresh_address(Instant::now(), check) == AddressChange::Changed {
                self.link.send_if_any(peer.renew(&mut self.output));
            }
        }
    }

    fn report_drops(&mut self) {
        if let Some(report) = self.link.drops.take_report() {
            log::line(report);
        }
    }
}

fn collect_allowed_ips(peers: &[PeerConfig]) -> AllowedIps {
    AllowedIps::new(peers.iter().enumerate().flat_map(|(position, peer)| {
        peer.allowed_ips.iter().map(move |network| (network.network(), PeerId(position)))
    }))
}

struct Link {
    socket: UdpSocket,
    drops: Drops,
}

impl Link {
    fn send_if_any(&mut self, outgoing: Option<(&[u8], SocketAddr)>) {
        if let Some((datagram, receiver)) = outgoing {
            self.send(datagram, receiver);
        }
    }

    /// UDP may lose packets anyway, so a failed send is counted and the tunnel goes on.
    fn send(&mut self, datagram: &[u8], receiver: SocketAddr) {
        if self.socket.send_to(datagram, receiver).is_err() {
            self.drops.count(DropReason::SendFailed);
        }
    }
}

fn ignore_would_block<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}
