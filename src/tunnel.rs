//! Moves packets between a TUN device and a UDP socket.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use boringtun::x25519::StaticSecret;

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
use gate::Gate;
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
        reject_own_key(peers, &gate.public_key)?;
        Ok(Self {
            device,
            status_server: None,
            listen,
            link: Link { socket, drops: Drops::default() },
            allowed_ips: collect_allowed_ips(peers),
            peers: create_peers(peers, &gate, &environment.lookup)?,
            gate,
            wake: WakeDetector::new((environment.clock)()),
            clock: environment.clock,
            input: vec![0; BUFFER_SIZE].into(),
            output: vec![0; BUFFER_SIZE].into(),
            last_tick: Instant::now(),
            last_report: Instant::now(),
        })
    }

    /// Lets `culvert-vpn status` ask this tunnel.
    pub fn serve_status(&mut self, server: StatusServer) {
        self.status_server = Some(server);
    }

    /// Carries packets until `stop` becomes true.
    pub fn run(&mut self, stop: &AtomicBool) -> Result<()> {
        self.start_handshakes();
        while !stop.load(Ordering::Relaxed) {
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
            if let Some((datagram, endpoint)) = peer.wake(&mut self.output) {
                self.link.send(datagram, endpoint);
            }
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

    fn start_handshakes(&mut self) {
        for peer in &mut self.peers {
            if let Some((datagram, endpoint)) = peer.start(&mut self.output) {
                self.link.send(datagram, endpoint);
            }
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
        if let Some((datagram, endpoint)) = self.peers[peer.0].seal(packet, &mut self.output)? {
            self.link.send(datagram, endpoint);
        }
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
            if let Some((datagram, endpoint)) = peer.tick(&mut self.output) {
                self.link.send(datagram, endpoint);
            }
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
            if peer.refresh_address(Instant::now(), check) == AddressChange::Changed
                && let Some((datagram, endpoint)) = peer.renew(&mut self.output)
            {
                self.link.send(datagram, endpoint);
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

fn create_peers(configs: &[PeerConfig], gate: &Gate, lookup: &Lookup) -> Result<Vec<Peer>> {
    let create = |(position, config)| {
        let index = u32::try_from(position).context("too many peers")?;
        Ok(Peer::new(config, gate.private_key.clone(), index, Arc::clone(&gate.limiter), lookup))
    };
    configs.iter().enumerate().map(create).collect()
}

struct Link {
    socket: UdpSocket,
    drops: Drops,
}

impl Link {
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
