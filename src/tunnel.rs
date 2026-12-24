//! Moves packets between a TUN device and a UDP socket.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{HandshakeInit, Packet, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

use crate::config::PeerConfig;
use crate::routing::{AllowedIps, PeerId};
use crate::tun::TunDevice;
use crate::{keys, log};

mod drops;
mod peer;

pub use drops::DropReason;
use drops::Drops;
use peer::{Opened, Peer};

/// Larger than any UDP datagram, so nothing is ever cut off.
const BUFFER_SIZE: usize = 65_536;
/// Room that encryption adds around a packet.
const ENCRYPTION_OVERHEAD: usize = 32;
const COOKIE_REPLY_SIZE: usize = 64;
/// Bounds one turn, so a flood on one side cannot starve the other side or the timers.
const PACKETS_PER_TURN: usize = 64;
/// Above this rate a sender must prove its address first. Each handshake is counted twice, once to
/// find its peer and once by that peer.
const HANDSHAKE_CHECKS_PER_SECOND: u64 = 100;
/// The protocol library gives each session one byte of the receiver index, the rest is the peer.
const SESSION_INDEX_BITS: u32 = 8;
const TICK_INTERVAL: Duration = Duration::from_millis(250);
const REPORT_INTERVAL: Duration = Duration::from_secs(10);

pub struct Tunnel<D> {
    device: D,
    link: Link,
    peers: Vec<Peer>,
    allowed_ips: AllowedIps,
    gate: Gate,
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
    ) -> Result<Self> {
        socket.set_nonblocking(true).context("cannot make the UDP socket non-blocking")?;
        let gate = Gate::new(private_key);
        ensure!(
            peers.iter().all(|peer| peer.public_key != gate.public_key),
            "a peer has this device's own public key"
        );
        Ok(Self {
            device,
            link: Link { socket, drops: Drops::default() },
            allowed_ips: collect_allowed_ips(peers),
            peers: create_peers(peers, &gate)?,
            gate,
            input: vec![0; BUFFER_SIZE].into(),
            output: vec![0; BUFFER_SIZE].into(),
            last_tick: Instant::now(),
            last_report: Instant::now(),
        })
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
        let ready = wait_until_readable(&self.device, &self.link.socket, timeout)?;
        if ready.device {
            self.send_device_packets().context("cannot read from the TUN interface")?;
        }
        if ready.socket {
            self.receive_datagrams();
        }
        if self.last_tick.elapsed() >= TICK_INTERVAL {
            self.last_tick = Instant::now();
            self.run_timers();
        }
        Ok(())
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
                        self.link.drops.count(reason);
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

fn create_peers(configs: &[PeerConfig], gate: &Gate) -> Result<Vec<Peer>> {
    let create = |(position, config)| {
        let index = u32::try_from(position).context("too many peers")?;
        Ok(Peer::new(config, gate.private_key.clone(), index, Arc::clone(&gate.limiter)))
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

/// Finds the peer a datagram belongs to, and slows down handshake floods before any costly work.
struct Gate {
    private_key: StaticSecret,
    public_key: PublicKey,
    limiter: Arc<RateLimiter>,
}

impl Gate {
    fn new(private_key: StaticSecret) -> Self {
        let public_key = keys::public_key_of(&private_key);
        let limiter = Arc::new(RateLimiter::new(&public_key, HANDSHAKE_CHECKS_PER_SECOND));
        Self { private_key, public_key, limiter }
    }

    fn identify(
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
        let position = usize::try_from(receiver_index >> SESSION_INDEX_BITS).ok()?;
        (position < peers.len()).then_some(PeerId(position))
    }

    fn find_initiator(&self, handshake: &HandshakeInit, peers: &[Peer]) -> Option<PeerId> {
        let initiator = parse_handshake_anon(&self.private_key, &self.public_key, handshake).ok()?;
        peers.iter().position(|peer| *peer.public_key.as_bytes() == initiator.peer_static_public).map(PeerId)
    }
}

struct Ready {
    device: bool,
    socket: bool,
}

fn wait_until_readable(device: &impl AsFd, socket: &UdpSocket, timeout: Duration) -> Result<Ready> {
    let mut waiting =
        [PollFd::new(device.as_fd(), PollFlags::POLLIN), PollFd::new(socket.as_fd(), PollFlags::POLLIN)];
    let timeout = PollTimeout::try_from(timeout).context("timeout is too long")?;
    match poll(&mut waiting, timeout) {
        Ok(_) => {
            // Error flags count as ready too: the read that follows reports the error itself.
            let [device, socket] =
                waiting.map(|entry| entry.revents().is_none_or(|events| !events.is_empty()));
            Ok(Ready { device, socket })
        }
        Err(Errno::EINTR) => Ok(Ready { device: false, socket: false }),
        Err(error) => Err(error).context("cannot wait for packets"),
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
