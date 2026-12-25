//! A tunnel whose TUN device is a socket pair, driven by hand over loopback UDP.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::num::NonZeroU16;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixDatagram;
use std::time::{Duration, Instant};

use boringtun::x25519::StaticSecret;
use culvert_vpn::config::PeerConfig;
use culvert_vpn::endpoint::Endpoint;
use culvert_vpn::keys;
use culvert_vpn::routing::PeerId;
use culvert_vpn::tun::TunDevice;
use culvert_vpn::tunnel::{Environment, Tunnel};

const PATIENCE: Duration = Duration::from_secs(5);
const TURN: Duration = Duration::from_millis(5);
/// Long enough for a loopback datagram that was already sent to be handled.
const SETTLE_TURNS: usize = 10;
const IPV4_HEADER_LENGTH: usize = 20;
const MAX_TEST_PACKET: usize = 2048;

pub struct FakeTun(UnixDatagram);

impl AsFd for FakeTun {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl TunDevice for FakeTun {
    fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.recv(buffer)
    }

    fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.0.send(packet).map(|_| ())
    }
}

/// A running side of the tunnel together with the applications behind its interface.
pub struct Node {
    pub tunnel: Tunnel<FakeTun>,
    pub address: SocketAddr,
    applications: UnixDatagram,
}

impl Node {
    pub fn new(private_key: &StaticSecret, peers: &[PeerConfig]) -> Self {
        Self::on_socket(loopback_socket(), private_key, peers)
    }

    pub fn on_socket(socket: UdpSocket, private_key: &StaticSecret, peers: &[PeerConfig]) -> Self {
        Self::in_environment(socket, private_key, peers, Environment::system())
    }

    pub fn in_environment(
        socket: UdpSocket,
        private_key: &StaticSecret,
        peers: &[PeerConfig],
        environment: Environment,
    ) -> Self {
        let address = socket.local_addr().unwrap();
        let (applications, device) = UnixDatagram::pair().unwrap();
        applications.set_nonblocking(true).unwrap();
        device.set_nonblocking(true).unwrap();
        let tunnel = Tunnel::new(FakeTun(device), socket, private_key.clone(), peers, environment).unwrap();
        Self { tunnel, address, applications }
    }

    /// Where this node currently sends packets for its first peer.
    pub fn peer_address(&self) -> Option<SocketAddr> {
        self.tunnel.peer_endpoint(PeerId(0))
    }

    pub fn write(&self, packet: &[u8]) {
        self.applications.send(packet).unwrap();
    }

    pub fn read(&self) -> Option<Vec<u8>> {
        let mut buffer = [0; MAX_TEST_PACKET];
        self.applications.recv(&mut buffer).ok().map(|length| buffer[..length].to_vec())
    }

    pub fn turn(&mut self) {
        self.tunnel.step(TURN).unwrap();
    }

    pub fn settle(&mut self) {
        (0..SETTLE_TURNS).for_each(|_| self.turn());
    }
}

pub fn loopback_socket() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
}

/// A socket that sits between two nodes and gives up instead of blocking a test forever.
pub fn middle_socket() -> UdpSocket {
    let socket = loopback_socket();
    socket.set_read_timeout(Some(PATIENCE)).unwrap();
    socket
}

pub fn receive_from(socket: &UdpSocket) -> Vec<u8> {
    let mut buffer = [0; MAX_TEST_PACKET];
    let length = socket.recv(&mut buffer).expect("no datagram arrived");
    buffer[..length].to_vec()
}

pub fn peer(private_key: &StaticSecret, allowed_ip: &str, endpoint: Option<SocketAddr>) -> PeerConfig {
    PeerConfig {
        name: None,
        public_key: keys::public_key_of(private_key),
        allowed_ips: vec![allowed_ip.parse().unwrap()],
        endpoint: endpoint.map(Endpoint::Address),
        keepalive_seconds: None,
        preshared_key_file: None,
        preshared_key: None,
    }
}

pub fn keeping_alive(peer: PeerConfig, seconds: u16) -> PeerConfig {
    PeerConfig { keepalive_seconds: NonZeroU16::new(seconds), ..peer }
}

/// Runs both nodes in turns until a packet comes out of `receiver`.
pub fn wait_for_packet(receiver: &mut Node, other: &mut Node, patience: Duration) -> Vec<u8> {
    let deadline = Instant::now() + patience;
    while Instant::now() < deadline {
        other.turn();
        receiver.turn();
        if let Some(packet) = receiver.read() {
            return packet;
        }
    }
    panic!("no packet arrived within {patience:?}");
}

pub fn deliver(sender: &mut Node, receiver: &mut Node, packet: &[u8]) {
    sender.write(packet);
    assert_eq!(wait_for_packet(receiver, sender, PATIENCE), packet);
}

/// An IPv4 packet with an experimental protocol number and the given payload.
pub fn ipv4_packet(source: [u8; 4], destination: [u8; 4], payload: &[u8]) -> Vec<u8> {
    const VERSION_AND_HEADER_WORDS: u8 = 0x45;
    const TIME_TO_LIVE: u8 = 64;
    const EXPERIMENTAL_PROTOCOL: u8 = 253;
    let length = u16::try_from(IPV4_HEADER_LENGTH + payload.len()).unwrap();
    let mut packet = vec![VERSION_AND_HEADER_WORDS, 0];
    packet.extend(length.to_be_bytes());
    packet.extend([0, 0, 0, 0, TIME_TO_LIVE, EXPERIMENTAL_PROTOCOL, 0, 0]);
    packet.extend(source);
    packet.extend(destination);
    packet.extend(payload);
    packet
}

/// An IPv6 packet without a next header.
pub fn ipv6_packet(source: Ipv6Addr, destination: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    const VERSION: u8 = 0x60;
    const NO_NEXT_HEADER: u8 = 59;
    const HOP_LIMIT: u8 = 64;
    let mut packet = vec![VERSION, 0, 0, 0];
    packet.extend(u16::try_from(payload.len()).unwrap().to_be_bytes());
    packet.extend([NO_NEXT_HEADER, HOP_LIMIT]);
    packet.extend(source.octets());
    packet.extend(destination.octets());
    packet.extend(payload);
    packet
}

pub fn fake_tun() -> FakeTun {
    FakeTun(UnixDatagram::unbound().unwrap())
}
