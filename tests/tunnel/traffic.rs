//! Two peers over loopback UDP, without root.

use std::net::{Ipv6Addr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::support::*;
use culvert_vpn::config::PeerConfig;
use culvert_vpn::drops::DropReason;
use culvert_vpn::keys::{self, SharedKey};
use culvert_vpn::routing::PeerId;
use culvert_vpn::tunnel::{Environment, Tunnel};

const ALICE_IP: [u8; 4] = [10, 7, 0, 1];
const BOB_IP: [u8; 4] = [10, 7, 0, 2];
const STRANGER_IP: [u8; 4] = [10, 7, 0, 99];
const ONLY_PEER: PeerId = PeerId(0);
const DATA_MESSAGE_TYPE: u8 = 4;

/// Alice knows Bob's address. Bob learns Alice's address from her handshake.
fn alice_and_bob() -> (Node, Node) {
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let bob = Node::new(&bob_key, &[peer(&alice_key, "10.7.0.1", None)]);
    let alice = Node::new(&alice_key, &[peer(&bob_key, "10.7.0.2", Some(bob.address))]);
    (alice, bob)
}

/// Alice reaches Bob through a socket that the test controls. The handshake is already done.
fn connected_through_middle() -> (Node, Node, UdpSocket) {
    let middle = middle_socket();
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let mut bob = Node::new(&bob_key, &[peer(&alice_key, "10.7.0.1", None)]);
    let bob_as_peer = peer(&bob_key, "10.7.0.2", Some(middle.local_addr().unwrap()));
    let mut alice = Node::new(&alice_key, &[bob_as_peer]);

    alice.write(&ipv4_packet(ALICE_IP, BOB_IP, b"start"));
    alice.settle();
    forward(&middle, &mut bob);
    forward(&middle, &mut alice);
    forward_until_packet(&middle, &mut bob);
    (alice, bob, middle)
}

fn forward(middle: &UdpSocket, receiver: &mut Node) {
    middle.send_to(&receive_from(middle), receiver.address).unwrap();
    receiver.settle();
}

fn forward_until_packet(middle: &UdpSocket, receiver: &mut Node) -> Vec<u8> {
    loop {
        forward(middle, receiver);
        if let Some(packet) = receiver.read() {
            return packet;
        }
    }
}

/// Encrypts a packet at Alice and returns the datagram that would travel to Bob.
fn sealed_by_alice(alice: &mut Node, middle: &UdpSocket, packet: &[u8]) -> Vec<u8> {
    alice.write(packet);
    alice.settle();
    let datagram = receive_from(middle);
    assert_eq!(datagram[0], DATA_MESSAGE_TYPE);
    datagram
}

#[test]
fn packets_travel_in_both_directions() {
    let (mut alice, mut bob) = alice_and_bob();
    deliver(&mut alice, &mut bob, &ipv4_packet(ALICE_IP, BOB_IP, b"hello"));
    deliver(&mut bob, &mut alice, &ipv4_packet(BOB_IP, ALICE_IP, b"hello back"));
}

#[test]
fn both_address_families_travel_and_ipv6_sources_are_checked_too() {
    let [alice_v6, bob_v6, stranger_v6] = ["fd00::1", "fd00::2", "fd00::99"].map(|ip| ip.parse().unwrap());
    let with_ipv6 = |mut peer: PeerConfig, address: Ipv6Addr| {
        peer.allowed_ips.push(address.to_string().parse().unwrap());
        peer
    };
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let mut bob = Node::new(&bob_key, &[with_ipv6(peer(&alice_key, "10.7.0.1", None), alice_v6)]);
    let bob_as_peer = with_ipv6(peer(&bob_key, "10.7.0.2", Some(bob.address)), bob_v6);
    let mut alice = Node::new(&alice_key, &[bob_as_peer]);

    deliver(&mut alice, &mut bob, &ipv4_packet(ALICE_IP, BOB_IP, b"over IPv4"));
    alice.write(&ipv6_packet(stranger_v6, bob_v6, b"spoofed"));
    deliver(&mut alice, &mut bob, &ipv6_packet(alice_v6, bob_v6, b"over IPv6"));
    deliver(&mut bob, &mut alice, &ipv6_packet(bob_v6, alice_v6, b"answer"));
    assert_eq!(bob.tunnel.dropped(DropReason::SourceNotAllowed), 1);
}

#[test]
fn packets_queued_before_the_handshake_all_arrive() {
    let (mut alice, mut bob) = alice_and_bob();
    let packets: Vec<_> = (0..5).map(|number| ipv4_packet(ALICE_IP, BOB_IP, &[number])).collect();
    packets.iter().for_each(|packet| alice.write(packet));
    for packet in &packets {
        assert_eq!(&wait_for_packet(&mut bob, &mut alice, Duration::from_secs(5)), packet);
    }
}

#[test]
fn payload_is_not_visible_on_the_wire() {
    let (mut alice, _bob, middle) = connected_through_middle();
    let secret = b"a recognizable payload";
    let datagram = sealed_by_alice(&mut alice, &middle, &ipv4_packet(ALICE_IP, BOB_IP, secret));
    assert!(!datagram.windows(secret.len()).any(|window| window == secret));
}

#[test]
fn source_address_outside_allowed_ips_is_dropped() {
    let (mut alice, mut bob) = alice_and_bob();
    alice.write(&ipv4_packet(STRANGER_IP, BOB_IP, b"spoofed"));
    let allowed = ipv4_packet(ALICE_IP, BOB_IP, b"allowed");
    deliver(&mut alice, &mut bob, &allowed);
    assert_eq!(bob.tunnel.dropped(DropReason::SourceNotAllowed), 1);
}

#[test]
fn a_peer_cannot_use_the_address_of_another_peer() {
    let (alice_key, bob_key, carol_key) = (keys::generate(), keys::generate(), keys::generate());
    let mut bob =
        Node::new(&bob_key, &[peer(&alice_key, "10.7.0.1", None), peer(&carol_key, "10.7.0.3", None)]);
    let mut carol = Node::new(&carol_key, &[peer(&bob_key, "10.7.0.2", Some(bob.address))]);

    carol.write(&ipv4_packet(ALICE_IP, BOB_IP, b"I am Alice"));
    deliver(&mut carol, &mut bob, &ipv4_packet([10, 7, 0, 3], BOB_IP, b"I am Carol"));
    assert_eq!(bob.tunnel.dropped(DropReason::SourceNotAllowed), 1);
}

#[test]
fn destination_without_a_peer_is_dropped() {
    let (mut alice, _bob) = alice_and_bob();
    alice.write(&ipv4_packet(ALICE_IP, STRANGER_IP, b"lost"));
    alice.settle();
    assert_eq!(alice.tunnel.dropped(DropReason::NoPeerForDestination), 1);
}

#[test]
fn peer_that_never_connected_cannot_be_reached() {
    let (_alice, mut bob) = alice_and_bob();
    bob.write(&ipv4_packet(BOB_IP, ALICE_IP, b"too early"));
    bob.settle();
    assert_eq!(bob.tunnel.dropped(DropReason::PeerAddressUnknown), 1);
}

#[test]
fn replayed_packet_is_delivered_once() {
    let (mut alice, mut bob, middle) = connected_through_middle();
    let packet = ipv4_packet(ALICE_IP, BOB_IP, b"pay once");
    let datagram = sealed_by_alice(&mut alice, &middle, &packet);

    middle.send_to(&datagram, bob.address).unwrap();
    middle.send_to(&datagram, bob.address).unwrap();
    bob.settle();
    assert_eq!(bob.read(), Some(packet));
    assert_eq!(bob.read(), None);
    assert_eq!(bob.tunnel.dropped(DropReason::Replayed), 1);
}

/// Bob has just accepted Alice's handshake, which arrived through the middle socket.
fn bob_with_captured_handshake() -> (Node, UdpSocket, Vec<u8>) {
    let middle = middle_socket();
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let mut bob = Node::new(&bob_key, &[peer(&alice_key, "10.7.0.1", None)]);
    let bob_as_peer = peer(&bob_key, "10.7.0.2", Some(middle.local_addr().unwrap()));
    let mut alice = Node::new(&alice_key, &[bob_as_peer]);
    alice.write(&ipv4_packet(ALICE_IP, BOB_IP, b"start"));
    alice.settle();
    let handshake = receive_from(&middle);
    middle.send_to(&handshake, bob.address).unwrap();
    bob.settle();
    (bob, middle, handshake)
}

#[test]
fn replayed_handshake_is_refused() {
    let (mut bob, middle, handshake) = bob_with_captured_handshake();
    loopback_socket().send_to(&handshake, bob.address).unwrap();
    bob.settle();
    assert_eq!(bob.tunnel.dropped(DropReason::Replayed), 1);
    assert_eq!(bob.tunnel.peer_endpoint(ONLY_PEER), Some(middle.local_addr().unwrap()));
}

#[test]
fn reordered_packets_are_both_delivered() {
    let (mut alice, mut bob, middle) = connected_through_middle();
    let (first, second) = (ipv4_packet(ALICE_IP, BOB_IP, b"1"), ipv4_packet(ALICE_IP, BOB_IP, b"2"));
    let first_datagram = sealed_by_alice(&mut alice, &middle, &first);
    let second_datagram = sealed_by_alice(&mut alice, &middle, &second);

    middle.send_to(&second_datagram, bob.address).unwrap();
    middle.send_to(&first_datagram, bob.address).unwrap();
    bob.settle();
    assert_eq!((bob.read(), bob.read()), (Some(second), Some(first)));
}

#[test]
fn replies_follow_a_peer_to_its_new_address() {
    let (mut alice, mut bob, old_place) = connected_through_middle();
    let new_place = middle_socket();
    let datagram = sealed_by_alice(&mut alice, &old_place, &ipv4_packet(ALICE_IP, BOB_IP, b"moved"));
    new_place.send_to(&datagram, bob.address).unwrap();
    bob.settle();
    assert_eq!(bob.tunnel.peer_endpoint(ONLY_PEER), Some(new_place.local_addr().unwrap()));

    let reply = ipv4_packet(BOB_IP, ALICE_IP, b"found you");
    bob.write(&reply);
    bob.settle();
    new_place.send_to(&receive_from(&new_place), alice.address).unwrap();
    alice.settle();
    assert_eq!(alice.read(), Some(reply));
}

#[test]
fn unauthentic_packets_do_not_move_a_peer() {
    let (mut alice, mut bob, middle) = connected_through_middle();
    let datagram = sealed_by_alice(&mut alice, &middle, &ipv4_packet(ALICE_IP, BOB_IP, b"original"));
    let mut forged = datagram.clone();
    *forged.last_mut().unwrap() ^= 1;

    let attacker = loopback_socket();
    attacker.send_to(&forged, bob.address).unwrap();
    bob.settle();
    assert_eq!(bob.read(), None);
    assert_eq!(bob.tunnel.dropped(DropReason::Invalid), 1);

    middle.send_to(&datagram, bob.address).unwrap();
    attacker.send_to(&datagram, bob.address).unwrap();
    bob.settle();
    assert_eq!(bob.tunnel.dropped(DropReason::Replayed), 1);
    assert_eq!(bob.tunnel.peer_endpoint(ONLY_PEER), Some(middle.local_addr().unwrap()));
}

#[test]
fn garbage_datagrams_do_not_disturb_the_tunnel() {
    let (mut alice, mut bob) = alice_and_bob();
    let attacker = loopback_socket();
    let well_formed_but_unknown = [&[DATA_MESSAGE_TYPE, 0, 0, 0][..], &[0xff; 60]].concat();
    for garbage in [&[][..], &[1], &[0; 148], &[0xff; 1500], &[DATA_MESSAGE_TYPE, 0, 0, 0]] {
        attacker.send_to(garbage, bob.address).unwrap();
    }
    attacker.send_to(&well_formed_but_unknown, bob.address).unwrap();
    bob.settle();
    assert_eq!(bob.tunnel.dropped(DropReason::Invalid), 5);
    assert_eq!(bob.tunnel.dropped(DropReason::UnknownPeer), 1);
    deliver(&mut alice, &mut bob, &ipv4_packet(ALICE_IP, BOB_IP, b"still works"));
}

#[test]
fn unlisted_key_cannot_connect() {
    let (_alice, mut bob) = alice_and_bob();
    let (stranger_key, bob_key_guess) = (keys::generate(), keys::generate());
    let bob_as_peer = peer(&bob_key_guess, "10.7.0.2", Some(bob.address));
    let mut stranger = Node::new(&stranger_key, &[bob_as_peer]);
    stranger.write(&ipv4_packet(ALICE_IP, BOB_IP, b"let me in"));
    stranger.settle();
    bob.settle();
    assert_eq!(bob.tunnel.dropped(DropReason::Invalid), 1, "wrong server key");

    let bob_key = keys::generate();
    let mut bob = Node::new(&bob_key, &[peer(&keys::generate(), "10.7.0.1", None)]);
    let mut stranger = Node::new(&stranger_key, &[peer(&bob_key, "10.7.0.2", Some(bob.address))]);
    stranger.write(&ipv4_packet(ALICE_IP, BOB_IP, b"let me in"));
    stranger.settle();
    bob.settle();
    assert_eq!(bob.tunnel.dropped(DropReason::UnknownPeer), 1, "right server key, unlisted client");
    assert_eq!(bob.read(), None);
}

#[test]
fn handshake_flood_is_answered_with_cookies_and_does_not_move_the_peer() {
    const FLOOD: usize = 150;
    const COOKIE_REPLY_TYPE: u8 = 3;
    let (mut bob, middle, handshake) = bob_with_captured_handshake();
    let attacker = middle_socket();
    for _ in 0..FLOOD {
        attacker.send_to(&handshake, bob.address).unwrap();
        bob.turn();
    }
    assert!(bob.tunnel.dropped(DropReason::HandshakeLimit) > 0);
    assert_eq!(receive_from(&attacker)[0], COOKIE_REPLY_TYPE);
    assert_eq!(bob.tunnel.peer_endpoint(ONLY_PEER), Some(middle.local_addr().unwrap()));
}

#[test]
fn sender_inside_the_tunnel_network_is_refused() {
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let mut bob = Node::new(&bob_key, &[peer(&alice_key, "127.0.0.0/8", None)]);
    let mut alice = Node::new(&alice_key, &[peer(&bob_key, "10.7.0.2", Some(bob.address))]);
    alice.write(&ipv4_packet(ALICE_IP, BOB_IP, b"loop"));
    alice.settle();
    bob.settle();
    assert_eq!(bob.tunnel.dropped(DropReason::SenderInsideTunnel), 1);
}

#[test]
fn handshake_is_retried_until_the_peer_starts() {
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let bob_socket = loopback_socket();
    let bob_address = bob_socket.local_addr().unwrap();
    let mut alice = Node::new(&alice_key, &[peer(&bob_key, "10.7.0.2", Some(bob_address))]);
    let packet = ipv4_packet(ALICE_IP, BOB_IP, b"patient");
    alice.write(&packet);
    alice.settle();
    receive_from(&bob_socket);

    let mut bob = Node::on_socket(bob_socket, &bob_key, &[peer(&alice_key, "10.7.0.1", None)]);
    assert_eq!(wait_for_packet(&mut bob, &mut alice, Duration::from_secs(10)), packet);
}

#[test]
fn restarted_peer_is_accepted_again() {
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let mut bob = Node::new(&bob_key, &[peer(&alice_key, "10.7.0.1", None)]);
    let start_alice = || Node::new(&alice_key, &[peer(&bob_key, "10.7.0.2", Some(bob.address))]);
    let (mut first_run, mut second_run) = (start_alice(), start_alice());
    deliver(&mut first_run, &mut bob, &ipv4_packet(ALICE_IP, BOB_IP, b"first run"));
    drop(first_run);
    deliver(&mut second_run, &mut bob, &ipv4_packet(ALICE_IP, BOB_IP, b"second run"));
}

#[test]
fn keepalive_connects_without_traffic_and_run_stops_on_request() {
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let mut bob = Node::new(&bob_key, &[peer(&alice_key, "10.7.0.1", None)]);
    let bob_as_peer = keeping_alive(peer(&bob_key, "10.7.0.2", Some(bob.address)), 25);
    let mut alice = Node::new(&alice_key, &[bob_as_peer]);
    let alice_address = alice.address;
    let stop = Arc::new(AtomicBool::new(false));
    let alice_stop = Arc::clone(&stop);
    let running = thread::spawn(move || alice.tunnel.run(&alice_stop));

    let deadline = Instant::now() + Duration::from_secs(5);
    while bob.tunnel.peer_endpoint(ONLY_PEER).is_none() && Instant::now() < deadline {
        bob.turn();
    }
    assert_eq!(bob.tunnel.peer_endpoint(ONLY_PEER), Some(alice_address));

    stop.store(true, Ordering::Relaxed);
    let stopping_since = Instant::now();
    running.join().unwrap().unwrap();
    assert!(stopping_since.elapsed() < Duration::from_secs(2));
}

/// Runs Alice's real loop in a thread while the returned socket stands in for Bob.
fn run_alice_against_silent_bob(running_time: Duration) -> Vec<Duration> {
    let bob_socket = loopback_socket();
    bob_socket.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let bob_as_peer = peer(&keys::generate(), "10.7.0.2", Some(bob_socket.local_addr().unwrap()));
    let mut alice = Node::new(&keys::generate(), &[bob_as_peer]);
    let stop = Arc::new(AtomicBool::new(false));
    let alice_stop = Arc::clone(&stop);
    let running = thread::spawn(move || alice.tunnel.run(&alice_stop));

    let started = Instant::now();
    let mut arrivals = Vec::new();
    while started.elapsed() < running_time {
        if bob_socket.recv(&mut [0; 2048]).is_ok() {
            arrivals.push(started.elapsed());
        }
    }
    stop.store(true, Ordering::Relaxed);
    running.join().unwrap().unwrap();
    arrivals
}

#[test]
fn a_known_endpoint_is_contacted_at_start_without_keepalive() {
    assert_eq!(run_alice_against_silent_bob(Duration::from_secs(1)).len(), 1);
}

#[test]
#[ignore = "takes 110 seconds"]
fn an_unreachable_peer_is_left_alone_after_the_protocol_limit() {
    let arrivals = run_alice_against_silent_bob(Duration::from_secs(110));
    assert!((10..=20).contains(&arrivals.len()), "{arrivals:?}");
    assert!(arrivals.iter().all(|arrival| *arrival < Duration::from_secs(95)), "{arrivals:?}");
}

#[test]
fn own_public_key_is_refused_as_a_peer() {
    let key = keys::generate();
    let device = fake_tun();
    let result = Tunnel::new(
        device,
        loopback_socket(),
        key.clone(),
        &[peer(&key, "10.7.0.2", None)],
        Environment::system(),
    );
    assert!(result.err().unwrap().to_string().contains("own public key"));
}

#[test]
fn preshared_key_must_be_the_same_on_both_sides() {
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let shared = keys::generate_shared();
    let with = |peer: PeerConfig, key: &SharedKey| PeerConfig { preshared_key: Some(key.clone()), ..peer };
    let mut bob = Node::new(&bob_key, &[with(peer(&alice_key, "10.7.0.1", None), &shared)]);
    let to_bob = peer(&bob_key, "10.7.0.2", Some(bob.address));
    let packet = ipv4_packet([10, 7, 0, 1], [10, 7, 0, 2], b"secret");

    let mut stranger = Node::new(&alice_key, &[with(to_bob.clone(), &keys::generate_shared())]);
    stranger.write(&packet);
    for _ in 0..5 {
        stranger.settle();
        bob.settle();
    }
    assert_eq!(bob.read(), None);
    assert!(stranger.tunnel.dropped(DropReason::Invalid) > 0);

    let mut alice = Node::new(&alice_key, &[with(to_bob, &shared)]);
    deliver(&mut alice, &mut bob, &packet);
}
