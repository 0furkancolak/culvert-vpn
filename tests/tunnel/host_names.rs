//! Peers that are known by a host name. The lookups are answered by the test.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::support::*;
use boringtun::x25519::StaticSecret;
use culvert_vpn::keys;
use culvert_vpn::tunnel::Environment;
use culvert_vpn::tunnel::resolver::LookupResult;

const ALICE_IP: [u8; 4] = [10, 7, 0, 1];
const BOB_IP: [u8; 4] = [10, 7, 0, 2];
const CAROL_IP: [u8; 4] = [10, 7, 0, 3];

fn environment(answer: impl Fn() -> LookupResult + Send + Sync + 'static) -> Environment {
    Environment { lookup: Arc::new(move |_| answer()), ..Environment::system() }
}

fn alice_who_looks_up_bob(
    alice_key: &StaticSecret,
    bob_key: &StaticSecret,
    environment: Environment,
) -> Node {
    let mut bob_by_name = peer(bob_key, "10.7.0.2", None);
    bob_by_name.endpoint = Some("bob.test:51820".parse().unwrap());
    Node::in_environment(loopback_socket(), alice_key, &[bob_by_name], environment)
}

#[test]
fn name_is_looked_up_again_until_it_works() {
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let mut bob = Node::new(&bob_key, &[peer(&alice_key, "10.7.0.1", None)]);
    let bob_address = bob.address;
    let failures_left = Mutex::new(2);
    let mut alice = alice_who_looks_up_bob(
        &alice_key,
        &bob_key,
        environment(move || {
            let mut failures_left = failures_left.lock().unwrap();
            if *failures_left > 0 {
                *failures_left -= 1;
                return Err(io::Error::other("no such name"));
            }
            Ok(vec![bob_address])
        }),
    );

    // The handshake starts by itself, and traffic flows once it is done.
    let deadline = Instant::now() + Duration::from_secs(10);
    while bob.peer_address().is_none() && Instant::now() < deadline {
        alice.turn();
        bob.turn();
    }
    deliver(&mut alice, &mut bob, &ipv4_packet(ALICE_IP, BOB_IP, b"found"));
}

#[test]
fn slow_lookup_does_not_hold_up_other_peers() {
    let (alice_key, bob_key, carol_key) = (keys::generate(), keys::generate(), keys::generate());
    let mut carol = Node::new(&carol_key, &[peer(&alice_key, "10.7.0.1", None)]);
    let mut bob_by_name = peer(&bob_key, "10.7.0.2", None);
    bob_by_name.endpoint = Some("bob.test:51820".parse().unwrap());
    let carol_as_peer = peer(&carol_key, "10.7.0.3", Some(carol.address));
    let slow = environment(|| {
        thread::sleep(Duration::from_secs(3));
        Err(io::Error::other("timed out"))
    });
    let mut alice = Node::in_environment(loopback_socket(), &alice_key, &[bob_by_name, carol_as_peer], slow);

    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(400) {
        alice.turn();
    }
    deliver(&mut alice, &mut carol, &ipv4_packet(ALICE_IP, CAROL_IP, b"no waiting"));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn unusable_addresses_are_not_contacted() {
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let outside_loopback: SocketAddr = "192.0.2.1:51820".parse().unwrap();
    let mut alice =
        alice_who_looks_up_bob(&alice_key, &bob_key, environment(move || Ok(vec![outside_loopback])));
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(1) {
        alice.turn();
    }
    assert_eq!(alice.peer_address(), None);
}

#[test]
fn lost_peer_is_found_at_the_new_address_of_its_name() {
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let alice_as_peer = peer(&alice_key, "10.7.0.1", None);
    let mut old_bob = Node::new(&bob_key, std::slice::from_ref(&alice_as_peer));
    let address_of_name = Arc::new(Mutex::new(old_bob.address));
    let current_address = Arc::clone(&address_of_name);
    let mut alice = alice_who_looks_up_bob(
        &alice_key,
        &bob_key,
        environment(move || Ok(vec![*current_address.lock().unwrap()])),
    );
    while alice.peer_address().is_none() {
        alice.turn();
    }
    deliver(&mut alice, &mut old_bob, &ipv4_packet(ALICE_IP, BOB_IP, b"old place"));

    drop(old_bob);
    let mut new_bob = Node::new(&bob_key, &[alice_as_peer]);
    *address_of_name.lock().unwrap() = new_bob.address;
    let deadline = Instant::now() + Duration::from_secs(30);
    while alice.peer_address() != Some(new_bob.address) {
        assert!(Instant::now() < deadline, "the name was never looked up again");
        alice.write(&ipv4_packet(ALICE_IP, BOB_IP, b"lost"));
        alice.settle();
    }
    // Packets sealed for the session with the old Bob are lost, so the application repeats itself.
    while new_bob.read().is_none() {
        assert!(Instant::now() < deadline, "no traffic reached the new address");
        alice.write(&ipv4_packet(ALICE_IP, BOB_IP, b"new place"));
        alice.settle();
        new_bob.settle();
    }
}
