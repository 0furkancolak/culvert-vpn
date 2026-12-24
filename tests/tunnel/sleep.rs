//! Waking up, simulated with a clock that jumps. No device is put to sleep.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use culvert_vpn::endpoint::Endpoint;
use culvert_vpn::keys;
use culvert_vpn::tunnel::Environment;

use crate::support::*;

const ALICE_IP: [u8; 4] = [10, 7, 0, 1];
const BOB_IP: [u8; 4] = [10, 7, 0, 2];

#[derive(Clone, Default)]
struct FakeClock(Arc<Mutex<Duration>>);

impl FakeClock {
    fn advance(&self, time: Duration) {
        *self.0.lock().unwrap() += time;
    }

    fn environment(&self) -> Environment {
        let time = Arc::clone(&self.0);
        Environment { clock: Box::new(move || *time.lock().unwrap()), ..Environment::system() }
    }
}

#[test]
fn waking_up_starts_a_new_handshake_at_once() {
    const HANDSHAKE_INITIATION_TYPE: u8 = 1;
    let middle = middle_socket();
    let clock = FakeClock::default();
    let bob_as_peer = peer(&keys::generate(), "10.7.0.2", Some(middle.local_addr().unwrap()));
    let mut alice =
        Node::in_environment(loopback_socket(), &keys::generate(), &[bob_as_peer], clock.environment());
    alice.settle();
    clock.advance(Duration::from_secs(1));
    alice.settle();
    middle.set_nonblocking(true).unwrap();
    assert!(middle.recv(&mut [0; 2048]).is_err(), "an ordinary second caused a handshake");
    middle.set_nonblocking(false).unwrap();

    clock.advance(Duration::from_secs(3600));
    alice.turn();
    assert_eq!(receive_from(&middle)[0], HANDSHAKE_INITIATION_TYPE);
}

#[test]
fn traffic_reaches_a_peer_that_forgot_the_session_during_the_sleep() {
    let clock = FakeClock::default();
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let alice_as_peer = peer(&alice_key, "10.7.0.1", None);
    let bob_socket = loopback_socket();
    let bob_socket_after_restart = bob_socket.try_clone().unwrap();
    let mut bob = Node::on_socket(bob_socket, &bob_key, std::slice::from_ref(&alice_as_peer));
    let bob_as_peer = peer(&bob_key, "10.7.0.2", Some(bob.address));
    let mut alice = Node::in_environment(loopback_socket(), &alice_key, &[bob_as_peer], clock.environment());
    deliver(&mut alice, &mut bob, &ipv4_packet(ALICE_IP, BOB_IP, b"before"));

    drop(bob);
    let mut bob = Node::on_socket(bob_socket_after_restart, &bob_key, &[alice_as_peer]);
    clock.advance(Duration::from_secs(3600));
    for _ in 0..10 {
        alice.turn();
        bob.turn();
    }
    deliver(&mut alice, &mut bob, &ipv4_packet(ALICE_IP, BOB_IP, b"after"));
}

#[test]
fn name_is_looked_up_again_after_a_sleep() {
    let clock = FakeClock::default();
    let lookups = Arc::new(Mutex::new(0));
    let counter = Arc::clone(&lookups);
    let middle = middle_socket();
    let address = middle.local_addr().unwrap();
    let environment = Environment {
        lookup: Arc::new(move |_| {
            *counter.lock().unwrap() += 1;
            Ok(vec![address])
        }),
        ..clock.environment()
    };
    let mut bob_by_name = peer(&keys::generate(), "10.7.0.2", None);
    bob_by_name.endpoint = Some("bob.test:7000".parse::<Endpoint>().unwrap());
    let mut alice = Node::in_environment(loopback_socket(), &keys::generate(), &[bob_by_name], environment);
    while alice.peer_address().is_none() {
        alice.turn();
    }
    assert_eq!(*lookups.lock().unwrap(), 1);

    clock.advance(Duration::from_secs(3600));
    for _ in 0..100 {
        alice.turn();
    }
    assert_eq!(*lookups.lock().unwrap(), 2);
}
