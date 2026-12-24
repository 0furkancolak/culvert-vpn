//! Asking a running tunnel about its peers.

use std::io::Read;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Instant;

use culvert_vpn::keys;
use culvert_vpn::status::client::read_all;
use culvert_vpn::status::server::StatusServer;

use crate::support::*;

const ALICE_IP: [u8; 4] = [10, 7, 0, 1];
const BOB_IP: [u8; 4] = [10, 7, 0, 2];

#[test]
fn status_counts_traffic_and_knows_the_session() {
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let mut bob = Node::new(&bob_key, &[peer(&alice_key, "10.7.0.1", None)]);
    let mut alice = Node::new(&alice_key, &[peer(&bob_key, "10.7.0.2", Some(bob.address))]);
    let before = bob.tunnel.status();
    assert_eq!((&before.peers[0].endpoint, before.peers[0].last_handshake_seconds), (&None, None));

    let packet = ipv4_packet(ALICE_IP, BOB_IP, b"counted");
    deliver(&mut alice, &mut bob, &packet);
    let after = bob.tunnel.status();
    assert_eq!(after.public_key, keys::encode_public_key(&keys::public_key_of(&bob_key)));
    assert_eq!(after.peers[0].endpoint, Some(alice.address.to_string()));
    assert_eq!(after.peers[0].received_bytes, packet.len() as u64);
    assert!(after.peers[0].last_handshake_seconds.is_some());
    assert_eq!(alice.tunnel.status().peers[0].sent_bytes, packet.len() as u64);
}

#[test]
fn running_tunnel_answers_even_while_another_client_stays_silent() {
    let parent = tempfile::tempdir().unwrap();
    let directory = parent.path().join("run");
    let key = keys::generate();
    let mut node = Node::new(&key, &[peer(&keys::generate(), "10.7.0.2", None)]);
    node.tunnel.serve_status(StatusServer::start(&directory, "vpn0", &[]).unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let node_stop = Arc::clone(&stop);
    let running = thread::spawn(move || node.tunnel.run(&node_stop));

    let socket = std::fs::read_dir(&directory).unwrap().next().unwrap().unwrap().path();
    let _silent = UnixStream::connect(&socket).unwrap();
    let started = Instant::now();
    let tunnels = read_all(&directory).unwrap();
    assert!(started.elapsed().as_secs() < 2);
    assert_eq!(tunnels[0].interface, "vpn0");

    let mut document = String::new();
    UnixStream::connect(&socket).unwrap().read_to_string(&mut document).unwrap();
    let private_key = base64_of(&key.to_bytes());
    assert!(document.contains("public_key") && !document.contains(&private_key));

    stop.store(true, Ordering::Relaxed);
    running.join().unwrap().unwrap();
    assert!(!socket.exists(), "the socket was left behind");
}

fn base64_of(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::prelude::BASE64_STANDARD.encode(bytes)
}
