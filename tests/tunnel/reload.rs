//! Changing the peers of a running tunnel, and knowing them again after a restart.

use std::time::Duration;

use culvert_vpn::config::PeerConfig;
use culvert_vpn::endpoint::Endpoint;
use culvert_vpn::keys;

use crate::support::*;

const ALICE_IP: [u8; 4] = [10, 7, 0, 1];
const BOB_IP: [u8; 4] = [10, 7, 0, 2];
const CAROL_IP: [u8; 4] = [10, 7, 0, 3];
const PATIENCE: Duration = Duration::from_secs(3);

#[test]
fn unchanged_peer_keeps_its_session_while_others_come_and_go() {
    let [alice_key, bob_key, carol_key, dave_key] = [(); 4].map(|()| keys::generate());
    let to_alice = |address| [peer(&alice_key, "10.7.0.1", Some(address))];
    let mut alice =
        Node::new(&alice_key, &[peer(&dave_key, "10.7.0.4", None), peer(&bob_key, "10.7.0.2", None)]);
    let mut bob = Node::new(&bob_key, &to_alice(alice.address));
    deliver(&mut bob, &mut alice, &ipv4_packet(BOB_IP, ALICE_IP, b"before"));

    // Bob moves to another position in the list, Dave leaves and Carol joins.
    let peers = [peer(&bob_key, "10.7.0.2", None), peer(&carol_key, "10.7.0.3", None)];
    alice.tunnel.replace_peers(&peers).unwrap();
    let packet = ipv4_packet(BOB_IP, ALICE_IP, b"one datagram");
    bob.write(&packet);
    bob.turn();
    alice.turn();
    assert_eq!(alice.read(), Some(packet), "a new handshake was needed");
    let back = ipv4_packet(ALICE_IP, BOB_IP, b"and back");
    alice.write(&back);
    alice.turn();
    bob.turn();
    assert_eq!(bob.read(), Some(back), "a new handshake was needed");

    let mut carol = Node::new(&carol_key, &to_alice(alice.address));
    deliver(&mut carol, &mut alice, &ipv4_packet(CAROL_IP, ALICE_IP, b"new device"));
}

#[test]
fn removed_peer_is_a_stranger_and_new_allowed_ips_apply_at_once() {
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let mut alice = Node::new(&alice_key, &[peer(&bob_key, "10.7.0.2", None)]);
    let mut bob = Node::new(&bob_key, &[peer(&alice_key, "10.7.0.1", Some(alice.address))]);
    deliver(&mut bob, &mut alice, &ipv4_packet(BOB_IP, ALICE_IP, b"allowed"));

    alice.tunnel.replace_peers(&[peer(&bob_key, "10.7.0.3", None)]).unwrap();
    bob.write(&ipv4_packet(BOB_IP, ALICE_IP, b"old address"));
    bob.settle();
    alice.settle();
    assert_eq!(alice.read(), None);
    deliver(&mut bob, &mut alice, &ipv4_packet(CAROL_IP, ALICE_IP, b"new address"));

    alice.tunnel.replace_peers(&[peer(&keys::generate(), "10.7.0.2", None)]).unwrap();
    bob.write(&ipv4_packet(CAROL_IP, ALICE_IP, b"gone"));
    bob.settle();
    alice.settle();
    assert_eq!(alice.read(), None);
}

#[test]
fn refused_change_leaves_the_tunnel_as_it_was() {
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let mut alice = Node::new(&alice_key, &[peer(&bob_key, "10.7.0.2", None)]);
    let mut bob = Node::new(&bob_key, &[peer(&alice_key, "10.7.0.1", Some(alice.address))]);
    assert!(alice.tunnel.replace_peers(&[peer(&alice_key, "10.7.0.9", None)]).is_err());
    deliver(&mut bob, &mut alice, &ipv4_packet(BOB_IP, ALICE_IP, b"still here"));
}

#[test]
fn changed_endpoint_and_shared_key_take_effect() {
    let (alice_key, bob_key) = (keys::generate(), keys::generate());
    let wrong_address = middle_socket().local_addr().unwrap();
    let mut alice = Node::new(&alice_key, &[peer(&bob_key, "10.7.0.2", None)]);
    let to_alice = peer(&alice_key, "10.7.0.1", Some(wrong_address));
    let mut bob = Node::new(&bob_key, std::slice::from_ref(&to_alice));
    let corrected = PeerConfig { endpoint: Some(Endpoint::Address(alice.address)), ..to_alice };
    bob.tunnel.replace_peers(std::slice::from_ref(&corrected)).unwrap();
    let packet = ipv4_packet(BOB_IP, ALICE_IP, b"found");
    deliver(&mut bob, &mut alice, &packet);

    let shared = Some(keys::generate_shared());
    let with_secret = |peer: PeerConfig| PeerConfig { preshared_key: shared.clone(), ..peer };
    alice.tunnel.replace_peers(&[with_secret(peer(&bob_key, "10.7.0.2", None))]).unwrap();
    bob.tunnel.replace_peers(&[with_secret(corrected)]).unwrap();
    deliver(&mut bob, &mut alice, &packet);
}

#[test]
fn restarted_hub_calls_back_at_the_remembered_address() {
    let (hub_key, client_key) = (keys::generate(), keys::generate());
    let hub_peers = [peer(&client_key, "10.7.0.2", None)];
    let mut hub = Node::new(&hub_key, &hub_peers);
    let mut client = Node::new(&client_key, &[peer(&hub_key, "10.7.0.1", Some(hub.address))]);
    let packet = ipv4_packet(BOB_IP, ALICE_IP, b"hello");
    deliver(&mut client, &mut hub, &packet);
    let remembered = hub.tunnel.learned_endpoints();
    assert_eq!(remembered, [(keys::public_key_of(&client_key), client.address)]);

    let address = hub.address;
    drop(hub);
    let mut hub = Node::on_socket(std::net::UdpSocket::bind(address).unwrap(), &hub_key, &hub_peers);
    hub.tunnel.recall_endpoints(&remembered);
    hub.tunnel.start_handshakes();
    // The hub's handshake alone restores the connection, before the client notices anything.
    let back = ipv4_packet(ALICE_IP, BOB_IP, b"welcome back");
    hub.write(&back);
    assert_eq!(wait_for_packet(&mut client, &mut hub, PATIENCE), back);
}
