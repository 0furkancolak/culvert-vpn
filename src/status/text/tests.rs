use super::*;
use crate::status::TrafficStatus;

fn peer(last_handshake_seconds: Option<u64>) -> PeerStatus {
    PeerStatus {
        name: Some("laptop".into()),
        public_key: "PEERKEY".into(),
        endpoint: Some("192.0.2.1:7000".into()),
        endpoint_name: Some("vpn.example.com:7000".into()),
        allowed_ips: vec!["10.7.0.2/32".into(), "fd00::2/128".into()],
        last_handshake_seconds,
        latency_ms: Some(12),
        sent_bytes: 1536,
        received_bytes: 12,
    }
}

#[test]
fn tunnel_is_described_line_by_line() {
    let traffic = TrafficStatus {
        public_key: "OWNKEY".into(),
        listen: "0.0.0.0:7000".into(),
        dropped_packets: 3,
        drops: [("replayed".to_owned(), 1), ("unknown peer".to_owned(), 2)].into(),
        peers: vec![peer(Some(75))],
    };
    let tunnel = TunnelStatus {
        interface: "vpn0".into(),
        process_id: 1,
        addresses: vec!["10.7.0.1/24".into()],
        traffic,
    };
    let expected = "\
interface vpn0
  addresses: 10.7.0.1/24
  public key: OWNKEY
  listening on: 0.0.0.0:7000
  dropped packets: 1 replayed, 2 unknown peer

  peer laptop PEERKEY
    endpoint: 192.0.2.1:7000 (vpn.example.com:7000)
    allowed IPs: 10.7.0.2/32, fd00::2/128
    last handshake: 1 min 15 s ago, answered in 12 ms
    traffic: 1.5 KiB sent, 12 B received";
    assert_eq!(describe_all(&[tunnel]), expected);
}

#[test]
fn missing_facts_are_named() {
    let unknown = PeerStatus { endpoint: None, endpoint_name: None, latency_ms: None, ..peer(None) };
    let lines = describe_peer(&unknown).join("\n");
    assert!(lines.contains("endpoint: not known yet\n"));
    assert!(lines.contains("last handshake: none, not connected"));
}

#[test]
fn byte_amounts_use_the_largest_fitting_unit() {
    let described = [0, 1023, 1024, 5 * 1024 * 1024, u64::MAX].map(describe_bytes);
    assert_eq!(described[..4], ["0 B", "1023 B", "1.0 KiB", "5.0 MiB"]);
    assert!(described[4].ends_with(" TiB"));
}
