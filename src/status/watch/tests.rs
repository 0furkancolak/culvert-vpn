use ratatui::Terminal;
use ratatui::backend::TestBackend;

use super::*;
use crate::status::TrafficStatus;

fn tunnel(process_id: u32, sent_bytes: u64, received_bytes: u64) -> TunnelStatus {
    let peer = PeerStatus {
        name: Some("laptop".into()),
        public_key: "PEERKEY".into(),
        endpoint: Some("192.0.2.1:7000".into()),
        endpoint_name: None,
        allowed_ips: vec![],
        last_handshake_seconds: Some(5),
        latency_ms: Some(12),
        sent_bytes,
        received_bytes,
    };
    let traffic = TrafficStatus {
        public_key: "OWNKEY".into(),
        listen: "0.0.0.0:7000".into(),
        dropped_packets: 3,
        drops: Default::default(),
        peers: vec![peer],
    };
    TunnelStatus { interface: "vpn0".into(), process_id, addresses: vec!["10.7.0.1/24".into()], traffic }
}

#[test]
fn rate_is_the_difference_between_two_looks() {
    let start = Instant::now();
    let mut rates = Rates::default();
    let (before, after) = (tunnel(1, 1000, 0), tunnel(1, 5000, 2048));
    rates.update(std::slice::from_ref(&before), start);
    assert_eq!(rates.of(&before, &before.traffic.peers[0]), Rate::default());
    rates.update(std::slice::from_ref(&after), start + Duration::from_secs(2));
    assert_eq!(rates.of(&after, &after.traffic.peers[0]), Rate { sent: 2000.0, received: 1024.0 });

    let restarted = tunnel(2, 10, 10);
    rates.update(std::slice::from_ref(&restarted), start + Duration::from_secs(3));
    assert_eq!(rates.of(&restarted, &restarted.traffic.peers[0]), Rate::default());
}

#[test]
fn screen_shows_every_device() {
    let mut terminal = Terminal::new(TestBackend::new(110, 8)).unwrap();
    let mut rates = Rates::default();
    let start = Instant::now();
    rates.update(&[tunnel(1, 0, 0)], start);
    let current = [tunnel(1, 0, 3 * 1024 * 1024)];
    rates.update(&current, start + Duration::from_secs(1));
    terminal.draw(|frame| draw(frame, &current, &rates, &[])).unwrap();
    let screen = terminal.backend().to_string();
    for expected in ["vpn0", "laptop", "192.0.2.1:7000", "5 s ago", "3.0 MiB/s", "0 B/s", "12 ms", "q: quit"]
    {
        assert!(screen.contains(expected), "{expected} is missing in\n{screen}");
    }
}
