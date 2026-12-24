use super::*;

const SITE: PeerId = PeerId(0);
const LAPTOP: PeerId = PeerId(1);

fn table() -> AllowedIps {
    AllowedIps::new([
        ("10.0.0.0/8".parse().unwrap(), SITE),
        ("10.7.0.2/32".parse().unwrap(), LAPTOP),
        ("fd00::/64".parse().unwrap(), LAPTOP),
    ])
}

#[test]
fn most_specific_network_wins() {
    let table = table();
    assert_eq!(table.peer_for("10.7.0.2".parse().unwrap()), Some(LAPTOP));
    assert_eq!(table.peer_for("10.7.0.3".parse().unwrap()), Some(SITE));
    assert_eq!(table.peer_for("fd00::5".parse().unwrap()), Some(LAPTOP));
}

#[test]
fn unlisted_address_has_no_peer() {
    assert_eq!(table().peer_for("192.0.2.1".parse().unwrap()), None);
}
