use super::*;
use crate::tunnel::resolver::system_lookup;

const LONG_ENOUGH: Duration = Duration::from_secs(16);

fn peer(settings: &str) -> Peer {
    let own_key = keys::generate();
    let limiter = Arc::new(RateLimiter::new(&keys::public_key_of(&own_key), 100));
    let config = toml::from_str(&format!(
        "public_key = \"hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\"\nallowed_ips = [\"10.7.0.2\"]\n{settings}"
    ))
    .unwrap();
    Peer::new(&config, own_key, 0, limiter, &system_lookup())
}

fn trying_peer(settings: &str) -> Peer {
    let mut peer = peer(&format!("endpoint = \"192.0.2.1:51820\"\n{settings}"));
    assert!(peer.start(&mut [0; 2048]).is_some());
    peer
}

#[test]
fn unanswered_first_connection_is_explained_once() {
    let mut peer = trying_peer("");
    assert_eq!(peer.take_silence_report(Instant::now()), None);
    let advice = peer.take_silence_report(Instant::now() + LONG_ENOUGH).unwrap();
    for hint in ["192.0.2.1:51820", "public keys", "firewalls"] {
        assert!(advice.contains(hint), "{advice}");
    }
    assert_eq!(peer.take_silence_report(Instant::now() + LONG_ENOUGH), None);
}

#[test]
fn timeout_report_tells_whether_the_peer_ever_connected() {
    let mut never_connected = trying_peer("");
    assert!(
        never_connected.take_timeout_report().unwrap().contains("never answered, new traffic will try again")
    );
    assert_eq!(never_connected.take_timeout_report(), None);
    assert!(trying_peer("keepalive_seconds = 5").take_timeout_report().unwrap().contains("still trying"));

    let mut once_connected = trying_peer("");
    once_connected.has_ever_connected = true;
    assert_eq!(once_connected.take_silence_report(Instant::now() + LONG_ENOUGH), None);
    assert!(once_connected.take_timeout_report().unwrap().ends_with("timed out"));
}

#[test]
fn peer_without_an_endpoint_only_waits() {
    let mut peer = peer("");
    assert!(peer.start(&mut [0; 2048]).is_none());
    assert_eq!(peer.take_silence_report(Instant::now() + LONG_ENOUGH), None);
    assert_eq!(peer.take_timeout_report(), None);
}

#[test]
fn next_usable_address_of_a_name_is_chosen() {
    let [first, second, refused] =
        ["192.0.2.1:7", "192.0.2.2:7", "10.7.0.2:7"].map(|text| text.parse::<SocketAddr>().unwrap());
    let check = |address| if address == refused { Err(anyhow!("inside the tunnel")) } else { Ok(()) };
    let choose = |current| choose_address(Ok(vec![refused, first, second]), current, check).unwrap();
    assert_eq!(choose(None), first);
    assert_eq!(choose(Some(first)), second);
    assert_eq!(choose(Some(second)), first);

    let only_refused = choose_address(Ok(vec![refused]), None, check).unwrap_err();
    assert_eq!(only_refused.to_string(), "inside the tunnel");
    assert_eq!(choose_address(Ok(vec![]), None, check).unwrap_err().to_string(), "the name has no address");
}
