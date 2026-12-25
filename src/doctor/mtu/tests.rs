use super::*;
use crate::doctor::Verdict;

#[test]
fn search_finds_the_exact_limit() {
    for limit in [576, 577, 1279, 1499, 1500] {
        assert_eq!(largest_passing(576, 1500, |size| size <= limit), Some(limit));
    }
    assert_eq!(largest_passing(576, 1500, |_| false), None);
}

#[test]
fn suggestion_leaves_room_for_the_tunnel() {
    let (ipv4, ipv6) = ("192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap());
    assert_eq!(judge("hub", ipv4, 1500, 1420).verdict, Verdict::Fine);
    assert_eq!(judge("hub", ipv6, 1500, 1420).verdict, Verdict::Fine);
    let too_large = judge("hub", ipv4, 1400, 1420);
    assert!(too_large.verdict == Verdict::Problem && too_large.text.contains("mtu = 1340"), "{too_large}");
}
