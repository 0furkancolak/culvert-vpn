use super::*;

fn net(text: &str) -> IpNet {
    text.parse().unwrap()
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn parses_networks_and_single_hosts() {
    assert_eq!(net("10.7.0.1/24").to_string(), "10.7.0.1/24");
    assert_eq!(net("10.7.0.1").to_string(), "10.7.0.1/32");
    assert_eq!(net("fd00::1").to_string(), "fd00::1/128");
}

#[test]
fn rejects_malformed_text() {
    for text in
        ["", "10.7.0.0/33", "fd00::/129", "10.7.0/24", "10.7.0.0/", "10.7.0.0/+8", "10.7.0.0/300", "x/8"]
    {
        assert!(text.parse::<IpNet>().is_err(), "{text:?} was accepted");
    }
}

#[test]
fn network_clears_host_bits() {
    assert_eq!(net("10.7.3.9/16").network(), net("10.7.0.0/16"));
    assert_eq!(net("10.7.3.9/0").network(), net("0.0.0.0/0"));
    assert_eq!(net("fd00::9/64").network(), net("fd00::/64"));
    assert_eq!(net("fd00::9/0").network(), net("::/0"));
}

#[test]
fn contains_checks_prefix_and_address_family() {
    assert!(net("10.7.0.0/24").contains(ip("10.7.0.255")));
    assert!(!net("10.7.0.0/24").contains(ip("10.7.1.0")));
    assert!(net("0.0.0.0/0").contains(ip("203.0.113.1")));
    assert!(!net("0.0.0.0/0").contains(ip("fd00::1")));
}

#[test]
fn last_address_sets_host_bits() {
    assert_eq!(net("10.7.3.9/16").last_address(), ip("10.7.255.255"));
    assert_eq!(net("10.7.3.9/32").last_address(), ip("10.7.3.9"));
    assert_eq!(net("0.0.0.0/0").last_address(), ip("255.255.255.255"));
    assert_eq!(net("fd00::9/64").last_address(), ip("fd00::ffff:ffff:ffff:ffff"));
}

#[test]
fn hosts_are_numbered_from_the_start_of_the_network() {
    let host = |net: &str, number| net.parse::<IpNet>().unwrap().host_number(number).map(|ip| ip.to_string());
    assert_eq!(host("10.7.0.9/24", 1).as_deref(), Some("10.7.0.1"));
    assert_eq!(host("10.7.0.0/24", 254).as_deref(), Some("10.7.0.254"));
    assert_eq!(host("fd77::/64", 300).as_deref(), Some("fd77::12c"));
    // Zero is the network itself, and the last IPv4 address is for broadcasts.
    for (net, number) in [("10.7.0.0/24", 0), ("10.7.0.0/24", 255), ("10.7.0.0/24", 256), ("10.7.0.1/32", 1)]
    {
        assert_eq!(host(net, number), None, "{net} {number}");
    }
}
