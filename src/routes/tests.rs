use super::*;

fn route(network: &str, interface: &str) -> Route {
    Route { network: network.parse().unwrap(), interface: interface.into() }
}

#[test]
fn linux_routes_are_read() {
    let output = "\
default via 192.168.1.1 dev eth0 proto dhcp metric 100
10.7.0.128/25 via 192.168.1.9 dev eth0
10.7.0.9 dev wlan0 scope link
unreachable 10.9.0.0/16
fd77::/64 dev culvert0 proto kernel metric 256 pref medium
";
    let expected =
        [route("10.7.0.128/25", "eth0"), route("10.7.0.9/32", "wlan0"), route("fd77::/64", "culvert0")];
    assert_eq!(parse::linux(output), expected);
}

/// Written by hand after the format that Apple documents, not captured on a Mac.
#[test]
fn macos_routes_are_read() {
    let output = "\
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
10.7/16            utun4              USc                 utun4
192.168.1          link#6             UCS                   en0      !
192.168.1.5        a4:83:e7:11:22:33  UHLWIi                en0   1100
fe80::%en0/64      link#6             UCI                   en0
";
    let expected = [
        route("10.7.0.0/16", "utun4"),
        route("192.168.1.0/24", "en0"),
        route("192.168.1.5/32", "en0"),
        route("fe80::/64", "en0"),
    ];
    assert_eq!(parse::macos(output), expected);
}

#[test]
fn only_routes_inside_an_allowed_network_leak() {
    let allowed: Vec<IpNet> = ["10.7.0.0/24", "fd77::1/128"].map(|net| net.parse().unwrap()).into();
    let leak = route("10.7.0.128/25", "eth0");
    let routes = [
        leak.clone(),
        route("10.7.0.0/24", "vpn0"),
        route("10.0.0.0/8", "eth0"),
        route("192.168.1.0/24", "eth0"),
    ];
    assert_eq!(find_leaks(&routes, &allowed, "vpn0"), [leak]);
}

#[test]
fn overlap_works_in_both_directions() {
    let routes = [route("10.77.0.0/16", "eth0")];
    for network in ["10.77.0.0/24", "10.0.0.0/8"] {
        assert_eq!(find_overlap(&routes, &network.parse().unwrap()), Some(&routes[0]));
    }
    assert_eq!(find_overlap(&routes, &"10.78.0.0/24".parse().unwrap()), None);
}
