use super::*;

fn configs(endpoint: &str) -> [Config; 2] {
    design(&endpoint.parse().unwrap()).map(|device| Config::parse(&device.config).unwrap())
}

#[test]
fn devices_know_each_other() {
    let endpoint: Endpoint = "vpn.example.com:7000".parse().unwrap();
    let devices = design(&endpoint);
    let [first, second] = devices.each_ref().map(|device| Config::parse(&device.config).unwrap());
    assert_eq!(first.peers[0].public_key, keys::public_key_of(&devices[1].private_key));
    assert_eq!(second.peers[0].public_key, keys::public_key_of(&devices[0].private_key));
    assert_eq!((&first.peers[0].endpoint, &second.peers[0].endpoint), (&None, &Some(endpoint)));
    assert!(second.peers[0].allowed_ips[0].contains(first.interface.addresses[0].address()));
    assert!(first.peers[0].allowed_ips[0].contains(second.interface.addresses[0].address()));
}

#[test]
fn listen_address_fits_the_endpoint() {
    let cases = [
        ("vpn.example.com:7000", ["0.0.0.0:7000", "0.0.0.0:0"]),
        ("192.0.2.1:7000", ["0.0.0.0:7000", "0.0.0.0:0"]),
        ("[2001:db8::1]:7000", ["[::]:7000", "[::]:0"]),
        ("127.0.0.1:7000", ["127.0.0.1:7000", "127.0.0.1:0"]),
    ];
    for (endpoint, expected) in cases {
        let listens = configs(endpoint).map(|config| config.interface.listen.to_string());
        assert_eq!(listens, expected, "{endpoint}");
    }
}
