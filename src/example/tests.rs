use super::*;
use crate::ip_net::IpNet;

fn plan(endpoint: &str, devices: u32, networks: &[&str]) -> Plan {
    let networks = networks.iter().map(|net| net.parse().unwrap()).collect();
    Plan { endpoint: endpoint.parse().unwrap(), device_count: devices, networks }
}

fn configs(plan: &Plan) -> Vec<Config> {
    design(plan).unwrap().iter().map(|device| Config::parse(&device.config).unwrap()).collect()
}

#[test]
fn devices_know_each_other() {
    let plan = plan("vpn.example.com:7000", 2, &["10.77.0.0/24"]);
    let devices = design(&plan).unwrap();
    let [first, second] = [0, 1].map(|index: usize| Config::parse(&devices[index].config).unwrap());
    assert_eq!(first.peers[0].public_key, keys::public_key_of(&devices[1].private_key));
    assert_eq!(second.peers[0].public_key, keys::public_key_of(&devices[0].private_key));
    assert_eq!((&first.peers[0].endpoint, &second.peers[0].endpoint), (&None, &Some(plan.endpoint)));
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
        let configs = configs(&plan(endpoint, 2, &["10.77.0.0/24"]));
        let listens: Vec<_> = configs.iter().map(|config| config.interface.listen.to_string()).collect();
        assert_eq!(listens, expected, "{endpoint}");
    }
}

#[test]
fn many_devices_get_their_own_address_in_every_network() {
    let configs = configs(&plan("192.0.2.1:7000", 4, &["10.80.0.0/24", "fd80::/64"]));
    assert_eq!(configs.len(), 4);
    assert_eq!(configs[0].peers.len(), 3);
    assert_eq!(configs[0].peers[2].label(), "device-4");
    let addresses: Vec<_> = configs[3].interface.addresses.iter().map(ToString::to_string).collect();
    assert_eq!(addresses, ["10.80.0.4/24", "fd80::4/64"]);
    let allowed: Vec<_> = configs[0].peers[2].allowed_ips.iter().map(ToString::to_string).collect();
    assert_eq!(allowed, ["10.80.0.4/32", "fd80::4/128"]);
}

#[test]
fn impossible_plans_are_refused() {
    for (devices, network, expected) in
        [(1, "10.80.0.0/24", "devices"), (10_000, "10.80.0.0/8", "devices"), (4, "10.80.0.0/30", "no room")]
    {
        let message = design(&plan("192.0.2.1:7000", devices, &[network])).err().unwrap().to_string();
        assert!(message.contains(expected), "{message}");
    }
}

fn hub_config(own_key: &StaticSecret) -> String {
    let peer = keys::encode_public_key(&keys::public_key_of(own_key));
    format!(
        "[interface]\nprivate_key_file = \"private.key\"\naddress = \"10.7.0.1/24\"\n\
         [[peer]]\nname = \"laptop\"\npublic_key = \"{peer}\"\nallowed_ips = [\"10.7.0.2\"]\n"
    )
}

#[test]
fn added_device_gets_the_next_free_address_and_fits_the_config() {
    let hub_key = keys::generate();
    let text = hub_config(&keys::generate());
    let endpoint = "192.0.2.1:7000".parse().unwrap();
    let added = design_addition(&text, &keys::public_key_of(&hub_key), &endpoint, "phone").unwrap();

    let extended = Config::parse(&format!("{text}\n{}", added.peer_block)).unwrap();
    assert_eq!(extended.peers[1].label(), "phone");
    assert_eq!(extended.peers[1].allowed_ips, ["10.7.0.3/32".parse::<IpNet>().unwrap()]);
    let phone = Config::parse(&added.device.config).unwrap();
    assert_eq!(phone.peers[0].public_key, keys::public_key_of(&hub_key));
    assert_eq!(phone.interface.addresses, ["10.7.0.3/24".parse::<IpNet>().unwrap()]);
}

#[test]
fn addition_is_refused_when_the_name_or_the_addresses_are_taken() {
    let hub_key = keys::public_key_of(&keys::generate());
    let endpoint = "192.0.2.1:7000".parse().unwrap();
    let text = hub_config(&keys::generate());
    let taken = design_addition(&text, &hub_key, &endpoint, "laptop").err().unwrap();
    assert!(format!("{taken:#}").contains("used twice"));
    let full = text.replace("\"10.7.0.2\"", "\"10.7.0.0/24\"");
    let no_room = design_addition(&full, &hub_key, &endpoint, "phone").err().unwrap();
    assert!(no_room.to_string().contains("no free address"));
}
