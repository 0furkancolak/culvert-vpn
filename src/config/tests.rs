use super::*;

const FIRST_KEY: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
const SECOND_KEY: &str = "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=";

fn interface(extra: &str) -> String {
    format!("[interface]\nprivate_key_file = \"private.key\"\naddress = \"10.7.0.1/24\"\n{extra}\n")
}

fn peer(key: &str, allowed_ips: &str, extra: &str) -> String {
    format!("[[peer]]\npublic_key = \"{key}\"\nallowed_ips = [{allowed_ips}]\n{extra}\n")
}

fn error_of(text: &str) -> String {
    format!("{:#}", Config::parse(text).unwrap_err())
}

#[test]
fn minimal_config_uses_safe_defaults() {
    let config = Config::parse(&(interface("") + &peer(FIRST_KEY, "\"10.7.0.2\"", ""))).unwrap();
    assert_eq!(config.interface.listen, "127.0.0.1:51820".parse().unwrap());
    assert_eq!(config.interface.mtu, DEFAULT_MTU);
    assert_eq!(config.peers[0].endpoint, None);
    assert_eq!(config.peers[0].allowed_ips, ["10.7.0.2/32".parse().unwrap()]);
}

#[test]
fn full_config_is_read() {
    let settings = "listen = \"0.0.0.0:7000\"\nmtu = 1300\nname = \"vpn0\"";
    let connection = "endpoint = \"192.0.2.5:7001\"\nkeepalive_seconds = 25";
    let config =
        Config::parse(&(interface(settings) + &peer(FIRST_KEY, "\"10.7.0.2\"", connection))).unwrap();
    assert_eq!(config.interface.name.as_deref(), Some("vpn0"));
    assert_eq!(config.peers[0].endpoint, Some("192.0.2.5:7001".parse().unwrap()));
    assert_eq!(config.peers[0].keepalive_seconds, NonZeroU16::new(25));
}

#[test]
fn invalid_interface_settings_are_explained() {
    let valid_peer = peer(FIRST_KEY, "\"10.7.0.2\"", "");
    for (setting, expected) in [
        ("mtu = 100", "mtu must be between"),
        ("mtu = 70000", "line 4"),
        ("name = \"-rf\"", "interface name"),
        ("name = \"../../etc\"", "interface name"),
        ("name = \"a-name-that-is-too-long\"", "interface name"),
        ("listen = \"localhost\"", "line 4"),
        ("colour = \"blue\"", "unknown field"),
    ] {
        let message = error_of(&(interface(setting) + &valid_peer));
        assert!(message.contains(expected), "{setting}: {message}");
    }
}

#[test]
fn invalid_peers_are_explained() {
    let listen_everywhere = interface("listen = \"0.0.0.0:0\"");
    for (allowed_ips, extra, expected) in [
        ("", "", "must not be empty"),
        ("\"0.0.0.0/0\"", "", "not supported"),
        ("\"10.7.0.2\", \"10.7.0.2/32\"", "", "listed twice"),
        ("\"10.7.0.2/40\"", "", "prefix length"),
        ("\"10.7.0.2\"", "keepalive_seconds = 5", "needs an endpoint"),
        ("\"10.7.0.2\"", "keepalive_seconds = 0", "line"),
        ("\"10.7.0.2\"", "endpoint = \"192.0.2.5:0\"", "no usable port"),
        ("\"10.7.0.2\"", "endpoint = \"[2001:db8::1]:51820\"", "both be IPv4"),
        ("\"192.0.2.0/24\"", "endpoint = \"192.0.2.5:51820\"", "carry its own packets"),
    ] {
        let message = error_of(&(listen_everywhere.clone() + &peer(FIRST_KEY, allowed_ips, extra)));
        assert!(message.contains(expected), "{allowed_ips} {extra}: {message}");
    }
}

#[test]
fn remote_endpoint_needs_a_reachable_listen_address() {
    let remote = peer(FIRST_KEY, "\"10.7.0.2\"", "endpoint = \"192.0.2.5:51820\"");
    assert!(error_of(&(interface("") + &remote)).contains("unreachable while listening on 127.0.0.1"));
}

#[test]
fn peers_must_be_distinct() {
    let same_key = peer(FIRST_KEY, "\"10.7.0.2\"", "") + &peer(FIRST_KEY, "\"10.7.0.3\"", "");
    assert!(error_of(&(interface("") + &same_key)).contains("listed twice"));
    let same_network = peer(FIRST_KEY, "\"10.8.0.1/24\"", "") + &peer(SECOND_KEY, "\"10.8.0.0/24\"", "");
    assert!(error_of(&(interface("") + &same_network)).contains("10.8.0.0/24 is listed twice"));
}

#[test]
fn peer_section_is_required() {
    assert!(error_of(&interface("")).contains("peer"));
}

#[test]
fn a_private_key_pasted_into_any_field_is_not_echoed() {
    let secret = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
    for field in ["private_key", "mtu", "listen", "name"] {
        let message =
            error_of(&(interface(&format!("{field} = \"{secret}\"")) + &peer(FIRST_KEY, "\"10.7.0.2\"", "")));
        assert!(!message.contains(secret), "{field}: {message}");
    }
    for field in ["endpoint", "keepalive_seconds"] {
        let extra = format!("{field} = \"{secret}\"");
        let message = error_of(&(interface("") + &peer(FIRST_KEY, "\"10.7.0.2\"", &extra)));
        assert!(!message.contains(secret), "{field}: {message}");
    }
    let as_address = interface("").replace("10.7.0.1/24", secret);
    let as_allowed_ip = interface("") + &peer(FIRST_KEY, &format!("\"{secret}\""), "");
    for text in [as_address, as_allowed_ip] {
        let message = error_of(&text);
        assert!(message.contains("invalid") && !message.contains(secret), "{message}");
    }
}

#[test]
fn oversized_file_is_refused() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), "#".repeat(MAX_CONFIG_SIZE as usize + 1)).unwrap();
    let message = format!("{:#}", Config::load(file.path()).unwrap_err());
    assert!(message.contains("larger than"), "{message}");
}

#[test]
fn key_path_is_relative_to_the_config_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("peer.toml");
    std::fs::write(&path, interface("") + &peer(FIRST_KEY, "\"10.7.0.2\"", "")).unwrap();
    let config = Config::load(&path).unwrap();
    assert_eq!(config.interface.private_key_file, directory.path().join("private.key"));
}

#[test]
fn endpoint_accepts_a_host_name_but_listen_does_not() {
    let named = peer(FIRST_KEY, "\"10.7.0.2\"", "endpoint = \"vpn.example.com:51820\"");
    let config = Config::parse(&(interface("") + &named)).unwrap();
    assert_eq!(config.peers[0].endpoint, Some("vpn.example.com:51820".parse().unwrap()));

    let listen_on_name = interface("listen = \"localhost:51820\"") + &peer(FIRST_KEY, "\"10.7.0.2\"", "");
    let message = error_of(&listen_on_name);
    assert!(message.contains("such as 192.0.2.1:51820"), "{message}");
    assert!(message.contains("host names are only supported in endpoint"), "{message}");
}

#[test]
fn malformed_endpoint_is_answered_with_examples() {
    for endpoint in ["vpn.example.com", "10.7.0.300:51820", "vpn.example.com:port"] {
        let message = error_of(
            &(interface("") + &peer(FIRST_KEY, "\"10.7.0.2\"", &format!("endpoint = \"{endpoint}\""))),
        );
        assert!(message.contains("vpn.example.com:51820") && message.contains("line"), "{message}");
    }
}

#[test]
fn own_address_is_refused_as_an_allowed_ip() {
    let ipv6 = interface("").replace("10.7.0.1/24", "fd00::1/64");
    for (interface, own_address) in
        [(interface(""), "10.7.0.1/32"), (interface(""), "10.7.0.1"), (ipv6, "fd00::1/128")]
    {
        let message = error_of(&(interface + &peer(FIRST_KEY, &format!("\"{own_address}\""), "")));
        assert!(message.contains("this device's own address"), "{message}");
        assert!(message.contains("write the peer's address"), "{message}");
    }
}

#[test]
fn wider_network_around_the_own_address_is_allowed() {
    Config::parse(&(interface("") + &peer(FIRST_KEY, "\"10.7.0.0/24\"", ""))).unwrap();
}

fn interface_with_addresses(addresses: &str) -> String {
    interface("").replace("\"10.7.0.1/24\"", addresses)
}

#[test]
fn one_address_of_each_family_is_accepted() {
    let both = interface_with_addresses("[\"10.7.0.1/24\", \"fd00::1/64\"]");
    let config = Config::parse(&(both + &peer(FIRST_KEY, "\"10.7.0.2\", \"fd00::2\"", ""))).unwrap();
    let addresses: Vec<String> = config.interface.addresses.iter().map(IpNet::to_string).collect();
    assert_eq!(addresses, ["10.7.0.1/24", "fd00::1/64"]);
}

#[test]
fn unusable_address_lists_are_explained() {
    for (addresses, expected) in [
        ("[]", "at least one address"),
        ("[\"10.7.0.1/24\", \"10.8.0.1/24\"]", "one IPv4 and one IPv6"),
        ("[\"fd00::1/64\", \"fd01::1/64\"]", "one IPv4 and one IPv6"),
        ("[\"10.7.0.1/24\", \"nonsense\"]", "invalid IP address"),
        ("7", "an address such as 10.7.0.1/24"),
    ] {
        let message = error_of(&(interface_with_addresses(addresses) + &peer(FIRST_KEY, "\"10.9.0.2\"", "")));
        assert!(message.contains(expected), "{addresses}: {message}");
    }
}

#[test]
fn both_own_addresses_are_refused_as_allowed_ips() {
    let both = interface_with_addresses("[\"10.7.0.1/24\", \"fd00::1/64\"]");
    for own_address in ["10.7.0.1", "fd00::1"] {
        let message = error_of(&(both.clone() + &peer(FIRST_KEY, &format!("\"{own_address}\""), "")));
        assert!(message.contains("this device's own address"), "{message}");
    }
}

#[test]
fn peer_names_are_read_and_must_be_distinct_labels() {
    let named = |first: &str, second: &str| {
        let first = peer(FIRST_KEY, "\"10.7.0.2\"", &format!("name = \"{first}\""));
        interface("") + &first + &peer(SECOND_KEY, "\"10.7.0.3\"", &format!("name = \"{second}\""))
    };
    let config = Config::parse(&named("laptop", "phone-2")).unwrap();
    assert_eq!(config.peers[1].name.as_deref(), Some("phone-2"));
    assert_eq!(config.peers[1].label(), "phone-2");
    for (first, second, expected) in [
        ("laptop", "Laptop", "used twice"),
        ("my laptop", "phone", "device name"),
        ("-x", "phone", "device name"),
        ("", "phone", "device name"),
        ("a\\u001b[31m", "phone", "device name"),
    ] {
        let message = error_of(&named(first, second));
        assert!(message.contains(expected), "{first}: {message}");
    }
}

#[test]
fn preshared_key_is_loaded_from_a_private_file_and_never_shown() {
    let directory = tempfile::tempdir().unwrap();
    let key_file = directory.path().join("shared.key");
    keys::save_shared_key(&key_file, &keys::generate_shared()).unwrap();
    let secret = std::fs::read_to_string(&key_file).unwrap();
    let text = interface("") + &peer(FIRST_KEY, "\"10.7.0.2\"", "preshared_key_file = \"shared.key\"");
    let config_file = directory.path().join("culvert.toml");
    std::fs::write(&config_file, text).unwrap();

    let config = Config::load(&config_file).unwrap();
    assert!(config.peers[0].preshared_key.is_some());
    assert!(!format!("{config:?}").contains(secret.trim()));

    crate::private_files::tests::share_with_everyone(&key_file);
    let message = format!("{:#}", Config::load(&config_file).unwrap_err());
    assert!(
        message.contains("preshared_key_file") && message.contains(crate::private_files::HOW_TO_FIX),
        "{message}"
    );
}
