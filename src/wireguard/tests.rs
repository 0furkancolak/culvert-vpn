use super::*;

const PRIVATE_KEY: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
const PUBLIC_KEY: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";
const SHARED_KEY: &str = "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=";

fn example() -> String {
    format!(
        "[Interface]\nPrivateKey = {PRIVATE_KEY}\nAddress = 10.7.0.2/24, fd77::2/64\nDNS = 10.7.0.1\n\n\
         [peer] # laptop\npublickey={PUBLIC_KEY}\nPresharedKey = {SHARED_KEY}\n\
         AllowedIPs = 10.7.0.0/24\nAllowedIPs = fd77::/64\n\
         Endpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n"
    )
}

#[test]
fn wireguard_config_is_translated() {
    let import = import(&example()).unwrap();
    assert_eq!(import.ignored, ["DNS"]);
    assert_eq!(*keys::encode_secret(&Zeroizing::new(import.private_key.to_bytes())), PRIVATE_KEY);
    assert!(!import.config.contains(PRIVATE_KEY) && !import.config.contains(SHARED_KEY));
    assert_eq!(import.shared_keys[0].0, "preshared-1.key");
    let config = Config::parse(&import.config).unwrap();
    assert_eq!(config.interface.addresses.len(), 2);
    assert_eq!(config.interface.listen, "0.0.0.0:0".parse().unwrap());
    assert_eq!(config.peers[0].allowed_ips.len(), 2);
    assert_eq!(config.peers[0].keepalive_seconds.map(|seconds| seconds.get()), Some(25));
}

#[test]
fn exported_config_is_imported_unchanged() {
    let original = import(&example()).unwrap();
    let mut config = Config::parse(&original.config).unwrap();
    config.peers[0].preshared_key = Some(original.shared_keys[0].1.clone());
    let exported = export(&config, &original.private_key);
    assert!(exported.contains(SHARED_KEY));
    let mut again = import(&exported).unwrap();
    // The export always writes the MTU.
    again.config = again.config.replace("mtu = 1420\n", "");
    assert_eq!(again.config, original.config);
}

#[test]
fn mistakes_name_the_line_but_never_the_content() {
    let cases = [
        (example().replace(PRIVATE_KEY, "c2VjcmV0"), "line 2: PrivateKey"),
        (example().replace("10.7.0.0/24", "10.7.0.0/99"), "line 9: AllowedIPs"),
        (example().replace("AllowedIPs = 10.7.0.0/24", "AllowedIPs = 0.0.0.0/0"), "routing all traffic"),
        ("PrivateKey = c2VjcmV0".to_owned(), "line 1: expected"),
        ("[Interface]\nAddress = 10.7.0.1".to_owned(), "PrivateKey is missing"),
    ];
    for (text, expected) in cases {
        let message = format!("{:#}", import(&text).err().unwrap());
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains("c2VjcmV0"), "a secret was repeated: {message}");
    }
}
