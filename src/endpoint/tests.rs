use super::*;

#[test]
fn addresses_and_names_are_told_apart() {
    assert_eq!("192.0.2.1:7000".parse(), Ok(Endpoint::Address("192.0.2.1:7000".parse().unwrap())));
    assert_eq!("[::1]:7000".parse(), Ok(Endpoint::Address("[::1]:7000".parse().unwrap())));
    let name = HostName { host: "vpn-1.example.com".into(), port: 7000 };
    assert_eq!("vpn-1.example.com:7000".parse(), Ok(Endpoint::Name(name)));
    assert_eq!("localhost:7000".parse::<Endpoint>().unwrap().to_string(), "localhost:7000");
}

#[test]
fn malformed_endpoints_are_refused_without_being_repeated() {
    let long_label = format!("{}.example.com:7000", "a".repeat(64));
    let long_name = format!("{}com:7000", "abcdefg.".repeat(40));
    for text in [
        "",
        ":7000",
        "bob.test",
        "bob.test:",
        "bob.test:70000",
        "10.7.0.300:7000",
        "a..b:7000",
        "-a.com:7000",
        "a b:7000",
        "::1:7000",
        "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=:7000",
        &long_label,
        &long_name,
    ] {
        let message = text.parse::<Endpoint>().expect_err(text);
        assert!(message.contains("vpn.example.com:51820"));
        assert!(text.is_empty() || !message.contains(text));
    }
}
