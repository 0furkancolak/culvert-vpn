use super::*;

fn config(address: &str, allowed_ips: &str) -> Config {
    Config::parse(&format!(
        "[interface]\nprivate_key_file = \"key\"\naddress = \"{address}\"\n\
         [[peer]]\npublic_key = \"hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\"\nallowed_ips = [{allowed_ips}]\n"
    ))
    .unwrap()
}

fn lines(commands: Vec<SetupCommand>) -> Vec<String> {
    commands.iter().map(|command| format!("{} {}", command.program, command.arguments.join(" "))).collect()
}

#[test]
fn linux_adds_routes_outside_the_interface_network() {
    let config = config("10.7.0.1/24", "\"10.7.0.0/24\", \"192.168.5.9/24\", \"fd00::/64\"");
    assert_eq!(
        lines(linux_commands("vpn0", &config)),
        [
            "ip address add 10.7.0.1/24 dev vpn0",
            "ip link set dev vpn0 mtu 1420 up",
            "ip -4 route add 192.168.5.0/24 dev vpn0",
            "ip -6 route add fd00::/64 dev vpn0",
        ]
    );
}

#[test]
fn macos_routes_every_allowed_network() {
    assert_eq!(
        lines(macos_commands("utun7", &config("10.7.0.1/24", "\"10.7.0.0/24\""))),
        [
            "ifconfig utun7 inet 10.7.0.1/24 10.7.0.1 alias",
            "ifconfig utun7 mtu 1420 up",
            "route -q -n add -inet 10.7.0.0/24 -interface utun7",
        ]
    );
    assert_eq!(
        lines(macos_commands("utun7", &config("fd00::1/64", "\"fd00::/64\"")))[0],
        "ifconfig utun7 inet6 fd00::1/64 alias"
    );
}

#[test]
fn failing_command_is_reported_with_its_output() {
    let command = SetupCommand::new("ls", &["/no/such/path"]);
    let message = run_all(&[command]).unwrap_err().to_string();
    assert!(message.contains("`ls /no/such/path` failed: "), "{message}");
}

/// Written by hand after the format in Apple's `route.c`, not captured on a Mac.
fn route_output(interface_line: &str) -> String {
    format!(
        "   route to: 192.168.5.0\ndestination: 192.168.5.0\n       mask: 255.255.255.0\n\
         {interface_line}      flags: <UP,DONE,STATIC>\n recvpipe  sendpipe  ssthresh  rtt,msec\n"
    )
}

fn first_route_check() -> RouteCheck {
    let mut checks = macos_route_checks("utun7", &config("10.7.0.1/24", "\"192.168.5.9/24\""));
    checks.remove(0)
}

#[test]
fn macos_looks_up_both_ends_of_every_allowed_network() {
    let config = config("10.7.0.1/24", "\"10.7.0.0/24\", \"10.8.0.2\", \"fd00::5/64\", \"fd01::1\"");
    let lookups = macos_route_checks("utun7", &config).into_iter().map(|check| check.lookup).collect();
    assert_eq!(
        lines(lookups),
        [
            "route -n get -inet 10.7.0.0",
            "route -n get -inet 10.7.0.255",
            "route -n get -inet 10.8.0.2",
            "route -n get -inet6 fd00::",
            "route -n get -inet6 fd00::ffff:ffff:ffff:ffff",
            "route -n get -inet6 fd01::1",
        ]
    );
}

#[test]
fn route_through_the_tunnel_is_accepted() {
    first_route_check().verify(&route_output("  interface: utun7\n")).unwrap();
}

#[test]
fn route_that_bypasses_the_tunnel_is_refused() {
    for (output, actual) in [
        (route_output("  interface: en0\n"), "en0"),
        (route_output("  interface: utun70\n"), "utun70"),
        (route_output(""), "no interface"),
        (String::new(), "no interface"),
    ] {
        let message = first_route_check().verify(&output).unwrap_err().to_string();
        let expected = format!(
            "traffic for 192.168.5.0 in 192.168.5.0/24 would not enter the tunnel, its route uses {actual}"
        );
        assert_eq!(message, expected);
    }
}

#[test]
fn both_address_families_are_assigned() {
    let config = Config::parse(
        "[interface]\nprivate_key_file = \"key\"\naddress = [\"10.7.0.1/24\", \"fd00::1/64\"]\n\
         [[peer]]\npublic_key = \"hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\"\n\
         allowed_ips = [\"10.7.0.0/24\", \"fd00::/64\"]\n",
    )
    .unwrap();
    assert_eq!(
        lines(linux_commands("vpn0", &config)),
        [
            "ip address add 10.7.0.1/24 dev vpn0",
            "ip address add fd00::1/64 dev vpn0",
            "ip link set dev vpn0 mtu 1420 up",
        ]
    );
    assert_eq!(
        lines(macos_commands("utun7", &config))[..3],
        [
            "ifconfig utun7 inet 10.7.0.1/24 10.7.0.1 alias",
            "ifconfig utun7 inet6 fd00::1/64 alias",
            "ifconfig utun7 mtu 1420 up",
        ]
    );
}
