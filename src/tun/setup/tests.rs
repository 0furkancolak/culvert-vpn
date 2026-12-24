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
