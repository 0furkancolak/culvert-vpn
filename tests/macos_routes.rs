//! Runs the real `route` and `netstat`. They only read the routing table, which needs no root.
#![cfg(target_os = "macos")]

use culvert_vpn::routes;
use culvert_vpn::tun::setup::{RouteCheck, macos_route_checks};

#[test]
fn the_real_route_command_is_understood() {
    let loopback = ["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
    let check_all = |name| macos_route_checks(name, &loopback).iter().try_for_each(RouteCheck::run);
    check_all("lo0").unwrap();
    let message = check_all("utun7").unwrap_err().to_string();
    assert!(message.ends_with("its route uses lo0"), "{message}");
}

#[test]
fn the_routes_of_this_system_can_be_listed() {
    assert!(routes::list().unwrap().iter().all(|route| route.interface != "lo0"));
}
