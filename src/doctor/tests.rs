use super::*;

#[test]
fn clock_from_1970_is_a_problem() {
    assert_eq!(check_clock(UNIX_EPOCH).verdict, Verdict::Problem);
    assert_eq!(check_clock(UNIX_EPOCH + EARLIEST_BELIEVABLE_TIME).verdict, Verdict::Fine);
}

#[test]
fn closed_and_open_ports_are_told_apart() {
    let open = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = open.local_addr().unwrap();
    assert_eq!(check_reachability("hub", address).verdict, Verdict::Fine);
    assert_eq!(check_port(address).verdict, Verdict::Problem);
    drop(open);
    let closed = check_reachability("hub", address);
    assert!(closed.verdict == Verdict::Problem && closed.text.contains("nothing listens"), "{closed}");
    assert_eq!(check_port(address).verdict, Verdict::Fine);
}
