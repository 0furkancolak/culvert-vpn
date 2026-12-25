use std::os::unix::net::UnixDatagram;

use super::*;

/// `AF_INET` and `AF_INET6` in Apple's `sys/socket.h`, as big-endian numbers.
const IPV4_HEADER: [u8; FAMILY_HEADER_LENGTH] = [0, 0, 0, 2];
const IPV6_HEADER: [u8; FAMILY_HEADER_LENGTH] = [0, 0, 0, 30];
const IPV4_PACKET: &[u8] = &[0x45, 1, 2, 3];
const IPV6_PACKET: &[u8] = &[0x60, 4, 5, 6];

/// A device whose kernel side is the other end of a socket pair, so no interface is created.
fn device_and_kernel() -> (SystemTun, UnixDatagram) {
    let (device, kernel) = UnixDatagram::pair().unwrap();
    device.set_nonblocking(true).unwrap();
    kernel.set_nonblocking(true).unwrap();
    (SystemTun { socket: device.into(), name: "utun7".into() }, kernel)
}

#[test]
fn packets_carry_the_address_family_only_on_the_kernel_side() {
    let (device, kernel) = device_and_kernel();
    for (header, packet) in [(IPV4_HEADER, IPV4_PACKET), (IPV6_HEADER, IPV6_PACKET)] {
        let framed = [&header, packet].concat();
        let mut buffer = [0; 64];

        device.send(packet).unwrap();
        let length = kernel.recv(&mut buffer).unwrap();
        assert_eq!(buffer[..length], framed);

        kernel.send(&framed).unwrap();
        let length = device.receive(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], packet);
    }
}

#[test]
fn an_idle_interface_would_block() {
    let (device, _kernel) = device_and_kernel();
    assert_eq!(device.receive(&mut [0; 64]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn interface_names_become_unit_numbers() {
    assert_eq!(unit_from_name("utun0").unwrap(), 1);
    assert_eq!(unit_from_name("utun7").unwrap(), 8);
    for name in ["utun", "culvert0", "utun-1", "utun4294967295"] {
        assert!(unit_from_name(name).is_err(), "{name}");
    }
}

#[test]
fn only_a_missing_permission_asks_for_root() {
    let explain = |errno: Errno| format!("{:#}", explain_open_error(errno.into()));
    assert!(explain(Errno::EPERM).contains("root is needed"));
    assert!(explain(Errno::EBUSY).contains("already uses this name"));
    assert!(!explain(Errno::ENOBUFS).contains("root"));
}
