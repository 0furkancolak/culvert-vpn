use super::*;

#[test]
fn each_change_is_reported_once() {
    let route = |network: &str| Route { network: network.parse().unwrap(), interface: "eth0".into() };
    let (first, second) = ([route("10.7.0.128/25")], [route("10.7.0.9/32")]);
    let appeared = describe_changes(&[], &first);
    assert!(appeared.len() == 1 && appeared[0].contains("10.7.0.128/25 on eth0"), "{appeared:?}");
    assert_eq!(describe_changes(&first, &first), Vec::<String>::new());
    let replaced = describe_changes(&first, &second);
    assert!(replaced[0].contains("WITHOUT") && replaced[1].contains("is gone"), "{replaced:?}");
}
