use super::*;

#[test]
fn report_covers_only_new_drops_while_totals_grow() {
    let mut drops = Drops::default();
    drops.count(DropReason::Replayed);
    drops.count(DropReason::Replayed);
    drops.count(DropReason::Invalid);
    assert_eq!(drops.take_report().unwrap(), "dropped packets: 2 replayed, 1 invalid or not authentic");
    assert_eq!(drops.take_report(), None);

    drops.count(DropReason::Replayed);
    assert_eq!(drops.take_report().unwrap(), "dropped packets: 1 replayed");
    assert_eq!(drops.total(DropReason::Replayed), 3);
}

#[test]
fn report_names_only_the_last_sender() {
    let mut drops = Drops::default();
    drops.count_from("192.0.2.1:1000".parse().unwrap(), DropReason::UnknownPeer);
    drops.count_from("192.0.2.2:2000".parse().unwrap(), DropReason::UnknownPeer);
    assert_eq!(drops.take_report().unwrap(), "dropped packets: 2 unknown peer (last from 192.0.2.2:2000)");
}
