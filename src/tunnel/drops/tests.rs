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
