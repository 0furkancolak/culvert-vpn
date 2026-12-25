use super::*;

#[test]
fn only_a_long_gap_counts_as_sleep() {
    let seconds = Duration::from_secs;
    let mut detector = WakeDetector::new(seconds(100));
    assert_eq!(detector.observe(seconds(101)), None);
    assert_eq!(detector.observe(seconds(3701)), Some(seconds(3600)));
    assert_eq!(detector.observe(seconds(3702)), None);
    assert_eq!(detector.observe(seconds(10)), None, "a clock that runs backwards is not a sleep");
}
