use super::*;

const PATIENCE: Duration = Duration::from_secs(5);

fn lookup_that(answer: impl Fn() -> LookupResult + Send + Sync + 'static) -> NameLookup {
    NameLookup::new(HostName { host: "peer.test".into(), port: 1 }, Arc::new(move |_| answer()))
}

fn wait_for_result(lookup: &mut NameLookup, now: Instant) -> LookupResult {
    let deadline = Instant::now() + PATIENCE;
    while Instant::now() < deadline {
        if let Some(result) = lookup.poll(now) {
            return result;
        }
        thread::sleep(Duration::from_millis(1));
    }
    panic!("the lookup never finished");
}

#[test]
fn polling_does_not_wait_for_a_slow_lookup() {
    let mut lookup = lookup_that(|| {
        thread::sleep(Duration::from_millis(500));
        Ok(Vec::new())
    });
    let started = Instant::now();
    assert!(lookup.poll(started).is_none());
    assert!(started.elapsed() < Duration::from_millis(250));
    assert!(wait_for_result(&mut lookup, started).is_ok());
}

#[test]
fn retry_delays_grow_up_to_a_limit() {
    let mut lookup = lookup_that(|| Err(io::Error::other("no such name")));
    let now = Instant::now();
    assert!(wait_for_result(&mut lookup, now).is_err());
    let delays: Vec<u64> = (0..8).map(|_| lookup.retry_later(now).as_secs()).collect();
    assert_eq!(delays, [1, 2, 4, 8, 16, 32, 60, 60]);

    assert!(lookup.poll(now + Duration::from_secs(59)).is_none());
    assert!(lookup.running.is_none(), "started too early");
    assert!(wait_for_result(&mut lookup, now + Duration::from_secs(60)).is_err());
}

#[test]
fn requests_after_a_success_are_spaced_out() {
    let mut lookup = lookup_that(|| Ok(Vec::new()));
    let now = Instant::now();
    wait_for_result(&mut lookup, now).unwrap();
    lookup.note_success(now);
    lookup.request(now);
    assert_eq!(lookup.next_start, Some(now + MIN_INTERVAL_AFTER_SUCCESS));
    lookup.request_now(now);
    assert_eq!(lookup.next_start, Some(now));
}

#[test]
fn panicking_lookup_is_an_error() {
    let mut lookup = lookup_that(|| panic!("simulated failure"));
    assert!(wait_for_result(&mut lookup, Instant::now()).is_err());
}

#[test]
fn system_lookup_knows_localhost() {
    let name = HostName { host: "localhost".into(), port: 7000 };
    let addresses = system_lookup()(&name).unwrap();
    assert!(addresses.iter().all(|address| address.ip().is_loopback() && address.port() == 7000));
    assert!(!addresses.is_empty());
}
