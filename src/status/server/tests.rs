use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use super::*;
use crate::status::client::{is_running, read_all};

fn traffic() -> TrafficStatus {
    TrafficStatus {
        public_key: "KEY".into(),
        listen: "127.0.0.1:1".into(),
        dropped_packets: 0,
        drops: Default::default(),
        peers: vec![],
    }
}

/// Status directories need a short path, because socket names are limited to about 100 bytes.
fn directory() -> (tempfile::TempDir, PathBuf) {
    let parent = tempfile::tempdir().unwrap();
    let directory = parent.path().join("run");
    (parent, directory)
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o777
}

#[test]
fn socket_and_directory_are_private_and_removed() {
    let (_parent, directory) = directory();
    let server = StatusServer::start(&directory, "vpn0", &[]).unwrap();
    assert_eq!((mode(&directory), mode(&server.path)), (OWNER_ONLY_DIRECTORY, OWNER_ONLY_SOCKET));
    let path = server.path.clone();
    drop(server);
    assert!(!path.exists());
}

#[test]
fn open_directory_is_refused() {
    let (_parent, directory) = directory();
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
    let message = StatusServer::start(&directory, "vpn0", &[]).err().unwrap().to_string();
    assert!(message.contains("only its owner"), "{message}");
}

#[test]
fn answer_reaches_the_client() {
    let (_parent, directory) = directory();
    let server = StatusServer::start(&directory, "vpn0", &["10.7.0.1/24".parse().unwrap()]).unwrap();
    let reader = thread::spawn(move || read_all(&directory).unwrap());
    while server.answer(traffic()).is_err() {
        thread::sleep(Duration::from_millis(1));
    }
    let tunnels = reader.join().unwrap();
    assert_eq!(tunnels.len(), 1);
    assert_eq!((tunnels[0].interface.as_str(), &tunnels[0].traffic), ("vpn0", &traffic()));
    assert_eq!(tunnels[0].addresses, ["10.7.0.1/24"]);
}

/// What a killed tunnel leaves behind.
fn leave_abandoned_socket(path: &Path) {
    drop(UnixListener::bind(path).unwrap());
    // A program that another test starts right now holds a copy of the listener for a moment.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !is_abandoned(path) {
        assert!(Instant::now() < deadline, "the closed socket still answers");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn abandoned_sockets_are_ignored_and_cleaned_up() {
    let (_parent, directory) = directory();
    prepare_directory(&directory).unwrap();
    let abandoned = directory.join("vpn9.1.sock");
    leave_abandoned_socket(&abandoned);
    assert_eq!(read_all(&directory).unwrap(), []);
    let unrelated = directory.join("notes.txt");
    fs::write(&unrelated, "keep").unwrap();

    let _server = StatusServer::start(&directory, "vpn0", &[]).unwrap();
    assert!(!abandoned.exists() && unrelated.exists());
}

#[test]
fn no_directory_means_no_tunnels() {
    let (_parent, directory) = directory();
    assert_eq!(read_all(&directory).unwrap(), []);
}

#[test]
fn tunnel_that_stops_before_answering_does_not_hide_the_others() {
    let (_parent, directory) = directory();
    let healthy = StatusServer::start(&directory, "vpn1", &[]).unwrap();
    let stopping = UnixListener::bind(directory.join("vpn0.1.sock")).unwrap();
    // Each tunnel is served by its own thread, because the order of the requests is not fixed.
    let stopped = thread::spawn(move || drop(stopping.accept().unwrap()));
    let is_done = AtomicBool::new(false);
    let tunnels = thread::scope(|scope| {
        scope.spawn(|| {
            while healthy.answer(traffic()).is_err() && !is_done.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(1));
            }
        });
        let tunnels = read_all(&directory);
        is_done.store(true, Ordering::Relaxed);
        tunnels.unwrap()
    });
    stopped.join().unwrap();
    assert_eq!(tunnels.len(), 1);
    assert_eq!(tunnels[0].interface, "vpn1");
}

#[test]
fn stopped_and_killed_tunnels_are_not_running() {
    let (_parent, directory) = directory();
    let tunnel = TunnelStatus {
        interface: "vpn0".into(),
        process_id: std::process::id(),
        addresses: vec![],
        traffic: traffic(),
    };
    assert!(!is_running(&directory, &tunnel));
    let server = StatusServer::start(&directory, "vpn0", &[]).unwrap();
    assert!(is_running(&directory, &tunnel));
    let path = server.path.clone();
    drop(server);
    assert!(!is_running(&directory, &tunnel));
    leave_abandoned_socket(&path);
    assert!(path.exists() && !is_running(&directory, &tunnel));
}
