//! Two real peers in separate network namespaces, joined by a virtual cable.
//!
//! Run as root: `cargo test --test real_tun -- --ignored`
#![cfg(target_os = "linux")]

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const PROGRAM: &str = env!("CARGO_BIN_EXE_culvert-vpn");
/// Longer than the delay before a peer that never answered is explained.
const PATIENCE: Duration = Duration::from_secs(20);

/// A network namespace with one running peer. Dropping it leaves neither behind.
struct Site {
    namespace: String,
    directory: PathBuf,
    process: Option<Child>,
}

impl Site {
    fn new(role: &str, directory: &Path) -> Self {
        let namespace = format!("culvert-vpn-{role}-{}", std::process::id());
        succeed(Command::new("ip").args(["netns", "add", &namespace]));
        let directory = directory.join(role);
        fs::create_dir(&directory).unwrap();
        Self { namespace, directory, process: None }
    }

    fn command(&self, program: &str, arguments: &[&str]) -> Command {
        let mut command = Command::new("ip");
        command
            .args(["netns", "exec", &self.namespace, program])
            .args(arguments)
            .current_dir(&self.directory);
        command
    }

    fn generate_key(&self) -> String {
        succeed(&mut self.command(PROGRAM, &["genkey", "private.key"])).trim().to_owned()
    }

    /// `ip netns exec` shows this file to its programs in place of /etc/hosts.
    fn set_hosts(&self, content: &str) {
        fs::create_dir_all(self.private_etc()).unwrap();
        fs::write(self.private_etc().join("hosts"), content).unwrap();
    }

    fn private_etc(&self) -> PathBuf {
        Path::new("/etc/netns").join(&self.namespace)
    }

    fn start(&mut self, config: &str) {
        let log = fs::File::create(self.directory.join("log")).unwrap();
        self.start_logging_to(log, config);
        self.wait_for_log("listening on");
    }

    fn start_logging_to(&mut self, log: impl Into<Stdio>, config: &str) {
        fs::write(self.directory.join("peer.toml"), config).unwrap();
        let process = self.command(PROGRAM, &["run", "peer.toml"]).stderr(log).spawn().unwrap();
        self.process = Some(process);
    }

    fn log(&self) -> String {
        fs::read_to_string(self.directory.join("log")).unwrap()
    }

    fn wait_for_log(&self, text: &str) {
        let deadline = Instant::now() + PATIENCE;
        while !self.log().contains(text) {
            assert!(Instant::now() < deadline, "{text:?} never appeared in:\n{}", self.log());
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn signal(&self, signal: &str) {
        let process = self.process.as_ref().unwrap().id().to_string();
        succeed(Command::new("kill").args([signal, &process]));
    }

    fn stop_with(&mut self, signal: &str) {
        self.signal(signal);
        let mut process = self.process.take().unwrap();
        assert!(process.wait().unwrap().success(), "the peer did not stop cleanly");
    }

    fn has_interface(&self, name: &str) -> bool {
        run(&mut self.command("ip", &["link", "show", name])).status.success()
    }

    fn ping(&self, arguments: &[&str]) -> bool {
        run(self.command("ping", &["-c", "3", "-i", "0.2", "-W", "2"]).args(arguments)).status.success()
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        if let Some(process) = &mut self.process {
            let _ = process.kill();
            let _ = process.wait();
        }
        // A background tunnel is not a child of the test.
        let listed = Command::new("ip").args(["netns", "pids", &self.namespace]).output();
        let processes = listed.map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
        for process in processes.unwrap_or_default().split_whitespace() {
            let _ = Command::new("kill").arg(process).status();
        }
        let _ = fs::remove_dir_all(self.private_etc());
        let _ = Command::new("ip").args(["netns", "delete", &self.namespace]).status();
    }
}

fn run(command: &mut Command) -> Output {
    command.stdin(Stdio::null()).output().unwrap()
}

fn succeed(command: &mut Command) -> String {
    let output = run(command);
    assert!(output.status.success(), "{command:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

fn connect_with_cable(left: &Site, right: &Site) {
    let cable = ["link", "add", "cable", "netns", &left.namespace, "type", "veth"];
    let far_end = ["peer", "name", "cable", "netns", &right.namespace];
    succeed(Command::new("ip").args(cable).args(far_end));
    for (site, address) in [(left, "192.0.2.1/24"), (right, "192.0.2.2/24")] {
        succeed(&mut site.command("ip", &["address", "add", address, "dev", "cable"]));
        succeed(&mut site.command("ip", &["link", "set", "cable", "up"]));
    }
}

fn server_config(client_key: &str) -> String {
    format!(
        "[interface]\nprivate_key_file = \"private.key\"\naddress = \"10.7.0.1/24\"\n\
         listen = \"192.0.2.1:51820\"\nname = \"vpn0\"\n\
         [[peer]]\npublic_key = \"{client_key}\"\nallowed_ips = [\"10.7.0.2/32\"]\n"
    )
}

fn client_config(server_key: &str) -> String {
    format!(
        "[interface]\nprivate_key_file = \"private.key\"\naddress = \"10.7.0.2/24\"\n\
         listen = \"0.0.0.0:0\"\nname = \"vpn0\"\n\
         [[peer]]\npublic_key = \"{server_key}\"\nallowed_ips = [\"10.7.0.0/24\"]\n\
         endpoint = \"192.0.2.1:51820\"\n"
    )
}

#[test]
#[ignore = "needs root, /dev/net/tun, ip and ping"]
fn real_interfaces_carry_pings_survive_roaming_and_disappear_on_stop() {
    let directory = tempfile::tempdir().unwrap();
    let mut server = Site::new("server", directory.path());
    let mut client = Site::new("client", directory.path());
    connect_with_cable(&server, &client);
    let (server_key, client_key) = (server.generate_key(), client.generate_key());

    server.start(&server_config(&client_key));
    client.start(&client_config(&server_key));

    assert!(client.ping(&["10.7.0.1"]), "{}\n{}", client.log(), server.log());
    assert!(server.ping(&["-s", "1392", "-M", "do", "10.7.0.2"]), "a full size packet was lost");

    succeed(&mut client.command("ip", &["address", "delete", "192.0.2.2/24", "dev", "cable"]));
    succeed(&mut client.command("ip", &["address", "add", "192.0.2.3/24", "dev", "cable"]));
    assert!(client.ping(&["10.7.0.1"]), "the tunnel did not survive a new client address");
    server.wait_for_log("to 192.0.2.3:");

    succeed(&mut client.command("ip", &["address", "add", "10.7.0.66/32", "dev", "vpn0"]));
    assert!(!client.ping(&["-I", "10.7.0.66", "10.7.0.1"]), "a source outside allowed_ips was accepted");

    client.stop_with("-INT");
    server.stop_with("-TERM");
    assert!(client.log().ends_with("stopped\n") && server.log().ends_with("stopped\n"));
    assert!(server.log().contains("source address not allowed"), "{}", server.log());
    assert!(!client.has_interface("vpn0") && !server.has_interface("vpn0"));
}

#[test]
#[ignore = "needs root, /dev/net/tun, ip and ping"]
fn tunnel_keeps_running_when_nobody_reads_its_log() {
    let directory = tempfile::tempdir().unwrap();
    let mut server = Site::new("silent-server", directory.path());
    let mut client = Site::new("silent-client", directory.path());
    connect_with_cable(&server, &client);
    let (server_key, client_key) = (server.generate_key(), client.generate_key());

    let (reader, writer) = std::io::pipe().unwrap();
    server.start_logging_to(writer, &server_config(&client_key));
    let first_lines: Vec<_> = BufReader::new(reader).lines().take(2).map(Result::unwrap).collect();
    assert!(first_lines[1].starts_with("listening on"));

    client.start(&client_config(&server_key));
    assert!(client.ping(&["10.7.0.1"]), "{}", client.log());
    client.stop_with("-INT");
    server.stop_with("-TERM");
}

#[test]
#[ignore = "needs root, /dev/net/tun, ip and ping"]
fn restarted_client_is_reachable_at_once_and_a_wrong_key_is_explained() {
    let directory = tempfile::tempdir().unwrap();
    let mut server = Site::new("restart-server", directory.path());
    let mut client = Site::new("restart-client", directory.path());
    connect_with_cable(&server, &client);
    let (server_key, client_key) = (server.generate_key(), client.generate_key());
    server.start(&server_config(&client_key));
    client.start(&client_config(&server_key));
    assert!(client.ping(&["10.7.0.1"]), "{}", client.log());

    client.stop_with("-INT");
    client.start(&client_config(&server_key));
    client.wait_for_log("connected");
    assert!(server.ping(&["10.7.0.2"]), "the server still used the old session");

    client.stop_with("-INT");
    fs::remove_file(client.directory.join("private.key")).unwrap();
    client.generate_key();
    client.start(&client_config(&server_key));
    server.wait_for_log("unknown peer (last from 192.0.2.2:");
    client.wait_for_log("has not answered at 192.0.2.1:51820 yet, check the public keys");
    client.stop_with("-INT");
    server.stop_with("-TERM");
}

#[test]
#[ignore = "needs root, /dev/net/tun, ip and ping"]
fn endpoint_name_is_looked_up_with_the_system_resolver() {
    let directory = tempfile::tempdir().unwrap();
    let mut server = Site::new("name-server", directory.path());
    let mut client = Site::new("name-client", directory.path());
    connect_with_cable(&server, &client);
    let (server_key, client_key) = (server.generate_key(), client.generate_key());
    server.start(&server_config(&client_key));

    client.set_hosts("");
    client.start(&client_config(&server_key).replace("192.0.2.1:51820", "server.test:51820"));
    client.wait_for_log("cannot use server.test:51820");
    client.set_hosts("192.0.2.1 server.test\n");
    client.wait_for_log("server.test:51820 is at 192.0.2.1:51820");
    assert!(client.ping(&["10.7.0.1"]), "{}", client.log());
    client.stop_with("-INT");
    server.stop_with("-TERM");
}

#[test]
#[ignore = "needs root, /dev/net/tun, ip and ping"]
fn suspended_client_reconnects_when_it_continues() {
    let directory = tempfile::tempdir().unwrap();
    let mut server = Site::new("pause-server", directory.path());
    let mut client = Site::new("pause-client", directory.path());
    connect_with_cable(&server, &client);
    let (server_key, client_key) = (server.generate_key(), client.generate_key());
    server.start(&server_config(&client_key));
    client.start(&client_config(&server_key));
    client.wait_for_log("connected");

    client.signal("-STOP");
    server.stop_with("-TERM");
    server.start(&server_config(&client_key));
    thread::sleep(Duration::from_secs(6));
    client.signal("-CONT");
    client.wait_for_log("woke up after");
    server.wait_for_log("connected");
    assert!(client.ping(&["10.7.0.1"]), "{}", client.log());
    client.stop_with("-INT");
    server.stop_with("-TERM");
}

#[test]
#[ignore = "needs root, /dev/net/tun, ip and ping"]
fn devices_made_by_init_connect_and_report_their_status() {
    let directory = tempfile::tempdir().unwrap();
    let mut first = Site::new("init-first", directory.path());
    let mut second = Site::new("init-second", directory.path());
    connect_with_cable(&first, &second);
    succeed(&mut first.command(PROGRAM, &["init", "vpn", "192.0.2.1:7000"]));
    let config_of = |site: &Site, device: &str| {
        let folder = directory.path().join("init-first/vpn").join(device);
        fs::copy(folder.join("private.key"), site.directory.join("private.key")).unwrap();
        fs::read_to_string(folder.join("culvert.toml")).unwrap()
    };
    let name = format!("st{}", std::process::id());
    let named =
        |config: String| config.replace("[interface]\n", &format!("[interface]\nname = \"{name}\"\n"));
    first.start(&named(config_of(&first, "first")));
    second.start(&named(config_of(&second, "second")));
    second.wait_for_log("connected");
    assert!(second.ping(&["10.77.0.1"]), "{}", second.log());

    let status = succeed(&mut second.command(PROGRAM, &["status", &name]));
    assert!(status.contains("endpoint: 192.0.2.1:7000") && status.contains("s ago"), "{status}");
    let json = succeed(&mut second.command(PROGRAM, &["status", &name, "--json"]));
    assert!(json.contains("\"last_handshake_seconds\"") && !json.contains("private"), "{json}");

    second.stop_with("-INT");
    first.stop_with("-TERM");
    assert_eq!(succeed(&mut first.command(PROGRAM, &["status", &name, "--json"])).trim(), "[]");
}

#[test]
#[ignore = "needs root, /dev/net/tun, ip and ping"]
fn background_tunnel_reloads_its_config_and_stops_on_request() {
    let directory = tempfile::tempdir().unwrap();
    let site = Site::new("background", directory.path());
    let name = format!("bg{}", std::process::id());
    let own_key = site.generate_key();
    let other_key = |file: &str| succeed(&mut site.command(PROGRAM, &["genkey", file])).trim().to_owned();
    let peer = |file: &str, ip: &str| {
        format!("[[peer]]\npublic_key = \"{}\"\nallowed_ips = [\"{ip}\"]\n", other_key(file))
    };
    let interface = format!(
        "[interface]\nprivate_key_file = \"private.key\"\naddress = \"10.7.0.1/24\"\n\
         listen = \"127.0.0.1:0\"\nname = \"{name}\"\n"
    );
    let first = interface + &peer("b.key", "10.8.0.0/24");
    let write_config = |text: &str| fs::write(site.directory.join("peer.toml"), text).unwrap();
    let routes = || succeed(&mut site.command("ip", &["route", "show"]));
    write_config(&first);
    let start = ["run", "peer.toml", "--background", "--log-file", "log"];
    assert!(succeed(&mut site.command(PROGRAM, &start)).contains("runs in the background"));

    let reload = || succeed(&mut site.command(PROGRAM, &["reload", &name]));
    write_config(&(first.replace("10.8.0.0/24", "10.10.0.0/24") + &peer("c.key", "10.9.0.0/24")));
    reload();
    site.wait_for_log("reloaded peer.toml");
    assert!(routes().contains("10.9.0.0/24") && routes().contains("10.10.0.0/24"), "{}", routes());
    assert!(!routes().contains("10.8.0.0/24"), "{}", routes());

    // Neither a broken file nor the device's own key may change anything.
    let before = routes();
    write_config("[interface");
    reload();
    site.wait_for_log("not reloaded");
    write_config(
        &(first.clone() + &format!("[[peer]]\npublic_key = \"{own_key}\"\nallowed_ips = [\"10.9.9.9\"]\n")),
    );
    reload();
    site.wait_for_log("own public key");
    write_config(&first.replace("10.7.0.1/24", "10.7.0.5/24"));
    reload();
    site.wait_for_log("only [[peer]] sections can change");
    assert_eq!(routes(), before);

    succeed(&mut site.command("ip", &["link", "add", "side", "type", "veth", "peer", "name", "far"]));
    for end in ["side", "far"] {
        succeed(&mut site.command("ip", &["link", "set", end, "up"]));
    }
    succeed(&mut site.command("ip", &["route", "add", "10.9.0.128/25", "dev", "side"]));
    site.wait_for_log("traffic for 10.9.0.128/25 on side leaves WITHOUT the tunnel");
    succeed(&mut site.command("ip", &["link", "delete", "side"]));
    site.wait_for_log("the route 10.9.0.128/25 on side is gone");

    let output = site.command(PROGRAM, &["down", &name]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&output.stdout), format!("{name} stopped\n"));
    assert_eq!(String::from_utf8_lossy(&output.stderr), "", "stopping is not a problem to report");
    assert!(!site.has_interface(&name));
}

#[test]
#[ignore = "needs root, /dev/net/tun, ip and ping"]
fn restarted_server_calls_its_client_back_at_once() {
    let directory = tempfile::tempdir().unwrap();
    let mut server = Site::new("recall-server", directory.path());
    let mut client = Site::new("recall-client", directory.path());
    connect_with_cable(&server, &client);
    let (server_key, client_key) = (server.generate_key(), client.generate_key());
    server.start(&server_config(&client_key));
    client.start(&client_config(&server_key));
    client.wait_for_log("connected");
    assert!(client.ping(&["10.7.0.1"]), "{}", client.log());

    server.stop_with("-TERM");
    let restart = Instant::now();
    server.start(&server_config(&client_key));
    server.wait_for_log("connected");
    assert!(client.ping(&["10.7.0.1"]), "{}", client.log());
    assert!(restart.elapsed() < Duration::from_secs(5), "took {:?}", restart.elapsed());
    client.stop_with("-INT");
    server.stop_with("-TERM");
}

#[test]
#[ignore = "needs root, /dev/net/tun, ip and ping"]
fn doctor_and_ping_explain_a_broken_and_a_working_tunnel() {
    let directory = tempfile::tempdir().unwrap();
    let mut server = Site::new("doc-server", directory.path());
    let mut client = Site::new("doc-client", directory.path());
    connect_with_cable(&server, &client);
    for site in [&server, &client] {
        succeed(&mut site.command("ip", &["link", "set", "cable", "mtu", "1400"]));
    }
    let (server_key, client_key) = (server.generate_key(), client.generate_key());
    let device = format!("hub{}", std::process::id());
    let named = |config: String| config.replace("[[peer]]\n", &format!("[[peer]]\nname = \"{device}\"\n"));
    let config = named(client_config(&server_key).replace("10.7.0.0/24", "10.7.0.1"));
    let examine = |site: &Site| run(&mut site.command(PROGRAM, &["doctor", "peer.toml"]));
    let printed = |output: &Output| String::from_utf8_lossy(&output.stdout).into_owned();

    client.start(&config);
    let broken = examine(&client);
    let report = printed(&broken);
    assert!(!broken.status.success());
    assert!(report.contains("nothing listens on 192.0.2.1:51820"), "{report}");
    assert!(report.contains("no handshake with"), "{report}");
    assert!(report.contains("set mtu = 1340"), "{report}");
    assert!(report.contains("all routes lead into the tunnel"), "{report}");

    client.stop_with("-INT");
    server.start(&server_config(&client_key).replace("[[peer]]", "mtu = 1340\n[[peer]]"));
    client.start(&config.replace("[[peer]]", "mtu = 1340\n[[peer]]"));
    client.wait_for_log("connected");
    let working = examine(&client);
    assert!(working.status.success(), "{}", printed(&working));
    assert!(printed(&working).contains("connected, last handshake"), "{}", printed(&working));
    assert!(succeed(&mut client.command(PROGRAM, &["ping", &device])).contains(" 0% packet loss"));
    client.stop_with("-INT");
    server.stop_with("-TERM");
}

#[test]
#[ignore = "needs root, /dev/net/tun, ip and ping"]
fn three_devices_reach_each_other_through_the_first_one() {
    let directory = tempfile::tempdir().unwrap();
    let mut hub = Site::new("star-hub", directory.path());
    let mut second = Site::new("star-second", directory.path());
    let mut added = Site::new("star-added", directory.path());
    connect_with_cable(&hub, &second);
    // The third device is on another cable, so nothing but the tunnel leads to the second one.
    let cable = ["link", "add", "far", "netns", &hub.namespace, "type", "veth", "peer", "name", "far"];
    succeed(Command::new("ip").args(cable).args(["netns", &added.namespace]));
    for (site, address) in [(&hub, "198.51.100.1/24"), (&added, "198.51.100.3/24")] {
        succeed(&mut site.command("ip", &["address", "add", address, "dev", "far"]));
        succeed(&mut site.command("ip", &["link", "set", "far", "up"]));
    }
    succeed(&mut hub.command("sh", &["-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"]));
    succeed(&mut hub.command(PROGRAM, &["init", "vpn", "192.0.2.1:7000", "--network", "10.88.0.0/24"]));
    let config_of = |site: &Site, folder: &str| {
        let folder = directory.path().join("star-hub").join(folder);
        fs::copy(folder.join("private.key"), site.directory.join("private.key")).unwrap();
        fs::read_to_string(folder.join("culvert.toml")).unwrap()
    };
    let hub_config = config_of(&hub, "vpn/first");
    let output = succeed(
        &mut hub.command(PROGRAM, &["add-device", "vpn/first/culvert.toml", "phone", "198.51.100.1:7000"]),
    );
    let block = &output[output.find("[[peer]]").unwrap()..];

    hub.start(&hub_config);
    second.start(&config_of(&second, "vpn/second"));
    second.wait_for_log("connected");
    fs::write(hub.directory.join("peer.toml"), format!("{hub_config}\n{block}")).unwrap();
    hub.signal("-HUP");
    hub.wait_for_log("reloaded");
    added.start(&config_of(&added, "phone"));
    added.wait_for_log("connected");
    assert!(added.ping(&["10.88.0.1"]), "{}", added.log());
    assert!(added.ping(&["10.88.0.2"]), "{}", hub.log());
    assert!(second.ping(&["10.88.0.3"]), "{}", hub.log());
    for site in [&mut added, &mut second, &mut hub] {
        site.stop_with("-TERM");
    }
}
