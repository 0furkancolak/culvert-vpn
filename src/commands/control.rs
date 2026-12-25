//! Commands that start, stop and signal a tunnel in another process.

use std::io;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use nix::sys::signal::{Signal, kill};
use nix::unistd::{Pid, setsid};

use super::print_result;
use crate::status::client::read_all;
use crate::status::{TunnelStatus, default_directory};
use crate::{log, service};

const START_PATIENCE: Duration = Duration::from_secs(10);
const STOP_PATIENCE: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
/// Process number 1 belongs to the system, and 0 would mean this program's own group.
const LOWEST_PROCESS_ID: i32 = 2;

pub fn run_in_foreground(config_file: &Path, log_file: Option<&Path>) -> Result<()> {
    if let Some(path) = log_file {
        log::write_to(path.to_owned())?;
    }
    service::run(config_file)
}

pub fn run_in_background(config_file: &Path, log_file: &Path) -> Result<()> {
    // Mistakes in the config are easier to see here than in the log file.
    service::load(config_file)?;
    let mut child = spawn_detached(config_file, log_file)?;
    let deadline = Instant::now() + START_PATIENCE;
    while Instant::now() < deadline {
        if child.try_wait()?.is_some() {
            bail!("the tunnel did not start, {} says why", log_file.display());
        }
        if let Some(tunnel) =
            read_all(&default_directory())?.into_iter().find(|tunnel| tunnel.process_id == child.id())
        {
            return print_result(&format!(
                "{} runs in the background, its messages go to {}\nstop it with: sudo culvert-vpn down {}",
                tunnel.interface,
                log_file.display(),
                tunnel.interface
            ));
        }
        thread::sleep(POLL_INTERVAL);
    }
    bail!("process {} started but does not answer, see {}", child.id(), log_file.display())
}

fn spawn_detached(config_file: &Path, log_file: &Path) -> Result<Child> {
    let program = std::env::current_exe().context("cannot find this program's own file")?;
    let mut command = Command::new(program);
    command.arg("run").arg(config_file).arg("--log-file").arg(log_file);
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    // SAFETY: setsid is safe to call between fork and exec, and nothing else happens there.
    unsafe {
        // A session of its own keeps the tunnel alive when the terminal closes.
        command.pre_exec(|| setsid().map(|_| ()).map_err(io::Error::from));
    }
    command.spawn().context("cannot start the background process")
}

pub fn stop(interface: Option<&str>) -> Result<()> {
    let tunnel = find_running(interface)?;
    send_signal(&tunnel, Signal::SIGTERM)?;
    let deadline = Instant::now() + STOP_PATIENCE;
    while read_all(&default_directory())?.iter().any(|other| other.process_id == tunnel.process_id) {
        ensure!(Instant::now() < deadline, "{} does not stop", tunnel.interface);
        thread::sleep(POLL_INTERVAL);
    }
    print_result(&format!("{} stopped", tunnel.interface))
}

pub fn reload(interface: Option<&str>) -> Result<()> {
    let tunnel = find_running(interface)?;
    send_signal(&tunnel, Signal::SIGHUP)?;
    print_result(&format!("asked {} to read its config again, its log shows the result", tunnel.interface))
}

/// The tunnel with this interface, or the only one.
pub fn find_running(interface: Option<&str>) -> Result<TunnelStatus> {
    let mut tunnels = read_all(&default_directory())?;
    tunnels.retain(|tunnel| interface.is_none_or(|name| tunnel.interface == name));
    ensure!(tunnels.len() <= 1, "several tunnels are running, name one of them: {}", names(&tunnels));
    tunnels.pop().context("no running tunnel found")
}

fn names(tunnels: &[TunnelStatus]) -> String {
    tunnels.iter().map(|tunnel| tunnel.interface.as_str()).collect::<Vec<_>>().join(", ")
}

fn send_signal(tunnel: &TunnelStatus, signal: Signal) -> Result<()> {
    let process_id = i32::try_from(tunnel.process_id).ok().filter(|id| *id >= LOWEST_PROCESS_ID);
    let process_id = process_id.context("the tunnel did not tell its process number")?;
    kill(Pid::from_raw(process_id), signal).with_context(|| format!("cannot signal {}", tunnel.interface))
}
