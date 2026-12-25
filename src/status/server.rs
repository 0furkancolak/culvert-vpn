use std::fs::{self, DirBuilder};
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use nix::unistd::geteuid;

use super::client::list_sockets;
use super::{TrafficStatus, TunnelStatus};
use crate::ip_net::IpNet;

const OWNER_ONLY_DIRECTORY: u32 = 0o700;
const OWNER_ONLY_SOCKET: u32 = 0o600;
const GROUP_AND_OTHER_BITS: u32 = 0o077;
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Answers status requests of one tunnel. Dropping it removes the socket.
pub struct StatusServer {
    listener: UnixListener,
    path: PathBuf,
    interface: String,
    addresses: Vec<String>,
}

impl StatusServer {
    pub fn start(directory: &Path, interface: &str, addresses: &[IpNet]) -> Result<Self> {
        prepare_directory(directory)?;
        remove_abandoned_sockets(directory);
        // Interfaces in different network namespaces may share a name, so the process id is added.
        let path = directory.join(format!("{interface}.{}.sock", std::process::id()));
        let listener =
            UnixListener::bind(&path).with_context(|| format!("cannot create {}", path.display()))?;
        let server = Self {
            listener,
            path,
            interface: interface.to_owned(),
            addresses: addresses.iter().map(ToString::to_string).collect(),
        };
        fs::set_permissions(&server.path, fs::Permissions::from_mode(OWNER_ONLY_SOCKET))?;
        server.listener.set_nonblocking(true)?;
        Ok(server)
    }

    /// Answers one waiting client. The answer is sent by a thread, so a slow client cannot hold up
    /// the tunnel.
    pub fn answer(&self, traffic: TrafficStatus) -> io::Result<()> {
        let (client, _) = self.listener.accept()?;
        let status = TunnelStatus {
            interface: self.interface.clone(),
            process_id: std::process::id(),
            addresses: self.addresses.clone(),
            traffic,
        };
        let document = serde_json::to_vec(&status)?;
        thread::Builder::new().name("status".into()).spawn(move || send(client, &document))?;
        Ok(())
    }
}

fn send(mut client: UnixStream, document: &[u8]) -> io::Result<()> {
    client.set_nonblocking(false)?;
    client.set_write_timeout(Some(WRITE_TIMEOUT))?;
    client.write_all(document)
}

impl AsFd for StatusServer {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.listener.as_fd()
    }
}

impl Drop for StatusServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn prepare_directory(directory: &Path) -> Result<()> {
    let created = DirBuilder::new().mode(OWNER_ONLY_DIRECTORY).create(directory);
    match created {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
            return Err(error).with_context(|| format!("cannot create {}", directory.display()));
        }
        _ => {}
    }
    let metadata = fs::symlink_metadata(directory)?;
    let is_private = metadata.mode() & GROUP_AND_OTHER_BITS == 0 && metadata.uid() == geteuid().as_raw();
    ensure!(
        metadata.is_dir() && is_private,
        "{} must be a directory that only its owner can open",
        directory.display()
    );
    Ok(())
}

/// A tunnel that was killed leaves its socket behind, and nobody answers there any more.
fn remove_abandoned_sockets(directory: &Path) {
    let is_abandoned = |path: &PathBuf| {
        UnixStream::connect(path).is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused)
    };
    for path in list_sockets(directory).unwrap_or_default().iter().filter(|path| is_abandoned(path)) {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests;
