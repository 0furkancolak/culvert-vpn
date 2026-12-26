use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};

use super::TunnelStatus;
use crate::log;

const READ_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_DOCUMENT_SIZE: u64 = 4 * 1024 * 1024;

/// Asks every running tunnel, sorted by interface name. A tunnel that does not answer is only
/// reported, because it may be stopping right now and must not hide the others.
pub fn read_all(directory: &Path) -> Result<Vec<TunnelStatus>> {
    read_all_reporting(directory, log::line)
}

/// Like `read_all`, for callers that show the reports themselves.
pub fn read_all_reporting(directory: &Path, mut report: impl FnMut(String)) -> Result<Vec<TunnelStatus>> {
    let sockets = match list_sockets(directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        sockets => sockets.context("cannot look for running tunnels (root is needed)")?,
    };
    let mut tunnels = Vec::new();
    for socket in sockets {
        match ask(&socket) {
            Ok(tunnel) => tunnels.extend(tunnel),
            Err(error) => report(format!("no status from {}: {error:#}", socket.display())),
        }
    }
    tunnels.sort_by(|left: &TunnelStatus, right| left.interface.cmp(&right.interface));
    Ok(tunnels)
}

/// Returns nothing for a socket that was left behind by a killed tunnel or has just been removed.
fn ask(socket: &Path) -> Result<Option<TunnelStatus>> {
    match UnixStream::connect(socket) {
        Ok(stream) => read_one(stream).map(Some),
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Whether the tunnel still runs. This does not ask for its status, because a tunnel that is
/// stopping breaks off the answer.
pub fn is_running(directory: &Path, tunnel: &TunnelStatus) -> bool {
    let socket = socket_path(directory, &tunnel.interface, tunnel.process_id);
    socket.exists() && !is_abandoned(&socket)
}

/// Interfaces in different network namespaces may share a name, so the process id is added.
pub(super) fn socket_path(directory: &Path, interface: &str, process_id: u32) -> PathBuf {
    directory.join(format!("{interface}.{process_id}.sock"))
}

/// A tunnel that was killed leaves its socket behind, and nobody answers there any more.
pub(super) fn is_abandoned(socket: &Path) -> bool {
    UnixStream::connect(socket).is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused)
}

fn read_one(stream: UnixStream) -> Result<TunnelStatus> {
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    let mut document = Vec::new();
    stream.take(MAX_DOCUMENT_SIZE + 1).read_to_end(&mut document).context("the tunnel did not answer")?;
    ensure!(document.len() as u64 <= MAX_DOCUMENT_SIZE, "the answer is too long");
    serde_json::from_slice(&document).context("the tunnel sent an answer this version does not understand")
}

pub(super) fn list_sockets(directory: &Path) -> io::Result<Vec<PathBuf>> {
    let paths: io::Result<Vec<_>> =
        fs::read_dir(directory)?.map(|entry| entry.map(|entry| entry.path())).collect();
    Ok(paths?.into_iter().filter(|path| is_status_socket(path)).collect())
}

fn is_status_socket(path: &Path) -> bool {
    path.extension().is_some_and(|extension| extension == "sock")
        && fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_socket())
}
