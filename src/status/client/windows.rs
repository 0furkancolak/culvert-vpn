//! There is no tunnel to ask yet, and the program says so instead of claiming that none is running.

use std::path::Path;

use anyhow::{Result, bail};

use super::TunnelStatus;

pub const TUNNEL_UNAVAILABLE: &str = "opening a tunnel is not available on Windows yet";

pub fn read_all(_directory: &Path) -> Result<Vec<TunnelStatus>> {
    bail!(TUNNEL_UNAVAILABLE)
}

pub fn read_all_reporting(directory: &Path, _report: impl FnMut(String)) -> Result<Vec<TunnelStatus>> {
    read_all(directory)
}
