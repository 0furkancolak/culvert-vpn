//! Starting, stopping and signalling a tunnel. Windows cannot open one yet, so each command says that.

use std::path::Path;

use anyhow::{Result, bail};

use crate::config;
use crate::status::client::TUNNEL_UNAVAILABLE;

pub fn run_in_foreground(config_file: &Path, _log_file: Option<&Path>) -> Result<()> {
    // Mistakes in the config are reported first, as on the other systems.
    config::load(config_file)?;
    bail!(TUNNEL_UNAVAILABLE)
}

pub fn run_in_background(config_file: &Path, log_file: &Path) -> Result<()> {
    run_in_foreground(config_file, Some(log_file))
}

pub fn stop(_interface: Option<&str>) -> Result<()> {
    bail!(TUNNEL_UNAVAILABLE)
}

pub fn reload(_interface: Option<&str>) -> Result<()> {
    bail!(TUNNEL_UNAVAILABLE)
}
