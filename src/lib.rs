//! A small WireGuard-compatible tunnel. The cryptography and the protocol come from `boringtun`.

pub mod cli;
#[cfg(unix)]
pub mod clock;
pub mod commands;
pub mod config;
pub mod doctor;
pub mod drops;
pub mod endpoint;
pub mod example;
pub mod ip_net;
pub mod keys;
pub mod launchd;
pub mod log;
pub mod private_files;
pub mod resolver;
pub mod routes;
pub mod routing;
#[cfg(unix)]
pub mod service;
pub mod status;
#[cfg(unix)]
pub mod tun;
#[cfg(unix)]
pub mod tunnel;
pub mod wireguard;
