//! Warns about routes that would carry packets around the tunnel.

use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::ip_net::IpNet;
use crate::log;
use crate::routes::{self, Route};

const CHECK_INTERVAL: Duration = Duration::from_secs(10);

/// Looks at the routes now and then on its own thread, because the system tools take a while.
/// The thread ends when this is dropped.
pub struct RouteWatch {
    networks: Sender<Vec<IpNet>>,
}

impl RouteWatch {
    pub fn start(interface: &str, allowed: Vec<IpNet>) -> Result<Self> {
        let (networks, changes) = channel();
        let interface = interface.to_owned();
        thread::Builder::new()
            .name("routes".into())
            .spawn(move || watch(&interface, allowed, &changes))
            .context("cannot watch the routes")?;
        Ok(Self { networks })
    }

    /// Watches other networks from now on.
    pub fn watch(&self, allowed: Vec<IpNet>) {
        // The thread only ends together with this value.
        let _ = self.networks.send(allowed);
    }
}

fn watch(interface: &str, mut allowed: Vec<IpNet>, changes: &Receiver<Vec<IpNet>>) {
    let mut known = Vec::new();
    loop {
        match routes::list() {
            Ok(routes) => {
                let leaks = routes::find_leaks(&routes, &allowed, interface);
                describe_changes(&known, &leaks).iter().for_each(log::line);
                known = leaks;
            }
            Err(error) => {
                log::line(format_args!("cannot watch the routes: {error:#}"));
                return;
            }
        }
        match changes.recv_timeout(CHECK_INTERVAL) {
            Ok(networks) => allowed = networks,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn describe_changes(known: &[Route], leaks: &[Route]) -> Vec<String> {
    let appeared = leaks.iter().filter(|route| !known.contains(route)).map(|route| {
        format!("warning: traffic for {route} leaves WITHOUT the tunnel, a more specific route wins")
    });
    let gone = known
        .iter()
        .filter(|route| !leaks.contains(route))
        .map(|route| format!("the route {route} is gone, that traffic uses the tunnel again"));
    appeared.chain(gone).collect()
}

#[cfg(test)]
mod tests;
