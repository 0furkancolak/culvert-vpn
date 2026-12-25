//! `status --watch`: a live table of all tunnels.

use std::collections::HashMap;
use std::io::IsTerminal;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Style, Stylize};
use ratatui::widgets::{Block, Cell, Paragraph, Row, Table};

use super::client::read_all_reporting;
use super::text::{describe_bytes, describe_handshake};
use super::{PeerStatus, TunnelStatus};
use crate::keys::shorten;

const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
/// Two border lines and the column titles.
const LINES_AROUND_PEERS: u16 = 3;
const HELP: &str = "q: quit   latency: how long the last handshake took to be answered";

pub fn watch(directory: &Path, interface: Option<&str>) -> Result<()> {
    ensure!(std::io::stdout().is_terminal(), "--watch needs a terminal, use --json for programs");
    let mut terminal = ratatui::try_init()?;
    let result = run(&mut terminal, directory, interface);
    ratatui::restore();
    result
}

fn run(terminal: &mut ratatui::DefaultTerminal, directory: &Path, interface: Option<&str>) -> Result<()> {
    let mut rates = Rates::default();
    loop {
        let mut failures = Vec::new();
        let mut tunnels = read_all_reporting(directory, |failure| failures.push(failure))?;
        tunnels.retain(|tunnel| interface.is_none_or(|name| tunnel.interface == name));
        rates.update(&tunnels, Instant::now());
        terminal.draw(|frame| draw(frame, &tunnels, &rates, &failures))?;
        if wants_to_quit(REFRESH_INTERVAL)? {
            return Ok(());
        }
    }
}

/// Waits for the next refresh. Other keys and a new window size only refresh earlier.
fn wants_to_quit(patience: Duration) -> Result<bool> {
    if !event::poll(patience)? {
        return Ok(false);
    }
    let Event::Key(key) = event::read()? else { return Ok(false) };
    let is_interrupt = key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
    let is_quit = matches!(key.code, KeyCode::Char('q') | KeyCode::Esc);
    Ok(key.kind == KeyEventKind::Press && (is_interrupt || is_quit))
}

/// A process and a peer's public key. The process matters because counters restart with it.
type PeerId = (u32, String);

#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Rate {
    sent: f64,
    received: f64,
}

struct Sample {
    taken: Instant,
    sent: u64,
    received: u64,
    rate: Rate,
}

/// Bytes per second between the last two looks.
#[derive(Default)]
struct Rates {
    samples: HashMap<PeerId, Sample>,
}

impl Rates {
    fn update(&mut self, tunnels: &[TunnelStatus], now: Instant) {
        let mut previous = std::mem::take(&mut self.samples);
        for (tunnel, peer) in
            tunnels.iter().flat_map(|tunnel| tunnel.traffic.peers.iter().map(move |peer| (tunnel, peer)))
        {
            let id = (tunnel.process_id, peer.public_key.clone());
            let rate = previous.remove(&id).map(|old| rate_since(&old, peer, now)).unwrap_or_default();
            self.samples.insert(
                id,
                Sample { taken: now, sent: peer.sent_bytes, received: peer.received_bytes, rate },
            );
        }
    }

    fn of(&self, tunnel: &TunnelStatus, peer: &PeerStatus) -> Rate {
        let id = (tunnel.process_id, peer.public_key.clone());
        self.samples.get(&id).map(|sample| sample.rate).unwrap_or_default()
    }
}

fn rate_since(old: &Sample, peer: &PeerStatus, now: Instant) -> Rate {
    let seconds = now.saturating_duration_since(old.taken).as_secs_f64();
    if seconds == 0.0 {
        return old.rate;
    }
    // A reload may recreate a peer, and its counters then start again.
    let per_second = |new: u64, old: u64| new.saturating_sub(old) as f64 / seconds;
    Rate {
        sent: per_second(peer.sent_bytes, old.sent),
        received: per_second(peer.received_bytes, old.received),
    }
}

fn draw(frame: &mut Frame, tunnels: &[TunnelStatus], rates: &Rates, failures: &[String]) {
    let heights = tunnels.iter().map(|tunnel| {
        let peers = u16::try_from(tunnel.traffic.peers.len()).unwrap_or(u16::MAX);
        Constraint::Length(peers.saturating_add(LINES_AROUND_PEERS))
    });
    let [content, footer] =
        Layout::vertical([Constraint::Fill(1), Constraint::Length(1)]).areas(frame.area());
    let areas = Layout::vertical(heights).split(content);
    for (tunnel, area) in tunnels.iter().zip(areas.iter()) {
        draw_tunnel(frame, *area, tunnel, rates);
    }
    if tunnels.is_empty() {
        frame.render_widget(Paragraph::new("no running tunnel found"), content);
    }
    let note = failures.first().map_or(HELP, String::as_str);
    frame.render_widget(Paragraph::new(note).style(Style::new().dim()), footer);
}

fn draw_tunnel(frame: &mut Frame, area: Rect, tunnel: &TunnelStatus, rates: &Rates) {
    let title = format!(
        " {}  {}  listening on {}  dropped {} ",
        tunnel.interface,
        tunnel.addresses.join(", "),
        tunnel.traffic.listen,
        tunnel.traffic.dropped_packets
    );
    let titles = ["Device", "Address", "Last handshake", "Received", "Sent", "Latency"];
    let widths = [
        Constraint::Fill(2),
        Constraint::Fill(3),
        Constraint::Length(20),
        Constraint::Length(12),
        Constraint::Length(12),
        Constraint::Length(8),
    ];
    let rows = tunnel.traffic.peers.iter().map(|peer| peer_row(peer, rates.of(tunnel, peer)));
    let table =
        Table::new(rows, widths).header(Row::new(titles).bold()).block(Block::bordered().title(title));
    frame.render_widget(table, area);
}

fn peer_row(peer: &PeerStatus, rate: Rate) -> Row<'static> {
    let handshake = Cell::new(describe_handshake(peer.last_handshake_seconds));
    let handshake = if peer.last_handshake_seconds.is_some() { handshake.green() } else { handshake.red() };
    Row::new([
        Cell::new(peer.name.clone().unwrap_or_else(|| shorten(&peer.public_key))),
        Cell::new(peer.endpoint.clone().unwrap_or_else(|| "not known yet".to_owned())),
        handshake,
        Cell::new(describe_rate(rate.received)),
        Cell::new(describe_rate(rate.sent)),
        Cell::new(peer.latency_ms.map_or_else(|| "-".to_owned(), |time| format!("{time} ms"))),
    ])
}

fn describe_rate(bytes_per_second: f64) -> String {
    format!("{}/s", describe_bytes(bytes_per_second.round() as u64))
}

#[cfg(test)]
mod tests;
