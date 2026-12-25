use anyhow::{Result, bail};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Interface,
    /// The number of the peer, starting at zero.
    Peer(usize),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Setting<'a> {
    pub section: Section,
    /// Counted from one.
    pub line: usize,
    pub name: &'a str,
    pub value: &'a str,
}

/// Splits `Name = value` lines under `[Interface]` and `[Peer]`. `#` starts a comment.
pub fn read_settings(text: &str) -> Result<Vec<Setting<'_>>> {
    let mut section = None;
    let mut peers = 0;
    let mut settings = Vec::new();
    for (index, content) in text.lines().enumerate() {
        let line = index + 1;
        let content = content.split_once('#').map_or(content, |(before, _)| before).trim();
        if content.is_empty() {
            continue;
        }
        if content.eq_ignore_ascii_case("[interface]") {
            section = Some(Section::Interface);
        } else if content.eq_ignore_ascii_case("[peer]") {
            section = Some(Section::Peer(peers));
            peers += 1;
        } else if let (Some(section), Some((name, value))) = (section, content.split_once('=')) {
            settings.push(Setting { section, line, name: name.trim(), value: value.trim() });
        } else {
            bail!("line {line}: expected [Interface], [Peer] or Name = value");
        }
    }
    Ok(settings)
}
