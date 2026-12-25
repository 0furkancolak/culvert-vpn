use std::ffi::{OsStr, OsString};

use anyhow::{Context, Result, bail, ensure};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptionKind {
    Flag,
    WithValue,
}

/// An option a command knows, such as `("--devices", OptionKind::WithValue)`.
pub type KnownOption = (&'static str, OptionKind);

/// The words after a command name, split into operands and options.
#[derive(Debug, Default)]
pub struct Arguments {
    pub operands: Vec<OsString>,
    options: Vec<(&'static str, OsString)>,
}

impl Arguments {
    pub fn split(words: &[OsString], known: &[KnownOption]) -> Result<Self> {
        let mut arguments = Self::default();
        let mut words = words.iter();
        while let Some(word) = words.next() {
            if !word.as_encoded_bytes().starts_with(b"-") {
                arguments.operands.push(word.clone());
                continue;
            }
            let Some((name, kind)) = known.iter().find(|(name, _)| word == name) else {
                bail!("unknown option, write ./ before a file name that starts with -");
            };
            let value = match kind {
                OptionKind::Flag => OsString::new(),
                OptionKind::WithValue => {
                    words.next().with_context(|| format!("{name} needs a value"))?.clone()
                }
            };
            arguments.options.push((name, value));
        }
        Ok(arguments)
    }

    pub fn has(&self, name: &str) -> bool {
        self.options.iter().any(|(given, _)| *given == name)
    }

    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a OsStr> {
        self.options.iter().filter(move |(given, _)| *given == name).map(|(_, value)| value.as_os_str())
    }

    /// The value of an option that may be given once.
    pub fn value<'a>(&'a self, name: &'a str) -> Result<Option<&'a OsStr>> {
        let mut values = self.values(name);
        let value = values.next();
        ensure!(values.next().is_none(), "{name} was given twice");
        Ok(value)
    }
}

#[cfg(test)]
mod tests;
