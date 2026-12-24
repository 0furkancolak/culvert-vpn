use std::ffi::OsString;
use std::path::PathBuf;

use anyhow::{Result, bail};

pub const USAGE: &str = "\
Usage:
  culvert-vpn genkey <private-key-file>   Create a private key file and print its public key
  culvert-vpn pubkey <private-key-file>   Print the public key of an existing private key file
  culvert-vpn run <config.toml>           Run a peer until Ctrl+C (needs root)
  culvert-vpn --version                   Print the version
  culvert-vpn --help                      Show this text";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    GenerateKey { key_file: PathBuf },
    ShowPublicKey { key_file: PathBuf },
    RunPeer { config_file: PathBuf },
    Version,
    Help,
}

pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Command> {
    let arguments: Vec<OsString> = arguments.into_iter().collect();
    let Some((name, operands)) = arguments.split_first() else {
        bail!("no command given\n\n{USAGE}");
    };
    match (name.to_string_lossy().as_ref(), operands) {
        ("genkey" | "pubkey" | "run", _) if operands.iter().any(is_help_option) => Ok(Command::Help),
        ("genkey" | "pubkey" | "run", _) if operands.iter().any(looks_like_option) => {
            bail!("unknown option, write ./ before a file name that starts with -\n\n{USAGE}")
        }
        ("--version" | "-V", []) => Ok(Command::Version),
        ("genkey", [path]) => Ok(Command::GenerateKey { key_file: path.into() }),
        ("pubkey", [path]) => Ok(Command::ShowPublicKey { key_file: path.into() }),
        ("run", [path]) => Ok(Command::RunPeer { config_file: path.into() }),
        ("help" | "--help" | "-h", []) => Ok(Command::Help),
        ("genkey" | "pubkey" | "run", _) => bail!("expected exactly one file path\n\n{USAGE}"),
        (unknown, _) => bail!("unknown command or arguments: {unknown}\n\n{USAGE}"),
    }
}

fn is_help_option(argument: &OsString) -> bool {
    argument == "--help" || argument == "-h"
}

fn looks_like_option(argument: &OsString) -> bool {
    argument.as_encoded_bytes().starts_with(b"-")
}

#[cfg(test)]
mod tests;
