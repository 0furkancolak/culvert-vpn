use std::ffi::OsString;
use std::path::PathBuf;

use anyhow::{Result, anyhow, bail};

use crate::endpoint::Endpoint;

pub const USAGE: &str = "\
Usage:
  culvert-vpn init <new-folder> <host:port>   Create example configs and keys for two devices,
                                              the first one is reached at host:port
  culvert-vpn check <config.toml>             Check a config and its key, open nothing
  culvert-vpn run <config.toml>               Run a peer until Ctrl+C (needs root)
  culvert-vpn status [interface] [--json]     Show the running tunnels (needs root)
  culvert-vpn genkey <private-key-file>       Create a private key file, print its public key
  culvert-vpn pubkey <private-key-file>       Print the public key of a private key file
  culvert-vpn genpsk <preshared-key-file>     Create a preshared key file for one pair of devices
  culvert-vpn --version                       Print the version
  culvert-vpn --help                          Show this text";

const COMMANDS_WITH_OPERANDS: [&str; 7] = ["init", "check", "run", "status", "genkey", "pubkey", "genpsk"];
const JSON_OPTION: &str = "--json";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    CreateExample { folder: PathBuf, endpoint: Endpoint },
    CheckConfig { config_file: PathBuf },
    RunPeer { config_file: PathBuf },
    ShowStatus { interface: Option<String>, format: StatusFormat },
    GenerateKey { key_file: PathBuf },
    GenerateSharedKey { key_file: PathBuf },
    ShowPublicKey { key_file: PathBuf },
    Version,
    Help,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusFormat {
    Text,
    Json,
}

pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Command> {
    let arguments: Vec<OsString> = arguments.into_iter().collect();
    let Some((name, operands)) = arguments.split_first() else {
        bail!("no command given\n\n{USAGE}");
    };
    let name = name.to_string_lossy();
    if COMMANDS_WITH_OPERANDS.contains(&name.as_ref()) {
        return parse_operands(&name, operands);
    }
    match (name.as_ref(), operands) {
        ("--version" | "-V", []) => Ok(Command::Version),
        ("help" | "--help" | "-h", []) => Ok(Command::Help),
        (unknown, _) => bail!("unknown command or arguments: {unknown}\n\n{USAGE}"),
    }
}

fn parse_operands(command: &str, operands: &[OsString]) -> Result<Command> {
    if operands.iter().any(|operand| operand == "--help" || operand == "-h") {
        return Ok(Command::Help);
    }
    let (options, operands): (Vec<&OsString>, Vec<&OsString>) =
        operands.iter().partition(|operand| operand.as_encoded_bytes().starts_with(b"-"));
    let format = match options[..] {
        [] => StatusFormat::Text,
        [option] if command == "status" && option == JSON_OPTION => StatusFormat::Json,
        _ => bail!("unknown option, write ./ before a file name that starts with -\n\n{USAGE}"),
    };
    match (command, &operands[..]) {
        ("init", [folder, endpoint]) => {
            Ok(Command::CreateExample { folder: folder.into(), endpoint: parse_endpoint(endpoint)? })
        }
        ("init", _) => bail!("expected a new folder and the address of the first device\n\n{USAGE}"),
        ("status", []) => Ok(Command::ShowStatus { interface: None, format }),
        ("status", [name]) => {
            Ok(Command::ShowStatus { interface: Some(name.to_string_lossy().into_owned()), format })
        }
        ("status", _) => bail!("expected at most one interface name\n\n{USAGE}"),
        ("check", [path]) => Ok(Command::CheckConfig { config_file: path.into() }),
        ("run", [path]) => Ok(Command::RunPeer { config_file: path.into() }),
        ("genkey", [path]) => Ok(Command::GenerateKey { key_file: path.into() }),
        ("genpsk", [path]) => Ok(Command::GenerateSharedKey { key_file: path.into() }),
        ("pubkey", [path]) => Ok(Command::ShowPublicKey { key_file: path.into() }),
        _ => bail!("expected exactly one file path\n\n{USAGE}"),
    }
}

fn parse_endpoint(text: &OsString) -> Result<Endpoint> {
    text.to_string_lossy().parse().map_err(|message| anyhow!("{message}\n\n{USAGE}"))
}

#[cfg(test)]
mod tests;
