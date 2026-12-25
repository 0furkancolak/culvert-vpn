use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};

use crate::endpoint::Endpoint;
use crate::ip_net::IpNet;

mod arguments;

use arguments::OptionKind::{Flag, WithValue};
use arguments::{Arguments, KnownOption};

pub const USAGE: &str = "\
Usage: culvert-vpn <command>

Set up:
  init <new-folder> <host:port>      Create configs and keys for a new network. The first device
      [--devices N]                  is reached at host:port, the others connect to it.
      [--network NET]... [--ipv6]    Choose the addresses inside the tunnel, or add IPv6 ones
  add-device <config.toml> <new-folder> <host:port>
                                     Create a config and key for one more device, and show what
                                     to add to the existing config. The folder names the device
  check <config.toml>                Check a config and its keys, open nothing
  genkey <private-key-file>          Create a private key file, print its public key
  pubkey <private-key-file>          Print the public key of a private key file
  genpsk <preshared-key-file>        Create an extra shared key for one pair of devices

Run:
  run <config.toml>                  Run a device until Ctrl+C (needs root)
      [--log-file FILE]              Write the messages to a file
      [--background]                 Go on without the terminal, needs --log-file
  down [interface]                   Stop a running tunnel
  reload [interface]                 Read the config again, unchanged peers stay connected
  status [interface] [--json]        Show the running tunnels (needs root)

  --version                          Print the version
  --help                             Show this text";

const DEFAULT_DEVICE_COUNT: u32 = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    CreateNetwork(NetworkRequest),
    AddDevice { config_file: PathBuf, folder: PathBuf, endpoint: Endpoint },
    CheckConfig { config_file: PathBuf },
    RunPeer { config_file: PathBuf, log_file: Option<PathBuf> },
    RunInBackground { config_file: PathBuf, log_file: PathBuf },
    Stop { interface: Option<String> },
    Reload { interface: Option<String> },
    ShowStatus { interface: Option<String>, format: StatusFormat },
    GenerateKey { key_file: PathBuf },
    GenerateSharedKey { key_file: PathBuf },
    ShowPublicKey { key_file: PathBuf },
    Version,
    Help,
}

#[derive(Debug, PartialEq, Eq)]
pub struct NetworkRequest {
    pub folder: PathBuf,
    pub endpoint: Endpoint,
    pub device_count: u32,
    /// Empty if the program should choose one.
    pub networks: Vec<IpNet>,
    pub ipv6: Ipv6Choice,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv6Choice {
    OnlyIfRequested,
    AddRandomNetwork,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusFormat {
    Text,
    Json,
}

/// How to read the words after a command name.
struct CommandSyntax {
    name: &'static str,
    options: &'static [KnownOption],
    parse: fn(Arguments) -> Result<Command>,
}

const COMMANDS: &[CommandSyntax] = &[
    CommandSyntax {
        name: "init",
        options: &[("--devices", WithValue), ("--network", WithValue), ("--ipv6", Flag)],
        parse: parse_init,
    },
    CommandSyntax { name: "add-device", options: &[], parse: parse_add_device },
    CommandSyntax {
        name: "check",
        options: &[],
        parse: |given| Ok(Command::CheckConfig { config_file: only_file(&given)? }),
    },
    CommandSyntax {
        name: "run",
        options: &[("--background", Flag), ("--log-file", WithValue)],
        parse: parse_run,
    },
    CommandSyntax {
        name: "down",
        options: &[],
        parse: |given| Ok(Command::Stop { interface: optional_interface(&given)? }),
    },
    CommandSyntax {
        name: "reload",
        options: &[],
        parse: |given| Ok(Command::Reload { interface: optional_interface(&given)? }),
    },
    CommandSyntax { name: "status", options: &[("--json", Flag)], parse: parse_status },
    CommandSyntax {
        name: "genkey",
        options: &[],
        parse: |given| Ok(Command::GenerateKey { key_file: only_file(&given)? }),
    },
    CommandSyntax {
        name: "genpsk",
        options: &[],
        parse: |given| Ok(Command::GenerateSharedKey { key_file: only_file(&given)? }),
    },
    CommandSyntax {
        name: "pubkey",
        options: &[],
        parse: |given| Ok(Command::ShowPublicKey { key_file: only_file(&given)? }),
    },
];

pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Command> {
    let arguments: Vec<OsString> = arguments.into_iter().collect();
    let Some((name, rest)) = arguments.split_first() else {
        bail!("no command given\n\n{USAGE}");
    };
    if let Some(command) = COMMANDS.iter().find(|command| name == command.name) {
        if rest.iter().any(|word| word == "--help" || word == "-h") {
            return Ok(Command::Help);
        }
        return Arguments::split(rest, command.options)
            .and_then(command.parse)
            .map_err(|error| anyhow!("{error:#}\n\n{USAGE}"));
    }
    let name = name.to_string_lossy();
    match (name.as_ref(), rest) {
        ("--version" | "-V", []) => Ok(Command::Version),
        ("help" | "--help" | "-h", []) => Ok(Command::Help),
        (unknown, _) => bail!("unknown command or arguments: {unknown}\n\n{USAGE}"),
    }
}

fn parse_init(given: Arguments) -> Result<Command> {
    let [folder, endpoint] = &given.operands[..] else {
        bail!("expected a new folder and the address of the first device");
    };
    let device_count = given.value("--devices")?.map(parse_text::<u32>).transpose();
    let networks: Result<Vec<IpNet>> = given.values("--network").map(parse_text).collect();
    let ipv6 = if given.has("--ipv6") { Ipv6Choice::AddRandomNetwork } else { Ipv6Choice::OnlyIfRequested };
    Ok(Command::CreateNetwork(NetworkRequest {
        folder: folder.into(),
        endpoint: parse_endpoint(endpoint)?,
        device_count: device_count.context("--devices")?.unwrap_or(DEFAULT_DEVICE_COUNT),
        networks: networks.context("--network")?,
        ipv6,
    }))
}

fn parse_add_device(given: Arguments) -> Result<Command> {
    let [config_file, folder, endpoint] = &given.operands[..] else {
        bail!("expected an existing config, a new folder and the address of the existing device");
    };
    Ok(Command::AddDevice {
        config_file: config_file.into(),
        folder: folder.into(),
        endpoint: parse_endpoint(endpoint)?,
    })
}

fn parse_run(given: Arguments) -> Result<Command> {
    let config_file = only_file(&given)?;
    let log_file = given.value("--log-file")?.map(PathBuf::from);
    if !given.has("--background") {
        return Ok(Command::RunPeer { config_file, log_file });
    }
    let log_file = log_file.context("--background needs --log-file, or nobody would see the messages")?;
    Ok(Command::RunInBackground { config_file, log_file })
}

fn parse_status(given: Arguments) -> Result<Command> {
    let format = if given.has("--json") { StatusFormat::Json } else { StatusFormat::Text };
    Ok(Command::ShowStatus { interface: optional_interface(&given)?, format })
}

fn only_file(given: &Arguments) -> Result<PathBuf> {
    match &given.operands[..] {
        [path] => Ok(path.into()),
        _ => bail!("expected exactly one file path"),
    }
}

fn optional_interface(given: &Arguments) -> Result<Option<String>> {
    match &given.operands[..] {
        [] => Ok(None),
        [name] => Ok(Some(name.to_string_lossy().into_owned())),
        _ => bail!("expected at most one interface name"),
    }
}

fn parse_endpoint(text: &OsStr) -> Result<Endpoint> {
    text.to_string_lossy().parse().map_err(|message| anyhow!("{message}"))
}

fn parse_text<T: std::str::FromStr<Err: std::fmt::Display>>(text: &OsStr) -> Result<T> {
    text.to_string_lossy().parse().map_err(|error| anyhow!("{error:#}"))
}

#[cfg(test)]
mod tests;
