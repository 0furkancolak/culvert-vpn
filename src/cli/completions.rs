//! Completion scripts for shells, made from the list of commands.

use super::{COMMANDS, CommandSyntax};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
}

impl std::str::FromStr for Shell {
    type Err = &'static str;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "bash" => Ok(Self::Bash),
            "zsh" => Ok(Self::Zsh),
            "fish" => Ok(Self::Fish),
            _ => Err("expected bash, zsh or fish"),
        }
    }
}

pub fn script(shell: Shell) -> String {
    match shell {
        Shell::Bash => bash(),
        // zsh runs bash completions after this standard module is loaded.
        Shell::Zsh => {
            format!("#compdef culvert-vpn\nautoload -U +X bashcompinit && bashcompinit\n{}", bash())
        }
        Shell::Fish => fish(),
    }
}

fn command_names() -> String {
    COMMANDS.iter().map(|command| command.name).collect::<Vec<_>>().join(" ")
}

fn option_names(command: &CommandSyntax) -> impl Iterator<Item = &'static str> {
    command.options.iter().map(|(name, _)| *name)
}

fn bash() -> String {
    let cases: String = COMMANDS
        .iter()
        .filter(|command| !command.options.is_empty())
        .map(|command| {
            let options = option_names(command).collect::<Vec<_>>().join(" ");
            format!("    {}) options=\"{options}\" ;;\n", command.name)
        })
        .collect();
    format!(
        "_culvert_vpn() {{
  local current=\"${{COMP_WORDS[COMP_CWORD]}}\" options=\"\"
  if [ \"$COMP_CWORD\" -eq 1 ]; then
    COMPREPLY=($(compgen -W \"{names} --help --version\" -- \"$current\"))
    return
  fi
  case \"${{COMP_WORDS[1]}}\" in
{cases}  esac
  case \"$current\" in
    -*) COMPREPLY=($(compgen -W \"$options --help\" -- \"$current\")) ;;
    *) COMPREPLY=($(compgen -f -- \"$current\")) ;;
  esac
}}
complete -o filenames -F _culvert_vpn culvert-vpn",
        names = command_names()
    )
}

fn fish() -> String {
    let names = command_names();
    let mut lines = vec![format!("complete -c culvert-vpn -n __fish_use_subcommand -f -a \"{names}\"")];
    for command in COMMANDS {
        lines.extend(option_names(command).map(|option| {
            format!(
                "complete -c culvert-vpn -n \"__fish_seen_subcommand_from {}\" -l {}",
                command.name,
                option.trim_start_matches('-')
            )
        }));
    }
    lines.join("\n")
}
