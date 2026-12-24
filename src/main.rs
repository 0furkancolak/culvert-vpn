use std::process::ExitCode;

use culvert_vpn::{cli, commands, log};

fn main() -> ExitCode {
    let result = cli::parse(std::env::args_os().skip(1)).and_then(commands::execute);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log::line(format_args!("error: {error:#}"));
            ExitCode::FAILURE
        }
    }
}
