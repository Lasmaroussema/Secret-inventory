mod app;
mod cli;
mod config;
mod connectors;
mod core;
mod error;
mod governance;
mod history;
mod intelligence;
mod models;
mod output;
mod reporting;
mod storage;
mod util;

use std::process::ExitCode;

use clap::Parser;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[tokio::main]
async fn main() -> ExitCode {
    let mut arguments = std::env::args_os();
    let _program = arguments.next();
    let program = std::iter::once(std::ffi::OsString::from("ssi"));
    let cli = match cli::Cli::try_parse_from(program.chain(arguments)) {
        Ok(cli) => cli,
        Err(error) => error.exit(),
    };
    match cli::run(cli).await {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("error: {error}");
            if let Some(hint) = error.hint() {
                eprintln!("hint: {hint}");
            }
            ExitCode::from(error::exit_code::ERROR)
        }
    }
}
