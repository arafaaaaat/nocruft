use clap::Parser;
use nocruft::cli::{Cli, execute_cli};
use nocruft::fs_guard::disable_dataless_materialization;

fn main() {
    disable_dataless_materialization();
    let cli = Cli::parse();
    if let Err(err) = execute_cli(cli) {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
