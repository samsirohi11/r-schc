#![forbid(unsafe_code)]

mod cli;
mod context;
mod node;
mod one_shot;

fn main() {
    if let Err(error) = cli::run() {
        eprintln!("r-schc: {error}");
        std::process::exit(1);
    }
}
