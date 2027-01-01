mod cli;

fn run() -> i32 {
    match cli::run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("cdsbx: {error:#}");
            125
        }
    }
}

fn main() {
    // Building the command tree of every subcommand takes more than the 1 MiB that Windows gives the main thread of a
    // debug build.
    let code = std::thread::Builder::new()
        .name("cdsbx".into())
        .stack_size(32 * 1024 * 1024)
        .spawn(run)
        .map_or_else(|_| run(), |thread| thread.join().unwrap_or(101));
    std::process::exit(code);
}
