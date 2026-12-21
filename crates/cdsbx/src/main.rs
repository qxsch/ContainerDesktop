mod cli;

fn main() {
    std::process::exit(match cli::run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("cdsbx: {error:#}");
            125
        }
    });
}
