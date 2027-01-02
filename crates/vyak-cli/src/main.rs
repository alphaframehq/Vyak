#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let code = vyak_cli::run_cli(&args, &mut out, &mut err);
    std::process::exit(code);
}
