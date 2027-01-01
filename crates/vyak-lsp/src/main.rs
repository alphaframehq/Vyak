#![forbid(unsafe_code)]

fn main() {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    if let Err(e) = vyak_lsp::serve_stdio(stdin.lock(), stdout.lock()) {
        eprintln!("vyak-lsp error: {e}");
        std::process::exit(1);
    }
}
