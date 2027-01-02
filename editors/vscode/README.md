# Vyak VS Code Extension

Official VS Code language client for **Vyak (`.vk`)**, connecting directly to `vk lsp` (`vyak-lsp`) over Content-Length framed JSON-RPC 2.0 stdio.

## Features

- TextMate syntax highlighting (`syntaxes/vyak.tmLanguage.json`) for keywords, Karaka tags (`:karma`, `:karana`, `:karta`, `:sampradana`, `:apadana`, `:adhikarana`), `@cap(...)` / `@pure` / `@secret` / `@requires` / `@ensures`, Devanagari identifiers, and `std/*` builtins.
- Live compiler diagnostics (`E_EF*`, `E_SEC*`, `E_KR*`, `E_REF*`, `E_CON*`, `E_CONC*`, `E_TY*`) with UTF-16 exact spans.
- One-click quick-fixes (`textDocument/codeAction`) inserting/updating `@cap(...)`, replacing `@pure`, or switching `:karma` to `:karana`.
- HIR-backed hover, go-to-definition, context completion (`:`, `@`, `import "std/`), document symbols, and canonical formatting.

## Local Development

Ensure `vk` (`target/release/vk` or `cargo install --path crates/vyak-cli`) is on `PATH`, open this folder in VS Code, and press `F5` (or configure `vyak.server.path`).
