# Language Server (`vyak-lsp`) and IDE Tooling Architecture

`vyak-lsp` implements Language Server Protocol (LSP 3.17) over `Content-Length`-framed stdio JSON-RPC 2.0 using Vyak's real frontend and MIR verification passes (`vyak-parser`, `vyak-hir`, `vyak-mir`, `vyak-span`), ensuring zero compiler-vs-IDE drift.

## 1. Supported LSP Capabilities

| Method | Capabilities & Semantics |
| --- | --- |
| `textDocument/didOpen`, `didChange`, `didSave` | Incremental state tracking and `publishDiagnostics` with UTF-16 exact columns, error codes (`E_EF*`, `E_SEC*`, `E_REF*`, `E_CON*`, `E_CONC*`, `E_KR*`), and remediation hints |
| `textDocument/hover` | Inferred/declared HIR types, Paninian Karaka roles (`:karta`, `:karma`, `:karana`, etc.), `@pure`/`@cap(...)` effects, `@secret` qualifiers, `where` refinements, `@requires`/`@ensures` contracts, and `std/*` docs |
| `textDocument/completion` | Context-aware suggestions for keywords, Karaka roles, capabilities, annotations, `std/*` modules/APIs, top-level symbols, and in-scope locals/params |
| `textDocument/definition` | Jump-to-definition for `sutra`, `gana`, `pratyahara`, `const`, `type ... where`, and local bindings/parameters |
| `textDocument/documentSymbol` | Complete structural outline (`SymbolInformation` / `DocumentSymbol`) |
| `textDocument/formatting` | Canonical formatter backed directly by `vyak_parser::fmt::format_program` |
| `textDocument/codeAction` | Structured quickfix `WorkspaceEdit`s (auto-inserting/merging missing `@cap(...)` on `E_EF03_CAPABILITY_MISSING` and replacing `@pure` on `E_EF01_PURE_EFFECT_VIOLATION`) |

## 2. VS Code / Antigravity Extension (`editors/vscode/`)

The standalone extension in [editors/vscode/](file:///workspace/asai/editors/vscode/package.json) bundles a TextMate grammar (`vyak.tmLanguage.json`), language configuration, and a zero-dependency Node LSP stdio client launching `vyak-lsp`.
