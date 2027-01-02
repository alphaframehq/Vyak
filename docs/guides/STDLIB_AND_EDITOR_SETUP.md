# Standard Library and IDE Editor Setup Guide

## 1. Using the Deterministic Standard Library

Import the modules in your `.vk` source files:

```vyak
import "std/collections";
import "std/json";
import "std/log";
import "std/http";
import "std/crypto";
```

### Ordered Collections & Canonical JSON

```vyak
@pure
sutra build_payload() -> str {
    let counts: Map<str, str> = map_new();
    map_insert(counts:karta, "z_key":karma, "last":karma);
    map_insert(counts:karta, "a_key":karma, "first":karma);
    phala json_from_map(counts:karana); // {"a_key":"first","z_key":"last"}
}
```

### HTTP with Offline Time-Travel Replay

```vyak
@cap(io, net)
sutra fetch_and_log(url:karana: str) -> i64 {
    let res: Result<HttpResponse, str> = http_get(url:karana, "":karana);
    match res {
        Result::Ok(resp) => log_info(resp.body:karana),
        Result::Err(err) => log_warn(err:karana),
    }
    phala 0;
}
```

Record and replay completely offline:

```bash
vk record service.vk -o run.vktr --backend wasm
vk replay service.vk --trace run.vktr --inspect --json
```

## 2. Installing `vyak-lsp` and VS Code Extension

1. Build and expose `vyak-lsp` on `$PATH`:
   ```bash
   cargo build --release -p vyak-lsp
   export PATH="$PWD/target/release:$PATH"
   ```
2. Symlink or package `editors/vscode/` into `~/.vscode/extensions/vyak-lang`.
3. Open any `.vk` file to activate diagnostics, hover cards, Karaka/stdlib completions, go-to-definition, document outline, formatting, and quickfix code actions.
