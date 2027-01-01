# WIT Component Interop & Wasm Package Manager (`vk pkg`)

## 1. Emitting WIT & Indexed `.vkb` Artifacts

```bash
# Emit canonical WebAssembly Interface Types (.wit) for your Vyak module
vk build src/main.vk --emit wit -o pkg.wit

# Emit hardened wasm32-wasip1 module
vk build src/main.vk --target wasm32-wasip1 -o app.wasm

# Pack ultra-compressed & indexed VYKB bytecode (.vkb) with embedded WIT + Wasm
vk pkg pack src/main.vk -o app.vkb --wit

# Inspect indexed sections, compression stats, and verify SHA3-256 integrity
vk pkg inspect app.vkb --json
```

## 2. Importing External Rust / C / JS / Python Wasm Components

Given any `.wit` interface exported from Rust (`cargo component`), C/C++ (`wit-bindgen`), JS (`jco`), or Python (`componentize-py`):

```wit
package ext:math@0.1.0;

interface ops {
  add: func(a: s64, b: s64) -> s64;
}

world lib {
  export ops;
}
```

Generate typed Vyak FFI bindings cleanly:

```bash
vk wit bind math.wit -o src/math_ffi.vk
```

## 3. Managing Wasm Dependencies Natively (`vk pkg`)

```bash
# Pin a compiled .wasm + .wit component in content-addressed .vyak/cache/ + vyak.toml + vk.lock
vk pkg add ext_math ./math.wasm --wit ./math.wit

# Verify all cached Wasm components match vk.lock SHA3-256 hashes
vk pkg fetch --locked --json

# Verify local workspace + all component signatures
vk pkg verify --json
```
