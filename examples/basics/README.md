# Examples

Runnable examples of `bytra`, each patching the demo app in `demo/app.c` with the patches in
`patches.toml`. Each example is a binary in `src/bin/`. Run one from the workspace root:

```sh
cargo run -q --manifest-path examples/basics/Cargo.toml --bin basic
```

| Example | Shows |
|---|---|
| `basic` | Patch a copy of the app in place with the `everyday` composite (one constant for four patches), print the `Report`, re-sign it and run it before and after. |
| `out_file` | Write the result to another file with `.out(path)`; the original stays untouched. |
| `asm` | Patches written as assembly with `asm`, assembled at build time; needs `llvm-tools` (below). |
| `typed_values` | Typed values (`{ text }`, `{ u32 }`), a rule picked from a `.yar` file and data read from a file. |
| `multi_pattern` | A rule with several patterns: a `private` one only gates it, and one patch writes at the matches of the others. |
| `fat_binary` | Per-slice `Report` of a fat binary (one patch, one entry per arch variant), then run both the arm64 and the x86_64 slice. |
| `address` | Patch a value at a fixed virtual address with `address`, check its bytes with `expect`, and re-apply to get `AlreadyApplied`. |
| `errors` | Handle `Error::Patches`, `Error::Format` and `Error::Io`. |

For a patch set split across several files (`include`, a rename, `file.toml::patch` entries in a composite), see
the [layout](../layout/README.md) project.

The demo binaries (fat, arm64-only and x86_64-only) are built by `build.rs`, which then runs
`bytra_build::compile("patches.toml")`. A real project only needs that `compile` line and its own
`patches.toml`. Each example declares `mod patches { bytra::include_patches!(); }` as your crate would.

`patches.toml` ends with two composites: `everyday` groups four patches, and `everyday-arm64` nests it and adds
`update-check-arm64-only`, which is skipped on a thin x86_64 binary instead of failing with `NotApplicable`.

`patches.toml` sets `rules = "rules"` and `data = "data"`: the folders, relative to the patch file, where
`"@banner.yar::release_banner"` signatures and `"@banner.txt"` data are read from.

The `asm` patches are assembled by `llc` from rustup's `llvm-tools` component: run `rustup component add
llvm-tools` once (or add `components = ["llvm-tools"]` to your `rust-toolchain.toml`) before building.

The examples run on macOS only. They re-sign the patched copy ad hoc, because patching invalidates the code
signature and macOS kills an arm64 process whose signature is invalid; the x86_64 slice needs Rosetta.
