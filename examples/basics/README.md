# Examples

Runnable examples of `bytra`, each patching the demo app in `demo/app.c` with the patches in
`patches.toml`. Each example is a binary in `src/bin/`. Run one from the workspace root:

```sh
cargo run -q --manifest-path examples/basics/Cargo.toml --bin basic
```

| Example | Shows |
|---|---|
| `basic` | Patch a copy of the app in place, print the `Report`, re-sign it and run it before and after. |
| `out_file` | Write the result to another file with `.out(path)`; the original stays untouched. |
| `fat_binary` | Per-slice `Report` of a fat binary, then run both the arm64 and the x86_64 slice. |
| `errors` | Handle `Error::Patches`, `Error::Format` and `Error::Io`. |

The demo binaries (fat, arm64-only and x86_64-only) are built by `build.rs`, which then runs
`bytra_build::compile("patches.toml")`. A real project only needs that `compile` line and its own
`patches.toml`. Each example declares `mod patches { bytra::include_patches!(); }` as your crate would.

The examples run on macOS only. They re-sign the patched copy ad hoc, because patching invalidates the code
signature and macOS kills an arm64 process whose signature is invalid; the x86_64 slice needs Rosetta.
