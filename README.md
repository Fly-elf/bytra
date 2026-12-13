# bytra

[![crates.io](https://img.shields.io/crates/v/bytra.svg)](https://crates.io/crates/bytra)
[![docs.rs](https://img.shields.io/docsrs/bytra)](https://docs.rs/bytra)
[![licence](https://img.shields.io/crates/l/bytra.svg)](https://crates.io/crates/bytra)

Static patches for Mach-O binaries, declared in TOML, checked and compiled at build time, applied by a small
runtime API.

A patch finds its bytes by a signature rather than a fixed address, so it keeps working when a new build of the
target moves code around. You list the patches in a `patches.toml`; `bytra-build` compiles them from your build
script into one Rust constant per patch, and `bytra` applies those constants to a binary.

| Crate | Role |
|---|---|
| [`bytra`](https://docs.rs/bytra) | Runtime: applies the compiled patches to a target file. |
| [`bytra-build`](https://docs.rs/bytra-build) | Build dependency: compiles the patch file; its docs describe the format. |

## Features

- **Signatures**: YARA-X hex patterns with wildcards, jumps and alternatives, text, regular expressions, typed
  numbers, or full YARA rules inline or from `.yar` files. Or a fixed virtual address.
- **Data**: hex, text, little-endian integers, the contents of a file, or arm64 / x86-64 assembly assembled at
  build time.
- **Checked at build time**: every mistake in the patch file fails the build at its file, line and column.
- **All or nothing**: every patch is resolved before anything is written; on failure the target is untouched and
  the error lists every failing patch, not just the first.
- **Checked writes**: `expect` checks the bytes before writing, and the report tells bytes written from bytes
  found already patched. A second run reports the latter for a patch at an `address`, or whose signature does not
  cover the bytes it writes; otherwise the signature no longer matches and the run fails.
- **Composites**: one constant for a set of patches; a large patch set can be split across files and folders.
- **Per slice**: restrict a patch to an architecture, a segment or section, and a number of matches.

Targets are 64-bit Mach-O files, thin or fat, with arm64 (`arm64`, `arm64e`) and x86-64 (`x86_64`, `x86_64h`)
slices.

## Example

`patches.toml`, next to `Cargo.toml`:

```toml
[disable-update-check]
description = "Skip the update check at launch."
arch = "arm64"
segment = "__TEXT,__text"
signature = "FD 7B BF A9 FD 03 00 91 ?? ?? ?? 94"
offset = 8
data = "1F 20 03 D5"
```

`build.rs`:

```rust
fn main() -> Result<(), bytra_build::Error> {
    bytra_build::compile("patches.toml")
}
```

`src/main.rs`:

```rust
mod patches {
    bytra::include_patches!();
}

fn main() -> Result<(), bytra::Error> {
    let report = bytra::Patcher::target("/Applications/App.app/Contents/MacOS/App")
        .out("App-patched")
        .apply(patches::DISABLE_UPDATE_CHECK)?;
    for entry in report.entries() {
        println!("{} [{}]: {:?}", entry.patch, entry.arch, entry.status);
    }
    Ok(())
}
```

Patching invalidates the code signature, and macOS kills an arm64 process whose signature is invalid: re-sign the
result, for example ad hoc with `codesign --force --sign - App-patched`.

More in [`examples/`](https://github.com/Fly-elf/bytra/tree/v0.1.0/examples): runnable projects covering
assembly, typed values, rules with several patterns, fat binaries, fixed addresses, error handling and patch sets
split across files.

Release notes: [`CHANGELOG.md`](https://github.com/Fly-elf/bytra/blob/v0.1.0/CHANGELOG.md).

## Installation

```sh
cargo add bytra
cargo add --build bytra-build
```

Keep both crates on the same version: the generated code does not compile otherwise. Minimum Rust version: 1.100.

The build script and the patcher run on macOS hosts; Windows is not supported.

Patches written as assembly need `llc` from rustup's `llvm-tools` component:

```sh
rustup component add llvm-tools
```
