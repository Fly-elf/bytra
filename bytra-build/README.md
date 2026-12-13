# bytra-build

[![crates.io](https://img.shields.io/crates/v/bytra-build.svg)](https://crates.io/crates/bytra-build)
[![docs.rs](https://img.shields.io/docsrs/bytra-build)](https://docs.rs/bytra-build)
[![licence](https://img.shields.io/crates/l/bytra-build.svg)](https://crates.io/crates/bytra-build)

Compiles a TOML patch file into Rust constants from a build script: the build half of the
[bytra](https://github.com/Fly-elf/bytra) patching toolkit for Mach-O binaries.

`compile` checks every patch and fails the build at the file, line and column of any mistake;
`bytra::include_patches!()` then brings in one constant per patch, which the
[`bytra`](https://crates.io/crates/bytra) runtime applies to a target file.

- **Signatures**: YARA-X hex patterns with wildcards, jumps and alternatives, text, regular expressions, typed
  numbers, or full YARA rules inline or from `.yar` files. Or a fixed virtual address.
- **Data**: hex, text, little-endian integers, the contents of a file, or arm64 / x86-64 assembly assembled at
  build time.
- **Checks**: `expect` states the bytes a patch assumes are there, so a different build fails instead of being
  corrupted.
- **Scope**: restrict a patch to an architecture, a segment or section, and a number of matches.
- **Composites**: one constant for a set of patches; a large patch set can be split across files and folders.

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
    bytra::include_patches!(); // pub const DISABLE_UPDATE_CHECK: &bytra::Patch, …
}
```

The full patch file format, every key and every build error are in the
[documentation](https://docs.rs/bytra-build). More in
[`examples/`](https://github.com/Fly-elf/bytra/tree/v0.1.0/examples).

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
