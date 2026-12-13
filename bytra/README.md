# bytra

[![crates.io](https://img.shields.io/crates/v/bytra.svg)](https://crates.io/crates/bytra)
[![docs.rs](https://img.shields.io/docsrs/bytra)](https://docs.rs/bytra)
[![licence](https://img.shields.io/crates/l/bytra.svg)](https://crates.io/crates/bytra)

Applies static patches to Mach-O binaries: the runtime of the [bytra](https://github.com/Fly-elf/bytra) patching
toolkit.

Patches are declared in a TOML file and compiled at build time by
[`bytra-build`](https://crates.io/crates/bytra-build) into one Rust constant per patch; `bytra` applies those
constants to a target file. A patch finds its bytes by a signature rather than a fixed address, so it keeps
working when a new build of the target moves code around.

- **All or nothing**: every patch is resolved before anything is written; on failure the target is untouched and
  the error lists every failing patch, not just the first.
- **In place or to a new file**, with an option to skip patches whose signature is not found.
- **Report** per patch and slice: bytes written, or found already patched.
- **Targets**: 64-bit Mach-O files, thin or fat, with arm64 (`arm64`, `arm64e`) and x86-64 (`x86_64`, `x86_64h`)
  slices.
- **Logging** through the [`log`](https://docs.rs/log) facade, silent until the application installs a logger.

## Example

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

The `patches.toml` and `build.rs` behind `patches::DISABLE_UPDATE_CHECK` are shown in the
[`bytra-build` documentation](https://docs.rs/bytra-build), which also describes the patch file format.

Patching invalidates the code signature, and macOS kills an arm64 process whose signature is invalid: re-sign the
result, for example ad hoc with `codesign --force --sign - App-patched`.

More in [`examples/`](https://github.com/Fly-elf/bytra/tree/v0.1.0/examples).

Release notes: [`CHANGELOG.md`](https://github.com/Fly-elf/bytra/blob/v0.1.0/CHANGELOG.md).

## Installation

```sh
cargo add bytra
cargo add --build bytra-build
```

Keep both crates on the same version: the generated code does not compile otherwise. Minimum Rust version: 1.100.

The build script and the patcher run on macOS hosts; Windows is not supported.
