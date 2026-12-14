# Changelog

All notable changes to `bytra` and `bytra-build` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-14

First release.

### Added

- `bytra-build`: compiles a `patches.toml` from a build script into one Rust constant per patch; every mistake
  in the patch file fails the build at its file, line and column.
- `bytra`: `Patcher` applies compiled patches to 64-bit Mach-O files, thin or fat, with arm64 and x86-64
  slices; `include_patches!` brings the generated constants into scope.
- Signatures as YARA-X hex patterns, text, regular expressions, typed numbers, or full YARA rules inline or
  from `.yar` files; rules with several patterns, where private patterns only gate the match.
- Fixed virtual addresses as an alternative to signatures.
- Patch data as hex, text, little-endian integers, file contents, or arm64 / x86-64 assembly assembled at build
  time.
- Per-slice scope: architecture, segment or section, and the expected number of matches; per-arch variants
  within one patch.
- `expect` checks the bytes before writing; the report tells bytes written from bytes already patched.
- All-or-nothing apply: every patch is resolved before anything is written, and the error lists every failing
  patch.
- Composite patches applied as one constant, and patch sets split across files and folders with includes and
  renames.
- YARA-X compiler warnings forwarded as build warnings.
- Diagnostic logging through the `log` crate.
- Runnable examples covering the main use cases.

[0.1.0]: https://github.com/Fly-elf/bytra/releases/tag/v0.1.0
