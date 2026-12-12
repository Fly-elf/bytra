//! The C fixtures `build.rs` compiles, patched with the constants `bytra-build` generated from
//! `patches.toml`, re-signed and run.

mod fat;
mod harness;
mod thin;
