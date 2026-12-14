//! `bytra_build::compile` through the public API only, each call in a child process that plays
//! the build script: its own working directory, its own `OUT_DIR`, its stdout read back.

mod address;
mod asm;
mod composites;
mod errors;
mod files;
mod generated;
mod harness;
mod includes;
mod rerun;
mod variants;
mod yara_warnings;
