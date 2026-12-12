//! `bytra_build::compile` through the public API only, each call in a child process that plays
//! the build script: its own working directory, its own `OUT_DIR`, its stdout read back.

mod errors;
mod generated;
mod harness;
mod logging;
mod rerun;
