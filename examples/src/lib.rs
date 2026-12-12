//! Support crate of the runnable examples: it compiles the showcase patches for the smoke tests.
//!
//! The examples themselves live next to `Cargo.toml` and declare their own `patches` module;
//! this one gives the tests the same constants.

/// One constant per patch of `patches.toml`.
pub mod patches {
    bytra::include_patches!();
}
