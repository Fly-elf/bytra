//! `Patcher::apply` end to end on synthetic Mach-O files, through the public API only.

#[path = "../support/mod.rs"]
mod support;

mod areas;
mod failures;
mod harness;
mod input;
mod logging;
mod matches;
mod slices;
mod write;
