//! `Patcher::apply` end to end on synthetic Mach-O files, through the public API only.

#[path = "../support/mod.rs"]
mod support;

mod address;
mod areas;
mod composites;
mod expect;
mod failures;
mod harness;
mod input;
mod matches;
mod slices;
mod variants;
mod write;
