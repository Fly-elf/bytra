//! Patches a value at a fixed address, checking its current bytes first, and applies the patches twice.

use std::fs;

use bytra::{Patch, Patcher, Report};

mod patches {
    bytra::include_patches!();
}

const ALL: [&Patch; 2] = [patches::CLIENT_LIMIT_ARM64, patches::CLIENT_LIMIT_X86_64];

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let app = dir.path().join("demo");
    fs::copy(concat!(env!("OUT_DIR"), "/demo"), &app)?;

    // The bytes at the address are the expected ones, so both slices are written.
    println!("-- first run");
    print_report(&Patcher::target(&app).apply(ALL)?);

    // They now equal the new value: nothing is written and the status says so.
    println!("-- second run");
    print_report(&Patcher::target(&app).apply(ALL)?);
    Ok(())
}

fn print_report(report: &Report) {
    for entry in report.entries() {
        println!(
            "{:<24} {:<8} {:?}",
            entry.patch,
            entry.arch.to_string(),
            entry.status
        );
    }
}
