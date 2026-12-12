//! Applies patches that use typed values and rule files to a copy of the demo app and runs it before
//! and after: `{ text }` and `{ u32 }` values, a rule picked from a `.yar` file, and data read from a file.

use std::{fs, path::Path, process::Command};

use bytra::{Patch, Patcher};

mod patches {
    bytra::include_patches!();
}

const TYPED: [&Patch; 3] = [
    patches::UPDATE_SERVER,
    patches::RELEASE_BANNER,
    patches::PROTOCOL_MAGIC,
];

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let app = dir.path().join("demo");
    fs::copy(concat!(env!("OUT_DIR"), "/demo"), &app)?;

    println!("-- before");
    run(&app)?;

    let report = Patcher::target(&app).apply(TYPED)?;
    for entry in report.entries() {
        println!("{} [{}]: {:?}", entry.patch, entry.arch, entry.status);
    }

    // Patching invalidates the code signature, which macOS enforces on arm64.
    signers::codesign::blocking::sign_adhoc(&app)
        .force(true)
        .run()?;

    println!("-- after");
    run(&app)
}

fn run(app: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(Command::new(app).status()?.success(), "the demo app failed");
    Ok(())
}
