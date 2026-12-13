//! Patches the demo app with patches spread over several files, re-signs it and runs it before and after.

use std::{fs, path::Path, process::Command};

use bytra::{Patcher, Report};

mod patches {
    bytra::include_patches!();
}

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let app = dir.path().join("demo");
    fs::copy(concat!(env!("OUT_DIR"), "/demo"), &app)?;

    println!("-- before");
    run(&app)?;

    // `RELEASE_2` reaches patches of net.toml, legacy.toml, patches/ and experimental.toml.
    let report = Patcher::target(&app).apply(patches::RELEASE_2)?;
    print(&report);

    // A patch of an included folder works alone, with its `@` files read from the folders patches.toml sets.
    let report = Patcher::target(&app).apply(patches::BANNER)?;
    print(&report);

    // Patching invalidates the code signature, which macOS enforces on arm64.
    signers::codesign::blocking::sign_adhoc(&app)
        .force(true)
        .run()?;

    println!("-- after");
    run(&app)
}

fn print(report: &Report) {
    for entry in report.entries() {
        println!("{} [{}]: {:?}", entry.patch, entry.arch, entry.status);
    }
}

fn run(app: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(Command::new(app).status()?.success(), "the demo app failed");
    Ok(())
}
