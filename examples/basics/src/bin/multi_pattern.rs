//! Applies a patch whose rule has several patterns to a copy of the demo app and runs it before and
//! after: a `private` pattern only gates the rule, and the patch writes at the matches of the others.

use std::{fs, path::Path, process::Command};

use bytra::{Patch, Patcher};

mod patches {
    bytra::include_patches!();
}

const HOSTS: [&Patch; 1] = [patches::CDN_HOSTS];

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let app = dir.path().join("demo");
    fs::copy(concat!(env!("OUT_DIR"), "/demo"), &app)?;

    println!("-- before");
    run(&app)?;

    // Each slice reports two matches, one per host; the version banner that gates the rule is not written.
    let report = Patcher::target(&app).apply(HOSTS)?;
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
