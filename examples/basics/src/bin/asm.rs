//! Applies patches written as assembly (`asm`) to a copy of the demo app and runs it before and after.

use std::{fs, path::Path, process::Command};

use bytra::{Patch, Patcher};

#[expect(dead_code, reason = "the other patches have their own examples")]
mod patches {
    bytra::include_patches!();
}

const TRIAL: [&Patch; 2] = [patches::TRIAL_DAYS_ARM64, patches::TRIAL_DAYS_X86_64];

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let app = dir.path().join("demo");
    fs::copy(concat!(env!("OUT_DIR"), "/demo"), &app)?;

    println!("-- before");
    run(&app)?;

    let report = Patcher::target(&app).apply(TRIAL)?;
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
