//! Patches the demo app in place, re-signs it and runs it before and after.

use std::{fs, path::Path, process::Command};

use bytra::{Patch, Patcher};

#[expect(dead_code, reason = "the `asm` patches have their own example")]
mod patches {
    bytra::include_patches!();
}

const ALL: [&Patch; 6] = [
    patches::MORE_RETRIES_ARM64,
    patches::MORE_RETRIES_X86_64,
    patches::NO_UPDATE_CHECK_ARM64,
    patches::NO_UPDATE_CHECK_X86_64,
    patches::GREETING,
    patches::LEGACY_BANNER,
];

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let app = dir.path().join("demo");
    fs::copy(concat!(env!("OUT_DIR"), "/demo"), &app)?;

    println!("-- before");
    run(&app)?;

    let report = Patcher::target(&app).apply(ALL)?;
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
