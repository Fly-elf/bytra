//! Writes the patched app to a separate file and leaves the original untouched.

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
    let original = dir.path().join("demo");
    let patched = dir.path().join("demo-patched");
    fs::copy(concat!(env!("OUT_DIR"), "/demo"), &original)?;
    let before = fs::read(&original)?;

    Patcher::target(&original).out(&patched).apply(ALL)?;
    signers::codesign::blocking::sign_adhoc(&patched)
        .force(true)
        .run()?;

    println!("original unchanged: {}", fs::read(&original)? == before);
    println!("-- original");
    run(&original)?;
    println!("-- patched");
    run(&patched)
}

fn run(app: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(Command::new(app).status()?.success(), "the demo app failed");
    Ok(())
}
