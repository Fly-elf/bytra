//! Writes the patched app to a separate file and leaves the original untouched.

use std::{fs, path::Path, process::Command};

use bytra::Patcher;

mod patches {
    bytra::include_patches!();
}

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let original = dir.path().join("demo");
    let patched = dir.path().join("demo-patched");
    fs::copy(concat!(env!("OUT_DIR"), "/demo"), &original)?;
    let before = fs::read(&original)?;

    Patcher::target(&original)
        .out(&patched)
        .apply(patches::EVERYDAY)?;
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
