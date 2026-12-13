//! Patches a fat binary and checks what happened to each of its slices.

use std::{fs, path::Path, process::Command};

use bytra::{Patch, Patcher};

mod patches {
    bytra::include_patches!();
}

const ALL: [&Patch; 4] = [
    patches::MORE_RETRIES,
    patches::NO_UPDATE_CHECK,
    patches::GREETING,
    patches::LEGACY_BANNER,
];

fn main() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let app = dir.path().join("demo");
    fs::copy(concat!(env!("OUT_DIR"), "/demo"), &app)?;

    // A patch runs on every slice it has a variant for; the report has one entry per patch and slice.
    let report = Patcher::target(&app).apply(ALL)?;
    for entry in report.entries() {
        println!(
            "{:<24} {:<8} {:?}",
            entry.patch,
            entry.arch.to_string(),
            entry.status
        );
    }

    signers::codesign::blocking::sign_adhoc(&app)
        .force(true)
        .run()?;

    for arch in ["arm64", "x86_64"] {
        println!("-- {arch}");
        run(arch, &app)?;
    }
    Ok(())
}

fn run(arch: &str, app: &Path) -> anyhow::Result<()> {
    let status = Command::new("arch")
        .arg(format!("-{arch}"))
        .arg(app)
        .status()?;
    anyhow::ensure!(status.success(), "the {arch} slice failed");
    Ok(())
}
