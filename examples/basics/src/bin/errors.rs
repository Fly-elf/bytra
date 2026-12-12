//! Tells the three failure kinds of `apply` apart: failed patches, a bad file format and I/O.

use bytra::{Error, Patch, Patcher, Report};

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

fn main() {
    // Nothing is written when `apply` fails, so the build artefact is safe to use directly.
    let x86_64_only = concat!(env!("OUT_DIR"), "/demo_x86_64");
    let not_macho = concat!(env!("CARGO_MANIFEST_DIR"), "/patches.toml");

    show(Patcher::target(x86_64_only).apply(ALL));
    show(Patcher::target(not_macho).apply(ALL));
    show(Patcher::target("/nonexistent/demo").apply(ALL));
}

fn show(result: Result<Report, Error>) {
    match result {
        Ok(report) => println!("applied {} entries", report.entries().len()),
        Err(Error::Patches(errors)) => {
            println!("{} patches failed:", errors.len());
            for error in errors {
                println!("  {error} ({:?})", error.kind);
            }
        }
        Err(Error::Format { path, reason }) => {
            println!("{} is not a Mach-O file: {reason}", path.display());
        }
        Err(Error::Io { path, source }) => {
            println!("cannot access {}: {source}", path.display());
        }
        Err(other) => println!("{other}"),
    }
}
