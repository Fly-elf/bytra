//! End to end: patches spread over several files, applied to the demo binaries the build script compiled,
//! then re-signed and run.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use bytra::{Arch, Patcher, Report, Status};
use patches::{BANNER, KEEPALIVE, LEGACY_TIMEOUT, LOG_LEVEL, RELEASE_2, TIMEOUT};
use tempfile::TempDir;

mod patches {
    bytra::include_patches!();
}

/// What the demo prints, from the values the patches change.
fn output(banner: &str, connect: u32, legacy: u32, keepalive: u32, log: u32, pool: u32) -> String {
    format!(
        "{banner}\nconnect timeout: {connect}\nlegacy timeout: {legacy}\nkeepalive: {keepalive}\n\
         log level: {log}\npool limit: {pool}\ndebug menu: 0\n"
    )
}

const WELCOME: &str = "Welcome to demo-app 1.0";
const WELCOME_2: &str = "Welcome to demo-app 2.0";

fn original_output() -> String {
    output(WELCOME, 30, 20, 15, 1, 8)
}

/// A copy of a demo binary `build.rs` wrote to `OUT_DIR`, in its own temp dir.
struct Demo {
    _dir: TempDir,
    path: PathBuf,
    original: Vec<u8>,
}

impl Demo {
    fn copy(name: &str) -> Self {
        let source = Path::new(env!("OUT_DIR")).join(name);
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(name);
        fs::copy(&source, &path).unwrap_or_else(|e| panic!("copy {}: {e}", source.display()));
        let original = fs::read(&path).expect("read the copy");
        Self {
            _dir: dir,
            path,
            original,
        }
    }
}

fn resign(path: &Path) {
    signers::codesign::blocking::sign_adhoc(path)
        .force(true)
        .run()
        .unwrap_or_else(|e| panic!("re-sign {}: {e}", path.display()));
}

fn rosetta() -> bool {
    !cfg!(target_arch = "aarch64")
        || Command::new("arch")
            .args(["-x86_64", "/usr/bin/true"])
            .status()
            .is_ok_and(|status| status.success())
}

/// Runs the `arch` slice of `path`, or prints why this Mac can't and returns `None`.
fn run_slice(path: &Path, arch: &str) -> Option<String> {
    let reason = match arch {
        "arm64" if !cfg!(target_arch = "aarch64") => Some("an Intel Mac can't run arm64 code"),
        "x86_64" if !rosetta() => Some("x86_64 code needs Rosetta, which is not installed"),
        "arm64" | "x86_64" => None,
        other => panic!("no runner for {other}"),
    };
    if let Some(reason) = reason {
        println!("skipped running the {arch} slice: {reason}");
        return None;
    }
    let output = Command::new("arch")
        .arg(format!("-{arch}"))
        .arg(path)
        .output()
        .expect("spawn arch");
    assert!(
        output.status.success(),
        "{arch} slice of {} failed: {}\n{}",
        path.display(),
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    Some(String::from_utf8(output.stdout).expect("UTF-8 output"))
}

fn assert_runs(path: &Path, arch: &str, expected: &str) {
    if let Some(stdout) = run_slice(path, arch) {
        assert_eq!(stdout, expected, "output of the {arch} slice");
    }
}

fn entries(report: &Report) -> Vec<(&'static str, Arch, Status)> {
    report
        .entries()
        .iter()
        .map(|entry| (entry.patch, entry.arch, entry.status))
        .collect()
}

fn applied() -> Status {
    Status::Applied { matches: 1 }
}

/// Entries of a patch applied to both slices of a fat demo, the x86_64 one first.
fn fat(name: &'static str) -> [(&'static str, Arch, Status); 2] {
    [
        (name, Arch::X86_64, applied()),
        (name, Arch::Arm64, applied()),
    ]
}

#[test]
fn the_composite_reaches_patches_of_four_files_on_the_fat_demo() {
    let demo = Demo::copy("demo");
    assert_runs(&demo.path, "arm64", &original_output());
    assert_runs(&demo.path, "x86_64", &original_output());

    let report = Patcher::target(&demo.path)
        .apply(RELEASE_2)
        .expect("apply the composite");

    let expected: Vec<_> = [
        "timeout",
        "legacy-timeout",
        "log-level",
        "experimental.toml::pool-limit",
    ]
    .into_iter()
    .flat_map(fat)
    .collect();
    assert_eq!(entries(&report), expected);
    assert_ne!(fs::read(&demo.path).unwrap(), demo.original);

    resign(&demo.path);
    let patched = output(WELCOME, 60, 40, 15, 3, 32);
    assert_runs(&demo.path, "arm64", &patched);
    assert_runs(&demo.path, "x86_64", &patched);
}

#[test]
fn the_composite_applies_to_each_thin_demo() {
    for (name, arch) in [("demo_arm64", Arch::Arm64), ("demo_x86_64", Arch::X86_64)] {
        let demo = Demo::copy(name);

        let report = Patcher::target(&demo.path)
            .apply(RELEASE_2)
            .expect("apply the composite");

        assert_eq!(
            entries(&report),
            [
                ("timeout", arch, applied()),
                ("legacy-timeout", arch, applied()),
                ("log-level", arch, applied()),
                ("experimental.toml::pool-limit", arch, applied()),
            ]
        );

        resign(&demo.path);
        let slice = if arch == Arch::Arm64 {
            "arm64"
        } else {
            "x86_64"
        };
        assert_runs(&demo.path, slice, &output(WELCOME, 60, 40, 15, 3, 32));
    }
}

#[test]
fn the_clashing_timeouts_are_two_patches_with_their_own_constants() {
    let demo = Demo::copy("demo");

    let report = Patcher::target(&demo.path)
        .apply(LEGACY_TIMEOUT)
        .expect("apply the renamed patch");
    assert_eq!(entries(&report), fat("legacy-timeout"));
    resign(&demo.path);
    assert_runs(&demo.path, "arm64", &output(WELCOME, 30, 40, 15, 1, 8));
    assert_runs(&demo.path, "x86_64", &output(WELCOME, 30, 40, 15, 1, 8));

    let demo = Demo::copy("demo");
    let report = Patcher::target(&demo.path)
        .apply(TIMEOUT)
        .expect("apply the patch of net.toml");
    assert_eq!(entries(&report), fat("timeout"));
    resign(&demo.path);
    assert_runs(&demo.path, "arm64", &output(WELCOME, 60, 20, 15, 1, 8));
    assert_runs(&demo.path, "x86_64", &output(WELCOME, 60, 20, 15, 1, 8));
}

#[test]
fn patches_outside_the_composite_apply_alone() {
    let demo = Demo::copy("demo");

    let report = Patcher::target(&demo.path)
        .apply([KEEPALIVE, LOG_LEVEL])
        .expect("apply the patches");

    let expected: Vec<_> = ["keepalive", "log-level"]
        .into_iter()
        .flat_map(fat)
        .collect();
    assert_eq!(entries(&report), expected);

    resign(&demo.path);
    let patched = output(WELCOME, 30, 20, 45, 3, 8);
    assert_runs(&demo.path, "arm64", &patched);
    assert_runs(&demo.path, "x86_64", &patched);
}

#[test]
fn the_banner_reads_its_files_from_the_folders_of_the_root_file() {
    let demo = Demo::copy("demo");

    let report = Patcher::target(&demo.path)
        .apply(BANNER)
        .expect("apply the banner patch");

    assert_eq!(entries(&report), fat("banner"));
    assert_ne!(fs::read(&demo.path).unwrap(), demo.original);

    resign(&demo.path);
    let patched = output(WELCOME_2, 30, 20, 15, 1, 8);
    assert_runs(&demo.path, "arm64", &patched);
    assert_runs(&demo.path, "x86_64", &patched);
}
