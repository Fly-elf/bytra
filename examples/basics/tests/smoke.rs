//! End to end: the showcase patches applied to the demo binaries the build script compiled, then
//! re-signed and run.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use bytra::{Arch, Error, PatchErrorKind, Patcher, Report, Status};
use patches::{
    CDN_HOSTS, CLIENT_LIMIT, EVERYDAY, EVERYDAY_ARM64, GREETING, LEGACY_BANNER, MORE_RETRIES,
    NO_UPDATE_CHECK, PROTOCOL_MAGIC, RELEASE_BANNER, TRIAL_DAYS, UPDATE_CHECK_ARM64_ONLY,
    UPDATE_SERVER,
};
use tempfile::TempDir;

mod patches {
    bytra::include_patches!();
}

const ORIGINAL_OUTPUT: &str = concat!(
    "Hello from the demo app\nretries: 3\nupdate check: on\ntrial days: 7\n",
    "update server: updates.demo.example\nbanner: demo-app 1.0 (release)\n",
    "protocol magic: 0xac3e0002\nmax_clients=63\n",
    "cdn eu: eu.cdn.demo.example\ncdn us: us.cdn.demo.example\n",
);
const PATCHED_OUTPUT: &str = concat!(
    "Hello from bytra!\nretries: 10\nupdate check: off\ntrial days: 7\n",
    "update server: updates.demo.example\nbanner: demo-app 1.0 (release)\n",
    "protocol magic: 0xac3e0002\nmax_clients=63\n",
    "cdn eu: eu.cdn.demo.example\ncdn us: us.cdn.demo.example\n",
);
const TRIAL_OUTPUT: &str = concat!(
    "Hello from the demo app\nretries: 3\nupdate check: on\ntrial days: 30\n",
    "update server: updates.demo.example\nbanner: demo-app 1.0 (release)\n",
    "protocol magic: 0xac3e0002\nmax_clients=63\n",
    "cdn eu: eu.cdn.demo.example\ncdn us: us.cdn.demo.example\n",
);
const TYPED_OUTPUT: &str = concat!(
    "Hello from the demo app\nretries: 3\nupdate check: on\ntrial days: 7\n",
    "update server: mirror.demo.internal\nbanner: demo-app 2.0 (patched)\n",
    "protocol magic: 0xac3e0003\nmax_clients=63\n",
    "cdn eu: eu.cdn.demo.example\ncdn us: us.cdn.demo.example\n",
);

const LIMIT_OUTPUT: &str = concat!(
    "Hello from the demo app\nretries: 3\nupdate check: on\ntrial days: 7\n",
    "update server: updates.demo.example\nbanner: demo-app 1.0 (release)\n",
    "protocol magic: 0xac3e0002\nmax_clients=64\n",
    "cdn eu: eu.cdn.demo.example\ncdn us: us.cdn.demo.example\n",
);

const HOSTS_OUTPUT: &str = concat!(
    "Hello from the demo app\nretries: 3\nupdate check: on\ntrial days: 7\n",
    "update server: updates.demo.example\nbanner: demo-app 1.0 (release)\n",
    "protocol magic: 0xac3e0002\nmax_clients=63\n",
    "cdn eu: edge.cdn.demo.local\ncdn us: edge.cdn.demo.local\n",
);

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

#[test]
fn the_fat_demo_takes_every_showcase_patch_in_each_slice() {
    let demo = Demo::copy("demo");
    assert_runs(&demo.path, "arm64", ORIGINAL_OUTPUT);
    assert_runs(&demo.path, "x86_64", ORIGINAL_OUTPUT);

    let report = Patcher::target(&demo.path)
        .apply(EVERYDAY)
        .expect("apply the showcase patches");

    assert_eq!(
        entries(&report),
        [
            ("more-retries", Arch::X86_64, applied()),
            ("more-retries", Arch::Arm64, applied()),
            ("no-update-check", Arch::X86_64, applied()),
            ("no-update-check", Arch::Arm64, applied()),
            ("greeting", Arch::X86_64, applied()),
            ("greeting", Arch::Arm64, applied()),
            ("legacy-banner", Arch::X86_64, Status::Skipped),
            ("legacy-banner", Arch::Arm64, Status::Skipped),
        ]
    );
    assert_ne!(fs::read(&demo.path).unwrap(), demo.original);

    resign(&demo.path);
    assert_runs(&demo.path, "arm64", PATCHED_OUTPUT);
    assert_runs(&demo.path, "x86_64", PATCHED_OUTPUT);
}

#[test]
fn the_asm_patches_extend_the_trial_in_each_slice() {
    let demo = Demo::copy("demo");

    let report = Patcher::target(&demo.path)
        .apply(TRIAL_DAYS)
        .expect("apply the asm patches");

    assert_eq!(
        entries(&report),
        [
            ("trial-days", Arch::X86_64, applied()),
            ("trial-days", Arch::Arm64, applied()),
        ]
    );
    assert_ne!(fs::read(&demo.path).unwrap(), demo.original);

    resign(&demo.path);
    assert_runs(&demo.path, "arm64", TRIAL_OUTPUT);
    assert_runs(&demo.path, "x86_64", TRIAL_OUTPUT);
}

#[test]
fn the_typed_value_patches_rewrite_the_strings_and_the_constant_in_each_slice() {
    let demo = Demo::copy("demo");

    let report = Patcher::target(&demo.path)
        .apply([UPDATE_SERVER, RELEASE_BANNER, PROTOCOL_MAGIC])
        .expect("apply the typed value patches");

    assert_eq!(
        entries(&report),
        [
            ("update-server", Arch::X86_64, applied()),
            ("update-server", Arch::Arm64, applied()),
            ("release-banner", Arch::X86_64, applied()),
            ("release-banner", Arch::Arm64, applied()),
            ("protocol-magic", Arch::X86_64, applied()),
            ("protocol-magic", Arch::Arm64, applied()),
        ]
    );
    assert_ne!(fs::read(&demo.path).unwrap(), demo.original);

    resign(&demo.path);
    assert_runs(&demo.path, "arm64", TYPED_OUTPUT);
    assert_runs(&demo.path, "x86_64", TYPED_OUTPUT);
}

fn count(haystack: &[u8], needle: &str) -> usize {
    haystack
        .windows(needle.len())
        .filter(|window| *window == needle.as_bytes())
        .count()
}

#[test]
fn the_multi_pattern_patch_rewrites_both_hosts_and_leaves_the_context_in_each_slice() {
    let demo = Demo::copy("demo");
    let banner = "demo-app 1.0 (release)";
    assert_eq!(count(&demo.original, "eu.cdn.demo.example"), 2);
    assert_eq!(count(&demo.original, "us.cdn.demo.example"), 2);
    assert_eq!(count(&demo.original, banner), 2);

    let report = Patcher::target(&demo.path)
        .apply(CDN_HOSTS)
        .expect("apply the multi-pattern patch");

    assert_eq!(
        entries(&report),
        [
            ("cdn-hosts", Arch::X86_64, Status::Applied { matches: 2 }),
            ("cdn-hosts", Arch::Arm64, Status::Applied { matches: 2 }),
        ]
    );
    let patched = fs::read(&demo.path).unwrap();
    assert_eq!(count(&patched, "eu.cdn.demo.example"), 0);
    assert_eq!(count(&patched, "us.cdn.demo.example"), 0);
    assert_eq!(count(&patched, "edge.cdn.demo.local"), 4);
    assert_eq!(count(&patched, banner), 2);

    resign(&demo.path);
    assert_runs(&demo.path, "arm64", HOSTS_OUTPUT);
    assert_runs(&demo.path, "x86_64", HOSTS_OUTPUT);
}

#[test]
fn the_address_patches_raise_the_client_limit_and_are_then_already_applied() {
    let demo = Demo::copy("demo");
    let limits = CLIENT_LIMIT;

    let first = Patcher::target(&demo.path)
        .apply(limits)
        .expect("apply the address patches");
    assert_eq!(
        entries(&first),
        [
            ("client_limit", Arch::X86_64, applied()),
            ("client_limit", Arch::Arm64, applied()),
        ]
    );
    let patched = fs::read(&demo.path).unwrap();
    assert_ne!(patched, demo.original);

    let second = Patcher::target(&demo.path)
        .apply(limits)
        .expect("apply the address patches again");
    assert_eq!(
        entries(&second),
        [
            ("client_limit", Arch::X86_64, Status::AlreadyApplied),
            ("client_limit", Arch::Arm64, Status::AlreadyApplied),
        ]
    );
    assert_eq!(fs::read(&demo.path).unwrap(), patched);

    resign(&demo.path);
    assert_runs(&demo.path, "arm64", LIMIT_OUTPUT);
    assert_runs(&demo.path, "x86_64", LIMIT_OUTPUT);
}

#[test]
fn the_arm64_demo_takes_its_own_patches_and_the_shared_ones() {
    let demo = Demo::copy("demo_arm64");
    assert_runs(&demo.path, "arm64", ORIGINAL_OUTPUT);

    let report = Patcher::target(&demo.path)
        .apply([MORE_RETRIES, NO_UPDATE_CHECK, GREETING, LEGACY_BANNER])
        .expect("apply the arm64 patches");

    assert_eq!(
        entries(&report),
        [
            ("more-retries", Arch::Arm64, applied()),
            ("no-update-check", Arch::Arm64, applied()),
            ("greeting", Arch::Arm64, applied()),
            ("legacy-banner", Arch::Arm64, Status::Skipped),
        ]
    );

    resign(&demo.path);
    assert_runs(&demo.path, "arm64", PATCHED_OUTPUT);
}

#[test]
fn the_x86_64_demo_takes_its_own_patches_and_the_shared_ones() {
    let demo = Demo::copy("demo_x86_64");
    assert_runs(&demo.path, "x86_64", ORIGINAL_OUTPUT);

    let report = Patcher::target(&demo.path)
        .apply([MORE_RETRIES, NO_UPDATE_CHECK, GREETING, LEGACY_BANNER])
        .expect("apply the x86_64 patches");

    assert_eq!(
        entries(&report),
        [
            ("more-retries", Arch::X86_64, applied()),
            ("no-update-check", Arch::X86_64, applied()),
            ("greeting", Arch::X86_64, applied()),
            ("legacy-banner", Arch::X86_64, Status::Skipped),
        ]
    );

    resign(&demo.path);
    assert_runs(&demo.path, "x86_64", PATCHED_OUTPUT);
}

#[test]
fn a_composite_skips_the_arm64_only_child_on_a_thin_x86_64_demo() {
    let demo = Demo::copy("demo_x86_64");

    let report = Patcher::target(&demo.path)
        .apply(EVERYDAY_ARM64)
        .expect("apply the composite");

    assert_eq!(
        entries(&report),
        [
            ("more-retries", Arch::X86_64, applied()),
            ("no-update-check", Arch::X86_64, applied()),
            ("greeting", Arch::X86_64, applied()),
            ("legacy-banner", Arch::X86_64, Status::Skipped),
        ]
    );

    resign(&demo.path);
    assert_runs(&demo.path, "x86_64", PATCHED_OUTPUT);
}

#[test]
fn a_composite_applies_the_arm64_only_child_in_the_arm64_slice_of_a_fat_demo() {
    let demo = Demo::copy("demo");

    let report = Patcher::target(&demo.path)
        .apply(EVERYDAY_ARM64)
        .expect("apply the composite");

    assert_eq!(
        entries(&report),
        [
            ("more-retries", Arch::X86_64, applied()),
            ("more-retries", Arch::Arm64, applied()),
            ("no-update-check", Arch::X86_64, applied()),
            ("no-update-check", Arch::Arm64, applied()),
            ("greeting", Arch::X86_64, applied()),
            ("greeting", Arch::Arm64, applied()),
            ("legacy-banner", Arch::X86_64, Status::Skipped),
            ("legacy-banner", Arch::Arm64, Status::Skipped),
            ("update-check-arm64-only", Arch::Arm64, applied()),
        ]
    );

    resign(&demo.path);
    assert_runs(&demo.path, "arm64", PATCHED_OUTPUT);
    assert_runs(&demo.path, "x86_64", PATCHED_OUTPUT);
}

#[test]
fn a_thin_demo_refuses_a_patch_for_another_arch_and_stays_untouched() {
    let demo = Demo::copy("demo_x86_64");

    let error = Patcher::target(&demo.path)
        .apply([UPDATE_CHECK_ARM64_ONLY, GREETING])
        .expect_err("the arm64-only patch has no slice here");

    let Error::Patches(errors) = error else {
        panic!("expected Error::Patches, got {error:?}");
    };
    let failed: Vec<_> = errors
        .iter()
        .map(|e| (e.patch, e.arch, e.kind.clone()))
        .collect();
    assert_eq!(
        failed,
        [(
            "update-check-arm64-only",
            None,
            PatchErrorKind::NotApplicable
        )]
    );
    assert_eq!(
        errors[0].to_string(),
        "update-check-arm64-only: no slice of the target matches the patch's arch"
    );
    assert_eq!(fs::read(&demo.path).unwrap(), demo.original);
}

#[test]
fn the_patch_file_is_not_a_mach_o_target() {
    let patch_file = Path::new(env!("CARGO_MANIFEST_DIR")).join("patches.toml");

    let error = Patcher::target(&patch_file)
        .apply(GREETING)
        .expect_err("a TOML file is not a Mach-O file");

    let Error::Format { path, reason } = error else {
        panic!("expected Error::Format, got {error:?}");
    };
    assert_eq!(path, patch_file);
    let head = fs::read(&patch_file).expect("read the patch file");
    let magic = u32::from_be_bytes(head[..4].try_into().expect("four bytes"));
    assert!(
        reason.contains(&format!("unknown magic {magic:#x}")),
        "{reason}"
    );
}

#[test]
fn a_missing_target_is_an_io_error() {
    let dir = tempfile::tempdir().expect("temp dir");
    let missing = dir.path().join("no-such-app");

    let error = Patcher::target(&missing)
        .apply(GREETING)
        .expect_err("the target does not exist");

    let Error::Io { path, source } = error else {
        panic!("expected Error::Io, got {error:?}");
    };
    assert_eq!(path, missing);
    assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
}
