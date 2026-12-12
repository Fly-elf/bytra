//! Fixture copies, an independent reading of their slices, re-signing and running.

use std::{
    fs,
    ops::Range,
    path::{Path, PathBuf},
    process::Command,
};

use bytra::Arch;
use tempfile::TempDir;

pub const MARK_0001: &[u8] = b"BYTRA-MARK-0001";
pub const MARK_PATCHED: &[u8] = b"BYTRA-PATCHED!!";
pub const MARK_9999: &[u8] = b"BYTRA-MARK-9999";
pub const ARM64_RET_42: &[u8] = &[0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6];
pub const ARM64_RET_99: &[u8] = &[0x60, 0x0c, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6];
pub const X86_RET_42: &[u8] = &[0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3];
pub const X86_RET_99: &[u8] = &[0xb8, 0x63, 0x00, 0x00, 0x00, 0xc3];

/// What every fixture prints once fully patched.
pub const PATCHED_OUTPUT: &str = "BYTRA-PATCHED!! 99\n";

const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;

/// A copy of a fixture `build.rs` wrote to `OUT_DIR`, in its own temp dir.
pub struct Fixture {
    dir: TempDir,
    pub path: PathBuf,
    pub original: Vec<u8>,
}

impl Fixture {
    pub fn copy(name: &str) -> Self {
        let source = Path::new(env!("OUT_DIR")).join(name);
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(name);
        fs::copy(&source, &path).unwrap_or_else(|e| panic!("copy {}: {e}", source.display()));
        let original = fs::read(&path).expect("read the copy");
        Self {
            dir,
            path,
            original,
        }
    }

    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    pub fn bytes(&self) -> Vec<u8> {
        fs::read(&self.path).expect("read the fixture")
    }
}

/// A slice of a Mach-O file, read from its headers here, not by `bytra`.
#[derive(Debug, Clone)]
pub struct Slice {
    pub arch: Arch,
    pub range: Range<usize>,
}

/// The 64-bit slices of a thin or fat (32-bit header) Mach-O file, in file order.
pub fn slices(data: &[u8]) -> Vec<Slice> {
    let be = |at: usize| u32::from_be_bytes(data[at..at + 4].try_into().unwrap());
    let le = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    match be(0) {
        0xcafe_babe => (0..be(4) as usize)
            .map(|i| {
                let at = 8 + i * 20;
                let offset = be(at + 8) as usize;
                Slice {
                    arch: arch(be(at), be(at + 4)),
                    range: offset..offset + be(at + 12) as usize,
                }
            })
            .collect(),
        _ if le(0) == 0xfeed_facf => vec![Slice {
            arch: arch(le(4), le(8)),
            range: 0..data.len(),
        }],
        magic => panic!("not a fixture: magic {magic:#x}"),
    }
}

fn arch(cpu_type: u32, cpu_subtype: u32) -> Arch {
    match (cpu_type, cpu_subtype & 0x00ff_ffff) {
        (CPU_TYPE_ARM64, 0) => Arch::Arm64,
        (CPU_TYPE_ARM64, 2) => Arch::Arm64e,
        (CPU_TYPE_ARM64, 12) => Arch::Arm64eX1,
        (CPU_TYPE_X86_64, 3) => Arch::X86_64,
        other => panic!("unexpected fixture slice {other:x?}"),
    }
}

pub fn is_arm64_family(arch: Arch) -> bool {
    matches!(arch, Arch::Arm64 | Arch::Arm64e | Arch::Arm64eX1)
}

/// Absolute offsets of every occurrence of `needle` inside `data[range]`.
pub fn find_all(data: &[u8], range: &Range<usize>, needle: &[u8]) -> Vec<usize> {
    data[range.clone()]
        .windows(needle.len())
        .enumerate()
        .filter(|(_, window)| *window == needle)
        .map(|(at, _)| range.start + at)
        .collect()
}

/// The single occurrence of `needle` inside `data[range]`.
pub fn find_once(data: &[u8], range: &Range<usize>, needle: &[u8]) -> usize {
    match find_all(data, range, needle)[..] {
        [at] => at,
        ref found => panic!("{needle:x?} found at {found:x?} in {range:x?}, expected once"),
    }
}

/// `data` with `bytes` written at `at`.
pub fn write(data: &mut [u8], at: usize, bytes: &[u8]) {
    data[at..at + bytes.len()].copy_from_slice(bytes);
}

/// Replaces the signature invalidated by patching with an ad hoc one.
pub fn resign(path: &Path) {
    signers::codesign::blocking::sign_adhoc(path)
        .force(true)
        .run()
        .unwrap_or_else(|e| panic!("re-sign {}: {e}", path.display()));
}

/// Runs the `arch` slice of `path` (`arch -<arch> <path>`) and returns its stdout, or `None`
/// after printing why this Mac can't run it.
pub fn run_slice(path: &Path, arch: &str) -> Option<String> {
    let runnable = match arch {
        "arm64" if !cfg!(target_arch = "aarch64") => Some("an Intel Mac can't run arm64 code"),
        "x86_64" if !rosetta() => Some("x86_64 code needs Rosetta, which is not installed"),
        "arm64" | "x86_64" => None,
        other => panic!("no runner for {other}"),
    };
    if let Some(reason) = runnable {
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

fn rosetta() -> bool {
    !cfg!(target_arch = "aarch64")
        || Command::new("arch")
            .args(["-x86_64", "/usr/bin/true"])
            .status()
            .is_ok_and(|status| status.success())
}
