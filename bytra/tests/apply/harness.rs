//! Fixtures and helpers shared by the `apply` tests.

use std::{
    fs,
    ops::Range,
    path::{Path, PathBuf},
};

use bytra::{Arch, Error, Patch, PatchErrorKind, Patcher, Report, Status};
use tempfile::TempDir;

use crate::support::macho::*;

pub const IMAGE_LEN: usize = 0x4000;
pub const SIG: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
pub const SIG_PATTERN: &str = "{ de ad be ef }";

/// Offsets inside an image, from `image`'s layout.
pub const TEXT: usize = 0x1010;
pub const TEXT_CONST: usize = 0x1110;
pub const DATA_CONST: usize = 0x2010;
pub const LINKEDIT: usize = 0x3010;

pub const ARM64_OTHER: Arch = Arch::Other {
    cpu_type: CPU_TYPE_ARM64,
    cpu_subtype: 5,
};

/// `__PAGEZERO` without file bytes; `__TEXT` 0..0x2000 (`__text` 0x1000..0x1100, `__const`
/// 0x1100..0x1140); `__DATA` 0x2000..0x3000 (`__const` 0x2000..0x2080, zerofill `__bss`);
/// `__LINKEDIT` 0x3000..0x4000.
pub fn image(cpu_type: u32, cpu_subtype: u32) -> Thin64 {
    Thin64::new(cpu_type, cpu_subtype, IMAGE_LEN)
        .segment("__PAGEZERO", 0, 0, vec![])
        .segment(
            "__TEXT",
            0,
            0x2000,
            vec![
                Section::new("__text", 0x1000, 0x100),
                Section::new("__const", 0x1100, 0x40),
            ],
        )
        .segment(
            "__DATA",
            0x2000,
            0x1000,
            vec![
                Section::new("__const", 0x2000, 0x80),
                Section::zerofill("__bss", 0x100),
            ],
        )
        .segment("__LINKEDIT", 0x3000, 0x1000, vec![])
}

/// An image with `SIG` planted at each of `plants`.
pub fn planted(cpu_type: u32, cpu_subtype: u32, plants: &[usize]) -> Vec<u8> {
    plants
        .iter()
        .fold(image(cpu_type, cpu_subtype), |image, &at| {
            image.plant(at, &SIG)
        })
        .build()
}

pub fn arm64(plants: &[usize]) -> Vec<u8> {
    planted(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, plants)
}

/// A 32-bit fat file of the slices `(cpu type, subtype, plants)`; the slices' file ranges follow.
pub fn fat(slices: &[(u32, u32, &[usize])]) -> (Vec<u8>, Vec<Range<usize>>) {
    slices
        .iter()
        .fold(Fat::new_32(), |fat, &(cpu_type, cpu_subtype, plants)| {
            fat.slice(
                cpu_type,
                cpu_subtype,
                planted(cpu_type, cpu_subtype, plants),
            )
        })
        .build()
}

pub struct Sandbox {
    dir: TempDir,
}

impl Sandbox {
    pub fn new() -> Self {
        Self {
            dir: TempDir::new().unwrap(),
        }
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(self.dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

pub fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

/// What an in-place run did: the result and the file afterwards.
pub struct InPlace {
    pub result: Result<Report, Error>,
    pub before: Vec<u8>,
    pub after: Vec<u8>,
}

impl InPlace {
    pub fn report(&self) -> &Report {
        self.result.as_ref().unwrap_or_else(|e| panic!("{e}"))
    }

    pub fn entries(&self) -> Vec<(&'static str, Arch, Status)> {
        entries(self.report())
    }

    pub fn failures(&self) -> Vec<(&'static str, Option<Arch>, PatchErrorKind)> {
        failures(self.result.as_ref().map(|_| ()).unwrap_err())
    }

    pub fn changed(&self) -> Vec<usize> {
        changed(&self.before, &self.after)
    }
}

pub fn run(bytes: &[u8], patches: impl IntoIterator<Item = &'static Patch>) -> InPlace {
    run_with(bytes, patches, |patcher| patcher)
}

pub fn run_skipping(bytes: &[u8], patches: impl IntoIterator<Item = &'static Patch>) -> InPlace {
    run_with(bytes, patches, Patcher::skip_unmatched)
}

fn run_with(
    bytes: &[u8],
    patches: impl IntoIterator<Item = &'static Patch>,
    configure: impl FnOnce(Patcher) -> Patcher,
) -> InPlace {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", bytes);
    let result = configure(Patcher::target(&target)).apply(patches);
    InPlace {
        result,
        before: bytes.to_vec(),
        after: read(&target),
    }
}

pub fn entries(report: &Report) -> Vec<(&'static str, Arch, Status)> {
    report
        .entries()
        .iter()
        .map(|entry| (entry.patch, entry.arch, entry.status))
        .collect()
}

/// The `PatchError`s of an `Error::Patches`; any other error fails the test.
pub fn failures(error: &Error) -> Vec<(&'static str, Option<Arch>, PatchErrorKind)> {
    match error {
        Error::Patches(errors) => errors
            .iter()
            .map(|error| (error.patch, error.arch, error.kind.clone()))
            .collect(),
        other => panic!("expected Error::Patches, got {other:?}"),
    }
}

/// Offsets of the bytes that differ between `before` and `after`.
pub fn changed(before: &[u8], after: &[u8]) -> Vec<usize> {
    assert_eq!(before.len(), after.len(), "the file length changed");
    (0..before.len())
        .filter(|&at| before[at] != after[at])
        .collect()
}

pub fn applied(matches: usize) -> Status {
    Status::Applied { matches }
}

pub fn match_count(expected: bytra::Matches, found: usize) -> PatchErrorKind {
    PatchErrorKind::MatchCount { expected, found }
}
