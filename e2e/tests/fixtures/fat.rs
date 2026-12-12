//! The fat fixture: x86_64, arm64, arm64e and arm64e.x1 slices.

use bytra::{Arch, Error, PatchErrorKind, Patcher, Report, Status};
use e2e::patches::{ABSENT, ANSWER_ARM64, ANSWER_X86_64, BANNER, BANNER_ARM64E};

use crate::harness::{self, *};

const ALL: [&bytra::Patch; 4] = [ANSWER_ARM64, ANSWER_X86_64, BANNER, ABSENT];

fn entries(report: &Report) -> Vec<(&'static str, Arch, Status)> {
    report
        .entries()
        .iter()
        .map(|entry| (entry.patch, entry.arch, entry.status))
        .collect()
}

fn patched_with_all() -> (Fixture, Report) {
    let fixture = Fixture::copy("fat");
    let report = Patcher::target(&fixture.path)
        .apply(ALL)
        .unwrap_or_else(|e| panic!("apply failed:\n{e}"));
    (fixture, report)
}

#[test]
fn the_fixture_has_the_four_slices_the_patches_expect() {
    let fixture = Fixture::copy("fat");

    let archs: Vec<_> = slices(&fixture.original).iter().map(|s| s.arch).collect();

    let mut sorted = archs.clone();
    sorted.sort_by_key(ToString::to_string);
    assert_eq!(
        sorted,
        [Arch::Arm64, Arch::Arm64e, Arch::Arm64eX1, Arch::X86_64],
        "{archs:?}"
    );
}

#[test]
fn every_patch_reports_on_each_slice_it_selects_in_file_order() {
    let (fixture, report) = patched_with_all();

    let slices = slices(&fixture.original);
    let applied = Status::Applied { matches: 1 };
    let mut expected = Vec::new();
    for s in slices.iter().filter(|s| is_arm64_family(s.arch)) {
        expected.push(("answer_arm64", s.arch, applied));
    }
    for s in slices.iter().filter(|s| s.arch == Arch::X86_64) {
        expected.push(("answer-x86_64", s.arch, applied));
    }
    for s in &slices {
        expected.push(("banner", s.arch, applied));
    }
    for s in &slices {
        expected.push(("absent", s.arch, Status::Skipped));
    }
    assert_eq!(entries(&report), expected);
}

#[test]
fn every_patch_writes_its_bytes_and_nothing_else() {
    let (fixture, _) = patched_with_all();

    let mut expected = fixture.original.clone();
    for slice in slices(&fixture.original) {
        if is_arm64_family(slice.arch) {
            let at = find_once(&fixture.original, &slice.range, ARM64_RET_42);
            harness::write(&mut expected, at, &ARM64_RET_99[..4]);
        } else {
            let at = find_once(&fixture.original, &slice.range, X86_RET_42);
            harness::write(&mut expected, at + 1, &[0x63]);
        }
        let at = find_once(&fixture.original, &slice.range, MARK_0001);
        harness::write(&mut expected, at, MARK_PATCHED);
    }
    assert!(
        fixture.bytes() == expected,
        "patched bytes differ from the expected ones"
    );
}

#[test]
fn the_patched_arm64_slice_prints_99_after_re_signing() {
    let (fixture, _) = patched_with_all();
    resign(&fixture.path);

    if let Some(output) = run_slice(&fixture.path, "arm64") {
        assert_eq!(output, PATCHED_OUTPUT);
    }
}

#[test]
fn the_patched_x86_64_slice_prints_99_after_re_signing() {
    let (fixture, _) = patched_with_all();
    resign(&fixture.path);

    if let Some(output) = run_slice(&fixture.path, "x86_64") {
        assert_eq!(output, PATCHED_OUTPUT);
    }
}

#[test]
fn banner_arm64e_writes_the_arm64e_slice_only() {
    let fixture = Fixture::copy("fat");

    let report = Patcher::target(&fixture.path)
        .apply(BANNER_ARM64E)
        .unwrap_or_else(|e| panic!("apply failed:\n{e}"));

    assert_eq!(
        entries(&report),
        [(
            "banner_arm64e",
            Arch::Arm64e,
            Status::Applied { matches: 1 }
        )]
    );
    let patched = fixture.bytes();
    for slice in slices(&patched) {
        let (present, absent) = if slice.arch == Arch::Arm64e {
            (MARK_9999, MARK_0001)
        } else {
            (MARK_0001, MARK_9999)
        };
        assert_eq!(
            find_all(&patched, &slice.range, present).len(),
            1,
            "{slice:?}"
        );
        assert!(
            find_all(&patched, &slice.range, absent).is_empty(),
            "{slice:?}"
        );
    }
}

#[test]
fn banner_and_banner_arm64e_overlap_in_the_arm64e_slice_and_nothing_is_written() {
    let fixture = Fixture::copy("fat");

    let result = Patcher::target(&fixture.path).apply([BANNER, BANNER_ARM64E]);

    let arm64e = slices(&fixture.original)
        .into_iter()
        .find(|s| s.arch == Arch::Arm64e)
        .expect("arm64e slice");
    let banner = find_once(&fixture.original, &arm64e.range, MARK_0001);
    let Err(Error::Patches(errors)) = result else {
        panic!("expected Err(Patches), got {result:?}");
    };
    let errors: Vec<_> = errors
        .iter()
        .map(|e| (e.patch, e.arch, e.kind.clone()))
        .collect();
    assert_eq!(
        errors,
        [(
            "banner_arm64e",
            Some(Arch::Arm64e),
            PatchErrorKind::Overlap {
                other: "banner",
                offset: (banner + 0xb) as u64,
            },
        )]
    );
    assert!(
        fixture.bytes() == fixture.original,
        "the fixture was modified"
    );
}

#[test]
fn out_receives_the_patched_copy_and_leaves_the_fixture_untouched() {
    let fixture = Fixture::copy("fat");
    let out = fixture.dir().join("patched");

    Patcher::target(&fixture.path)
        .out(&out)
        .apply(ALL)
        .unwrap_or_else(|e| panic!("apply failed:\n{e}"));

    assert!(
        fixture.bytes() == fixture.original,
        "the fixture was modified"
    );
    let (in_place, _) = patched_with_all();
    assert!(
        std::fs::read(&out).unwrap() == in_place.bytes(),
        "the out copy differs from the same patches applied in place"
    );
}
