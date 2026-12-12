//! The thin fixtures: one arm64 and one x86_64 executable.

use bytra::{Arch, Error, PatchErrorKind, Patcher, Status};
use e2e::patches::{ABSENT, ANSWER_ARM64, ANSWER_X86_64, BANNER};

use crate::harness::{self, *};

struct Case {
    fixture: &'static str,
    arch: Arch,
    runner: &'static str,
    answer: &'static bytra::Patch,
    answer_name: &'static str,
    other_answer: &'static bytra::Patch,
    other_answer_name: &'static str,
    /// The original answer bytes and the patched ones.
    answer_bytes: (&'static [u8], &'static [u8]),
}

const CASES: [Case; 2] = [
    Case {
        fixture: "thin_arm64",
        arch: Arch::Arm64,
        runner: "arm64",
        answer: ANSWER_ARM64,
        answer_name: "answer_arm64",
        other_answer: ANSWER_X86_64,
        other_answer_name: "answer-x86_64",
        answer_bytes: (ARM64_RET_42, ARM64_RET_99),
    },
    Case {
        fixture: "thin_x86_64",
        arch: Arch::X86_64,
        runner: "x86_64",
        answer: ANSWER_X86_64,
        answer_name: "answer-x86_64",
        other_answer: ANSWER_ARM64,
        other_answer_name: "answer_arm64",
        answer_bytes: (X86_RET_42, X86_RET_99),
    },
];

#[test]
fn a_thin_binary_reports_its_own_slice_for_each_patch() {
    for case in &CASES {
        let fixture = Fixture::copy(case.fixture);

        let report = Patcher::target(&fixture.path)
            .apply([case.answer, BANNER, ABSENT])
            .unwrap_or_else(|e| panic!("{}: apply failed:\n{e}", case.fixture));

        let entries: Vec<_> = report
            .entries()
            .iter()
            .map(|entry| (entry.patch, entry.arch, entry.status))
            .collect();
        let applied = Status::Applied { matches: 1 };
        assert_eq!(
            entries,
            [
                (case.answer_name, case.arch, applied),
                ("banner", case.arch, applied),
                ("absent", case.arch, Status::Skipped),
            ],
            "{}",
            case.fixture
        );
    }
}

#[test]
fn a_thin_binary_gets_its_bytes_and_nothing_else() {
    for case in &CASES {
        let fixture = Fixture::copy(case.fixture);

        Patcher::target(&fixture.path)
            .apply([case.answer, BANNER, ABSENT])
            .unwrap_or_else(|e| panic!("{}: apply failed:\n{e}", case.fixture));

        let whole = 0..fixture.original.len();
        let mut expected = fixture.original.clone();
        let (from, to) = case.answer_bytes;
        harness::write(
            &mut expected,
            find_once(&fixture.original, &whole, from),
            to,
        );
        let banner = find_once(&fixture.original, &whole, MARK_0001);
        harness::write(&mut expected, banner, MARK_PATCHED);
        assert!(
            fixture.bytes() == expected,
            "{}: unexpected bytes",
            case.fixture
        );
    }
}

#[test]
fn a_patched_thin_binary_prints_99_after_re_signing() {
    for case in &CASES {
        let fixture = Fixture::copy(case.fixture);
        Patcher::target(&fixture.path)
            .apply([case.answer, BANNER])
            .unwrap_or_else(|e| panic!("{}: apply failed:\n{e}", case.fixture));
        resign(&fixture.path);

        if let Some(output) = run_slice(&fixture.path, case.runner) {
            assert_eq!(output, PATCHED_OUTPUT, "{}", case.fixture);
        }
    }
}

#[test]
fn the_other_family_answer_is_not_applicable_and_nothing_is_written() {
    for case in &CASES {
        let fixture = Fixture::copy(case.fixture);

        let result = Patcher::target(&fixture.path).apply([BANNER, case.other_answer]);

        let Err(Error::Patches(errors)) = result else {
            panic!("{}: expected Err(Patches), got {result:?}", case.fixture);
        };
        let errors: Vec<_> = errors
            .iter()
            .map(|e| (e.patch, e.arch, e.kind.clone()))
            .collect();
        assert_eq!(
            errors,
            [(case.other_answer_name, None, PatchErrorKind::NotApplicable)],
            "{}",
            case.fixture
        );
        assert!(
            fixture.bytes() == fixture.original,
            "{}: the fixture was modified",
            case.fixture
        );
    }
}
