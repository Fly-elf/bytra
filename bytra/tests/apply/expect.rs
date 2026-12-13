//! `expect`: checked before every write, the already-applied state and its report entries.

use bytra::{Arch, Error, Matches, Patch, PatchErrorKind, Status};

use crate::harness::*;
use crate::support::macho::*;
use crate::support::patches::*;

/// Address of `LINKEDIT` (`0x3010` in the file) in the layout of `harness::image`.
const LINKEDIT_VA: u64 = 0x1_0000_0000 + LINKEDIT as u64;
const OLD: &[u8] = &[0x3f, 0x00, 0x00, 0x00];
const NEW: &[u8] = &[0x40, 0x00, 0x00, 0x00];

fn limit_image(current: &[u8]) -> Vec<u8> {
    image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .plant(LINKEDIT, current)
        .build()
}

fn raise(name: &'static str) -> &'static Patch {
    single_address(name, address(LINKEDIT_VA, NEW).expect(OLD))
}

fn mismatch(
    offset: u64,
    expected: &'static [u8],
    found: &[u8],
) -> (&'static str, Option<Arch>, PatchErrorKind) {
    (
        "p",
        Some(Arch::Arm64),
        PatchErrorKind::ExpectMismatch {
            offset,
            expected,
            found: found.to_vec(),
        },
    )
}

fn patch_errors(error: &Error) -> String {
    match error {
        Error::Patches(errors) => errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
        other => panic!("expected Error::Patches, got {other:?}"),
    }
}

#[test]
fn bytes_equal_to_expect_are_written() {
    let run = run(&limit_image(OLD), [raise("p")]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(&run.after[LINKEDIT..LINKEDIT + 4], NEW);
    assert_eq!(run.changed(), vec![LINKEDIT]);
}

#[test]
fn bytes_already_holding_the_data_are_already_applied_and_untouched() {
    let run = run(&limit_image(NEW), [raise("p")]);
    assert_eq!(
        run.entries(),
        vec![("p", Arch::Arm64, Status::AlreadyApplied)]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn applying_the_same_patch_twice_is_applied_then_already_applied() {
    let first = run(&limit_image(OLD), [raise("p")]);
    assert_eq!(first.entries(), vec![("p", Arch::Arm64, applied(1))]);

    let second = run(&first.after, [raise("p")]);
    assert_eq!(
        second.entries(),
        vec![("p", Arch::Arm64, Status::AlreadyApplied)]
    );
    assert_eq!(second.after, first.after);
}

#[test]
fn a_revert_patch_with_swapped_data_and_expect_restores_the_original() {
    let original = limit_image(OLD);
    let forward = run(&original, [raise("p")]);
    let back = single_address("back", address(LINKEDIT_VA, OLD).expect(NEW));
    let reverted = run(&forward.after, [back]);
    assert_eq!(reverted.entries(), vec![("back", Arch::Arm64, applied(1))]);
    assert_eq!(reverted.after, original);

    let again = run(&reverted.after, [back]);
    assert_eq!(
        again.entries(),
        vec![("back", Arch::Arm64, Status::AlreadyApplied)]
    );
}

#[test]
fn bytes_that_are_neither_fail_with_what_was_found() {
    let run = run(&limit_image(&[0x7f, 0, 0, 0]), [raise("p")]);
    assert_eq!(
        run.failures(),
        vec![mismatch(LINKEDIT as u64, OLD, &[0x7f, 0, 0, 0])]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn the_mismatch_message_shows_expected_and_found_in_hex() {
    let run = run(&limit_image(&[0x7f, 0, 0, 0]), [raise("p")]);
    assert_eq!(
        patch_errors(run.result.as_ref().unwrap_err()),
        "p [arm64]: expected `3f 00 00 00` at 0x3010, found `7f 00 00 00`"
    );
}

#[test]
fn an_unmapped_address_message_names_the_address() {
    let run = run(
        &limit_image(OLD),
        [single_address("p", address(0x1_0010_0000, NEW))],
    );
    assert_eq!(
        patch_errors(run.result.as_ref().unwrap_err()),
        "p [arm64]: address 0x100100000 is not in a segment's file bytes"
    );
}

#[test]
fn found_is_as_long_as_expect_whatever_the_length_of_the_data() {
    let cases: [(&str, &'static [u8], &'static [u8]); 3] = [
        ("expect shorter than data", &[0, 0], &[1, 2, 3, 4]),
        ("expect as long as data", &[0, 0, 0, 0], &[1, 2, 3, 4]),
        ("expect longer than data", &[0; 6], &[1, 2]),
    ];
    for (case, expect, data) in cases {
        let patch = single_address("p", address(LINKEDIT_VA, data).expect(expect));
        let run = run(&limit_image(&[9; 8]), [patch]);
        assert_eq!(
            run.failures(),
            vec![mismatch(LINKEDIT as u64, expect, &[9; 8][..expect.len()])],
            "{case}"
        );
        assert_eq!(run.after, run.before, "{case}");
    }
}

#[test]
fn a_part_of_the_data_in_place_is_not_already_applied() {
    let patch = single_address("p", address(LINKEDIT_VA, &[1, 2, 3, 4]).expect(&[0, 0]));
    let run = run(&limit_image(&[1, 2, 3, 9]), [patch]);
    assert_eq!(
        run.failures(),
        vec![mismatch(LINKEDIT as u64, &[0, 0], &[1, 2])]
    );
}

#[test]
fn an_expect_shorter_than_the_data_checks_only_its_own_bytes() {
    let patch = single_address("p", address(LINKEDIT_VA, &[1, 2, 3, 4]).expect(&[0, 0]));
    let run = run(&limit_image(&[0, 0, 8, 8]), [patch]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(&run.after[LINKEDIT..LINKEDIT + 4], &[1, 2, 3, 4]);
}

#[test]
fn an_expect_longer_than_the_data_still_detects_the_already_applied_state() {
    let patch = single_address("p", address(LINKEDIT_VA, &[1, 2]).expect(&[0; 6]));
    let run = run(&limit_image(&[1, 2, 7, 7, 7, 7]), [patch]);
    assert_eq!(
        run.entries(),
        vec![("p", Arch::Arm64, Status::AlreadyApplied)]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn an_expect_reaching_past_the_end_of_the_slice_is_out_of_bounds_though_the_data_fits() {
    let patch = single_address(
        "p",
        address(0x1_0000_0000 + 0x3ffe, &[1, 2]).expect(&[0; 4]),
    );
    let run = run(&limit_image(OLD), [patch]);
    assert_eq!(
        run.failures(),
        vec![(
            "p",
            Some(Arch::Arm64),
            PatchErrorKind::OutOfBounds { offset: 0x3ffe }
        )]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn long_byte_runs_in_the_message_are_cut_after_sixteen_bytes() {
    const LONG: &[u8] = &[0xab; 17];
    let patch = single_address("p", address(LINKEDIT_VA, LONG).expect(LONG));
    let run = run(&limit_image(&[0xcd; 17]), [patch]);
    assert_eq!(
        run.failures(),
        vec![mismatch(LINKEDIT as u64, LONG, &[0xcd; 17])]
    );
    let shown = patch_errors(run.result.as_ref().unwrap_err());
    let expected = ["ab"; 16].join(" ");
    let found = ["cd"; 16].join(" ");
    assert_eq!(
        shown,
        format!("p [arm64]: expected `{expected} …` at 0x3010, found `{found} …`")
    );
}

#[test]
fn exactly_sixteen_bytes_in_the_message_are_not_cut() {
    const SIXTEEN: &[u8] = &[0xab; 16];
    let patch = single_address("p", address(LINKEDIT_VA, SIXTEEN).expect(SIXTEEN));
    let run = run(&limit_image(&[0xcd; 16]), [patch]);
    let shown = patch_errors(run.result.as_ref().unwrap_err());
    let expected = ["ab"; 16].join(" ");
    let found = ["cd"; 16].join(" ");
    assert_eq!(
        shown,
        format!("p [arm64]: expected `{expected}` at 0x3010, found `{found}`")
    );
}

#[test]
fn one_mismatch_fails_the_run_and_nothing_is_written() {
    let bad = single_address("bad", address(LINKEDIT_VA + 8, NEW).expect(OLD));
    let run = run(&limit_image(OLD), [raise("p"), bad]);
    assert_eq!(
        run.failures(),
        vec![(
            "bad",
            Some(Arch::Arm64),
            PatchErrorKind::ExpectMismatch {
                offset: LINKEDIT as u64 + 8,
                expected: OLD,
                found: vec![0; 4],
            }
        )]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn every_failing_patch_is_reported() {
    let other = single_address("q", address(LINKEDIT_VA + 8, NEW).expect(OLD));
    let run = run(&limit_image(&[1, 1, 1, 1]), [raise("p"), other]);
    let failures = run.failures();
    assert_eq!(failures.len(), 2);
    assert_eq!(failures[0].0, "p");
    assert_eq!(failures[1].0, "q");
}

#[test]
fn a_fat_file_can_be_applied_in_one_slice_and_already_applied_in_the_other() {
    let arm64 = limit_image(NEW);
    let x86_64 = image(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL)
        .plant(LINKEDIT, OLD)
        .build();
    let (bytes, ranges) = Fat::new_32()
        .slice(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm64)
        .slice(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, x86_64)
        .build();
    let run = run(&bytes, [raise("p")]);
    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::Arm64, Status::AlreadyApplied),
            ("p", Arch::X86_64, applied(1)),
        ]
    );
    assert_eq!(run.changed(), vec![ranges[1].start + LINKEDIT]);
}

#[test]
fn a_mismatch_in_one_slice_names_only_that_slice_and_writes_nothing() {
    let (bytes, ranges) = Fat::new_32()
        .slice(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, limit_image(OLD))
        .slice(
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            image(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL)
                .plant(LINKEDIT, &[5, 5, 5, 5])
                .build(),
        )
        .build();
    let run = run(&bytes, [raise("p")]);
    assert_eq!(
        run.failures(),
        vec![(
            "p",
            Some(Arch::X86_64),
            PatchErrorKind::ExpectMismatch {
                offset: (ranges[1].start + LINKEDIT) as u64,
                expected: OLD,
                found: vec![5, 5, 5, 5],
            }
        )]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn without_expect_the_same_bytes_are_written_again_and_reported_applied() {
    let patch = single_address("p", address(LINKEDIT_VA, NEW));
    let run = run(&limit_image(NEW), [patch]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(run.after, run.before);
}

#[test]
fn an_already_applied_write_does_not_overlap_the_writes_of_other_patches() {
    let other = single_address("q", address(LINKEDIT_VA + 2, &[9]));
    let run = run(&limit_image(NEW), [raise("p"), other]);
    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::Arm64, Status::AlreadyApplied),
            ("q", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(run.changed(), vec![LINKEDIT + 2]);

    let overlapping = super::harness::run(
        &limit_image(OLD),
        [
            raise("p"),
            single_address("q", address(LINKEDIT_VA + 2, &[9])),
        ],
    );
    assert_eq!(
        overlapping.failures(),
        vec![(
            "q",
            Some(Arch::Arm64),
            PatchErrorKind::Overlap {
                other: "p",
                offset: LINKEDIT as u64 + 2
            }
        )]
    );
}

fn signature_patch(matches: Matches, data: &'static [u8], expect: &'static [u8]) -> &'static Patch {
    single(
        "p",
        spec(SIG_PATTERN, data)
            .offset(4)
            .matches(matches)
            .expect(expect),
    )
}

#[test]
fn a_signature_write_is_checked_at_the_match_plus_the_offset() {
    let bytes = arm64(&[TEXT]);
    let run = run(&bytes, [signature_patch(Matches::All, &[1, 2], &[0, 0])]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(run.changed(), vec![TEXT + 4, TEXT + 5]);

    let again = super::harness::run(
        &run.after,
        [signature_patch(Matches::All, &[1, 2], &[0, 0])],
    );
    assert_eq!(
        again.entries(),
        vec![("p", Arch::Arm64, Status::AlreadyApplied)]
    );
    assert_eq!(again.after, run.after);
}

#[test]
fn a_signature_mismatch_reports_the_bytes_at_the_write_not_at_the_match() {
    let bytes = image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .plant(TEXT, &SIG)
        .plant(TEXT + 4, &[7, 8])
        .build();
    let run = run(&bytes, [signature_patch(Matches::All, &[1, 2], &[0, 0])]);
    assert_eq!(
        run.failures(),
        vec![mismatch(TEXT as u64 + 4, &[0, 0], &[7, 8])]
    );
}

#[test]
fn matches_may_be_a_mix_of_written_and_already_applied() {
    let bytes = image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .plant(TEXT, &SIG)
        .plant(TEXT_CONST, &SIG)
        .plant(TEXT_CONST + 4, &[1, 2])
        .plant(DATA_CONST, &SIG)
        .build();
    let run = run(&bytes, [signature_patch(Matches::All, &[1, 2], &[0, 0])]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(2))]);
    assert_eq!(
        run.changed(),
        vec![TEXT + 4, TEXT + 5, DATA_CONST + 4, DATA_CONST + 5]
    );
}

#[test]
fn a_patch_whose_every_match_is_already_applied_is_already_applied() {
    let bytes = image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .plant(TEXT, &SIG)
        .plant(TEXT + 4, &[1, 2])
        .plant(DATA_CONST, &SIG)
        .plant(DATA_CONST + 4, &[1, 2])
        .build();
    let run = run(&bytes, [signature_patch(Matches::All, &[1, 2], &[0, 0])]);
    assert_eq!(
        run.entries(),
        vec![("p", Arch::Arm64, Status::AlreadyApplied)]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn every_mismatching_match_is_reported() {
    let bytes = image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .plant(TEXT, &SIG)
        .plant(TEXT + 4, &[8, 8])
        .plant(TEXT_CONST, &SIG)
        .plant(DATA_CONST, &SIG)
        .plant(DATA_CONST + 4, &[9, 0])
        .build();
    let run = run(&bytes, [signature_patch(Matches::All, &[1, 2], &[0, 0])]);
    assert_eq!(
        run.failures(),
        vec![
            mismatch(TEXT as u64 + 4, &[0, 0], &[8, 8]),
            mismatch(DATA_CONST as u64 + 4, &[0, 0], &[9, 0]),
        ]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn first_checks_only_the_first_match() {
    let bytes = image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .plant(TEXT, &SIG)
        .plant(TEXT + 4, &[1, 2])
        .plant(DATA_CONST, &SIG)
        .plant(DATA_CONST + 4, &[8, 8])
        .build();
    let run = run(&bytes, [signature_patch(Matches::First, &[1, 2], &[0, 0])]);
    assert_eq!(
        run.entries(),
        vec![("p", Arch::Arm64, Status::AlreadyApplied)]
    );
}

#[test]
fn the_match_count_is_judged_before_expect() {
    let bytes = image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .plant(TEXT, &SIG)
        .plant(TEXT + 4, &[8, 8])
        .build();
    let run = run(
        &bytes,
        [signature_patch(Matches::Exactly(2), &[1, 2], &[0, 0])],
    );
    assert_eq!(
        run.failures(),
        vec![("p", Some(Arch::Arm64), match_count(Matches::Exactly(2), 1))]
    );
}

#[test]
fn a_signature_without_matches_is_skipped_whatever_its_expect() {
    let patch = single("p", spec(SIG_PATTERN, &[1, 2]).offset(4).expect(&[0, 0]));
    let run = run_skipping(&limit_image(OLD), [patch]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, Status::Skipped)]);
    assert_eq!(run.after, run.before);
}

#[test]
fn skipping_unmatched_slices_does_not_excuse_a_mismatch() {
    let bytes = image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .plant(TEXT, &SIG)
        .plant(TEXT + 4, &[8, 8])
        .build();
    let run = run_skipping(&bytes, [signature_patch(Matches::All, &[1, 2], &[0, 0])]);
    assert_eq!(
        run.failures(),
        vec![mismatch(TEXT as u64 + 4, &[0, 0], &[8, 8])]
    );
}

fn rewrite(pattern: &'static str, offset: i64, expect: &'static [u8]) -> &'static Patch {
    single(
        "p",
        spec(pattern, &[1, 2, 3, 4][..expect.len()])
            .offset(offset)
            .expect(expect),
    )
}

#[test]
fn a_signature_covering_its_write_is_applied_once_then_fails_to_match() {
    let patch = || rewrite(SIG_PATTERN, 0, &SIG);
    let first = run(&arm64(&[TEXT]), [patch()]);
    assert_eq!(first.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(first.changed(), vec![TEXT, TEXT + 1, TEXT + 2, TEXT + 3]);

    let second = run(&first.after, [patch()]);
    assert_eq!(
        second.failures(),
        vec![("p", Some(Arch::Arm64), match_count(Matches::All, 0))]
    );
}

#[test]
fn a_signature_covering_its_write_is_applied_once_then_skipped_when_unmatched_are_skipped() {
    let patch = || rewrite(SIG_PATTERN, 0, &SIG);
    let first = run_skipping(&arm64(&[TEXT]), [patch()]);
    assert_eq!(first.entries(), vec![("p", Arch::Arm64, applied(1))]);

    let second = run_skipping(&first.after, [patch()]);
    assert_eq!(second.entries(), vec![("p", Arch::Arm64, Status::Skipped)]);
    assert_eq!(second.after, first.after);
}

#[test]
fn a_signature_with_wildcards_over_its_write_is_applied_once_then_already_applied() {
    let patch = || rewrite("{ de ad ?? ?? }", 2, &[0xbe, 0xef]);
    let first = run(&arm64(&[TEXT]), [patch()]);
    assert_eq!(first.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(first.changed(), vec![TEXT + 2, TEXT + 3]);

    let second = run(&first.after, [patch()]);
    assert_eq!(
        second.entries(),
        vec![("p", Arch::Arm64, Status::AlreadyApplied)]
    );
    assert_eq!(second.after, first.after);
}
