//! Match counts, offsets, bounds and unmatched slices.

use bytra::__private::Select;
use bytra::{Arch, Matches, PatchErrorKind, Status};

use crate::harness::*;
use crate::support::macho::*;
use crate::support::patches::*;

const DATA: &[u8] = &[0x11, 0x22];

fn arm64_failure(
    patch: &'static str,
    kind: PatchErrorKind,
) -> (&'static str, Option<Arch>, PatchErrorKind) {
    (patch, Some(Arch::Arm64), kind)
}

#[test]
fn all_writes_every_match() {
    let plants = [TEXT, TEXT_CONST, DATA_CONST];
    let run = run(&arm64(&plants), [single("p", spec(SIG_PATTERN, DATA))]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(3))]);
    for at in plants {
        assert_eq!(&run.after[at..at + 2], DATA, "{at:#x}");
    }
    assert_eq!(run.changed().len(), 6);
}

#[test]
fn first_writes_only_the_match_at_the_lowest_offset() {
    let patch = single("p", spec(SIG_PATTERN, DATA).matches(Matches::First));
    let run = run(&arm64(&[DATA_CONST, TEXT_CONST, TEXT]), [patch]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(run.changed(), vec![TEXT, TEXT + 1]);
}

#[test]
fn first_on_a_single_match_behaves_like_all() {
    let patch = single("p", spec(SIG_PATTERN, DATA).matches(Matches::First));
    let run = run(&arm64(&[TEXT]), [patch]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(run.changed(), vec![TEXT, TEXT + 1]);
}

#[test]
fn exactly_writes_all_its_matches() {
    let patch = single("p", spec(SIG_PATTERN, DATA).matches(Matches::Exactly(2)));
    let run = run(&arm64(&[TEXT, DATA_CONST]), [patch]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(2))]);
    assert_eq!(
        run.changed(),
        vec![TEXT, TEXT + 1, DATA_CONST, DATA_CONST + 1]
    );
}

#[test]
fn exactly_fails_when_the_slice_has_another_number_of_matches() {
    let cases = [
        ("fewer", 1, vec![TEXT]),
        ("more", 3, vec![TEXT, TEXT_CONST, DATA_CONST]),
    ];
    for (case, found, plants) in cases {
        let patch = single("p", spec(SIG_PATTERN, DATA).matches(Matches::Exactly(2)));
        let run = run(&arm64(&plants), [patch]);
        assert_eq!(
            run.failures(),
            vec![arm64_failure("p", match_count(Matches::Exactly(2), found))],
            "{case}"
        );
        assert_eq!(run.after, run.before, "{case}");
    }
}

#[test]
fn exactly_one_accepts_a_lone_match_and_rejects_two() {
    let patch = || single("p", spec(SIG_PATTERN, DATA).matches(Matches::Exactly(1)));
    assert!(run(&arm64(&[TEXT]), [patch()]).result.is_ok());
    let run = run(&arm64(&[TEXT, DATA_CONST]), [patch()]);
    assert_eq!(
        run.failures(),
        vec![arm64_failure("p", match_count(Matches::Exactly(1), 2))]
    );
}

#[test]
fn matches_are_counted_per_slice() {
    let slices = [
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &[TEXT][..]),
        (
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            &[TEXT, DATA_CONST][..],
        ),
    ];
    let (bytes, _) = fat(&slices);
    let patch = |matches| single("p", spec(SIG_PATTERN, DATA).matches(matches));

    let run_one = run(&bytes, [patch(Matches::Exactly(1))]);
    assert_eq!(
        run_one.failures(),
        vec![arm64_failure("p", match_count(Matches::Exactly(1), 2))]
    );

    let run_all = run(&bytes, [patch(Matches::All)]);
    assert_eq!(
        run_all.entries(),
        vec![
            ("p", Arch::X86_64, applied(1)),
            ("p", Arch::Arm64, applied(2)),
        ]
    );
}

#[test]
fn overlapping_matches_each_count() {
    // `90 90 90 90` holds three overlapping `90 90`; one byte is written at each start.
    let image = image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .plant(TEXT, &[0x90; 4])
        .build();
    let patch = single("p", spec("{ 90 90 }", &[0xaa]).matches(Matches::Exactly(3)));
    let run = run(&image, [patch]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(3))]);
    assert_eq!(run.changed(), vec![TEXT, TEXT + 1, TEXT + 2]);
}

#[test]
fn no_match_fails_unless_unmatched_slices_are_skipped() {
    for matches in [Matches::All, Matches::First, Matches::Exactly(2)] {
        let patch = single("p", spec(SIG_PATTERN, DATA).matches(matches));
        let run = run(&arm64(&[]), [patch]);
        assert_eq!(
            run.failures(),
            vec![arm64_failure("p", match_count(matches, 0))],
            "{matches:?}"
        );
    }
}

#[test]
fn the_patcher_flag_skips_slices_without_a_match_for_every_patch() {
    let present = single("present", spec(SIG_PATTERN, DATA));
    let absent = single("absent", spec("{ 01 02 03 04 }", DATA));
    let run = run_skipping(&arm64(&[TEXT]), [present, absent]);
    assert_eq!(
        run.entries(),
        vec![
            ("present", Arch::Arm64, applied(1)),
            ("absent", Arch::Arm64, Status::Skipped),
        ]
    );
    assert_eq!(run.changed(), vec![TEXT, TEXT + 1]);
}

#[test]
fn the_variant_flag_skips_only_that_patch() {
    let lenient = single("lenient", spec("{ 01 02 03 04 }", DATA).skip_unmatched());
    let strict = single("strict", spec("{ 05 06 07 08 }", DATA));
    let run = run(&arm64(&[TEXT]), [lenient, strict]);
    assert_eq!(
        run.failures(),
        vec![arm64_failure("strict", match_count(Matches::All, 0))]
    );

    let run = crate::harness::run(&arm64(&[TEXT]), [lenient]);
    assert_eq!(
        run.entries(),
        vec![("lenient", Arch::Arm64, Status::Skipped)]
    );
}

#[test]
fn skipping_applies_per_slice() {
    let slices = [
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &[][..]),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[TEXT][..]),
    ];
    let (bytes, ranges) = fat(&slices);
    let run = run_skipping(&bytes, [single("p", spec(SIG_PATTERN, DATA))]);
    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::X86_64, Status::Skipped),
            ("p", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(
        run.changed(),
        vec![ranges[1].start + TEXT, ranges[1].start + TEXT + 1]
    );
}

#[test]
fn skipping_does_not_excuse_a_match_count_that_is_wrong_but_not_zero() {
    let patch = single("p", spec(SIG_PATTERN, DATA).matches(Matches::Exactly(2)));
    let run = run_skipping(&arm64(&[TEXT]), [patch]);
    assert_eq!(
        run.failures(),
        vec![arm64_failure("p", match_count(Matches::Exactly(2), 1))]
    );
}

#[test]
fn skipping_covers_zero_matches_of_an_exact_count() {
    let patch = single("p", spec(SIG_PATTERN, DATA).matches(Matches::Exactly(2)));
    let run = run_skipping(&arm64(&[]), [patch]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, Status::Skipped)]);
}

#[test]
fn a_positive_offset_writes_after_the_match() {
    let patch = single("p", spec(SIG_PATTERN, DATA).offset(8));
    let run = run(&arm64(&[TEXT]), [patch]);
    assert_eq!(run.changed(), vec![TEXT + 8, TEXT + 9]);
    assert_eq!(&run.after[TEXT..TEXT + 4], &SIG);
}

#[test]
fn a_negative_offset_writes_before_the_match() {
    let patch = single("p", spec(SIG_PATTERN, DATA).offset(-2));
    let run = run(&arm64(&[TEXT]), [patch]);
    assert_eq!(run.changed(), vec![TEXT - 2, TEXT - 1]);
}

#[test]
fn data_longer_than_the_signature_is_written_in_full() {
    let patch = single("p", spec(SIG_PATTERN, &[1, 2, 3, 4, 5, 6, 7, 8]));
    let run = run(&arm64(&[TEXT]), [patch]);
    assert_eq!(&run.after[TEXT..TEXT + 8], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(run.changed().len(), 8);
}

#[test]
fn a_write_may_end_exactly_at_the_end_of_the_slice() {
    let image = image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .plant(IMAGE_LEN - 4, &SIG)
        .build();
    let run = run(&image, [single("p", spec(SIG_PATTERN, &[1, 2, 3, 4]))]);
    assert_eq!(&run.after[IMAGE_LEN - 4..], &[1, 2, 3, 4]);
}

#[test]
fn a_write_past_the_end_of_the_slice_is_out_of_bounds() {
    let image = image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .plant(IMAGE_LEN - 4, &SIG)
        .build();
    let run = run(&image, [single("p", spec(SIG_PATTERN, &[1; 5]))]);
    assert_eq!(
        run.failures(),
        vec![arm64_failure(
            "p",
            PatchErrorKind::OutOfBounds {
                offset: (IMAGE_LEN - 4) as i64
            }
        )]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn a_write_before_the_start_of_the_file_is_out_of_bounds_with_a_negative_offset() {
    let patch = single("p", spec(SIG_PATTERN, DATA).offset(-0x2000));
    let run = run(&arm64(&[TEXT]), [patch]);
    assert_eq!(
        run.failures(),
        vec![arm64_failure(
            "p",
            PatchErrorKind::OutOfBounds {
                offset: TEXT as i64 - 0x2000
            }
        )]
    );
}

#[test]
fn a_write_may_not_leave_its_slice_even_inside_the_file() {
    let slices = [
        (
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            &[IMAGE_LEN - 4][..],
        ),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[][..]),
    ];
    let (bytes, ranges) = fat(&slices);
    let patch = single("p", spec(SIG_PATTERN, &[1; 8]));
    let run = run_skipping(&bytes, [patch]);
    assert_eq!(
        run.failures(),
        vec![(
            "p",
            Some(Arch::X86_64),
            PatchErrorKind::OutOfBounds {
                offset: (ranges[0].end - 4) as i64
            }
        )]
    );
}

#[test]
fn a_write_may_not_start_before_its_slice() {
    let slices = [
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &[][..]),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[TEXT][..]),
    ];
    let (bytes, ranges) = fat(&slices);
    let to_the_previous_slice = -(TEXT as i64) - 4;
    let patch = single(
        "p",
        spec(SIG_PATTERN, &[1; 2])
            .select(Select::Exact(Arch::Arm64))
            .offset(to_the_previous_slice),
    );
    let run = run(&bytes, [patch]);
    assert_eq!(
        run.failures(),
        vec![arm64_failure(
            "p",
            PatchErrorKind::OutOfBounds {
                offset: (ranges[1].start + TEXT) as i64 + to_the_previous_slice
            }
        )]
    );
}
