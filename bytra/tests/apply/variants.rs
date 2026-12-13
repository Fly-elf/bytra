//! A patch with several variants: each slice is served by the most specific one, and only that one runs.

use std::ops::Range;

use bytra::__private::{Area, Family, Place, Select};
use bytra::{Arch, Matches, PatchErrorKind, Status};

use crate::harness::*;
use crate::support::macho::*;
use crate::support::patches::*;

const ARM64_FAMILY: Select = Select::Family(Family::Arm64);
const X86_64_FAMILY: Select = Select::Family(Family::X86_64);
const BASE: u64 = 0x1_0000_0000;

fn sig(select: Select, data: &'static [u8]) -> bytra::__private::Variant {
    spec(SIG_PATTERN, data).select(select).variant()
}

/// `SIG` planted in the `__TEXT,__text` of each slice, given as `(cpu type, cpu subtype)`.
fn fat_of(slices: &[(u32, u32)]) -> (Vec<u8>, Vec<Range<usize>>) {
    let slices: Vec<_> = slices
        .iter()
        .map(|&(cpu_type, cpu_subtype)| (cpu_type, cpu_subtype, &[TEXT][..]))
        .collect();
    fat(&slices)
}

fn arm_trio() -> (Vec<u8>, Vec<Range<usize>>) {
    fat_of(&[
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E_X1),
    ])
}

fn written(run: &InPlace, ranges: &[Range<usize>], slice: usize, len: usize) -> Vec<u8> {
    let at = ranges[slice].start + TEXT;
    run.after[at..at + len].to_vec()
}

#[test]
fn the_subtype_variant_serves_its_slice_and_the_family_variant_the_others() {
    let (bytes, ranges) = arm_trio();
    let p = patch(
        "p",
        vec![
            sig(ARM64_FAMILY, &[1, 1]),
            sig(Select::Exact(Arch::Arm64eX1), &[3, 3]),
        ],
    );
    let run = run(&bytes, [p]);

    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::Arm64, applied(1)),
            ("p", Arch::Arm64e, applied(1)),
            ("p", Arch::Arm64eX1, applied(1)),
        ]
    );
    assert_eq!(written(&run, &ranges, 0, 2), [1, 1]);
    assert_eq!(written(&run, &ranges, 1, 2), [1, 1]);
    assert_eq!(written(&run, &ranges, 2, 2), [3, 3]);
    let expected: Vec<usize> = ranges
        .iter()
        .flat_map(|range| [range.start + TEXT, range.start + TEXT + 1])
        .collect();
    assert_eq!(run.changed(), expected);
}

#[test]
fn the_order_the_variants_are_declared_in_does_not_matter() {
    let (bytes, ranges) = arm_trio();
    let p = patch(
        "p",
        vec![
            sig(Select::Exact(Arch::Arm64eX1), &[3, 3]),
            sig(Select::Exact(Arch::Arm64e), &[2, 2]),
            sig(ARM64_FAMILY, &[1, 1]),
        ],
    );
    let run = run(&bytes, [p]);

    assert_eq!(run.entries().len(), 3);
    assert_eq!(written(&run, &ranges, 0, 2), [1, 1]);
    assert_eq!(written(&run, &ranges, 1, 2), [2, 2]);
    assert_eq!(written(&run, &ranges, 2, 2), [3, 3]);
}

#[test]
fn exact_beats_family_beats_any() {
    let (bytes, ranges) = fat_of(&[
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E_X1),
    ]);
    let p = patch(
        "p",
        vec![
            sig(Select::Any, &[1, 1]),
            sig(ARM64_FAMILY, &[2, 2]),
            sig(Select::Exact(Arch::Arm64e), &[3, 3]),
        ],
    );
    let run = run(&bytes, [p]);

    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::X86_64, applied(1)),
            ("p", Arch::Arm64, applied(1)),
            ("p", Arch::Arm64e, applied(1)),
            ("p", Arch::Arm64eX1, applied(1)),
        ]
    );
    let served: Vec<Vec<u8>> = (0..4)
        .map(|slice| written(&run, &ranges, slice, 2))
        .collect();
    assert_eq!(served, [[1, 1], [2, 2], [3, 3], [2, 2]]);
}

#[test]
fn the_x86_64_family_and_its_haswell_subtype_are_told_apart() {
    let (bytes, ranges) = fat_of(&[
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL),
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_H),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E),
    ]);
    let p = patch(
        "p",
        vec![
            sig(X86_64_FAMILY, &[1, 1]),
            sig(Select::Exact(Arch::X86_64h), &[2, 2]),
            sig(ARM64_FAMILY, &[3, 3]),
        ],
    );
    let run = run(&bytes, [p]);

    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::X86_64, applied(1)),
            ("p", Arch::X86_64h, applied(1)),
            ("p", Arch::Arm64e, applied(1)),
        ]
    );
    assert_eq!(written(&run, &ranges, 0, 2), [1, 1]);
    assert_eq!(written(&run, &ranges, 1, 2), [2, 2]);
    assert_eq!(written(&run, &ranges, 2, 2), [3, 3]);
}

#[test]
fn an_unnamed_subtype_is_served_by_its_family_variant() {
    let (bytes, ranges) = fat_of(&[(CPU_TYPE_ARM64, 5)]);
    let p = patch(
        "p",
        vec![
            sig(Select::Exact(Arch::Arm64e), &[2, 2]),
            sig(ARM64_FAMILY, &[1, 1]),
        ],
    );
    let run = run(&bytes, [p]);
    assert_eq!(run.entries(), vec![("p", ARM64_OTHER, applied(1))]);
    assert_eq!(written(&run, &ranges, 0, 2), [1, 1]);
}

#[test]
fn a_variant_may_serve_an_unnamed_subtype_by_itself() {
    let (bytes, ranges) = fat_of(&[(CPU_TYPE_ARM64, 5), (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)]);
    let p = patch(
        "p",
        vec![
            sig(ARM64_FAMILY, &[1, 1]),
            sig(Select::Exact(ARM64_OTHER), &[9, 9]),
        ],
    );
    let run = run(&bytes, [p]);
    assert_eq!(
        run.entries(),
        vec![
            ("p", ARM64_OTHER, applied(1)),
            ("p", Arch::Arm64, applied(1))
        ]
    );
    assert_eq!(written(&run, &ranges, 0, 2), [9, 9]);
    assert_eq!(written(&run, &ranges, 1, 2), [1, 1]);
}

#[test]
fn variants_that_would_overlap_on_a_slice_never_do_because_only_one_writes() {
    let (bytes, _) = fat_of(&[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E_X1)]);
    let p = patch(
        "p",
        vec![
            sig(ARM64_FAMILY, &[1, 1, 1, 1]),
            sig(Select::Exact(Arch::Arm64eX1), &[2, 2]),
        ],
    );
    let run = run(&bytes, [p]);
    assert!(run.result.is_ok(), "{:?}", run.result);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64eX1, applied(1))]);
    assert_eq!(run.changed().len(), 2);
}

#[test]
fn a_slice_no_variant_selects_is_left_alone_without_an_error() {
    let (bytes, ranges) = fat_of(&[
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E),
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL),
    ]);
    let p = patch(
        "p",
        vec![
            sig(Select::Exact(Arch::Arm64e), &[1, 1]),
            sig(Select::Exact(Arch::X86_64h), &[2, 2]),
        ],
    );
    let run = run(&bytes, [p]);

    assert_eq!(run.entries(), vec![("p", Arch::Arm64e, applied(1))]);
    let at = ranges[1].start + TEXT;
    assert_eq!(run.changed(), vec![at, at + 1]);
}

#[test]
fn a_patch_whose_variants_select_no_slice_is_not_applicable() {
    let bytes = arm64(&[TEXT]);
    let never = patch(
        "never",
        vec![
            sig(Select::Exact(Arch::X86_64h), &[1]),
            sig(X86_64_FAMILY, &[2]),
            sig(Select::Exact(Arch::Arm64e), &[3]),
        ],
    );
    let fits = patch(
        "fits",
        vec![
            sig(ARM64_FAMILY, &[4]),
            sig(Select::Exact(Arch::X86_64), &[5]),
        ],
    );
    let run = run(&bytes, [never, fits]);

    assert_eq!(
        run.failures(),
        vec![("never", None, PatchErrorKind::NotApplicable)]
    );
    assert_eq!(run.after, run.before);
}

fn missing_scope(select: Select) -> bytra::__private::Variant {
    spec(SIG_PATTERN, &[1, 1])
        .select(select)
        .area(Area::Places(&[Place::Segment("__NOSUCH")]))
        .variant()
}

#[test]
fn a_scope_is_scanned_only_where_a_variant_using_it_serves() {
    let patch = patch(
        "p",
        vec![
            missing_scope(ARM64_FAMILY),
            sig(Select::Exact(Arch::Arm64e), &[2, 2]),
        ],
    );

    let shadowed = run(
        &planted(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, &[TEXT]),
        [patch],
    );
    assert_eq!(shadowed.entries(), vec![("p", Arch::Arm64e, applied(1))]);

    let serving = run(&arm64(&[TEXT]), [patch]);
    assert_eq!(
        serving.failures(),
        vec![(
            "p",
            Some(Arch::Arm64),
            PatchErrorKind::ScopeMissing {
                scope: "__NOSUCH".to_owned()
            }
        )]
    );
}

#[test]
fn the_rules_of_a_scope_no_slice_is_served_through_are_never_loaded() {
    let corrupt = bytra::__private::Variant {
        select: ARM64_FAMILY,
        ..variant(corrupt_scope(ARM64_FAMILY), "r0")
    };
    let p = patch(
        "p",
        vec![corrupt, sig(Select::Exact(Arch::Arm64e), &[2, 2])],
    );
    let run = run(&planted(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, &[TEXT]), [p]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64e, applied(1))]);
}

#[test]
fn a_shadowed_variant_cannot_fail_the_run() {
    let wants_five = spec(SIG_PATTERN, &[1, 1])
        .select(ARM64_FAMILY)
        .matches(Matches::Exactly(5))
        .variant();
    let p = patch(
        "p",
        vec![wants_five, sig(Select::Exact(Arch::Arm64e), &[2, 2])],
    );
    let run = run(&planted(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, &[TEXT]), [p]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64e, applied(1))]);
}

#[test]
fn a_failing_serving_variant_does_not_fall_back_to_the_less_specific_one() {
    let (bytes, _) = arm_trio();
    let strict = spec(SIG_PATTERN, &[2, 2])
        .select(Select::Exact(Arch::Arm64e))
        .matches(Matches::Exactly(2))
        .variant();
    let p = patch("p", vec![sig(ARM64_FAMILY, &[1, 1]), strict]);
    let run = run(&bytes, [p]);

    assert_eq!(
        run.failures(),
        vec![("p", Some(Arch::Arm64e), match_count(Matches::Exactly(2), 1))]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn skipping_applies_to_the_serving_variant_of_each_slice() {
    let (bytes, ranges) = fat_of(&[
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E),
    ]);
    let absent = spec("{ 01 02 03 04 05 }", &[2, 2])
        .select(Select::Exact(Arch::Arm64e))
        .skip_unmatched()
        .variant();
    let p = patch("p", vec![sig(ARM64_FAMILY, &[1, 1]), absent]);
    let run = run(&bytes, [p]);

    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::Arm64, applied(1)),
            ("p", Arch::Arm64e, Status::Skipped)
        ]
    );
    let at = ranges[0].start + TEXT;
    assert_eq!(run.changed(), vec![at, at + 1]);
}

#[test]
fn an_unmatched_serving_variant_fails_even_when_the_family_one_would_match() {
    let (bytes, _) = fat_of(&[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E)]);
    let absent = spec("{ 01 02 03 04 05 }", &[2, 2])
        .select(Select::Exact(Arch::Arm64e))
        .variant();
    let p = patch("p", vec![sig(ARM64_FAMILY, &[1, 1]), absent]);
    let run = run(&bytes, [p]);
    assert_eq!(
        run.failures(),
        vec![("p", Some(Arch::Arm64e), match_count(Matches::All, 0))]
    );
}

#[test]
fn expect_is_judged_by_the_serving_variant_of_each_slice() {
    let (bytes, _) = fat_of(&[
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E),
    ]);
    let family = spec(SIG_PATTERN, &[1, 1])
        .select(ARM64_FAMILY)
        .expect(&SIG[..2])
        .variant();
    let subtype = spec(SIG_PATTERN, &SIG[..2])
        .select(Select::Exact(Arch::Arm64e))
        .expect(&SIG[..2])
        .variant();
    let p = patch("p", vec![family, subtype]);
    let run = run(&bytes, [p]);

    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::Arm64, applied(1)),
            ("p", Arch::Arm64e, Status::AlreadyApplied)
        ]
    );
    assert_eq!(run.changed().len(), 2);
}

#[test]
fn address_and_signature_variants_serve_slices_side_by_side() {
    let (bytes, ranges) = fat_of(&[
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E_X1),
    ]);
    let by_address =
        |select, at: usize, data| address(BASE + at as u64, data).select(select).variant();
    let p = patch(
        "p",
        vec![
            by_address(ARM64_FAMILY, DATA_CONST, &[1, 1]),
            sig(Select::Exact(Arch::Arm64e), &[2, 2]),
            by_address(Select::Exact(Arch::Arm64eX1), LINKEDIT, &[3, 3]),
        ],
    );
    let run = run(&bytes, [p]);

    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::Arm64, applied(1)),
            ("p", Arch::Arm64e, applied(1)),
            ("p", Arch::Arm64eX1, applied(1)),
        ]
    );
    let at = |slice: usize, offset: usize| run.after[ranges[slice].start + offset..][..2].to_vec();
    assert_eq!(at(0, DATA_CONST), [1, 1]);
    assert_eq!(at(1, TEXT), [2, 2]);
    assert_eq!(at(2, LINKEDIT), [3, 3]);
    assert_eq!(run.changed().len(), 6);
}

#[test]
fn an_unmapped_address_of_a_shadowed_variant_is_not_an_error() {
    let (bytes, ranges) = fat_of(&[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E)]);
    let p = patch(
        "p",
        vec![
            address(0x42, &[1, 1]).select(ARM64_FAMILY).variant(),
            address(BASE + TEXT as u64, &[2, 2])
                .select(Select::Exact(Arch::Arm64e))
                .variant(),
        ],
    );
    let run = run(&bytes, [p]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64e, applied(1))]);
    assert_eq!(&run.after[ranges[0].start + TEXT..][..2], [2, 2]);
}

#[test]
fn each_patch_resolves_its_own_variants_beside_the_others() {
    let (bytes, ranges) = arm_trio();
    let a = patch(
        "a",
        vec![
            sig(ARM64_FAMILY, &[1, 1]),
            sig(Select::Exact(Arch::Arm64eX1), &[2, 2]),
        ],
    );
    let b = single(
        "b",
        spec(SIG_PATTERN, &[3, 3])
            .select(Select::Exact(Arch::Arm64))
            .offset(8),
    );
    let run = run(&bytes, [a, b]);

    assert_eq!(
        run.entries(),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("a", Arch::Arm64e, applied(1)),
            ("a", Arch::Arm64eX1, applied(1)),
            ("b", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(written(&run, &ranges, 2, 2), [2, 2]);
    assert_eq!(&run.after[ranges[0].start + TEXT + 8..][..2], [3, 3]);
}
