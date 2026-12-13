//! Composites: a requested composite stands for its leaves; a leaf reached only through composites is
//! skipped on a file it does not serve, and a composite with no applicable leaf fails.

use std::ptr;

use bytra::__private::{Area, Family, Select};
use bytra::{Arch, Matches, Patch, PatchErrorKind, Patcher, Status};

use crate::harness::*;
use crate::support::macho::*;
use crate::support::patches::*;

const ARM64_ONLY: Select = Select::Family(Family::Arm64);
const X86_64_ONLY: Select = Select::Family(Family::X86_64);

/// Address of `LINKEDIT` (`0x3010` in the file) in the layout of `harness::image`.
const LINKEDIT_VA: u64 = 0x1_0000_0000 + LINKEDIT as u64;
const OLD: &[u8] = &[0x3f, 0x00, 0x00, 0x00];
const NEW: &[u8] = &[0x40, 0x00, 0x00, 0x00];

/// Writes `data` at `offset` bytes after the `SIG` hit, on every slice.
fn sig(name: &'static str, offset: i64, data: &'static [u8]) -> &'static Patch {
    single(name, spec(SIG_PATTERN, data).offset(offset))
}

fn sig_on(name: &'static str, select: Select, offset: i64, data: &'static [u8]) -> &'static Patch {
    single(name, spec(SIG_PATTERN, data).select(select).offset(offset))
}

fn x86_64(plants: &[usize]) -> Vec<u8> {
    planted(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, plants)
}

fn no_match() -> (&'static str, Option<Arch>, PatchErrorKind) {
    ("broken", Some(Arch::X86_64), match_count(Matches::All, 0))
}

fn not_applicable(name: &'static str) -> (&'static str, Option<Arch>, PatchErrorKind) {
    (name, None, PatchErrorKind::NotApplicable)
}

/// A leaf that never matches (`SIG` is not `11 22`) and runs on every slice.
fn broken() -> &'static Patch {
    single("broken", spec("{ 11 22 }", &[0]))
}

#[test]
fn a_composite_applies_each_of_its_leaves_and_reports_the_leaves() {
    let g = composite("g", &[sig("a", 0, &[1]), sig("b", 1, &[2])]);
    let run = run(&arm64(&[TEXT]), [g]);

    assert_eq!(
        run.entries(),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(&run.after[TEXT..TEXT + 2], [1, 2]);
    assert_eq!(run.changed(), vec![TEXT, TEXT + 1]);
}

#[test]
fn a_composite_does_the_same_as_its_leaves_requested_directly() {
    let a = sig("a", 0, &[1]);
    let b = sig("b", 1, &[2]);
    let bytes = arm64(&[TEXT]);

    let by_composite = run(&bytes, [composite("g", &[a, b])]);
    let by_leaves = run(&bytes, [a, b]);

    assert_eq!(by_composite.entries(), by_leaves.entries());
    assert_eq!(by_composite.after, by_leaves.after);
}

#[test]
fn a_leaf_requested_beside_its_composite_is_applied_once() {
    let a = sig("a", 0, &[1]);
    let b = sig("b", 1, &[2]);
    let g = composite("g", &[a, b]);
    let bytes = arm64(&[TEXT]);

    let leaf_first = run(&bytes, [a, g]);
    assert_eq!(
        leaf_first.entries(),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(leaf_first.changed(), vec![TEXT, TEXT + 1]);

    let leaf_last = run(&bytes, [g, b]);
    assert_eq!(
        leaf_last.entries(),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64, applied(1)),
        ]
    );
}

#[test]
fn the_same_composite_requested_twice_is_applied_once() {
    let g = composite("g", &[sig("a", 0, &[1]), sig("b", 1, &[2])]);
    let run = run(&arm64(&[TEXT]), [g, g]);
    assert_eq!(run.entries().len(), 2);
    assert_eq!(run.changed(), vec![TEXT, TEXT + 1]);
}

#[test]
fn composites_sharing_a_leaf_apply_it_once() {
    let b = sig("b", 1, &[2]);
    let first = composite("first", &[sig("a", 0, &[1]), b]);
    let second = composite("second", &[b, sig("c", 2, &[3])]);
    let run = run(&arm64(&[TEXT]), [first, second]);

    assert_eq!(
        run.entries(),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64, applied(1)),
            ("c", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(&run.after[TEXT..TEXT + 3], [1, 2, 3]);
}

#[test]
fn equal_leaves_of_different_composites_count_as_one() {
    let scope = scope(Select::Any, Area::Whole, &[(RULE, SIG_PATTERN)]);
    let same = || patch("a", vec![spec(SIG_PATTERN, &[1]).variant_in(scope, RULE)]);
    let (one, other) = (same(), same());
    assert!(!ptr::eq(one, other));
    let first = composite("first", &[one, sig("b", 1, &[2])]);
    let second = composite("second", &[other, sig("c", 2, &[3])]);

    let run = run(&arm64(&[TEXT]), [first, second]);

    assert_eq!(
        run.entries(),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64, applied(1)),
            ("c", Arch::Arm64, applied(1)),
        ]
    );
}

#[test]
fn entries_follow_the_request_with_each_composite_expanded_in_place() {
    let g = composite("g", &[sig("a", 0, &[1]), sig("b", 1, &[2])]);
    let before = sig("before", 2, &[3]);
    let after = sig("after", 3, &[4]);
    let run = run(&arm64(&[TEXT]), [before, g, after]);

    let names: Vec<_> = run.entries().iter().map(|entry| entry.0).collect();
    assert_eq!(names, ["before", "a", "b", "after"]);
}

#[test]
fn a_leaf_reached_only_through_a_composite_is_skipped_where_it_does_not_apply() {
    let only_arm = sig_on("only_arm", ARM64_ONLY, 0, &[1]);
    let any = sig("any", 1, &[2]);
    let run = run(&x86_64(&[TEXT]), [composite("g", &[only_arm, any])]);

    assert_eq!(run.entries(), vec![("any", Arch::X86_64, applied(1))]);
    assert_eq!(run.changed(), vec![TEXT + 1]);
}

#[test]
fn a_directly_requested_leaf_is_not_skipped_where_it_does_not_apply() {
    let only_arm = sig_on("only_arm", ARM64_ONLY, 0, &[1]);
    let g = composite("g", &[only_arm, sig("any", 1, &[2])]);
    let bytes = x86_64(&[TEXT]);

    for request in [[g, only_arm], [only_arm, g]] {
        let run = run(&bytes, request);
        assert_eq!(run.failures(), vec![not_applicable("only_arm")]);
        assert_eq!(run.after, run.before);
    }
}

#[test]
fn a_composite_without_an_applicable_leaf_fails_by_its_own_name() {
    let g = composite(
        "g",
        &[
            sig_on("a", ARM64_ONLY, 0, &[1]),
            sig_on("b", ARM64_ONLY, 1, &[2]),
        ],
    );
    let run = run(&x86_64(&[TEXT]), [g]);

    assert_eq!(run.failures(), vec![not_applicable("g")]);
    assert_eq!(run.after, run.before);
}

#[test]
fn a_composite_without_an_applicable_leaf_fails_the_run_beside_good_patches() {
    let g = composite("g", &[sig_on("a", ARM64_ONLY, 0, &[1])]);
    let fine = sig("fine", 1, &[2]);
    let run = run(&x86_64(&[TEXT]), [fine, g]);

    assert_eq!(run.failures(), vec![not_applicable("g")]);
    assert_eq!(run.after, run.before);
}

#[test]
fn every_composite_without_an_applicable_leaf_fails_in_request_order() {
    let first = composite("first", &[sig_on("a", ARM64_ONLY, 0, &[1])]);
    let second = composite("second", &[sig_on("b", ARM64_ONLY, 1, &[2])]);
    let bytes = x86_64(&[TEXT]);

    assert_eq!(
        run(&bytes, [first, second]).failures(),
        vec![not_applicable("first"), not_applicable("second")]
    );
    assert_eq!(
        run(&bytes, [second, first]).failures(),
        vec![not_applicable("second"), not_applicable("first")]
    );
}

#[test]
fn a_composite_failing_not_applicable_comes_after_the_errors_of_the_leaves() {
    let g = composite("g", &[sig_on("a", ARM64_ONLY, 0, &[1])]);
    let run = run(&x86_64(&[TEXT]), [g, broken()]);

    assert_eq!(run.failures(), vec![no_match(), not_applicable("g")]);
}

#[test]
fn a_leaf_error_inside_a_composite_names_the_leaf_and_leaves_the_file_untouched() {
    let g = composite("g", &[sig("a", 0, &[1]), broken()]);
    let run = run(&arm64(&[TEXT]), [g]);

    assert_eq!(
        run.failures(),
        vec![("broken", Some(Arch::Arm64), match_count(Matches::All, 0))]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn a_failing_applicable_leaf_is_the_only_error_of_its_composite() {
    let g = composite("g", &[sig_on("a", ARM64_ONLY, 0, &[1]), broken()]);
    let run = run(&x86_64(&[TEXT]), [g]);

    assert_eq!(run.failures(), vec![no_match()]);
}

#[test]
fn a_leaf_skipped_for_want_of_a_match_still_makes_its_composite_applicable() {
    let optional = single("optional", spec("{ 11 22 }", &[0]).skip_unmatched());
    let g = composite("g", &[sig_on("a", ARM64_ONLY, 0, &[1]), optional]);
    let run = run(&x86_64(&[TEXT]), [g]);

    assert_eq!(
        run.entries(),
        vec![("optional", Arch::X86_64, Status::Skipped)]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn the_skip_unmatched_option_reaches_the_leaves_of_a_composite() {
    let g = composite(
        "g",
        &[sig("a", 0, &[1]), single("b", spec("{ 11 22 }", &[0]))],
    );
    let run = run_skipping(&arm64(&[TEXT]), [g]);

    assert_eq!(
        run.entries(),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64, Status::Skipped),
        ]
    );
}

#[test]
fn an_already_applied_leaf_still_makes_its_composite_applicable() {
    let bytes = image(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL)
        .plant(LINKEDIT, NEW)
        .build();
    let raised = single_address(
        "raised",
        address(LINKEDIT_VA, NEW).select(X86_64_ONLY).expect(OLD),
    );
    let g = composite("g", &[sig_on("a", ARM64_ONLY, 0, &[1]), raised]);
    let run = run(&bytes, [g]);

    assert_eq!(
        run.entries(),
        vec![("raised", Arch::X86_64, Status::AlreadyApplied)]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn each_slice_of_a_fat_file_gets_the_leaves_that_serve_it() {
    let (bytes, ranges) = fat(&[
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &[TEXT]),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[TEXT]),
    ]);
    let g = composite(
        "g",
        &[sig_on("only_arm", ARM64_ONLY, 0, &[1]), sig("any", 1, &[2])],
    );
    let run = run(&bytes, [g]);

    assert_eq!(
        run.entries(),
        vec![
            ("only_arm", Arch::Arm64, applied(1)),
            ("any", Arch::X86_64, applied(1)),
            ("any", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(
        run.changed(),
        vec![
            ranges[0].start + TEXT + 1,
            ranges[1].start + TEXT,
            ranges[1].start + TEXT + 1,
        ]
    );
}

#[test]
fn a_leaf_of_a_composite_picks_its_variant_per_slice() {
    let (bytes, ranges) = fat(&[
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &[TEXT]),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[TEXT]),
    ]);
    let both = patch(
        "both",
        vec![
            spec(SIG_PATTERN, &[1]).select(ARM64_ONLY).variant(),
            spec(SIG_PATTERN, &[2]).select(X86_64_ONLY).variant(),
        ],
    );
    let run = run(&bytes, [composite("g", &[both])]);

    assert_eq!(run.after[ranges[0].start + TEXT], 2);
    assert_eq!(run.after[ranges[1].start + TEXT], 1);
}

#[test]
fn leaves_of_different_composites_that_overlap_fail_by_leaf_name() {
    let first = composite("first", &[sig("a", 0, &[1, 1])]);
    let second = composite("second", &[sig("b", 1, &[2, 2])]);
    let run = run(&arm64(&[TEXT]), [first, second]);

    assert_eq!(
        run.failures(),
        vec![(
            "b",
            Some(Arch::Arm64),
            PatchErrorKind::Overlap {
                other: "a",
                offset: TEXT as u64 + 1
            }
        )]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn identical_writes_of_leaves_of_different_composites_are_merged() {
    let first = composite("first", &[sig("a", 0, &[1, 1])]);
    let second = composite("second", &[sig("b", 0, &[1, 1])]);
    let run = run(&arm64(&[TEXT]), [first, second]);

    assert_eq!(
        run.entries(),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(run.changed(), vec![TEXT, TEXT + 1]);
}

#[test]
fn a_composite_applies_into_an_out_file_and_leaves_the_target_alone() {
    let sandbox = Sandbox::new();
    let bytes = arm64(&[TEXT]);
    let target = sandbox.file("target", &bytes);
    let out = sandbox.path("out");
    let g = composite("g", &[sig("a", 0, &[1]), sig("b", 1, &[2])]);

    let report = Patcher::target(&target).out(&out).apply(g).unwrap();

    assert_eq!(report.entries().len(), 2);
    assert_eq!(read(&target), bytes);
    assert_eq!(changed(&bytes, &read(&out)), vec![TEXT, TEXT + 1]);
}

#[test]
fn a_composite_failing_not_applicable_comes_after_the_overlaps_too() {
    let g = composite("g", &[sig_on("x", ARM64_ONLY, 0, &[1])]);
    let first = sig("a", 0, &[1, 1]);
    let second = sig("b", 1, &[2, 2]);
    let run = run(&x86_64(&[TEXT]), [g, first, second]);

    assert_eq!(
        run.failures(),
        vec![
            (
                "b",
                Some(Arch::X86_64),
                PatchErrorKind::Overlap {
                    other: "a",
                    offset: TEXT as u64 + 1
                }
            ),
            not_applicable("g"),
        ]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn an_empty_composite_is_not_applicable() {
    let run = run(&arm64(&[TEXT]), [composite("g", &[])]);
    assert_eq!(run.failures(), vec![not_applicable("g")]);
    assert_eq!(run.after, run.before);
}
