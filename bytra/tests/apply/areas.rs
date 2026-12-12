//! Restricting a patch to segments or sections.

use bytra::__private::{Area, Select};
use bytra::{Arch, Matches, PatchErrorKind};

use crate::harness::*;
use crate::support::macho::*;
use crate::support::patches::*;

const DATA: &[u8] = &[0x11, 0x22];
// One of each: `__text`, `__TEXT,__const`, `__DATA,__const`, `__LINKEDIT`.
const EVERYWHERE: [usize; 4] = [TEXT, TEXT_CONST, DATA_CONST, LINKEDIT];

fn area_patch(area: Area) -> &'static bytra::Patch {
    single("p", spec(SIG_PATTERN, DATA).area(area))
}

fn written(run: &InPlace) -> Vec<usize> {
    run.changed().into_iter().step_by(2).collect()
}

fn missing(scope: &str) -> Vec<(&'static str, Option<Arch>, PatchErrorKind)> {
    vec![(
        "p",
        Some(Arch::Arm64),
        PatchErrorKind::ScopeMissing {
            scope: scope.to_owned(),
        },
    )]
}

#[test]
fn the_whole_slice_is_searched_by_default() {
    let run = run(&arm64(&EVERYWHERE), [area_patch(Area::Whole)]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(4))]);
    assert_eq!(written(&run), EVERYWHERE);
}

#[test]
fn a_segment_limits_the_search_to_its_bytes() {
    let run = run(
        &arm64(&EVERYWHERE),
        [area_patch(Area::Segments(&["__TEXT"]))],
    );
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(2))]);
    assert_eq!(written(&run), [TEXT, TEXT_CONST]);
}

#[test]
fn several_segments_are_searched_together() {
    let area = Area::Segments(&["__TEXT", "__DATA"]);
    let run = run(&arm64(&EVERYWHERE), [area_patch(area)]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(3))]);
    assert_eq!(written(&run), [TEXT, TEXT_CONST, DATA_CONST]);
}

#[test]
fn a_section_limits_the_search_to_its_bytes() {
    let area = Area::Sections(&[("__TEXT", "__text")]);
    let run = run(&arm64(&EVERYWHERE), [area_patch(area)]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(written(&run), [TEXT]);
}

#[test]
fn a_section_is_found_under_its_own_segment_only() {
    let area = Area::Sections(&[("__DATA", "__const")]);
    let run = run(&arm64(&EVERYWHERE), [area_patch(area)]);
    assert_eq!(written(&run), [DATA_CONST]);

    let area = Area::Sections(&[("__TEXT", "__const")]);
    let run = crate::harness::run(&arm64(&EVERYWHERE), [area_patch(area)]);
    assert_eq!(written(&run), [TEXT_CONST]);
}

#[test]
fn several_sections_are_searched_together() {
    let area = Area::Sections(&[("__TEXT", "__text"), ("__DATA", "__const")]);
    let run = run(&arm64(&EVERYWHERE), [area_patch(area)]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(2))]);
    assert_eq!(written(&run), [TEXT, DATA_CONST]);
}

#[test]
fn the_match_count_covers_every_range_of_the_area() {
    let area = Area::Segments(&["__TEXT", "__DATA"]);
    let patch = single(
        "p",
        spec(SIG_PATTERN, DATA)
            .area(area)
            .matches(Matches::Exactly(2)),
    );
    let run = run(&arm64(&EVERYWHERE), [patch]);
    assert_eq!(
        run.failures(),
        vec![("p", Some(Arch::Arm64), match_count(Matches::Exactly(2), 3))]
    );
}

#[test]
fn first_picks_the_lowest_offset_across_the_ranges_of_the_area() {
    let area = Area::Segments(&["__DATA", "__TEXT"]);
    let patch = single(
        "p",
        spec(SIG_PATTERN, DATA).area(area).matches(Matches::First),
    );
    let run = run(&arm64(&[DATA_CONST, TEXT_CONST]), [patch]);
    assert_eq!(written(&run), [TEXT_CONST]);
}

#[test]
fn a_match_outside_the_area_does_not_count() {
    let run = run(
        &arm64(&[DATA_CONST]),
        [area_patch(Area::Segments(&["__TEXT"]))],
    );
    assert_eq!(
        run.failures(),
        vec![("p", Some(Arch::Arm64), match_count(Matches::All, 0))]
    );
}

#[test]
fn a_match_straddling_the_end_of_the_area_is_not_found() {
    // `__text` ends at 0x1100: the signature starts inside it and ends outside.
    let run = run(
        &arm64(&[0x10fe]),
        [area_patch(Area::Sections(&[("__TEXT", "__text")]))],
    );
    assert_eq!(
        run.failures(),
        vec![("p", Some(Arch::Arm64), match_count(Matches::All, 0))]
    );
}

#[test]
fn a_segment_that_is_absent_is_a_missing_scope() {
    let run = run(
        &arm64(&EVERYWHERE),
        [area_patch(Area::Segments(&["__NOPE"]))],
    );
    assert_eq!(run.failures(), missing("__NOPE"));
}

#[test]
fn a_section_that_is_absent_is_a_missing_scope_written_segment_comma_section() {
    let area = Area::Sections(&[("__TEXT", "__nope")]);
    let run = run(&arm64(&EVERYWHERE), [area_patch(area)]);
    assert_eq!(run.failures(), missing("__TEXT,__nope"));
}

#[test]
fn a_section_in_the_wrong_segment_is_a_missing_scope() {
    let area = Area::Sections(&[("__LINKEDIT", "__text")]);
    let run = run(&arm64(&EVERYWHERE), [area_patch(area)]);
    assert_eq!(run.failures(), missing("__LINKEDIT,__text"));
}

#[test]
fn several_absent_areas_are_joined_in_the_error() {
    let run = run(
        &arm64(&EVERYWHERE),
        [area_patch(Area::Segments(&["__A", "__B"]))],
    );
    assert_eq!(run.failures(), missing("__A | __B"));

    let area = Area::Sections(&[("__TEXT", "__nope"), ("__TEXT", "__other")]);
    let run = crate::harness::run(&arm64(&EVERYWHERE), [area_patch(area)]);
    assert_eq!(run.failures(), missing("__TEXT,__nope | __TEXT,__other"));
}

#[test]
fn absent_areas_are_ignored_while_one_is_present() {
    let area = Area::Segments(&["__NOPE", "__TEXT"]);
    let run = run(&arm64(&EVERYWHERE), [area_patch(area)]);
    assert_eq!(written(&run), [TEXT, TEXT_CONST]);

    let area = Area::Sections(&[("__TEXT", "__nope"), ("__TEXT", "__text")]);
    let run = crate::harness::run(&arm64(&EVERYWHERE), [area_patch(area)]);
    assert_eq!(written(&run), [TEXT]);
}

#[test]
fn a_segment_without_file_bytes_is_a_missing_scope() {
    let run = run(
        &arm64(&EVERYWHERE),
        [area_patch(Area::Segments(&["__PAGEZERO"]))],
    );
    assert_eq!(run.failures(), missing("__PAGEZERO"));
}

#[test]
fn a_zerofill_section_is_a_missing_scope() {
    let area = Area::Sections(&[("__DATA", "__bss")]);
    let run = run(&arm64(&EVERYWHERE), [area_patch(area)]);
    assert_eq!(run.failures(), missing("__DATA,__bss"));
}

#[test]
fn a_missing_scope_is_an_error_even_when_unmatched_slices_are_skipped() {
    let run = run_skipping(
        &arm64(&EVERYWHERE),
        [area_patch(Area::Segments(&["__NOPE"]))],
    );
    assert_eq!(run.failures(), missing("__NOPE"));
    assert_eq!(run.after, run.before);
}

#[test]
fn a_missing_scope_is_an_error_even_when_the_variant_skips_unmatched() {
    let patch = single(
        "p",
        spec(SIG_PATTERN, DATA)
            .area(Area::Segments(&["__NOPE"]))
            .skip_unmatched(),
    );
    let run = run(&arm64(&EVERYWHERE), [patch]);
    assert_eq!(run.failures(), missing("__NOPE"));
}

#[test]
fn areas_are_resolved_inside_each_slice() {
    let slices = [
        (
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            &[TEXT, DATA_CONST][..],
        ),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[DATA_CONST][..]),
    ];
    let (bytes, ranges) = fat(&slices);
    let patch = single(
        "p",
        spec(SIG_PATTERN, DATA)
            .area(Area::Segments(&["__TEXT"]))
            .skip_unmatched(),
    );
    let run = run(&bytes, [patch]);
    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::X86_64, applied(1)),
            ("p", Arch::Arm64, bytra::Status::Skipped),
        ]
    );
    assert_eq!(written(&run), [ranges[0].start + TEXT]);
}

#[test]
fn an_area_on_one_arch_leaves_the_other_slices_unscanned_for_it() {
    let slices = [
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &[TEXT][..]),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[TEXT][..]),
    ];
    let (bytes, ranges) = fat(&slices);
    let patch = single(
        "p",
        spec(SIG_PATTERN, DATA)
            .select(Select::Exact(Arch::Arm64))
            .area(Area::Sections(&[("__TEXT", "__text")])),
    );
    let run = run(&bytes, [patch]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(written(&run), [ranges[1].start + TEXT]);
}

#[test]
fn scopes_sharing_a_rule_identifier_do_not_clash() {
    let first = single(
        "a",
        spec("{ de ad }", &[1]).area(Area::Segments(&["__TEXT"])),
    );
    let second = single(
        "b",
        spec("{ be ef }", &[2]).area(Area::Segments(&["__DATA"])),
    );
    let run = run(&arm64(&[TEXT, DATA_CONST]), [first, second]);
    assert_eq!(
        run.entries(),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64, applied(1))
        ]
    );
    assert_eq!(run.after[TEXT], 1);
    assert_eq!(run.after[DATA_CONST + 2], 2);
}

#[test]
fn patches_sharing_one_scope_each_use_their_own_rule() {
    let shared = scope(
        Select::Any,
        Area::Whole,
        &[("p0", "{ de ad }"), ("p1", "{ be ef }")],
    );
    let patches = [
        patch("a", vec![variant(shared, "p0")]),
        patch("b", vec![variant(shared, "p1")]),
    ];
    let run = run(&arm64(&[TEXT]), patches);
    assert_eq!(
        run.entries(),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64, applied(1))
        ]
    );
    assert_eq!(run.changed(), vec![TEXT, TEXT + 2]);
}
