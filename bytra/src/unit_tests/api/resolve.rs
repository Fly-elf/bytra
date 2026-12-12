use std::ptr;

use super::{Resolved, Scan, resolve};
use crate::api::private::{Area, Place, Scope, Select, Variant, leaf};
use crate::api::{Entry, Matches, Patch, Status};
use crate::macho::{Arch, Family, Slice};
use crate::scan::Hit;
use crate::{PatchError, PatchErrorKind};

const ARM64_OTHER: Arch = Arch::Other {
    cpu_type: 0x0100_000c,
    cpu_subtype: 5,
};

type Calls = Vec<(*const Scope, Vec<usize>)>;

fn scope(select: Select, area: Area) -> &'static Scope {
    Box::leak(Box::new(Scope {
        select,
        area,
        rules: &[],
    }))
}

fn any() -> &'static Scope {
    scope(Select::Any, Area::Whole)
}

fn exact(arch: Arch) -> &'static Scope {
    scope(Select::Exact(arch), Area::Whole)
}

fn variant(scope: &'static Scope, rule: &'static str) -> Variant {
    Variant {
        scope,
        rule,
        offset: 0,
        data: &[0x90],
        matches: Matches::All,
        skip_unmatched: false,
    }
}

fn patch(name: &'static str, variant: Variant) -> &'static Patch {
    Box::leak(Box::new(leaf(name, Vec::leak(vec![variant]))))
}

fn hits(found: &[(&str, usize)]) -> Scan {
    Scan::Hits(
        found
            .iter()
            .map(|&(rule, offset)| Hit {
                rule: rule.to_owned(),
                offset,
            })
            .collect(),
    )
}

fn thin() -> Vec<Slice> {
    vec![Slice::new(Arch::Arm64, 0..0x1000)]
}

fn fat() -> Vec<Slice> {
    vec![
        Slice::new(Arch::X86_64, 0..0x1000),
        Slice::new(Arch::Arm64, 0x1000..0x2000),
    ]
}

// Runs `resolve`, answering each requested slice with `answer(scope, index)` and recording every `scan` call.
fn run(
    patches: &[&Patch],
    slices: &[Slice],
    skip_unmatched: bool,
    mut answer: impl FnMut(&Scope, usize) -> Scan,
) -> (Result<Resolved, Vec<PatchError>>, Calls) {
    let mut calls = Vec::new();
    let result = resolve(patches, slices, skip_unmatched, |scope, indices| {
        calls.push((ptr::from_ref(scope), indices.to_vec()));
        indices.iter().map(|&index| answer(scope, index)).collect()
    });
    (result, calls)
}

fn ok(result: Result<Resolved, Vec<PatchError>>) -> Resolved {
    match result {
        Ok(resolved) => resolved,
        Err(errors) => panic!("expected Ok, got {errors:#?}"),
    }
}

fn errors(result: Result<Resolved, Vec<PatchError>>) -> Vec<PatchError> {
    match result {
        Ok(resolved) => panic!("expected errors, got writes {:?}", writes(&resolved)),
        Err(errors) => errors,
    }
}

fn writes(resolved: &Resolved) -> Vec<(u64, &'static [u8])> {
    resolved
        .writes
        .iter()
        .map(|write| (write.offset, write.bytes))
        .collect()
}

fn offsets(resolved: &Resolved) -> Vec<u64> {
    resolved.writes.iter().map(|write| write.offset).collect()
}

fn entry(patch: &'static str, arch: Arch, status: Status) -> Entry {
    Entry {
        patch,
        arch,
        status,
    }
}

fn applied(matches: usize) -> Status {
    Status::Applied { matches }
}

fn error(patch: &'static str, arch: Option<Arch>, kind: PatchErrorKind) -> PatchError {
    PatchError { patch, arch, kind }
}

fn overlap(patch: &'static str, other: &'static str, offset: u64) -> PatchError {
    error(
        patch,
        Some(Arch::Arm64),
        PatchErrorKind::Overlap { other, offset },
    )
}

#[test]
fn no_patches_resolve_to_nothing_without_scanning() {
    let (result, calls) = run(&[], &fat(), false, |_, _| unreachable!());
    let resolved = ok(result);
    assert!(resolved.writes.is_empty());
    assert!(resolved.report.entries.is_empty());
    assert!(calls.is_empty());
}

#[test]
fn each_select_scans_and_applies_to_the_slices_it_selects() {
    let slices = vec![
        Slice::new(Arch::X86_64, 0..0x1000),
        Slice::new(Arch::Arm64, 0x1000..0x2000),
        Slice::new(Arch::Arm64e, 0x2000..0x3000),
        Slice::new(ARM64_OTHER, 0x3000..0x4000),
        Slice::new(Arch::X86_64h, 0x4000..0x5000),
    ];
    let cases = [
        (Select::Any, vec![0, 1, 2, 3, 4]),
        (Select::Family(Family::Arm64), vec![1, 2, 3]),
        (Select::Family(Family::X86_64), vec![0, 4]),
        (Select::Exact(Arch::Arm64e), vec![2]),
        (Select::Exact(ARM64_OTHER), vec![3]),
    ];
    for (select, selected) in cases {
        let scope = scope(select, Area::Whole);
        let p = patch("p", variant(scope, "p0"));
        let (result, calls) = run(&[p], &slices, false, |_, index| {
            hits(&[("p0", slices[index].range.start + 0x10)])
        });
        let resolved = ok(result);

        assert_eq!(
            calls,
            vec![(ptr::from_ref(scope), selected.clone())],
            "{select:?}"
        );
        let expected: Vec<Entry> = selected
            .iter()
            .map(|&index| entry("p", slices[index].arch, applied(1)))
            .collect();
        assert_eq!(resolved.report.entries, expected, "{select:?}");
        let expected: Vec<u64> = selected
            .iter()
            .map(|&index| slices[index].range.start as u64 + 0x10)
            .collect();
        assert_eq!(offsets(&resolved), expected, "{select:?}");
    }
}

#[test]
fn patch_selecting_no_slice_is_not_applicable_and_not_scanned() {
    let cases = [
        ("no slice of its arch", thin(), Select::Exact(Arch::Arm64e)),
        (
            "no slice of its family",
            thin(),
            Select::Family(Family::X86_64),
        ),
        ("no supported slice at all", Vec::new(), Select::Any),
    ];
    for (case, slices, select) in cases {
        let p = patch("p", variant(scope(select, Area::Whole), "p0"));
        let (result, calls) = run(&[p], &slices, false, |_, _| unreachable!());
        assert_eq!(
            errors(result),
            vec![error("p", None, PatchErrorKind::NotApplicable)],
            "{case}"
        );
        assert!(calls.is_empty(), "{case}");
    }
}

#[test]
fn not_applicable_patch_fails_beside_an_applicable_one() {
    let fits = patch("fits", variant(any(), "p0"));
    let elsewhere = patch("elsewhere", variant(exact(Arch::X86_64), "p0"));
    let (result, _) = run(&[fits, elsewhere], &thin(), false, |_, _| {
        hits(&[("p0", 0x10)])
    });
    assert_eq!(
        errors(result),
        vec![error("elsewhere", None, PatchErrorKind::NotApplicable)]
    );
}

#[test]
fn scan_runs_once_per_distinct_scope_with_its_slices_in_file_order() {
    let slices = vec![
        Slice::new(Arch::Arm64, 0..0x1000),
        Slice::new(Arch::X86_64, 0x1000..0x2000),
        Slice::new(Arch::Arm64e, 0x2000..0x3000),
    ];
    let shared = scope(Select::Family(Family::Arm64), Area::Whole);
    let own = exact(Arch::X86_64);
    let patches = [
        patch("a", variant(shared, "p0")),
        patch("b", variant(own, "p0")),
        patch("c", variant(shared, "p1")),
    ];
    let (result, calls) = run(&patches, &slices, false, |_, index| {
        let start = slices[index].range.start;
        hits(&[("p0", start + 0x10), ("p1", start + 0x20)])
    });
    ok(result);
    assert_eq!(
        calls,
        vec![
            (ptr::from_ref(shared), vec![0, 2]),
            (ptr::from_ref(own), vec![1]),
        ]
    );
}

#[test]
fn missing_area_names_the_scope_as_written() {
    let cases = [
        (Area::Places(&[Place::Segment("__TEXT")]), "__TEXT"),
        (
            Area::Places(&[Place::Segment("__TEXT"), Place::Segment("__DATA_CONST")]),
            "__TEXT | __DATA_CONST",
        ),
        (
            Area::Places(&[Place::Section("__TEXT", "__text")]),
            "__TEXT,__text",
        ),
        (
            Area::Places(&[
                Place::Section("__TEXT", "__text"),
                Place::Section("__TEXT", "__const"),
            ]),
            "__TEXT,__text | __TEXT,__const",
        ),
        (
            Area::Places(&[Place::Segment("__DATA"), Place::Section("__TEXT", "__text")]),
            "__DATA | __TEXT,__text",
        ),
        (
            Area::Places(&[
                Place::Section("__TEXT", "__text"),
                Place::Segment("__TEXT_EXEC"),
                Place::Section("__DATA", "__const"),
            ]),
            "__TEXT,__text | __TEXT_EXEC | __DATA,__const",
        ),
        // Unreachable through `apply` (a whole slice is never missing): pins the chosen fallback text.
        (Area::Whole, "(whole slice)"),
    ];
    for (area, text) in cases {
        let p = patch("p", variant(scope(Select::Any, area), "p0"));
        let (result, _) = run(&[p], &thin(), false, |_, _| Scan::Missing);
        assert_eq!(
            errors(result),
            vec![error(
                "p",
                Some(Arch::Arm64),
                PatchErrorKind::ScopeMissing {
                    scope: text.to_owned()
                }
            )],
            "{text}"
        );
    }
}

#[test]
fn missing_area_is_an_error_even_with_skip_enabled() {
    for (patcher_skip, variant_skip) in [(true, false), (false, true)] {
        let p = patch(
            "p",
            Variant {
                skip_unmatched: variant_skip,
                ..variant(
                    scope(Select::Any, Area::Places(&[Place::Segment("__TEXT")])),
                    "p0",
                )
            },
        );
        let (result, _) = run(&[p], &thin(), patcher_skip, |_, _| Scan::Missing);
        assert_eq!(
            errors(result),
            vec![error(
                "p",
                Some(Arch::Arm64),
                PatchErrorKind::ScopeMissing {
                    scope: "__TEXT".to_owned()
                }
            )],
            "patcher skip {patcher_skip}, variant skip {variant_skip}"
        );
    }
}

#[test]
fn missing_area_fails_only_the_slice_without_it() {
    let p = patch(
        "p",
        variant(
            scope(Select::Any, Area::Places(&[Place::Segment("__TEXT")])),
            "p0",
        ),
    );
    let (result, _) = run(&[p], &fat(), false, |_, index| match index {
        0 => Scan::Missing,
        _ => hits(&[("p0", 0x1010)]),
    });
    assert_eq!(
        errors(result),
        vec![error(
            "p",
            Some(Arch::X86_64),
            PatchErrorKind::ScopeMissing {
                scope: "__TEXT".to_owned()
            }
        )]
    );
}

#[test]
fn matches_decide_the_count_and_the_hits_written() {
    enum Outcome {
        Writes(Vec<u64>),
        Count(usize),
    }
    use Outcome::{Count, Writes};
    let cases = [
        (
            Matches::All,
            vec![0x30, 0x10, 0x20],
            Writes(vec![0x10, 0x20, 0x30]),
        ),
        (Matches::All, vec![0x10], Writes(vec![0x10])),
        (Matches::First, vec![0x30, 0x10, 0x20], Writes(vec![0x10])),
        (Matches::First, vec![0x10], Writes(vec![0x10])),
        (
            Matches::Exactly(2),
            vec![0x20, 0x10],
            Writes(vec![0x10, 0x20]),
        ),
        (Matches::Exactly(1), vec![0x10], Writes(vec![0x10])),
        (Matches::Exactly(2), vec![0x10], Count(1)),
        (Matches::Exactly(2), vec![0x10, 0x20, 0x30], Count(3)),
        (Matches::All, vec![], Count(0)),
        (Matches::First, vec![], Count(0)),
        (Matches::Exactly(1), vec![], Count(0)),
    ];
    for (matches, found, outcome) in cases {
        let case = format!("{matches:?} with hits {found:x?}");
        let p = patch(
            "p",
            Variant {
                matches,
                ..variant(any(), "p0")
            },
        );
        let (result, _) = run(&[p], &thin(), false, |_, _| {
            Scan::Hits(
                found
                    .iter()
                    .map(|&offset| Hit {
                        rule: "p0".to_owned(),
                        offset,
                    })
                    .collect(),
            )
        });
        match outcome {
            Writes(expected) => {
                let resolved = ok(result);
                assert_eq!(
                    resolved.report.entries,
                    vec![entry("p", Arch::Arm64, applied(expected.len()))],
                    "{case}"
                );
                assert_eq!(offsets(&resolved), expected, "{case}");
            }
            Count(count) => assert_eq!(
                errors(result),
                vec![error(
                    "p",
                    Some(Arch::Arm64),
                    PatchErrorKind::MatchCount {
                        expected: matches,
                        found: count
                    }
                )],
                "{case}"
            ),
        }
    }
}

#[test]
fn hits_of_other_rules_are_not_counted() {
    let p = patch(
        "p",
        Variant {
            matches: Matches::Exactly(1),
            ..variant(any(), "p0")
        },
    );
    let (result, _) = run(&[p], &thin(), false, |_, _| {
        hits(&[("p1", 0x10), ("p0", 0x20), ("p10", 0x30)])
    });
    let resolved = ok(result);
    assert_eq!(
        resolved.report.entries,
        vec![entry("p", Arch::Arm64, applied(1))]
    );
    assert_eq!(offsets(&resolved), vec![0x20]);
}

#[test]
fn unmatched_slice_is_skipped_when_either_skip_flag_is_set() {
    for (patcher_skip, variant_skip) in [(true, false), (false, true), (true, true)] {
        for matches in [Matches::All, Matches::First, Matches::Exactly(2)] {
            let case =
                format!("{matches:?}, patcher skip {patcher_skip}, variant skip {variant_skip}");
            let p = patch(
                "p",
                Variant {
                    matches,
                    skip_unmatched: variant_skip,
                    ..variant(any(), "p0")
                },
            );
            let (result, _) = run(&[p], &thin(), patcher_skip, |_, _| hits(&[("p1", 0x10)]));
            let resolved = ok(result);
            assert_eq!(
                resolved.report.entries,
                vec![entry("p", Arch::Arm64, Status::Skipped)],
                "{case}"
            );
            assert!(resolved.writes.is_empty(), "{case}");
        }
    }
}

#[test]
fn skip_does_not_excuse_a_wrong_nonzero_count() {
    let p = patch(
        "p",
        Variant {
            matches: Matches::Exactly(2),
            skip_unmatched: true,
            ..variant(any(), "p0")
        },
    );
    let (result, _) = run(&[p], &thin(), true, |_, _| hits(&[("p0", 0x10)]));
    assert_eq!(
        errors(result),
        vec![error(
            "p",
            Some(Arch::Arm64),
            PatchErrorKind::MatchCount {
                expected: Matches::Exactly(2),
                found: 1
            }
        )]
    );
}

#[test]
fn skipped_slice_leaves_the_other_slices_applied() {
    let p = patch("p", variant(any(), "p0"));
    let (result, _) = run(&[p], &fat(), true, |_, index| match index {
        0 => hits(&[]),
        _ => hits(&[("p0", 0x1010)]),
    });
    let resolved = ok(result);
    assert_eq!(
        resolved.report.entries,
        vec![
            entry("p", Arch::X86_64, Status::Skipped),
            entry("p", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(writes(&resolved), vec![(0x1010, &[0x90][..])]);
}

#[test]
fn write_starts_at_the_hit_plus_the_offset() {
    let slices = fat();
    let cases = [
        (0x1010, 0, 0x1010),
        (0x1010, 0x4, 0x1014),
        (0x1010, -0x4, 0x100c),
        // Exactly at the slice start.
        (0x1010, -0x10, 0x1000),
        // Ends exactly at the slice end.
        (0x1ff0, 0xe, 0x1ffe),
    ];
    for (hit, offset, start) in cases {
        let p = patch(
            "p",
            Variant {
                offset,
                data: &[0xaa, 0xbb],
                ..variant(exact(Arch::Arm64), "p0")
            },
        );
        let (result, _) = run(&[p], &slices, false, |_, _| hits(&[("p0", hit)]));
        assert_eq!(
            writes(&ok(result)),
            vec![(start, &[0xaa, 0xbb][..])],
            "hit {hit:#x} offset {offset}"
        );
    }
}

#[test]
fn write_outside_the_slice_is_out_of_bounds_at_its_absolute_start() {
    let cases = [
        (
            "below file offset 0",
            Slice::new(Arch::Arm64, 0..0x1000),
            0x4,
            -0x10,
            -0xc,
        ),
        (
            "before the slice start",
            Slice::new(Arch::Arm64, 0x1000..0x2000),
            0x1004,
            -0x8,
            0xffc,
        ),
        (
            "across the slice end",
            Slice::new(Arch::Arm64, 0x1000..0x2000),
            0x1ffe,
            0,
            0x1ffe,
        ),
        (
            "at the slice end",
            Slice::new(Arch::Arm64, 0x1000..0x2000),
            0x1ff0,
            0x10,
            0x2000,
        ),
        (
            "offset past i64",
            Slice::new(Arch::Arm64, 0..0x1000),
            0x10,
            i64::MAX,
            i64::MAX,
        ),
    ];
    for (case, slice, hit, offset, start) in cases {
        let p = patch(
            "p",
            Variant {
                offset,
                data: &[0, 0, 0, 0],
                ..variant(any(), "p0")
            },
        );
        let (result, _) = run(&[p], &[slice], false, |_, _| hits(&[("p0", hit)]));
        assert_eq!(
            errors(result),
            vec![error(
                "p",
                Some(Arch::Arm64),
                PatchErrorKind::OutOfBounds { offset: start }
            )],
            "{case}"
        );
    }
}

#[test]
fn out_of_bounds_hit_fails_alone_beside_an_in_bounds_one() {
    let p = patch(
        "p",
        Variant {
            data: &[0, 0, 0, 0],
            ..variant(any(), "p0")
        },
    );
    let (result, _) = run(&[p], &thin(), false, |_, _| {
        hits(&[("p0", 0xffe), ("p0", 0x10)])
    });
    assert_eq!(
        errors(result),
        vec![error(
            "p",
            Some(Arch::Arm64),
            PatchErrorKind::OutOfBounds { offset: 0xffe }
        )]
    );
}

#[test]
fn writes_are_sorted_by_offset_across_patches_and_slices() {
    let a = patch(
        "a",
        Variant {
            data: &[0xaa],
            ..variant(exact(Arch::Arm64), "p0")
        },
    );
    let b = patch(
        "b",
        Variant {
            data: &[0xbb],
            ..variant(any(), "p0")
        },
    );
    let slices = fat();
    let (result, _) = run(&[a, b], &slices, false, |scope, index| {
        let start = slices[index].range.start;
        if ptr::eq(scope, a.variants[0].scope) {
            hits(&[("p0", start + 0x30)])
        } else {
            hits(&[("p0", start + 0x20), ("p0", start + 0x40)])
        }
    });
    assert_eq!(
        writes(&ok(result)),
        vec![
            (0x20, &[0xbb][..]),
            (0x40, &[0xbb][..]),
            (0x1020, &[0xbb][..]),
            (0x1030, &[0xaa][..]),
            (0x1040, &[0xbb][..]),
        ]
    );
}

// A hit offset and the bytes written there.
type At = (usize, &'static [u8]);

// Two patches on one scope: rule `p0` for `first`, `p1` for `second`, each hit once at the given offset.
fn pair(
    first: (&'static str, usize, &'static [u8]),
    second: (&'static str, usize, &'static [u8]),
) -> Result<Resolved, Vec<PatchError>> {
    let shared = any();
    let patches = [
        patch(
            first.0,
            Variant {
                data: first.2,
                ..variant(shared, "p0")
            },
        ),
        patch(
            second.0,
            Variant {
                data: second.2,
                ..variant(shared, "p1")
            },
        ),
    ];
    run(&patches, &thin(), false, |_, _| {
        hits(&[("p0", first.1), ("p1", second.1)])
    })
    .0
}

#[test]
fn identical_writes_of_two_patches_are_merged() {
    let resolved = ok(pair(("a", 0x10, &[0x90, 0x90]), ("b", 0x10, &[0x90, 0x90])));
    assert_eq!(writes(&resolved), vec![(0x10, &[0x90, 0x90][..])]);
    assert_eq!(
        resolved.report.entries,
        vec![
            entry("a", Arch::Arm64, applied(1)),
            entry("b", Arch::Arm64, applied(1)),
        ]
    );
}

#[test]
fn adjacent_writes_do_not_overlap() {
    let resolved = ok(pair(("a", 0x10, &[1, 2]), ("b", 0x12, &[3, 4])));
    assert_eq!(
        writes(&resolved),
        vec![(0x10, &[1, 2][..]), (0x12, &[3, 4][..])]
    );
}

#[test]
fn writes_that_intersect_without_being_identical_overlap() {
    let cases: [(&str, At, At, u64); 4] = [
        (
            "same range, other bytes",
            (0x10, &[1, 2]),
            (0x10, &[3, 4]),
            0x10,
        ),
        (
            "same start, other length",
            (0x10, &[0x90]),
            (0x10, &[0x90, 0x90]),
            0x10,
        ),
        (
            "partial",
            (0x10, &[0, 0, 0, 0]),
            (0x12, &[0, 0, 0, 0]),
            0x12,
        ),
        ("contained", (0x10, &[0, 0, 0, 0]), (0x11, &[0]), 0x11),
    ];
    for (case, first, second, at) in cases {
        let result = pair(("a", first.0, first.1), ("b", second.0, second.1));
        assert_eq!(errors(result), vec![overlap("b", "a", at)], "{case}");
    }
}

#[test]
fn overlap_lands_on_the_write_that_starts_later() {
    let result = pair(
        ("later", 0x12, &[0, 0, 0, 0]),
        ("earlier", 0x10, &[1, 1, 1, 1]),
    );
    assert_eq!(errors(result), vec![overlap("later", "earlier", 0x12)]);
}

#[test]
fn overlap_on_an_equal_start_lands_on_the_later_patch() {
    let result = pair(("one", 0x10, &[0, 0]), ("two", 0x10, &[1, 1]));
    assert_eq!(errors(result), vec![overlap("two", "one", 0x10)]);
    let result = pair(("two", 0x10, &[1, 1]), ("one", 0x10, &[0, 0]));
    assert_eq!(errors(result), vec![overlap("one", "two", 0x10)]);
}

#[test]
fn overlapping_hits_of_one_patch_name_the_patch_itself() {
    let p = patch(
        "p",
        Variant {
            data: &[0, 0, 0, 0],
            ..variant(any(), "p0")
        },
    );
    let (result, _) = run(&[p], &thin(), false, |_, _| {
        hits(&[("p0", 0x12), ("p0", 0x10)])
    });
    assert_eq!(errors(result), vec![overlap("p", "p", 0x12)]);
}

#[test]
fn overlaps_of_one_write_come_in_the_input_order_of_the_other_writes() {
    // `a` comes first in the input but starts after `b`: both cover the start of `w`.
    let shared = any();
    let patches = [
        patch(
            "a",
            Variant {
                data: &[0; 6],
                ..variant(shared, "p0")
            },
        ),
        patch(
            "b",
            Variant {
                data: &[1; 8],
                ..variant(shared, "p1")
            },
        ),
        patch(
            "w",
            Variant {
                data: &[2; 2],
                ..variant(shared, "p2")
            },
        ),
    ];
    let (result, _) = run(&patches, &thin(), false, |_, _| {
        hits(&[("p0", 0x12), ("p1", 0x10), ("p2", 0x14)])
    });
    assert_eq!(
        errors(result),
        vec![
            overlap("a", "b", 0x12),
            overlap("w", "a", 0x14),
            overlap("w", "b", 0x14),
        ]
    );
}

#[test]
fn every_intersecting_pair_gives_one_overlap() {
    // a: 0x10..0x18, b: 0x12..0x16, c: 0x14..0x15, d: 0x18..0x1a (touches a only at its end).
    let shared = any();
    let patches = [
        patch(
            "a",
            Variant {
                data: &[0; 8],
                ..variant(shared, "p0")
            },
        ),
        patch(
            "b",
            Variant {
                data: &[1; 4],
                ..variant(shared, "p1")
            },
        ),
        patch(
            "c",
            Variant {
                data: &[2; 1],
                ..variant(shared, "p2")
            },
        ),
        patch(
            "d",
            Variant {
                data: &[3; 2],
                ..variant(shared, "p3")
            },
        ),
    ];
    let (result, _) = run(&patches, &thin(), false, |_, _| {
        hits(&[("p0", 0x10), ("p1", 0x12), ("p2", 0x14), ("p3", 0x18)])
    });
    let found = errors(result);
    // Order among overlaps at one offset is unspecified.
    assert_eq!(found.len(), 3, "{found:#?}");
    assert_eq!(found[0], overlap("b", "a", 0x12));
    for expected in [overlap("c", "a", 0x14), overlap("c", "b", 0x14)] {
        assert!(found[1..].contains(&expected), "{expected:?} in {found:#?}");
    }
}

#[test]
fn errors_come_per_patch_and_slice_then_overlaps_by_offset() {
    let slices = fat();
    let whole = any();
    let segment = scope(Select::Any, Area::Places(&[Place::Segment("__TEXT")]));
    let arm = exact(Arch::Arm64);
    let quad = |name, rule| {
        patch(
            name,
            Variant {
                data: &[0, 0, 0, 0],
                ..variant(arm, rule)
            },
        )
    };
    let patches = [
        quad("c", "p0"),
        quad("d", "p1"),
        patch("b", variant(segment, "p0")),
        patch(
            "a",
            Variant {
                data: &[0, 0, 0, 0],
                ..variant(whole, "p0")
            },
        ),
        quad("e", "p2"),
        quad("f", "p3"),
    ];
    let (result, _) = run(&patches, &slices, false, |scope, index| {
        if ptr::eq(scope, segment) {
            Scan::Missing
        } else if ptr::eq(scope, whole) {
            match index {
                0 => hits(&[]),
                _ => hits(&[("p0", 0x1ffe)]),
            }
        } else {
            hits(&[
                ("p0", 0x1100),
                ("p1", 0x1102),
                ("p2", 0x1010),
                ("p3", 0x1012),
            ])
        }
    });
    let missing = || PatchErrorKind::ScopeMissing {
        scope: "__TEXT".to_owned(),
    };
    assert_eq!(
        errors(result),
        vec![
            error("b", Some(Arch::X86_64), missing()),
            error("b", Some(Arch::Arm64), missing()),
            error(
                "a",
                Some(Arch::X86_64),
                PatchErrorKind::MatchCount {
                    expected: Matches::All,
                    found: 0
                }
            ),
            error(
                "a",
                Some(Arch::Arm64),
                PatchErrorKind::OutOfBounds { offset: 0x1ffe }
            ),
            overlap("f", "e", 0x1012),
            overlap("d", "c", 0x1102),
        ]
    );
}

#[test]
fn report_lists_patches_in_input_order_by_slice_in_file_order() {
    let slices = fat();
    let shared = any();
    let patches = [
        patch("z", variant(shared, "p0")),
        patch(
            "y",
            variant(scope(Select::Family(Family::X86_64), Area::Whole), "p1"),
        ),
        patch("x", variant(shared, "p2")),
    ];
    let (result, _) = run(&patches, &slices, true, |scope, index| {
        let start = slices[index].range.start;
        match (ptr::eq(scope, shared), index) {
            (true, 0) => hits(&[("p0", start + 0x10)]),
            (true, _) => hits(&[("p0", start + 0x10), ("p2", start + 0x20)]),
            (false, _) => hits(&[]),
        }
    });
    let resolved = ok(result);
    assert_eq!(
        resolved.report.entries,
        vec![
            entry("z", Arch::X86_64, applied(1)),
            entry("z", Arch::Arm64, applied(1)),
            entry("y", Arch::X86_64, Status::Skipped),
            entry("x", Arch::X86_64, Status::Skipped),
            entry("x", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(offsets(&resolved), vec![0x10, 0x1010, 0x1020]);
}
