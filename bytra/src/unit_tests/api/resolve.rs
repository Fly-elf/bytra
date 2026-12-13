use std::ptr;

#[expect(
    clippy::duplicate_mod,
    reason = "the layer tests share the synthetic Mach-O builder"
)]
#[path = "../../../tests/support/macho.rs"]
mod synth;

use synth::*;

use super::{Expanded, Resolved, Scan, expand, resolve, serving};
use crate::api::patch::Body;
use crate::api::private::{Area, Locator, Place, Scope, Select, Variant, group, leaf};
use crate::api::{Entry, Matches, Patch, Status};
use crate::macho::{Arch, Family, Slice, parse};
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

// A signature variant; struct update keeps the cases short.
struct Sig {
    scope: &'static Scope,
    rule: &'static str,
    offset: i64,
    data: &'static [u8],
    matches: Matches,
    skip_unmatched: bool,
    expect: Option<&'static [u8]>,
}

impl From<Sig> for Variant {
    fn from(sig: Sig) -> Variant {
        Variant {
            select: sig.scope.select,
            locator: Locator::Signature {
                scope: sig.scope,
                rule: sig.rule,
                offset: sig.offset,
                matches: sig.matches,
                skip_unmatched: sig.skip_unmatched,
            },
            data: sig.data,
            expect: sig.expect,
        }
    }
}

fn variant(scope: &'static Scope, rule: &'static str) -> Sig {
    Sig {
        scope,
        rule,
        offset: 0,
        data: &[0x90],
        matches: Matches::All,
        skip_unmatched: false,
        expect: None,
    }
}

fn patch(name: &'static str, variant: impl Into<Variant>) -> &'static Patch {
    Box::leak(Box::new(leaf(name, Vec::leak(vec![variant.into()]))))
}

fn only_variant(patch: &Patch) -> &'static Variant {
    match patch.body {
        Body::Leaf([variant]) => variant,
        _ => panic!("not a single-variant leaf"),
    }
}

fn scope_of(variant: &Variant) -> &'static Scope {
    match variant.locator {
        Locator::Signature { scope, .. } => scope,
        Locator::Address(_) => panic!("an address variant has no scope"),
    }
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

// Large enough for every slice the signature-only cases use; those never read it.
static ZEROS: [u8; 0x5000] = [0; 0x5000];

// Runs `resolve`, answering each requested slice with `answer(scope, index)` and recording every `scan` call.
fn run(
    patches: &[&Patch],
    slices: &[Slice],
    skip_unmatched: bool,
    answer: impl FnMut(&Scope, usize) -> Scan,
) -> (Result<Resolved, Vec<PatchError>>, Calls) {
    run_on(patches, slices, &ZEROS, skip_unmatched, answer)
}

fn run_on(
    patches: &[&Patch],
    slices: &[Slice],
    bytes: &[u8],
    skip_unmatched: bool,
    mut answer: impl FnMut(&Scope, usize) -> Scan,
) -> (Result<Resolved, Vec<PatchError>>, Calls) {
    let mut calls = Vec::new();
    let result = resolve(patches, slices, bytes, skip_unmatched, |scope, indices| {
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
            Sig {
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
            Sig {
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
        Sig {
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

fn distinct_run(
    matches: Matches,
    found: &[usize],
    data: &'static [u8],
) -> Result<Resolved, Vec<PatchError>> {
    let p = patch(
        "p",
        Sig {
            matches,
            data,
            ..variant(any(), "p0")
        },
    );
    let found: Vec<(&str, usize)> = found.iter().map(|&offset| ("p0", offset)).collect();
    run(&[p], &thin(), false, |_, _| hits(&found)).0
}

#[test]
fn hits_at_one_offset_from_several_patterns_count_once() {
    let cases: [(Matches, &[usize], &[u64]); 6] = [
        (Matches::Exactly(1), &[0x10, 0x10], &[0x10]),
        (Matches::Exactly(1), &[0x10, 0x10, 0x10], &[0x10]),
        (Matches::Exactly(2), &[0x10, 0x10, 0x20], &[0x10, 0x20]),
        (
            Matches::Exactly(2),
            &[0x20, 0x10, 0x20, 0x10],
            &[0x10, 0x20],
        ),
        (
            Matches::All,
            &[0x30, 0x10, 0x30, 0x10, 0x20],
            &[0x10, 0x20, 0x30],
        ),
        (Matches::First, &[0x10, 0x10], &[0x10]),
    ];
    for (matches, found, expected) in cases {
        let case = format!("{matches:?} with hits {found:x?}");

        let resolved = ok(distinct_run(matches, found, &[0x90]));

        assert_eq!(
            resolved.report.entries,
            vec![entry("p", Arch::Arm64, applied(expected.len()))],
            "{case}"
        );
        assert_eq!(offsets(&resolved), expected, "{case}");
    }
}

#[test]
fn first_writes_the_lowest_offset_across_patterns() {
    let resolved = ok(distinct_run(
        Matches::First,
        &[0x30, 0x20, 0x10, 0x20, 0x10],
        &[0x90],
    ));

    assert_eq!(
        resolved.report.entries,
        vec![entry("p", Arch::Arm64, applied(1))]
    );
    assert_eq!(writes(&resolved), vec![(0x10, &[0x90][..])]);
}

#[test]
fn match_count_reports_the_distinct_offsets_found() {
    let cases: [(Matches, &[usize], usize); 5] = [
        (Matches::Exactly(2), &[0x10, 0x10], 1),
        (Matches::Exactly(3), &[0x10, 0x10, 0x20, 0x20], 2),
        (Matches::Exactly(1), &[0x10, 0x10, 0x20, 0x20, 0x20], 2),
        (Matches::Exactly(2), &[0x10, 0x20, 0x30, 0x30, 0x30], 3),
        (Matches::Exactly(2), &[0x10, 0x20, 0x20, 0x10, 0x30], 3),
    ];
    for (matches, found, count) in cases {
        let case = format!("{matches:?} with hits {found:x?}");

        let result = distinct_run(matches, found, &[0x90]);

        assert_eq!(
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
        );
    }
}

#[test]
fn hits_at_one_offset_do_not_overlap_themselves() {
    let resolved = ok(distinct_run(
        Matches::All,
        &[0x10, 0x10, 0x10],
        &[1, 2, 3, 4],
    ));

    assert_eq!(writes(&resolved), vec![(0x10, &[1, 2, 3, 4][..])]);
}

#[test]
fn hits_at_different_intersecting_offsets_still_overlap_beside_repeated_ones() {
    let result = distinct_run(Matches::All, &[0x10, 0x10, 0x12, 0x12], &[0, 0, 0, 0]);

    assert_eq!(errors(result), vec![overlap("p", "p", 0x12)]);
}

#[test]
fn hits_of_other_rules_at_the_same_offset_do_not_merge_with_the_patch_rule() {
    let p = patch(
        "p",
        Sig {
            matches: Matches::Exactly(2),
            ..variant(any(), "p0")
        },
    );
    let (result, _) = run(&[p], &thin(), false, |_, _| {
        hits(&[("p1", 0x10), ("p0", 0x10), ("p1", 0x20), ("p0", 0x10)])
    });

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
fn offsets_are_counted_per_slice() {
    let p = patch(
        "p",
        Sig {
            matches: Matches::Exactly(1),
            ..variant(any(), "p0")
        },
    );
    let slices = fat();
    let (result, _) = run(&[p], &slices, false, |_, index| {
        let start = slices[index].range.start;
        hits(&[("p0", start + 0x10), ("p0", start + 0x10)])
    });
    let resolved = ok(result);

    assert_eq!(
        resolved.report.entries,
        vec![
            entry("p", Arch::X86_64, applied(1)),
            entry("p", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(offsets(&resolved), vec![0x10, 0x1010]);
}

#[test]
fn unmatched_slice_is_skipped_when_either_skip_flag_is_set() {
    for (patcher_skip, variant_skip) in [(true, false), (false, true), (true, true)] {
        for matches in [Matches::All, Matches::First, Matches::Exactly(2)] {
            let case =
                format!("{matches:?}, patcher skip {patcher_skip}, variant skip {variant_skip}");
            let p = patch(
                "p",
                Sig {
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
        Sig {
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
            Sig {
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
            Sig {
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
        Sig {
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
        Sig {
            data: &[0xaa],
            ..variant(exact(Arch::Arm64), "p0")
        },
    );
    let b = patch(
        "b",
        Sig {
            data: &[0xbb],
            ..variant(any(), "p0")
        },
    );
    let slices = fat();
    let (result, _) = run(&[a, b], &slices, false, |scope, index| {
        let start = slices[index].range.start;
        if ptr::eq(scope, scope_of(only_variant(a))) {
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
            Sig {
                data: first.2,
                ..variant(shared, "p0")
            },
        ),
        patch(
            second.0,
            Sig {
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
        Sig {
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
            Sig {
                data: &[0; 6],
                ..variant(shared, "p0")
            },
        ),
        patch(
            "b",
            Sig {
                data: &[1; 8],
                ..variant(shared, "p1")
            },
        ),
        patch(
            "w",
            Sig {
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
            Sig {
                data: &[0; 8],
                ..variant(shared, "p0")
            },
        ),
        patch(
            "b",
            Sig {
                data: &[1; 4],
                ..variant(shared, "p1")
            },
        ),
        patch(
            "c",
            Sig {
                data: &[2; 1],
                ..variant(shared, "p2")
            },
        ),
        patch(
            "d",
            Sig {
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
            Sig {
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
            Sig {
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

// Address and `expect` cases run on parsed synthetic images, so `Slice::map` is the real one.

const BASE: u64 = 0x1_0000_0000;
// `__BYTRA`: virtual address far from its file offset (0x3000).
const BYTRA: u64 = 0x1_0010_0000;
const IMAGE: usize = 0x4000;

// `__TEXT` 0..0x2000 at BASE; `__DATA` file 0x2000..0x3000 at BASE+0x2000 with a zerofill tail up to
// BASE+0x5000; `__BYTRA` file 0x3000..0x4000 at BYTRA.
fn layout(cpu_type: u32, cpu_subtype: u32) -> Thin64 {
    Thin64::new(cpu_type, cpu_subtype, IMAGE)
        .segment_vm("__PAGEZERO", (0, BASE), (0, 0), vec![])
        .segment_vm("__TEXT", (BASE, 0x2000), (0, 0x2000), vec![])
        .segment_vm("__DATA", (BASE + 0x2000, 0x3000), (0x2000, 0x1000), vec![])
        .segment_vm("__BYTRA", (BYTRA, 0x1000), (0x3000, 0x1000), vec![])
}

type Plants<'a> = &'a [(usize, &'a [u8])];

fn image(cpu_type: u32, cpu_subtype: u32, plants: Plants) -> Vec<u8> {
    plants
        .iter()
        .fold(layout(cpu_type, cpu_subtype), |image, &(at, bytes)| {
            image.plant(at, bytes)
        })
        .build()
}

// A thin arm64 file and its slices; `plants` are file offsets.
fn mapped_thin(plants: Plants) -> (Vec<u8>, Vec<Slice>) {
    let bytes = image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, plants);
    let slices = parse(&bytes).unwrap();
    assert_eq!(slices.len(), 1);
    (bytes, slices)
}

// A fat file of an arm64 then an x86_64 slice; each slice's `plants` are offsets inside it.
fn mapped_fat(arm64: Plants, x86_64: Plants) -> (Vec<u8>, Vec<Slice>) {
    let (bytes, _) = Fat::new_32()
        .slice(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm64),
        )
        .slice(
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            image(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, x86_64),
        )
        .build();
    let slices = parse(&bytes).unwrap();
    assert_eq!(archs_of(&slices), [Arch::Arm64, Arch::X86_64]);
    (bytes, slices)
}

fn archs_of(slices: &[Slice]) -> Vec<Arch> {
    slices.iter().map(|slice| slice.arch).collect()
}

fn at(address: u64, data: &'static [u8]) -> Variant {
    Variant {
        select: Select::Any,
        locator: Locator::Address(address),
        data,
        expect: None,
    }
}

fn expecting(variant: Variant, expect: &'static [u8]) -> Variant {
    Variant {
        expect: Some(expect),
        ..variant
    }
}

fn selecting(variant: Variant, select: Select) -> Variant {
    Variant { select, ..variant }
}

fn patch_of(name: &'static str, variants: Vec<Variant>) -> &'static Patch {
    Box::leak(Box::new(leaf(name, Vec::leak(variants))))
}

fn only_address(
    patches: &[&Patch],
    bytes: &[u8],
    slices: &[Slice],
) -> Result<Resolved, Vec<PatchError>> {
    let (result, calls) = run_on(patches, slices, bytes, false, |_, _| unreachable!());
    assert!(calls.is_empty(), "address patches scan nothing");
    result
}

fn arm64_error(patch: &'static str, kind: PatchErrorKind) -> PatchError {
    error(patch, Some(Arch::Arm64), kind)
}

fn mismatch(offset: u64, expected: &'static [u8], found: &[u8]) -> PatchErrorKind {
    PatchErrorKind::ExpectMismatch {
        offset,
        expected,
        found: found.to_vec(),
    }
}

#[test]
fn address_writes_at_the_file_offset_of_its_segment() {
    let cases: [(u64, u64); 6] = [
        (BASE, 0),
        (BASE + 0x1234, 0x1234),
        (BASE + 0x2000, 0x2000),
        (BASE + 0x2ff0, 0x2ff0),
        (BYTRA, 0x3000),
        (BYTRA + 0xffc, 0x3ffc),
    ];
    let (bytes, slices) = mapped_thin(&[]);
    for (address, offset) in cases {
        let p = patch("p", at(address, &[1, 2, 3, 4]));
        let resolved = ok(only_address(&[p], &bytes, &slices));
        assert_eq!(
            resolved.report.entries,
            vec![entry("p", Arch::Arm64, applied(1))],
            "{address:#x}"
        );
        assert_eq!(
            writes(&resolved),
            vec![(offset, &[1, 2, 3, 4][..])],
            "{address:#x}"
        );
    }
}

#[test]
fn address_is_resolved_in_every_selected_slice_at_its_own_file_offset() {
    let (bytes, slices) = mapped_fat(&[], &[]);
    let (first, second) = (slices[0].range.start as u64, slices[1].range.start as u64);
    let cases = [
        (Select::Any, vec![0, 1]),
        (Select::Family(Family::Arm64), vec![0]),
        (Select::Exact(Arch::X86_64), vec![1]),
    ];
    for (select, selected) in cases {
        let p = patch("p", selecting(at(BYTRA + 0x10, &[7]), select));
        let resolved = ok(only_address(&[p], &bytes, &slices));
        let expected: Vec<Entry> = selected
            .iter()
            .map(|&index| entry("p", slices[index].arch, applied(1)))
            .collect();
        assert_eq!(resolved.report.entries, expected, "{select:?}");
        let starts = [first, second];
        let expected: Vec<(u64, &[u8])> = selected
            .iter()
            .map(|&index| (starts[index] + 0x3010, &[7][..]))
            .collect();
        assert_eq!(writes(&resolved), expected, "{select:?}");
    }
}

#[test]
fn variants_of_one_patch_map_each_through_the_slice_they_select() {
    let (bytes, slices) = mapped_fat(&[], &[]);
    let p = patch_of(
        "p",
        vec![
            selecting(at(BYTRA + 0x10, &[1]), Select::Exact(Arch::Arm64)),
            selecting(at(BASE + 0x100, &[2]), Select::Exact(Arch::X86_64)),
        ],
    );
    let resolved = ok(only_address(&[p], &bytes, &slices));
    assert_eq!(
        resolved.report.entries,
        vec![
            entry("p", Arch::Arm64, applied(1)),
            entry("p", Arch::X86_64, applied(1)),
        ]
    );
    let second = slices[1].range.start as u64;
    assert_eq!(
        writes(&resolved),
        vec![(0x4000 + 0x3010, &[1][..]), (second + 0x100, &[2][..])]
    );
}

#[test]
fn address_outside_every_segments_file_bytes_is_unmapped() {
    let addresses = [
        // `__PAGEZERO`, which has no file bytes, and the byte before `__TEXT`.
        0,
        0x10,
        BASE - 1,
        // The zerofill tail of `__DATA`, from its first to its last byte.
        BASE + 0x3000,
        BASE + 0x4fff,
        // The gap before `__BYTRA` and the first byte after it.
        BASE + 0x5000,
        BYTRA - 1,
        BYTRA + 0x1000,
        u64::MAX,
    ];
    let (bytes, slices) = mapped_thin(&[]);
    for skip in [false, true] {
        for address in addresses {
            let p = patch("p", at(address, &[1]));
            let (result, _) = run_on(&[p], &slices, &bytes, skip, |_, _| unreachable!());
            assert_eq!(
                errors(result),
                vec![arm64_error("p", PatchErrorKind::Unmapped { address })],
                "{address:#x}, patcher skip {skip}"
            );
        }
    }
}

#[test]
fn unmapped_address_fails_the_patch_alone_and_names_every_slice() {
    let (bytes, slices) = mapped_fat(&[], &[]);
    let good = patch("good", at(BYTRA, &[1]));
    let lost = patch("lost", at(BASE + 0x4000, &[1]));
    assert_eq!(
        errors(only_address(&[good, lost], &bytes, &slices)),
        vec![
            error(
                "lost",
                Some(Arch::Arm64),
                PatchErrorKind::Unmapped {
                    address: BASE + 0x4000
                }
            ),
            error(
                "lost",
                Some(Arch::X86_64),
                PatchErrorKind::Unmapped {
                    address: BASE + 0x4000
                }
            ),
        ]
    );
}

#[test]
fn address_write_must_stay_inside_its_slice() {
    // On the thin file the slice is the whole file.
    let (bytes, slices) = mapped_thin(&[]);
    let p = patch("p", at(BYTRA + 0xffe, &[1, 2, 3, 4]));
    assert_eq!(
        errors(only_address(&[p], &bytes, &slices)),
        vec![arm64_error(
            "p",
            PatchErrorKind::OutOfBounds { offset: 0x3ffe }
        )]
    );

    // In a fat file the bytes past a slice may exist, but belong to the next one.
    let (bytes, slices) = mapped_fat(&[], &[]);
    let p = patch("p", at(BYTRA + 0xffe, &[1, 2, 3, 4]));
    assert_eq!(
        errors(only_address(&[p], &bytes, &slices)),
        vec![
            error(
                "p",
                Some(Arch::Arm64),
                PatchErrorKind::OutOfBounds { offset: 0x7ffe }
            ),
            error(
                "p",
                Some(Arch::X86_64),
                PatchErrorKind::OutOfBounds { offset: 0xbffe }
            ),
        ]
    );
}

#[test]
fn address_write_ending_exactly_at_the_slice_end_is_in_bounds() {
    let (bytes, slices) = mapped_thin(&[]);
    let p = patch("p", at(BYTRA + 0xffc, &[1, 2, 3, 4]));
    let resolved = ok(only_address(&[p], &bytes, &slices));
    assert_eq!(writes(&resolved), vec![(0x3ffc, &[1, 2, 3, 4][..])]);
}

#[test]
fn address_write_running_past_its_segment_inside_the_slice_is_still_written() {
    let cases = [
        // `__TEXT` into the file bytes of `__DATA`, and `__DATA` into `__BYTRA`.
        (BASE + 0x1ffe, 0x1ffe),
        (BASE + 0x2ffe, 0x2ffe),
    ];
    let (bytes, slices) = mapped_thin(&[]);
    for (address, offset) in cases {
        let p = patch("p", at(address, &[1, 2, 3, 4]));
        let resolved = ok(only_address(&[p], &bytes, &slices));
        assert_eq!(
            resolved.report.entries,
            vec![entry("p", Arch::Arm64, applied(1))],
            "{address:#x}"
        );
        assert_eq!(
            writes(&resolved),
            vec![(offset, &[1, 2, 3, 4][..])],
            "{address:#x}"
        );
    }
}

type Case = (
    &'static str,
    &'static [u8],
    &'static [u8],
    &'static [u8],
    Outcome,
);

enum Outcome {
    Writes,
    Already,
    Mismatch(&'static [u8]),
}

#[test]
fn expect_decides_between_writing_already_applied_and_a_mismatch() {
    use Outcome::{Already, Mismatch, Writes};
    const ZEROS4: &[u8] = &[0; 4];
    const DATA4: &[u8] = &[1, 2, 3, 4];
    let cases: [Case; 12] = [
        ("bytes equal expect", &[], DATA4, ZEROS4, Writes),
        ("bytes hold the data", DATA4, DATA4, ZEROS4, Already),
        (
            "bytes are neither",
            &[9, 9, 9, 9],
            DATA4,
            ZEROS4,
            Mismatch(&[9, 9, 9, 9]),
        ),
        (
            "one byte of the expect differs",
            &[0, 0, 0, 5],
            DATA4,
            ZEROS4,
            Mismatch(&[0, 0, 0, 5]),
        ),
        (
            "only part of the data is there",
            &[1, 2, 3, 9],
            DATA4,
            &[0, 0],
            Mismatch(&[1, 2]),
        ),
        (
            "expect longer than data: equal",
            &[],
            &[1, 2],
            &[0; 6],
            Writes,
        ),
        (
            "expect longer than data: data present",
            &[1, 2, 7, 7, 7, 7],
            &[1, 2],
            &[0; 6],
            Already,
        ),
        (
            "expect longer than data: neither",
            &[5, 5, 0, 0, 0, 0],
            &[1, 2],
            &[0; 6],
            Mismatch(&[5, 5, 0, 0, 0, 0]),
        ),
        (
            "expect shorter than data: equal",
            &[0, 0, 8, 8],
            DATA4,
            &[0, 0],
            Writes,
        ),
        (
            "expect shorter than data: data present",
            DATA4,
            DATA4,
            &[0, 0],
            Already,
        ),
        (
            "expect shorter than data: neither",
            &[7, 7, 3, 4],
            DATA4,
            &[0, 0],
            Mismatch(&[7, 7]),
        ),
        (
            "expect starting like the data",
            &[1, 2, 0, 0],
            DATA4,
            &[1, 2, 0, 0],
            Writes,
        ),
    ];
    for (case, present, data, expect, outcome) in cases {
        let (bytes, slices) = mapped_thin(&[(0x3010, present)]);
        let p = patch("p", expecting(at(BYTRA + 0x10, data), expect));
        let result = only_address(&[p], &bytes, &slices);
        match outcome {
            Writes => {
                let resolved = ok(result);
                assert_eq!(
                    resolved.report.entries,
                    vec![entry("p", Arch::Arm64, applied(1))],
                    "{case}"
                );
                assert_eq!(writes(&resolved), vec![(0x3010, data)], "{case}");
            }
            Already => {
                let resolved = ok(result);
                assert_eq!(
                    resolved.report.entries,
                    vec![entry("p", Arch::Arm64, Status::AlreadyApplied)],
                    "{case}"
                );
                assert!(resolved.writes.is_empty(), "{case}");
            }
            Mismatch(found) => assert_eq!(
                errors(result),
                vec![arm64_error("p", mismatch(0x3010, expect, found))],
                "{case}"
            ),
        }
    }
}

#[test]
fn expect_range_must_stay_inside_the_slice_even_when_the_data_does() {
    let (bytes, slices) = mapped_thin(&[]);
    let p = patch("p", expecting(at(BYTRA + 0xffe, &[1, 2]), &[0, 0, 0, 0]));
    assert_eq!(
        errors(only_address(&[p], &bytes, &slices)),
        vec![arm64_error(
            "p",
            PatchErrorKind::OutOfBounds { offset: 0x3ffe }
        )]
    );

    let (bytes, slices) = mapped_fat(&[], &[]);
    let p = patch(
        "p",
        selecting(
            expecting(at(BYTRA + 0xffe, &[1, 2]), &[0, 0, 0, 0]),
            Select::Exact(Arch::Arm64),
        ),
    );
    assert_eq!(
        errors(only_address(&[p], &bytes, &slices)),
        vec![arm64_error(
            "p",
            PatchErrorKind::OutOfBounds { offset: 0x7ffe }
        )]
    );
}

#[test]
fn data_range_must_stay_inside_the_slice_even_when_the_expect_does() {
    let (bytes, slices) = mapped_thin(&[]);
    let p = patch("p", expecting(at(BYTRA + 0xffe, &[1, 2, 3, 4]), &[0, 0]));
    assert_eq!(
        errors(only_address(&[p], &bytes, &slices)),
        vec![arm64_error(
            "p",
            PatchErrorKind::OutOfBounds { offset: 0x3ffe }
        )]
    );
}

#[test]
fn expect_is_checked_before_a_write_that_crosses_its_segment() {
    let (bytes, slices) = mapped_thin(&[(0x1ffe, &[9, 9, 9, 9])]);
    let p = patch("p", expecting(at(BASE + 0x1ffe, &[1, 2, 3, 4]), &[0; 4]));
    assert_eq!(
        errors(only_address(&[p], &bytes, &slices)),
        vec![arm64_error("p", mismatch(0x1ffe, &[0; 4], &[9, 9, 9, 9]))]
    );
}

// Signature cases read the bytes at each hit plus the offset.
fn sig_slices() -> Vec<Slice> {
    vec![Slice::new(Arch::Arm64, 0..0x1000)]
}

fn sig_bytes(plants: Plants) -> Vec<u8> {
    let mut bytes = vec![0; 0x1000];
    for &(at, planted) in plants {
        bytes[at..at + planted.len()].copy_from_slice(planted);
    }
    bytes
}

fn expecting_sig(offset: i64, data: &'static [u8], expect: &'static [u8]) -> Sig {
    Sig {
        offset,
        data,
        expect: Some(expect),
        ..variant(any(), "p0")
    }
}

fn run_sig(
    patches: &[&Patch],
    bytes: &[u8],
    found: &'static [usize],
) -> Result<Resolved, Vec<PatchError>> {
    run_on(patches, &sig_slices(), bytes, false, |_, _| {
        Scan::Hits(
            found
                .iter()
                .map(|&offset| Hit {
                    rule: "p0".to_owned(),
                    offset,
                })
                .collect(),
        )
    })
    .0
}

#[test]
fn signature_write_is_checked_against_expect_at_the_hit_plus_the_offset() {
    let p = patch("p", expecting_sig(4, &[1, 2], &[0, 0]));

    let resolved = ok(run_sig(&[p], &sig_bytes(&[]), &[0x10]));
    assert_eq!(
        resolved.report.entries,
        vec![entry("p", Arch::Arm64, applied(1))]
    );
    assert_eq!(writes(&resolved), vec![(0x14, &[1, 2][..])]);

    let resolved = ok(run_sig(&[p], &sig_bytes(&[(0x14, &[1, 2])]), &[0x10]));
    assert_eq!(
        resolved.report.entries,
        vec![entry("p", Arch::Arm64, Status::AlreadyApplied)]
    );
    assert!(resolved.writes.is_empty());

    // The bytes at the hit itself are not the ones checked.
    let result = run_sig(
        &[p],
        &sig_bytes(&[(0x10, &[5, 5]), (0x14, &[7, 8])]),
        &[0x10],
    );
    assert_eq!(
        errors(result),
        vec![arm64_error("p", mismatch(0x14, &[0, 0], &[7, 8]))]
    );
}

#[test]
fn signature_expect_beyond_the_slice_end_is_out_of_bounds() {
    let p = patch("p", expecting_sig(0, &[1, 2], &[0; 8]));
    assert_eq!(
        errors(run_sig(&[p], &sig_bytes(&[]), &[0xffc])),
        vec![arm64_error(
            "p",
            PatchErrorKind::OutOfBounds { offset: 0xffc }
        )]
    );
}

#[test]
fn signature_expect_below_the_slice_start_is_out_of_bounds() {
    let p = patch("p", expecting_sig(-0x20, &[1, 2], &[0, 0]));
    assert_eq!(
        errors(run_sig(&[p], &sig_bytes(&[]), &[0x10])),
        vec![arm64_error(
            "p",
            PatchErrorKind::OutOfBounds { offset: -0x10 }
        )]
    );
}

#[test]
fn matches_are_a_mix_of_writes_and_already_applied_ones() {
    let p = patch("p", expecting_sig(0, &[1, 2], &[0, 0]));
    let bytes = sig_bytes(&[(0x20, &[1, 2])]);
    let resolved = ok(run_sig(&[p], &bytes, &[0x10, 0x20, 0x30]));
    assert_eq!(
        resolved.report.entries,
        vec![entry("p", Arch::Arm64, applied(2))]
    );
    assert_eq!(
        writes(&resolved),
        vec![(0x10, &[1, 2][..]), (0x30, &[1, 2][..])]
    );
}

#[test]
fn patch_is_already_applied_when_every_match_is() {
    let p = patch("p", expecting_sig(0, &[1, 2], &[0, 0]));
    let bytes = sig_bytes(&[(0x10, &[1, 2]), (0x20, &[1, 2])]);
    let resolved = ok(run_sig(&[p], &bytes, &[0x20, 0x10]));
    assert_eq!(
        resolved.report.entries,
        vec![entry("p", Arch::Arm64, Status::AlreadyApplied)]
    );
    assert!(resolved.writes.is_empty());
}

#[test]
fn every_mismatching_match_is_an_error_in_offset_order() {
    let p = patch("p", expecting_sig(0, &[1, 2], &[0, 0]));
    let bytes = sig_bytes(&[(0x10, &[8, 8]), (0x20, &[1, 2]), (0x30, &[9, 0])]);
    assert_eq!(
        errors(run_sig(&[p], &bytes, &[0x30, 0x20, 0x10])),
        vec![
            arm64_error("p", mismatch(0x10, &[0, 0], &[8, 8])),
            arm64_error("p", mismatch(0x30, &[0, 0], &[9, 0])),
        ]
    );
}

#[test]
fn first_match_decides_the_status_of_a_first_patch() {
    let first = |expect| Sig {
        matches: Matches::First,
        ..expecting_sig(0, &[1, 2], expect)
    };
    let bytes = sig_bytes(&[(0x10, &[1, 2])]);
    let resolved = ok(run_sig(
        &[patch("p", first(&[0, 0]))],
        &bytes,
        &[0x30, 0x10],
    ));
    assert_eq!(
        resolved.report.entries,
        vec![entry("p", Arch::Arm64, Status::AlreadyApplied)]
    );
    assert!(resolved.writes.is_empty());
}

#[test]
fn match_count_is_checked_before_expect() {
    let p = patch(
        "p",
        Sig {
            matches: Matches::Exactly(2),
            ..expecting_sig(0, &[1, 2], &[0, 0])
        },
    );
    let bytes = sig_bytes(&[(0x10, &[1, 2])]);
    assert_eq!(
        errors(run_sig(&[p], &bytes, &[0x10])),
        vec![arm64_error(
            "p",
            PatchErrorKind::MatchCount {
                expected: Matches::Exactly(2),
                found: 1
            }
        )]
    );
}

#[test]
fn without_expect_identical_bytes_are_written_again() {
    let p = patch(
        "p",
        Sig {
            data: &[1, 2],
            ..variant(any(), "p0")
        },
    );
    let resolved = ok(run_sig(&[p], &sig_bytes(&[(0x10, &[1, 2])]), &[0x10]));
    assert_eq!(
        resolved.report.entries,
        vec![entry("p", Arch::Arm64, applied(1))]
    );
    assert_eq!(writes(&resolved), vec![(0x10, &[1, 2][..])]);
}

#[test]
fn an_already_applied_write_takes_no_part_in_the_overlap_check() {
    let shared = any();
    let a = patch(
        "a",
        Sig {
            data: &[1, 2, 3, 4],
            expect: Some(&[0; 4]),
            ..variant(shared, "p0")
        },
    );
    let b = patch(
        "b",
        Sig {
            data: &[9],
            ..variant(shared, "p1")
        },
    );
    let scan = |_: &Scope, _: usize| hits(&[("p0", 0x10), ("p1", 0x12)]);

    let applied_bytes = sig_bytes(&[(0x10, &[1, 2, 3, 4])]);
    let (result, _) = run_on(&[a, b], &sig_slices(), &applied_bytes, false, scan);
    let resolved = ok(result);
    assert_eq!(
        resolved.report.entries,
        vec![
            entry("a", Arch::Arm64, Status::AlreadyApplied),
            entry("b", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(writes(&resolved), vec![(0x12, &[9][..])]);

    let fresh_bytes = sig_bytes(&[]);
    let (result, _) = run_on(&[a, b], &sig_slices(), &fresh_bytes, false, scan);
    assert_eq!(errors(result), vec![overlap("b", "a", 0x12)]);
}

#[test]
fn already_applied_in_one_slice_applies_in_the_other() {
    let (bytes, slices) = mapped_fat(&[], &[]);
    let second = slices[1].range.start;
    let (bytes, slices) = {
        let mut bytes = bytes;
        bytes[second + 0x3010..second + 0x3012].copy_from_slice(&[1, 2]);
        (bytes, slices)
    };
    let p = patch("p", expecting(at(BYTRA + 0x10, &[1, 2]), &[0, 0]));
    let resolved = ok(only_address(&[p], &bytes, &slices));
    assert_eq!(
        resolved.report.entries,
        vec![
            entry("p", Arch::Arm64, applied(1)),
            entry("p", Arch::X86_64, Status::AlreadyApplied),
        ]
    );
    assert_eq!(writes(&resolved), vec![(0x4000 + 0x3010, &[1, 2][..])]);
}

#[test]
fn mismatch_in_one_slice_fails_the_patch_and_names_only_that_slice() {
    let (bytes, slices) = mapped_fat(&[], &[(0x3010, &[5, 5])]);
    let p = patch("p", expecting(at(BYTRA + 0x10, &[1, 2]), &[0, 0]));
    assert_eq!(
        errors(only_address(&[p], &bytes, &slices)),
        vec![error(
            "p",
            Some(Arch::X86_64),
            mismatch(0x8000 + 0x3010, &[0, 0], &[5, 5])
        )]
    );
}

#[test]
fn address_errors_come_per_patch_before_the_overlaps() {
    let (bytes, slices) = mapped_thin(&[(0x3010, &[5, 5])]);
    let patches = [
        patch("a", expecting(at(BYTRA + 0x10, &[1, 2]), &[0, 0])),
        patch("b", at(BASE + 0x4000, &[1])),
        patch("c", at(BYTRA + 0x80, &[1, 1, 1, 1])),
        patch("d", at(BYTRA + 0x82, &[2, 2])),
    ];
    assert_eq!(
        errors(only_address(&patches, &bytes, &slices)),
        vec![
            arm64_error("a", mismatch(0x3010, &[0, 0], &[5, 5])),
            arm64_error(
                "b",
                PatchErrorKind::Unmapped {
                    address: BASE + 0x4000
                }
            ),
            overlap("d", "c", 0x3082),
        ]
    );
}

#[test]
fn only_signature_scopes_are_scanned() {
    let (bytes, slices) = mapped_thin(&[]);
    let scope = any();
    let patches = [
        patch("addr", at(BYTRA + 0x10, &[1])),
        patch("sig", variant(scope, "p0")),
    ];
    let (result, calls) = run_on(&patches, &slices, &bytes, false, |_, _| {
        hits(&[("p0", 0x20)])
    });
    let resolved = ok(result);
    assert_eq!(calls, vec![(ptr::from_ref(scope), vec![0])]);
    assert_eq!(
        resolved.report.entries,
        vec![
            entry("addr", Arch::Arm64, applied(1)),
            entry("sig", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(
        writes(&resolved),
        vec![(0x20, &[0x90][..]), (0x3010, &[1][..])]
    );
}

#[test]
fn address_patch_selecting_no_slice_is_not_applicable() {
    let (bytes, slices) = mapped_thin(&[]);
    let p = patch("p", selecting(at(BYTRA, &[1]), Select::Exact(Arch::Arm64e)));
    assert_eq!(
        errors(only_address(&[p], &bytes, &slices)),
        vec![error("p", None, PatchErrorKind::NotApplicable)]
    );
}

// Variants of one patch: the most specific one that selects a slice serves it.

fn serving_index(variants: &'static [Variant], arch: Arch) -> Option<usize> {
    let served = serving(variants, arch)?;
    Some(
        variants
            .iter()
            .position(|candidate| ptr::eq(candidate, served))
            .expect("serving returns one of the variants it was given"),
    )
}

fn marked(select: Select, mark: u8) -> Variant {
    selecting(at(0, Vec::leak(vec![mark])), select)
}

fn ranked(selects: &[Select]) -> &'static [Variant] {
    let variants = selects
        .iter()
        .zip(1..)
        .map(|(&select, mark)| marked(select, mark))
        .collect::<Vec<_>>();
    Vec::leak(variants)
}

const ARM64_FAMILY: Select = Select::Family(Family::Arm64);
const X86_64_FAMILY: Select = Select::Family(Family::X86_64);

#[test]
fn serving_prefers_exact_over_family_over_any_in_every_declaration_order() {
    let tiers = [Select::Any, ARM64_FAMILY, Select::Exact(Arch::Arm64e)];
    let orders: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for order in orders {
        let selects: Vec<Select> = order.iter().map(|&tier| tiers[tier]).collect();
        let variants = ranked(&selects);
        let position = |tier: usize| order.iter().position(|&placed| placed == tier);
        assert_eq!(
            serving_index(variants, Arch::Arm64e),
            position(2),
            "{order:?}"
        );
        assert_eq!(
            serving_index(variants, Arch::Arm64),
            position(1),
            "{order:?}"
        );
        assert_eq!(
            serving_index(variants, Arch::X86_64),
            position(0),
            "{order:?}"
        );
    }
}

#[test]
fn serving_skips_a_more_specific_variant_of_another_arch() {
    let variants = ranked(&[
        Select::Exact(Arch::Arm64eX1),
        ARM64_FAMILY,
        Select::Exact(Arch::X86_64h),
    ]);
    let cases = [
        (Arch::Arm64, Some(1)),
        (Arch::Arm64e, Some(1)),
        (Arch::Arm64eX1, Some(0)),
        (ARM64_OTHER, Some(1)),
        (Arch::X86_64, None),
        (Arch::X86_64h, Some(2)),
    ];
    for (arch, expected) in cases {
        assert_eq!(serving_index(variants, arch), expected, "{arch}");
    }
}

#[test]
fn serving_tells_the_two_subtypes_of_one_family_apart() {
    let variants = ranked(&[
        Select::Exact(Arch::Arm64eX1),
        Select::Exact(Arch::Arm64e),
        ARM64_FAMILY,
    ]);
    assert_eq!(serving_index(variants, Arch::Arm64eX1), Some(0));
    assert_eq!(serving_index(variants, Arch::Arm64e), Some(1));
    assert_eq!(serving_index(variants, Arch::Arm64), Some(2));
}

#[test]
fn serving_takes_an_unnamed_subtype_as_exact_only_for_a_variant_naming_it() {
    let variants = ranked(&[ARM64_FAMILY, Select::Exact(ARM64_OTHER)]);
    assert_eq!(serving_index(variants, ARM64_OTHER), Some(1));
    assert_eq!(serving_index(variants, Arch::Arm64), Some(0));
}

#[test]
fn serving_takes_the_x86_64_family_below_its_haswell_subtype() {
    let variants = ranked(&[X86_64_FAMILY, Select::Exact(Arch::X86_64h)]);
    assert_eq!(serving_index(variants, Arch::X86_64h), Some(1));
    assert_eq!(serving_index(variants, Arch::X86_64), Some(0));
    assert_eq!(serving_index(variants, Arch::Arm64), None);
}

#[test]
fn serving_is_none_when_no_variant_selects_the_arch() {
    let cases: [(&[Select], Arch); 4] = [
        (&[], Arch::Arm64),
        (&[Select::Exact(Arch::Arm64e)], Arch::Arm64),
        (&[X86_64_FAMILY, Select::Exact(Arch::X86_64h)], Arch::Arm64e),
        (&[Select::Exact(ARM64_OTHER)], Arch::Arm64),
    ];
    for (selects, arch) in cases {
        assert_eq!(
            serving_index(ranked(selects), arch),
            None,
            "{selects:?} on {arch}"
        );
    }
}

#[test]
fn serving_a_lone_variant_that_selects_returns_it() {
    let variants = ranked(&[Select::Any]);
    let served = serving(variants, Arch::X86_64h).unwrap();
    assert!(ptr::eq(served, &variants[0]));
}

// Two variants over their own scopes; rule `a` writes `A` at +0x10 and rule `b` writes `B` at +0x20.
const A: &[u8] = &[0xaa];
const B: &[u8] = &[0xbb];

fn tagged(scope: &'static Scope, rule: &'static str, data: &'static [u8]) -> Variant {
    Sig {
        data,
        ..variant(scope, rule)
    }
    .into()
}

fn arm_slices() -> Vec<Slice> {
    vec![
        Slice::new(Arch::Arm64, 0..0x1000),
        Slice::new(Arch::Arm64e, 0x1000..0x2000),
        Slice::new(Arch::Arm64eX1, 0x2000..0x3000),
    ]
}

fn ab_hits(slices: &[Slice], index: usize) -> Scan {
    let start = slices[index].range.start;
    hits(&[("a", start + 0x10), ("b", start + 0x20)])
}

#[test]
fn each_slice_resolves_through_its_serving_variant_only() {
    let family = scope(ARM64_FAMILY, Area::Whole);
    let subtype = exact(Arch::Arm64eX1);
    let slices = arm_slices();
    let p = patch_of("p", vec![tagged(family, "a", A), tagged(subtype, "b", B)]);
    let (result, calls) = run(&[p], &slices, false, |_, index| ab_hits(&slices, index));
    let resolved = ok(result);

    assert_eq!(
        resolved.report.entries,
        vec![
            entry("p", Arch::Arm64, applied(1)),
            entry("p", Arch::Arm64e, applied(1)),
            entry("p", Arch::Arm64eX1, applied(1)),
        ]
    );
    assert_eq!(writes(&resolved), vec![(0x10, A), (0x1010, A), (0x2020, B)]);
    assert_eq!(
        calls,
        vec![
            (ptr::from_ref(family), vec![0, 1]),
            (ptr::from_ref(subtype), vec![2]),
        ]
    );
}

#[test]
fn declaration_order_does_not_change_the_serving_variant() {
    let family = scope(ARM64_FAMILY, Area::Whole);
    let subtype = exact(Arch::Arm64eX1);
    let slices = arm_slices();
    let p = patch_of("p", vec![tagged(subtype, "b", B), tagged(family, "a", A)]);
    let (result, calls) = run(&[p], &slices, false, |_, index| ab_hits(&slices, index));
    let resolved = ok(result);

    assert_eq!(writes(&resolved), vec![(0x10, A), (0x1010, A), (0x2020, B)]);
    assert_eq!(resolved.report.entries.len(), 3);
    let mut scanned: Vec<_> = calls.into_iter().map(|(_, indices)| indices).collect();
    scanned.sort();
    assert_eq!(scanned, vec![vec![0, 1], vec![2]]);
}

#[test]
fn variants_hitting_one_offset_with_different_bytes_do_not_overlap_when_one_serves() {
    let family = scope(ARM64_FAMILY, Area::Whole);
    let subtype = exact(Arch::Arm64e);
    let slices = vec![Slice::new(Arch::Arm64e, 0..0x1000)];
    let p = patch_of("p", vec![tagged(family, "a", A), tagged(subtype, "b", B)]);
    let (result, _) = run(&[p], &slices, false, |_, _| {
        hits(&[("a", 0x10), ("b", 0x10)])
    });
    let resolved = ok(result);
    assert_eq!(writes(&resolved), vec![(0x10, B)]);
    assert_eq!(
        resolved.report.entries,
        vec![entry("p", Arch::Arm64e, applied(1))]
    );
}

#[test]
fn a_scope_serving_no_slice_is_not_scanned_even_though_it_selects_one() {
    let cases: [(&str, Select, Select); 3] = [
        (
            "family under exact",
            ARM64_FAMILY,
            Select::Exact(Arch::Arm64e),
        ),
        ("any under exact", Select::Any, Select::Exact(Arch::Arm64e)),
        ("any under family", Select::Any, ARM64_FAMILY),
    ];
    for (case, shadowed, serving) in cases {
        let under = scope(shadowed, Area::Whole);
        let over = scope(serving, Area::Whole);
        let slices = vec![Slice::new(Arch::Arm64e, 0..0x1000)];
        let p = patch_of("p", vec![tagged(under, "a", A), tagged(over, "b", B)]);
        let (result, calls) = run(&[p], &slices, false, |scope, index| {
            assert!(
                ptr::eq(scope, over),
                "{case}: the shadowed scope was scanned"
            );
            ab_hits(&slices, index)
        });
        let resolved = ok(result);
        assert_eq!(calls, vec![(ptr::from_ref(over), vec![0])], "{case}");
        assert_eq!(writes(&resolved), vec![(0x20, B)], "{case}");
    }
}

#[test]
fn a_scope_is_scanned_on_the_union_of_the_slices_its_variants_serve_across_patches() {
    let shared = scope(ARM64_FAMILY, Area::Whole);
    let subtype = exact(Arch::Arm64e);
    let slices = vec![
        Slice::new(Arch::Arm64, 0..0x1000),
        Slice::new(Arch::Arm64e, 0x1000..0x2000),
    ];
    let narrowed = patch_of(
        "narrowed",
        vec![tagged(shared, "a", A), tagged(subtype, "b", B)],
    );
    let whole = patch_of("whole", vec![tagged(shared, "a", A)]);

    let (result, calls) = run(&[narrowed], &slices, false, |_, index| {
        ab_hits(&slices, index)
    });
    ok(result);
    assert_eq!(
        calls,
        vec![
            (ptr::from_ref(shared), vec![0]),
            (ptr::from_ref(subtype), vec![1]),
        ]
    );

    let (result, calls) = run(&[narrowed, whole], &slices, false, |_, index| {
        ab_hits(&slices, index)
    });
    ok(result);
    assert_eq!(
        calls,
        vec![
            (ptr::from_ref(shared), vec![0, 1]),
            (ptr::from_ref(subtype), vec![1]),
        ]
    );
}

#[test]
fn a_slice_no_variant_selects_gets_no_entry_and_no_error() {
    let only = exact(Arch::Arm64e);
    let slices = arm_slices();
    let p = patch_of(
        "p",
        vec![tagged(only, "a", A), tagged(exact(Arch::X86_64h), "b", B)],
    );
    let (result, calls) = run(&[p], &slices, false, |_, index| ab_hits(&slices, index));
    let resolved = ok(result);
    assert_eq!(
        resolved.report.entries,
        vec![entry("p", Arch::Arm64e, applied(1))]
    );
    assert_eq!(writes(&resolved), vec![(0x1010, A)]);
    assert_eq!(calls, vec![(ptr::from_ref(only), vec![1])]);
}

#[test]
fn patch_whose_variants_select_no_slice_is_not_applicable_and_scans_nothing() {
    let p = patch_of(
        "p",
        vec![
            tagged(exact(Arch::X86_64h), "a", A),
            tagged(scope(X86_64_FAMILY, Area::Whole), "b", B),
        ],
    );
    let (result, calls) = run(&[p], &thin(), false, |_, _| unreachable!());
    assert_eq!(
        errors(result),
        vec![error("p", None, PatchErrorKind::NotApplicable)]
    );
    assert!(calls.is_empty());
}

#[test]
fn shadowed_variant_errors_are_never_raised() {
    let strict = Sig {
        matches: Matches::Exactly(5),
        data: A,
        ..variant(scope(ARM64_FAMILY, Area::Whole), "a")
    };
    let p = patch_of(
        "p",
        vec![strict.into(), tagged(exact(Arch::Arm64e), "b", B)],
    );
    let slices = vec![Slice::new(Arch::Arm64e, 0..0x1000)];
    let (result, _) = run(&[p], &slices, false, |_, index| ab_hits(&slices, index));
    ok(result);
}

#[test]
fn a_failing_serving_variant_does_not_fall_back_to_the_family_one() {
    let strict = Sig {
        matches: Matches::Exactly(2),
        data: B,
        ..variant(exact(Arch::Arm64eX1), "b")
    };
    let slices = arm_slices();
    let p = patch_of(
        "p",
        vec![
            tagged(scope(ARM64_FAMILY, Area::Whole), "a", A),
            strict.into(),
        ],
    );
    let (result, _) = run(&[p], &slices, false, |_, index| ab_hits(&slices, index));
    assert_eq!(
        errors(result),
        vec![error(
            "p",
            Some(Arch::Arm64eX1),
            PatchErrorKind::MatchCount {
                expected: Matches::Exactly(2),
                found: 1
            }
        )]
    );
}

#[test]
fn skip_applies_to_the_serving_variant_and_does_not_fall_back() {
    let slices = vec![Slice::new(Arch::Arm64e, 0..0x1000)];
    let p = patch_of(
        "p",
        vec![
            tagged(scope(ARM64_FAMILY, Area::Whole), "a", A),
            tagged(exact(Arch::Arm64e), "absent", B),
        ],
    );
    let (result, _) = run(&[p], &slices, true, |_, index| ab_hits(&slices, index));
    let resolved = ok(result);
    assert_eq!(
        resolved.report.entries,
        vec![entry("p", Arch::Arm64e, Status::Skipped)]
    );
    assert!(resolved.writes.is_empty());
}

#[test]
fn a_missing_area_of_the_serving_variant_is_reported_on_its_slice_only() {
    let family = scope(ARM64_FAMILY, Area::Whole);
    let subtype = scope(
        Select::Exact(Arch::Arm64eX1),
        Area::Places(&[Place::Segment("__TEXT")]),
    );
    let slices = arm_slices();
    let p = patch_of("p", vec![tagged(family, "a", A), tagged(subtype, "b", B)]);
    let (result, _) = run(&[p], &slices, false, |scope, index| {
        if ptr::eq(scope, subtype) {
            Scan::Missing
        } else {
            ab_hits(&slices, index)
        }
    });
    assert_eq!(
        errors(result),
        vec![error(
            "p",
            Some(Arch::Arm64eX1),
            PatchErrorKind::ScopeMissing {
                scope: "__TEXT".to_owned()
            }
        )]
    );
}

#[test]
fn address_variants_serve_by_specificity_through_their_own_slice_map() {
    let (bytes, slices) = mapped_fat(&[], &[]);
    let (first, second) = (slices[0].range.start as u64, slices[1].range.start as u64);
    let p = patch_of(
        "p",
        vec![
            selecting(at(0x42, &[1]), Select::Family(Family::Arm64)),
            selecting(at(BYTRA + 0x10, &[2]), Select::Exact(Arch::Arm64)),
            selecting(at(BASE + 0x100, &[3]), Select::Any),
        ],
    );
    let resolved = ok(only_address(&[p], &bytes, &slices));
    assert_eq!(
        resolved.report.entries,
        vec![
            entry("p", Arch::Arm64, applied(1)),
            entry("p", Arch::X86_64, applied(1)),
        ]
    );
    assert_eq!(
        writes(&resolved),
        vec![(first + 0x3010, &[2][..]), (second + 0x100, &[3][..])]
    );
}

#[test]
fn signature_and_address_variants_of_one_patch_serve_different_slices() {
    let (bytes, slices) = mapped_fat(&[], &[]);
    let (first, second) = (slices[0].range.start as u64, slices[1].range.start as u64);
    let family = scope(Select::Family(Family::X86_64), Area::Whole);
    let p = patch_of(
        "p",
        vec![
            selecting(at(BYTRA + 0x10, &[2]), Select::Family(Family::Arm64)),
            tagged(family, "a", A),
        ],
    );
    let (result, calls) = run_on(&[p], &slices, &bytes, false, |_, index| {
        hits(&[("a", slices[index].range.start + 0x30)])
    });
    let resolved = ok(result);
    assert_eq!(calls, vec![(ptr::from_ref(family), vec![1])]);
    assert_eq!(
        writes(&resolved),
        vec![(first + 0x3010, &[2][..]), (second + 0x30, A)]
    );
}

#[test]
fn expect_and_already_applied_are_judged_by_the_serving_variant() {
    let (bytes, slices) = mapped_fat(&[], &[(0x1000, &[9])]);
    let first = slices[0].range.start as u64;
    let p = patch_of(
        "p",
        vec![
            expecting(selecting(at(BASE + 0x1000, &[1]), Select::Any), &[0]),
            expecting(
                selecting(at(BASE + 0x1000, &[9]), Select::Exact(Arch::X86_64)),
                &[0],
            ),
        ],
    );
    let resolved = ok(only_address(&[p], &bytes, &slices));
    assert_eq!(
        resolved.report.entries,
        vec![
            entry("p", Arch::Arm64, applied(1)),
            entry("p", Arch::X86_64, Status::AlreadyApplied),
        ]
    );
    assert_eq!(writes(&resolved), vec![(first + 0x1000, &[1][..])]);
}

// Composites: `expand` flattens groups into distinct leaves; `resolve` skips and fails by the composite rules.
fn grp(name: &'static str, leaves: &[&'static Patch]) -> &'static Patch {
    Box::leak(Box::new(group(name, Vec::leak(leaves.to_vec()))))
}

// Leaves of equal name are structurally equal: same name, same variant over an equal scope.
fn plain(name: &'static str) -> &'static Patch {
    patch(name, variant(any(), "p0"))
}

type Leaves = Vec<(&'static str, bool)>;
type Groups = Vec<(&'static str, Vec<usize>)>;

fn shape(expanded: &Expanded<'_>) -> (Leaves, Groups) {
    (
        expanded
            .leaves
            .iter()
            .map(|leaf| (leaf.patch.name, leaf.direct))
            .collect(),
        expanded
            .groups
            .iter()
            .map(|group| (group.patch.name, group.leaves.clone()))
            .collect(),
    )
}

#[test]
fn expanding_nothing_gives_nothing() {
    let (leaves, groups) = shape(&expand(&[]));
    assert!(leaves.is_empty());
    assert!(groups.is_empty());
}

#[test]
fn leaves_alone_expand_to_themselves_directly_in_request_order() {
    let patches = [plain("b"), plain("a"), plain("c")];
    let expanded = expand(&patches);
    assert_eq!(
        shape(&expanded),
        (vec![("b", true), ("a", true), ("c", true)], vec![])
    );
    assert!(ptr::eq(expanded.leaves[0].variants, only_slice(patches[0])));
}

fn only_slice(patch: &Patch) -> &'static [Variant] {
    match patch.body {
        Body::Leaf(variants) => variants,
        Body::Group(_) => panic!("not a leaf"),
    }
}

#[test]
fn a_group_expands_to_its_leaves_which_are_not_direct() {
    let g = grp("g", &[plain("a"), plain("b")]);
    assert_eq!(
        shape(&expand(&[g])),
        (vec![("a", false), ("b", false)], vec![("g", vec![0, 1])])
    );
}

#[test]
fn a_group_expands_in_place_among_other_requests() {
    let g = grp("g", &[plain("a"), plain("b")]);
    let patches = [plain("x"), g, plain("y")];
    assert_eq!(
        shape(&expand(&patches)),
        (
            vec![("x", true), ("a", false), ("b", false), ("y", true)],
            vec![("g", vec![1, 2])]
        )
    );
}

#[test]
fn a_leaf_requested_before_its_group_is_direct_and_listed_once() {
    let g = grp("g", &[plain("a"), plain("b")]);
    assert_eq!(
        shape(&expand(&[plain("a"), g])),
        (vec![("a", true), ("b", false)], vec![("g", vec![0, 1])])
    );
}

#[test]
fn a_leaf_requested_after_its_group_is_still_direct() {
    let g = grp("g", &[plain("a"), plain("b")]);
    assert_eq!(
        shape(&expand(&[g, plain("a")])),
        (vec![("a", true), ("b", false)], vec![("g", vec![0, 1])])
    );
}

#[test]
fn a_group_whose_leaves_are_all_requested_makes_them_all_direct() {
    let g = grp("g", &[plain("a"), plain("b")]);
    assert_eq!(
        shape(&expand(&[plain("a"), plain("b"), g])),
        (vec![("a", true), ("b", true)], vec![("g", vec![0, 1])])
    );
}

#[test]
fn groups_sharing_a_leaf_list_it_once_and_both_point_at_it() {
    let first = grp("first", &[plain("a"), plain("b")]);
    let second = grp("second", &[plain("b"), plain("c")]);
    assert_eq!(
        shape(&expand(&[first, second])),
        (
            vec![("a", false), ("b", false), ("c", false)],
            vec![("first", vec![0, 1]), ("second", vec![1, 2])]
        )
    );
}

#[test]
fn groups_are_listed_in_request_order() {
    let first = grp("first", &[plain("a")]);
    let second = grp("second", &[plain("b")]);
    let (_, groups) = shape(&expand(&[second, first]));
    assert_eq!(groups, vec![("second", vec![0]), ("first", vec![1])]);
}

#[test]
fn leaves_are_told_apart_by_structure_not_by_address() {
    let one = plain("a");
    let other = plain("a");
    assert!(!ptr::eq(one, other));
    let (leaves, _) = shape(&expand(&[one, grp("g", &[other])]));
    assert_eq!(leaves, vec![("a", true)]);
}

#[test]
fn leaves_of_one_name_but_another_body_stay_distinct() {
    let changed = patch(
        "a",
        Sig {
            data: &[7],
            ..variant(any(), "p0")
        },
    );
    let (leaves, _) = shape(&expand(&[plain("a"), grp("g", &[changed])]));
    assert_eq!(leaves, vec![("a", true), ("a", false)]);
}

fn x86_thin() -> Vec<Slice> {
    vec![Slice::new(Arch::X86_64, 0..0x1000)]
}

fn abc_hits(slices: &[Slice], index: usize) -> Scan {
    let start = slices[index].range.start;
    hits(&[
        ("a", start + 0x10),
        ("b", start + 0x20),
        ("c", start + 0x30),
    ])
}

fn arm_only(name: &'static str) -> &'static Patch {
    patch(name, variant(exact(Arch::Arm64), name))
}

fn anywhere(name: &'static str) -> &'static Patch {
    patch(name, variant(any(), name))
}

fn run_abc(patches: &[&Patch], slices: &[Slice]) -> (Result<Resolved, Vec<PatchError>>, Calls) {
    run(patches, slices, false, |_, index| abc_hits(slices, index))
}

#[test]
fn a_leaf_reached_only_through_a_group_is_skipped_without_entry_error_or_scan() {
    let (a, b) = (arm_only("a"), anywhere("b"));
    let (result, calls) = run_abc(&[grp("g", &[a, b])], &x86_thin());
    let resolved = ok(result);

    assert_eq!(
        resolved.report.entries,
        vec![entry("b", Arch::X86_64, applied(1))]
    );
    assert_eq!(writes(&resolved), vec![(0x20, &[0x90][..])]);
    assert_eq!(
        calls,
        vec![(ptr::from_ref(scope_of(only_variant(b))), vec![0])]
    );
}

#[test]
fn a_direct_leaf_that_selects_no_slice_fails_even_when_a_group_holds_it() {
    let (a, b) = (arm_only("a"), anywhere("b"));
    let g = grp("g", &[a, b]);
    for request in [[g, a], [a, g]] {
        let (result, _) = run_abc(&request, &x86_thin());
        assert_eq!(
            errors(result),
            vec![error("a", None, PatchErrorKind::NotApplicable)]
        );
    }
}

#[test]
fn a_group_with_no_applicable_leaf_fails_by_its_own_name_without_scanning() {
    let g = grp("g", &[arm_only("a"), arm_only("b")]);
    let (result, calls) = run(&[g], &x86_thin(), false, |_, _| unreachable!());
    assert_eq!(
        errors(result),
        vec![error("g", None, PatchErrorKind::NotApplicable)]
    );
    assert!(calls.is_empty());
}

#[test]
fn a_group_with_no_slice_to_apply_to_at_all_fails() {
    let g = grp("g", &[anywhere("a")]);
    let (result, _) = run(&[g], &[], false, |_, _| unreachable!());
    assert_eq!(
        errors(result),
        vec![error("g", None, PatchErrorKind::NotApplicable)]
    );
}

#[test]
fn groups_with_no_applicable_leaf_fail_in_request_order() {
    let first = grp("first", &[arm_only("a")]);
    let second = grp("second", &[arm_only("b")]);
    let (result, _) = run_abc(&[second, first], &x86_thin());
    assert_eq!(
        errors(result),
        vec![
            error("second", None, PatchErrorKind::NotApplicable),
            error("first", None, PatchErrorKind::NotApplicable),
        ]
    );
}

#[test]
fn a_group_fails_after_the_errors_of_the_leaves() {
    let g = grp("g", &[arm_only("a")]);
    let c = anywhere("missing");
    let (result, _) = run_abc(&[g, c], &x86_thin());
    assert_eq!(
        errors(result),
        vec![
            error(
                "missing",
                Some(Arch::X86_64),
                PatchErrorKind::MatchCount {
                    expected: Matches::All,
                    found: 0
                }
            ),
            error("g", None, PatchErrorKind::NotApplicable),
        ]
    );
}

#[test]
fn a_failing_applicable_leaf_is_the_only_error_of_its_group() {
    let g = grp("g", &[arm_only("a"), anywhere("missing")]);
    let (result, _) = run_abc(&[g], &x86_thin());
    assert_eq!(
        errors(result),
        vec![error(
            "missing",
            Some(Arch::X86_64),
            PatchErrorKind::MatchCount {
                expected: Matches::All,
                found: 0
            }
        )]
    );
}

#[test]
fn a_leaf_whose_scope_is_missing_still_makes_its_group_applicable() {
    let g = grp("g", &[arm_only("a"), anywhere("b")]);
    let (result, _) = run(&[g], &x86_thin(), false, |_, _| Scan::Missing);
    assert_eq!(
        errors(result),
        vec![error(
            "b",
            Some(Arch::X86_64),
            PatchErrorKind::ScopeMissing {
                scope: "(whole slice)".to_owned()
            }
        )]
    );
}

#[test]
fn a_leaf_skipped_for_no_match_still_makes_its_group_applicable() {
    let g = grp("g", &[arm_only("a"), anywhere("b")]);
    let (result, _) = run(&[g], &x86_thin(), true, |_, _| hits(&[]));
    assert_eq!(
        ok(result).report.entries,
        vec![entry("b", Arch::X86_64, Status::Skipped)]
    );
}

#[test]
fn an_already_applied_leaf_still_makes_its_group_applicable() {
    let b = patch("b", expecting_sig(0, &[1], &[0]));
    let g = grp("g", &[arm_only("a"), b]);
    let mut bytes = sig_bytes(&[]);
    bytes[0x10] = 1;
    let (result, _) = run_on(&[g], &x86_thin(), &bytes, false, |_, _| {
        hits(&[("p0", 0x10)])
    });
    let resolved = ok(result);
    assert_eq!(
        resolved.report.entries,
        vec![entry("b", Arch::X86_64, Status::AlreadyApplied)]
    );
    assert!(resolved.writes.is_empty());
}

#[test]
fn a_leaf_shared_by_groups_and_requested_directly_resolves_and_scans_once() {
    let (a, b, c) = (anywhere("a"), anywhere("b"), anywhere("c"));
    let patches = [grp("first", &[a, b]), grp("second", &[b, c]), b];
    let (result, calls) = run_abc(&patches, &thin());
    let resolved = ok(result);

    assert_eq!(
        resolved.report.entries,
        vec![
            entry("a", Arch::Arm64, applied(1)),
            entry("b", Arch::Arm64, applied(1)),
            entry("c", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(resolved.writes.len(), 3);
    assert_eq!(calls.len(), 3);
}

#[test]
fn leaves_of_one_group_on_one_scope_scan_it_once() {
    let shared = any();
    let g = grp(
        "g",
        &[
            patch("a", variant(shared, "a")),
            patch("b", variant(shared, "b")),
        ],
    );
    let (result, calls) = run_abc(&[g], &thin());
    ok(result);
    assert_eq!(calls, vec![(ptr::from_ref(shared), vec![0])]);
}

#[test]
fn entries_list_the_leaves_in_expanded_order_by_slice() {
    let g = grp("g", &[anywhere("a"), anywhere("b")]);
    let patches = [anywhere("c"), g];
    let (result, _) = run_abc(&patches, &fat());
    assert_eq!(
        ok(result).report.entries,
        vec![
            entry("c", Arch::X86_64, applied(1)),
            entry("c", Arch::Arm64, applied(1)),
            entry("a", Arch::X86_64, applied(1)),
            entry("a", Arch::Arm64, applied(1)),
            entry("b", Arch::X86_64, applied(1)),
            entry("b", Arch::Arm64, applied(1)),
        ]
    );
}

#[test]
fn each_slice_of_a_fat_file_gets_the_leaves_of_a_group_that_serve_it() {
    let g = grp("g", &[arm_only("a"), anywhere("b")]);
    let (result, _) = run_abc(&[g], &fat());
    assert_eq!(
        ok(result).report.entries,
        vec![
            entry("a", Arch::Arm64, applied(1)),
            entry("b", Arch::X86_64, applied(1)),
            entry("b", Arch::Arm64, applied(1)),
        ]
    );
}

#[test]
fn overlapping_leaves_of_different_groups_fail_by_leaf_name() {
    let first = grp(
        "first",
        &[patch(
            "a",
            Sig {
                data: &[1, 1],
                ..variant(any(), "a")
            },
        )],
    );
    let second = grp(
        "second",
        &[patch(
            "b",
            Sig {
                data: &[2, 2],
                ..variant(any(), "b")
            },
        )],
    );
    let (result, _) = run(&[first, second], &thin(), false, |_, _| {
        hits(&[("a", 0x10), ("b", 0x11)])
    });
    assert_eq!(errors(result), vec![overlap("b", "a", 0x11)]);
}

#[test]
fn identical_writes_of_leaves_of_different_groups_are_merged() {
    let first = grp("first", &[anywhere("a")]);
    let second = grp("second", &[anywhere("b")]);
    let (result, _) = run(&[first, second], &thin(), false, |_, _| {
        hits(&[("a", 0x10), ("b", 0x10)])
    });
    let resolved = ok(result);
    assert_eq!(writes(&resolved), vec![(0x10, &[0x90][..])]);
    assert_eq!(resolved.report.entries.len(), 2);
}

#[test]
fn a_group_fails_after_the_overlaps_too() {
    let clash = |name, rule, data| {
        patch(
            name,
            Sig {
                data,
                ..variant(any(), rule)
            },
        )
    };
    let patches = [
        grp("g", &[arm_only("x")]),
        clash("a", "a", &[1, 1]),
        clash("b", "b", &[2, 2]),
    ];
    let (result, _) = run(&patches, &x86_thin(), false, |_, _| {
        hits(&[("a", 0x10), ("b", 0x11)])
    });
    assert_eq!(
        errors(result),
        vec![
            error(
                "b",
                Some(Arch::X86_64),
                PatchErrorKind::Overlap {
                    other: "a",
                    offset: 0x11
                }
            ),
            error("g", None, PatchErrorKind::NotApplicable),
        ]
    );
}

#[test]
fn an_empty_group_is_not_applicable() {
    let (result, calls) = run(&[grp("g", &[])], &thin(), false, |_, _| unreachable!());
    assert_eq!(
        errors(result),
        vec![error("g", None, PatchErrorKind::NotApplicable)]
    );
    assert!(calls.is_empty());
}

#[test]
fn a_leaf_listed_twice_in_a_group_is_indexed_once() {
    let g = grp("g", &[plain("a"), plain("a"), plain("b")]);
    assert_eq!(
        shape(&expand(&[g])),
        (vec![("a", false), ("b", false)], vec![("g", vec![0, 1])])
    );
}
