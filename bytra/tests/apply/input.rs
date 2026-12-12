//! What `apply` takes: one patch, several, collections, duplicates, none.

use std::{iter, ptr};

use bytra::__private::{Area, Select};
use bytra::{Arch, Error, Patch, PatchErrorKind, Patcher};

use crate::harness::*;
use crate::support::macho::{CPU_SUBTYPE_I386_ALL, CPU_TYPE_X86, thin32};
use crate::support::patches::*;

const DATA: &[u8] = &[0x11, 0x22];

// Two patches over the two halves of `SIG`: their writes touch different bytes.
fn left(name: &'static str) -> &'static Patch {
    single(name, spec("{ de ad }", &[1]))
}

fn right(name: &'static str) -> &'static Patch {
    single(name, spec("{ be ef }", &[2]))
}

#[test]
fn a_reference_to_a_patch_iterates_as_that_patch_alone() {
    let patch = left("p");
    let items: Vec<&Patch> = patch.into_iter().collect();
    assert_eq!(items.len(), 1);
    assert!(ptr::eq(items[0], patch));
}

#[test]
fn one_patch_applies_by_itself() {
    let run = run(&arm64(&[TEXT]), left("p"));
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(run.changed(), vec![TEXT]);
}

#[test]
fn an_array_of_patches_applies_each() {
    let run = run(&arm64(&[TEXT]), [left("a"), right("b")]);
    assert_eq!(
        run.entries(),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64, applied(1))
        ]
    );
    assert_eq!(&run.after[TEXT..TEXT + 4], &[1, 0xad, 2, 0xef]);
}

#[test]
fn a_vec_of_references_applies_each() {
    let run = run(&arm64(&[TEXT]), vec![left("a"), right("b")]);
    assert_eq!(
        run.entries(),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64, applied(1))
        ]
    );
}

#[test]
fn a_borrowed_vec_of_patches_applies_each() {
    let patches = vec![
        owned("a", vec![spec("{ de ad }", &[1]).variant()]),
        owned("b", vec![spec("{ be ef }", &[2]).variant()]),
    ];
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));

    let report = Patcher::target(&target).apply(&patches).unwrap();

    assert_eq!(
        entries(&report),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64, applied(1))
        ]
    );
    assert_eq!(&read(&target)[TEXT..TEXT + 4], &[1, 0xad, 2, 0xef]);
}

#[test]
fn a_borrowed_single_patch_applies() {
    let patch = owned("p", vec![spec(SIG_PATTERN, DATA).variant()]);
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));

    let report = Patcher::target(&target).apply(&patch).unwrap();

    assert_eq!(entries(&report), vec![("p", Arch::Arm64, applied(1))]);
}

#[test]
fn a_patch_given_twice_is_applied_once() {
    let patch = left("p");
    let run = run(&arm64(&[TEXT]), [patch, patch]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(run.changed(), vec![TEXT]);
}

#[test]
fn equal_patches_at_different_addresses_count_once() {
    let scope = scope(Select::Any, Area::Whole, &[("r0", SIG_PATTERN)]);
    let patches = [
        patch("p", vec![variant(scope, "r0")]),
        patch("p", vec![variant(scope, "r0")]),
    ];
    assert_eq!(patches[0], patches[1]);
    assert!(!ptr::eq(patches[0], patches[1]));

    let run = run(&arm64(&[TEXT]), patches);

    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
}

#[test]
fn duplicates_keep_the_first_occurrence_in_the_report() {
    let (a, b) = (left("a"), right("b"));
    let run = run(&arm64(&[TEXT]), [b, a, b, a, b]);
    assert_eq!(
        run.entries(),
        vec![
            ("b", Arch::Arm64, applied(1)),
            ("a", Arch::Arm64, applied(1))
        ]
    );
}

#[test]
fn patches_with_one_name_but_different_content_are_not_duplicates() {
    let run = run(
        &arm64(&[TEXT]),
        [
            single("p", spec(SIG_PATTERN, &[1, 1])),
            single("p", spec(SIG_PATTERN, &[2, 2])),
        ],
    );
    assert_eq!(
        run.failures(),
        vec![(
            "p",
            Some(Arch::Arm64),
            PatchErrorKind::Overlap {
                other: "p",
                offset: TEXT as u64
            }
        )]
    );
}

#[test]
fn no_patches_is_an_empty_report_and_an_untouched_file() {
    let run = run(&arm64(&[TEXT]), Vec::new());
    assert!(run.report().entries().is_empty());
    assert_eq!(run.after, run.before);
}

#[test]
fn an_empty_iterator_is_accepted() {
    let run = run(&arm64(&[]), iter::empty());
    assert!(run.report().entries().is_empty());
}

#[test]
fn no_patches_still_reads_the_target_as_a_mach_o_file() {
    let run = run(b"definitely not a Mach-O file", Vec::new());
    assert!(
        matches!(run.result, Err(Error::Format { .. })),
        "{:?}",
        run.result
    );
}

#[test]
fn no_patches_on_a_target_without_supported_slice_is_ok() {
    let run = run(
        &thin32(CPU_TYPE_X86, CPU_SUBTYPE_I386_ALL, 0x400),
        Vec::new(),
    );
    assert!(run.report().entries().is_empty());
}
