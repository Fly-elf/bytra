//! The info line `apply` logs on every call; debug and trace texts are free and not checked.

use std::path::Path;

use bytra::__private::{Area, Select};
use bytra::{Patch, Patcher};
use log::Level;

use crate::harness::*;
use crate::support::logger::{Captured, capture};
use crate::support::patches::*;

fn sig(name: &'static str) -> &'static Patch {
    single(name, spec(SIG_PATTERN, &[0x90]))
}

/// Records at info level or above, so a stray warn or error line fails the comparison too.
fn info_and_above(records: Vec<Captured>) -> Vec<(Level, String)> {
    records
        .into_iter()
        .filter(|record| record.level <= Level::Info)
        .map(|record| (record.level, record.message))
        .collect()
}

fn in_place(target: &Path, names: &str) -> Vec<(Level, String)> {
    vec![(
        Level::Info,
        format!("patching {} in place: {names}", target.display()),
    )]
}

fn into(target: &Path, out: &Path, names: &str) -> Vec<(Level, String)> {
    vec![(
        Level::Info,
        format!(
            "patching {} into {}: {names}",
            target.display(),
            out.display()
        ),
    )]
}

#[test]
fn an_in_place_run_logs_the_target_and_the_patch() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));
    let patch = sig("disable_update_check");

    let (result, records) = capture(|| Patcher::target(&target).apply(patch));

    result.unwrap();
    assert_eq!(
        info_and_above(records),
        in_place(&target, "disable_update_check")
    );
}

#[test]
fn a_run_with_out_logs_both_paths_and_the_patches_in_request_order() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT, DATA_CONST]));
    let out = sandbox.path("target.out");
    let patches = [
        single(
            "hide_banner",
            spec(SIG_PATTERN, &[0x90]).area(Area::Segments(&["__DATA"])),
        ),
        single(
            "disable_update_check",
            spec(SIG_PATTERN, &[0x90]).area(Area::Segments(&["__TEXT"])),
        ),
    ];

    let (result, records) = capture(|| Patcher::target(&target).out(&out).apply(patches));

    result.unwrap();
    assert_eq!(
        info_and_above(records),
        into(&target, &out, "hide_banner, disable_update_check")
    );
}

#[test]
fn skip_unmatched_leaves_the_info_line_unchanged() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[]));
    let patch = sig("disable_update_check");

    let (result, records) = capture(|| Patcher::target(&target).skip_unmatched().apply(patch));

    result.unwrap();
    assert_eq!(
        info_and_above(records),
        in_place(&target, "disable_update_check")
    );
}

#[test]
fn an_empty_patch_list_is_logged_as_no_patches() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[]));
    let out = sandbox.path("target.out");
    let none: [&Patch; 0] = [];

    let (result, records) = capture(|| Patcher::target(&target).apply(none));
    result.unwrap();
    assert_eq!(info_and_above(records), in_place(&target, "no patches"));

    let (result, records) = capture(|| Patcher::target(&target).out(&out).apply(none));
    result.unwrap();
    assert_eq!(info_and_above(records), into(&target, &out, "no patches"));
}

#[test]
fn duplicates_are_logged_once_at_their_first_occurrence() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT, DATA_CONST]));
    let a = single(
        "a",
        spec(SIG_PATTERN, &[0x90]).area(Area::Segments(&["__TEXT"])),
    );
    let b = single(
        "b",
        spec(SIG_PATTERN, &[0x90]).area(Area::Segments(&["__DATA"])),
    );

    let (_, records) = capture(|| Patcher::target(&target).apply([b, a, b, a, b]));

    assert_eq!(info_and_above(records), in_place(&target, "b, a"));
}

#[test]
fn equal_patches_at_different_addresses_are_logged_once() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));
    let scope = scope(Select::Any, Area::Whole, &[(RULE, SIG_PATTERN)]);
    let patches = [
        patch("p", vec![variant(scope, RULE)]),
        patch("p", vec![variant(scope, RULE)]),
    ];

    let (_, records) = capture(|| Patcher::target(&target).apply(patches));

    assert_eq!(info_and_above(records), in_place(&target, "p"));
}

#[test]
fn different_patches_sharing_a_name_are_both_logged() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));
    let patches = [
        single("p", spec(SIG_PATTERN, &[1, 1])),
        single("p", spec(SIG_PATTERN, &[2, 2])),
    ];

    let (_, records) = capture(|| Patcher::target(&target).apply(patches));

    assert_eq!(info_and_above(records), in_place(&target, "p, p"));
}

#[test]
fn the_info_line_is_logged_when_the_call_fails() {
    let sandbox = Sandbox::new();
    let missing = sandbox.path("missing");
    let not_macho = sandbox.file("not-macho", b"plain text, not a Mach-O file");
    let unmatched = sandbox.file("unmatched", &arm64(&[]));
    let out_in_missing_dir = sandbox.path("no-such-dir").join("out");
    let patch = sig("disable_update_check");

    let cases = [
        (
            "missing target",
            Patcher::target(&missing),
            in_place(&missing, "disable_update_check"),
        ),
        (
            "not a Mach-O file",
            Patcher::target(&not_macho),
            in_place(&not_macho, "disable_update_check"),
        ),
        (
            "unmatched patch",
            Patcher::target(&unmatched),
            in_place(&unmatched, "disable_update_check"),
        ),
        (
            "out in a missing directory",
            Patcher::target(&unmatched)
                .skip_unmatched()
                .out(&out_in_missing_dir),
            into(&unmatched, &out_in_missing_dir, "disable_update_check"),
        ),
    ];

    for (case, patcher, expected) in cases {
        let (result, records) = capture(|| patcher.apply(patch));
        assert!(result.is_err(), "{case}: the call succeeded");
        assert_eq!(info_and_above(records), expected, "{case}");
    }
}
