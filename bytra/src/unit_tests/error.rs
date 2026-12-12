use std::error::Error as _;
use std::io;
use std::path::PathBuf;

use super::{Error, PatchError, PatchErrorKind, byte_text, expected_count, signed_hex};
use crate::api::Matches;
use crate::macho::Arch;

fn error(patch: &'static str, arch: Option<Arch>, kind: PatchErrorKind) -> PatchError {
    PatchError { patch, arch, kind }
}

fn count(expected: Matches, found: usize) -> PatchErrorKind {
    PatchErrorKind::MatchCount { expected, found }
}

#[test]
fn patch_error_shows_patch_arch_and_kind() {
    let shown = error("nop_check", Some(Arch::Arm64e), count(Matches::All, 0)).to_string();
    assert_eq!(
        shown,
        "nop_check [arm64e]: found 0 matches, expected at least 1"
    );
}

#[test]
fn patch_error_without_arch_omits_the_brackets() {
    let shown = error("nop_check", None, PatchErrorKind::NotApplicable).to_string();
    assert_eq!(
        shown,
        "nop_check: no slice of the target matches the patch's arch"
    );
}

#[test]
fn patch_error_shows_an_unnamed_subtype() {
    let arch = Arch::Other {
        cpu_type: 0x0100_000c,
        cpu_subtype: 5,
    };
    let shown = error("p", Some(arch), PatchErrorKind::NotApplicable).to_string();
    assert!(shown.starts_with("p [arm64 (subtype 5)]: "), "{shown}");
}

#[test]
fn every_kind_renders_its_text() {
    let cases = [
        (
            PatchErrorKind::NotApplicable,
            "no slice of the target matches the patch's arch",
        ),
        (
            PatchErrorKind::ScopeMissing {
                scope: "__TEXT,__text | __TEXT,__const".to_owned(),
            },
            "`__TEXT,__text | __TEXT,__const` has no file bytes in the slice",
        ),
        (
            count(Matches::All, 0),
            "found 0 matches, expected at least 1",
        ),
        (
            count(Matches::First, 0),
            "found 0 matches, expected at least 1",
        ),
        (count(Matches::Exactly(2), 3), "found 3 matches, expected 2"),
        (
            PatchErrorKind::OutOfBounds { offset: 0x1f },
            "write at 0x1f falls outside the slice",
        ),
        (
            PatchErrorKind::OutOfBounds { offset: -0x10 },
            "write at -0x10 falls outside the slice",
        ),
        (
            PatchErrorKind::Overlap {
                other: "other_patch",
                offset: 0x1012,
            },
            "overlaps `other_patch` at 0x1012",
        ),
        (
            PatchErrorKind::Unmapped {
                address: 0x1_0010_0000,
            },
            "address 0x100100000 is not in a segment's file bytes",
        ),
        (
            PatchErrorKind::Unmapped { address: 0 },
            "address 0x0 is not in a segment's file bytes",
        ),
        (
            PatchErrorKind::ExpectMismatch {
                offset: 0x8000,
                expected: &[0x3f, 0, 0, 0],
                found: vec![0x40, 0, 0, 0],
            },
            "expected `3f 00 00 00` at 0x8000, found `40 00 00 00`",
        ),
        (
            PatchErrorKind::ExpectMismatch {
                offset: 0x10,
                expected: &[0xab],
                found: vec![0xcd],
            },
            "expected `ab` at 0x10, found `cd`",
        ),
    ];
    for (kind, text) in cases {
        assert_eq!(kind.to_string(), text, "{kind:?}");
    }
}

#[test]
fn list_of_no_errors_is_empty() {
    assert_eq!(PatchError::list(&[]), "");
}

#[test]
fn list_puts_one_error_per_line_without_a_trailing_newline() {
    let errors = [
        error("a", None, PatchErrorKind::NotApplicable),
        error(
            "b",
            Some(Arch::X86_64),
            PatchErrorKind::OutOfBounds { offset: -4 },
        ),
    ];
    assert_eq!(
        PatchError::list(&errors),
        "a: no slice of the target matches the patch's arch\n\
         b [x86_64]: write at -0x4 falls outside the slice"
    );
    assert_eq!(PatchError::list(&errors[..1]), errors[0].to_string());
}

#[test]
fn patches_error_lists_every_patch_error() {
    let errors = vec![
        error("a", Some(Arch::Arm64), count(Matches::Exactly(1), 2)),
        error("b", None, PatchErrorKind::NotApplicable),
    ];
    let expected = PatchError::list(&errors);
    assert_eq!(Error::Patches(errors).to_string(), expected);
}

#[test]
fn io_error_shows_the_path_and_keeps_the_cause_as_source() {
    let cause = io::Error::new(io::ErrorKind::PermissionDenied, "denied by the test");
    let failure = Error::Io {
        path: PathBuf::from("/tmp/target.bin"),
        source: cause,
    };
    assert_eq!(failure.to_string(), "/tmp/target.bin: I/O error");
    let source = failure.source().expect("the io error is the source");
    assert_eq!(source.to_string(), "denied by the test");
}

#[test]
fn expected_count_is_at_least_one_or_the_exact_number() {
    assert_eq!(expected_count(&Matches::All), "at least 1");
    assert_eq!(expected_count(&Matches::First), "at least 1");
    assert_eq!(expected_count(&Matches::Exactly(1)), "1");
    assert_eq!(expected_count(&Matches::Exactly(12)), "12");
}

#[test]
fn signed_hex_prefixes_the_sign_before_0x() {
    let cases = [
        (0, "0x0"),
        (0x1f, "0x1f"),
        (-0x10, "-0x10"),
        (i64::MAX, "0x7fffffffffffffff"),
        (i64::MIN, "-0x8000000000000000"),
    ];
    for (value, text) in cases {
        assert_eq!(signed_hex(value), text, "{value}");
    }
}

#[test]
fn byte_text_is_lower_case_hex_pairs_joined_by_one_space() {
    let cases: [(&[u8], &str); 5] = [
        (&[], ""),
        (&[0x00], "00"),
        (&[0xab], "ab"),
        (&[0x3f, 0x00, 0xFF, 0x0a], "3f 00 ff 0a"),
        (&[0x12, 0x34, 0x56], "12 34 56"),
    ];
    for (bytes, text) in cases {
        assert_eq!(byte_text(bytes), text, "{bytes:02x?}");
    }
}

#[test]
fn byte_text_cuts_after_sixteen_bytes_with_an_ellipsis() {
    let bytes: Vec<u8> = (0..32).collect();
    let sixteen = (0..16)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(byte_text(&bytes[..15]), sixteen[..sixteen.len() - 3]);
    assert_eq!(byte_text(&bytes[..16]), sixteen);
    assert_eq!(byte_text(&bytes[..17]), format!("{sixteen} …"));
    assert_eq!(byte_text(&bytes), format!("{sixteen} …"));
}

#[test]
fn a_long_mismatch_keeps_its_fields_whole_and_cuts_only_the_text() {
    let found: Vec<u8> = (0..20).collect();
    let kind = PatchErrorKind::ExpectMismatch {
        offset: 0x20,
        expected: &[0xaa; 18],
        found: found.clone(),
    };
    let text = kind.to_string();
    assert!(
        text.starts_with(&format!(
            "expected `{} …` at 0x20, found `00 01 02",
            ["aa"; 16].join(" ")
        )),
        "{text}"
    );
    assert!(text.ends_with("0e 0f …`"), "{text}");
    let PatchErrorKind::ExpectMismatch {
        expected,
        found: kept,
        ..
    } = kind
    else {
        unreachable!()
    };
    assert_eq!(expected.len(), 18);
    assert_eq!(kept, found);
}
