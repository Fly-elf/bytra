//! Errors: I/O, malformed targets, collected patch failures and the rules panic.

use std::{
    error::Error as _,
    fs, io,
    os::unix::fs::PermissionsExt,
    panic::{self, AssertUnwindSafe},
};

use bytra::__private::{Area, Place, Select};
use bytra::{Arch, Error, Matches, PatchErrorKind, Patcher};

use crate::harness::*;
use crate::support::macho::*;
use crate::support::patches::*;

const DATA: &[u8] = &[0x11, 0x22];

fn sig(name: &'static str) -> &'static bytra::Patch {
    single(name, spec(SIG_PATTERN, DATA))
}

fn io_parts(error: Error) -> (std::path::PathBuf, io::ErrorKind, String) {
    match error {
        Error::Io {
            ref path,
            ref source,
        } => (path.clone(), source.kind(), error.to_string()),
        other => panic!("expected Error::Io, got {other:?}"),
    }
}

fn format_parts(error: Error) -> (std::path::PathBuf, String, String) {
    match error {
        Error::Format {
            ref path,
            ref reason,
        } => (path.clone(), reason.clone(), error.to_string()),
        other => panic!("expected Error::Format, got {other:?}"),
    }
}

#[test]
fn a_missing_target_is_an_io_error_naming_it() {
    let sandbox = Sandbox::new();
    let target = sandbox.path("missing");

    let err = Patcher::target(&target).apply([sig("p")]).unwrap_err();

    assert!(err.source().is_some());
    let (path, kind, text) = io_parts(err);
    assert_eq!(path, target);
    assert_eq!(kind, io::ErrorKind::NotFound);
    assert_eq!(text, format!("{}: I/O error", target.display()));
}

#[test]
fn a_missing_target_with_out_is_still_the_targets_io_error_and_creates_nothing() {
    let sandbox = Sandbox::new();
    let target = sandbox.path("missing");
    let out = sandbox.path("out");

    let err = Patcher::target(&target)
        .out(&out)
        .apply([sig("p")])
        .unwrap_err();

    assert_eq!(io_parts(err).0, target);
    assert!(sandbox.names().is_empty());
}

#[test]
fn a_directory_as_target_is_an_io_error_naming_it() {
    let sandbox = Sandbox::new();
    let target = sandbox.path("dir");
    fs::create_dir(&target).unwrap();

    let err = Patcher::target(&target).apply([sig("p")]).unwrap_err();

    assert_eq!(io_parts(err).0, target);
}

#[test]
fn an_output_in_a_missing_directory_is_an_io_error_naming_the_output() {
    let sandbox = Sandbox::new();
    let bytes = arm64(&[TEXT]);
    let target = sandbox.file("target", &bytes);
    let out = sandbox.path("no-such-dir").join("out");

    let err = Patcher::target(&target)
        .out(&out)
        .apply([sig("p")])
        .unwrap_err();

    let (path, kind, _) = io_parts(err);
    assert_eq!(path, out);
    assert_eq!(kind, io::ErrorKind::NotFound);
    assert_eq!(read(&target), bytes);
    assert_eq!(sandbox.names(), ["target"]);
}

#[test]
fn an_output_that_cannot_be_replaced_is_an_io_error_naming_it_and_leaves_no_temporary_file() {
    let sandbox = Sandbox::new();
    let bytes = arm64(&[TEXT]);
    let target = sandbox.file("target", &bytes);
    let out = sandbox.path("out");
    fs::create_dir(&out).unwrap();

    let err = Patcher::target(&target)
        .out(&out)
        .apply([sig("p")])
        .unwrap_err();

    assert_eq!(io_parts(err).0, out);
    assert_eq!(read(&target), bytes);
    assert_eq!(sandbox.names(), ["out", "target"]);
}

#[test]
fn a_read_only_target_patched_in_place_is_an_io_error_naming_it() {
    let sandbox = Sandbox::new();
    let bytes = arm64(&[TEXT]);
    let target = sandbox.file("target", &bytes);
    fs::set_permissions(&target, fs::Permissions::from_mode(0o444)).unwrap();
    if fs::OpenOptions::new().write(true).open(&target).is_ok() {
        eprintln!("skipped: the file stays writable (running as root?)");
        return;
    }

    let err = Patcher::target(&target).apply([sig("p")]).unwrap_err();

    let (path, kind, _) = io_parts(err);
    assert_eq!(path, target);
    assert_eq!(kind, io::ErrorKind::PermissionDenied);
    assert_eq!(read(&target), bytes);
}

#[test]
fn a_read_only_target_can_still_be_patched_to_an_output() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));
    fs::set_permissions(&target, fs::Permissions::from_mode(0o444)).unwrap();
    let out = sandbox.path("out");

    let report = Patcher::target(&target)
        .out(&out)
        .apply([sig("p")])
        .unwrap();

    assert_eq!(report.entries().len(), 1);
    assert_eq!(&read(&out)[TEXT..TEXT + 2], DATA);
}

#[test]
fn a_target_that_is_not_mach_o_is_a_format_error_naming_it() {
    let cases: [(&str, &[u8]); 4] = [
        ("text", b"hello, this is not a Mach-O file at all"),
        ("empty", b""),
        ("three bytes", &[0xcf, 0xfa, 0xed]),
        (
            "unknown magic",
            &[0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0],
        ),
    ];
    for (case, bytes) in cases {
        let sandbox = Sandbox::new();
        let target = sandbox.file("target", bytes);

        let err = Patcher::target(&target).apply([sig("p")]).unwrap_err();

        let (path, reason, text) = format_parts(err);
        assert_eq!(path, target, "{case}");
        assert!(!reason.is_empty(), "{case}");
        assert_eq!(
            text,
            format!(
                "{}: not a supported Mach-O file: {reason}",
                target.display()
            ),
            "{case}"
        );
        assert_eq!(read(&target), bytes, "{case}");
    }
}

#[test]
fn a_malformed_mach_o_is_a_format_error() {
    let truncated = {
        let mut bytes = arm64(&[]);
        bytes.truncate(20);
        bytes
    };
    let segment_past_the_file = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, 0x1000)
        .segment("__TEXT", 0, 0x8000, vec![])
        .build();
    let (mut fat_bytes, _) = fat(&[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[][..])]);
    fat_bytes.truncate(0x4100);
    let cases = [
        ("truncated header", truncated),
        ("segment past the end of the file", segment_past_the_file),
        ("fat slice past the end of the file", fat_bytes),
    ];
    for (case, bytes) in cases {
        let sandbox = Sandbox::new();
        let target = sandbox.file("target", &bytes);

        let err = Patcher::target(&target).apply([sig("p")]).unwrap_err();

        assert_eq!(format_parts(err).0, target, "{case}");
        assert_eq!(read(&target), bytes, "{case}");
    }
}

#[test]
fn a_format_error_with_out_creates_nothing() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", b"not a Mach-O file");
    let out = sandbox.path("out");

    let err = Patcher::target(&target)
        .out(&out)
        .apply([sig("p")])
        .unwrap_err();

    assert!(matches!(err, Error::Format { .. }));
    assert_eq!(sandbox.names(), ["target"]);
}

#[test]
fn every_failing_patch_is_reported_in_patch_order_and_nothing_is_written() {
    let applies = sig("applies");
    let unmatched = single("unmatched", spec("{ 01 02 03 04 }", DATA));
    let never = single(
        "never",
        spec(SIG_PATTERN, DATA).select(Select::Exact(Arch::X86_64)),
    );
    let missing = single(
        "missing",
        spec(SIG_PATTERN, DATA).area(Area::Places(&[Place::Segment("__NOPE")])),
    );
    let outside = single("outside", spec(SIG_PATTERN, DATA).offset(-0x2000));

    let run = run(
        &arm64(&[TEXT]),
        [applies, unmatched, never, missing, outside],
    );

    assert_eq!(
        run.failures(),
        vec![
            ("unmatched", Some(Arch::Arm64), match_count(Matches::All, 0)),
            ("never", None, PatchErrorKind::NotApplicable),
            (
                "missing",
                Some(Arch::Arm64),
                PatchErrorKind::ScopeMissing {
                    scope: "__NOPE".to_owned()
                }
            ),
            (
                "outside",
                Some(Arch::Arm64),
                PatchErrorKind::OutOfBounds {
                    offset: TEXT as i64 - 0x2000
                }
            ),
        ]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn failures_come_per_patch_then_per_slice_in_file_order() {
    let slices = [
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &[][..]),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[][..]),
    ];
    let (bytes, _) = fat(&slices);

    let run = run(&bytes, [sig("b"), sig("a")]);

    assert_eq!(
        run.failures(),
        vec![
            ("b", Some(Arch::X86_64), match_count(Matches::All, 0)),
            ("b", Some(Arch::Arm64), match_count(Matches::All, 0)),
            ("a", Some(Arch::X86_64), match_count(Matches::All, 0)),
            ("a", Some(Arch::Arm64), match_count(Matches::All, 0)),
        ]
    );
}

#[test]
fn the_patches_error_prints_one_failure_per_line() {
    let never = single(
        "never",
        spec(SIG_PATTERN, DATA).select(Select::Exact(Arch::X86_64)),
    );
    let unmatched = single("unmatched", spec("{ 01 02 03 04 }", DATA));

    let run = run(&arm64(&[]), [never, unmatched]);

    let err = run.result.unwrap_err();
    assert_eq!(
        err.to_string(),
        "never: no slice of the target matches the patch's arch\n\
         unmatched [arm64]: found 0 matches, expected at least 1"
    );
}

#[test]
fn writes_that_overlap_without_being_identical_fail_the_run() {
    let first = single("first", spec(SIG_PATTERN, &[1, 1, 1, 1]));
    let second = single("second", spec("{ ad be }", &[2, 2, 2]).offset(0));

    let run = run(&arm64(&[TEXT]), [first, second]);

    assert_eq!(
        run.failures(),
        vec![(
            "second",
            Some(Arch::Arm64),
            PatchErrorKind::Overlap {
                other: "first",
                offset: TEXT as u64 + 1
            }
        )]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn two_matches_of_one_patch_that_overlap_name_the_patch_itself() {
    let image = image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .plant(TEXT, &[0x90; 3])
        .build();
    let run = run(&image, [single("p", spec("{ 90 90 }", &[1, 2, 3]))]);
    assert_eq!(
        run.failures(),
        vec![(
            "p",
            Some(Arch::Arm64),
            PatchErrorKind::Overlap {
                other: "p",
                offset: TEXT as u64 + 1
            }
        )]
    );
}

#[test]
fn adjacent_writes_are_not_an_overlap() {
    let first = single("first", spec("{ de ad }", &[1, 1]));
    let second = single("second", spec("{ be ef }", &[2, 2]));
    let run = run(&arm64(&[TEXT]), [first, second]);
    assert_eq!(&run.after[TEXT..TEXT + 4], &[1, 1, 2, 2]);
}

#[test]
fn identical_writes_from_different_patches_are_merged_silently() {
    let run = run(&arm64(&[TEXT]), [sig("a"), sig("b")]);
    assert_eq!(
        run.entries(),
        vec![
            ("a", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64, applied(1))
        ]
    );
    assert_eq!(&run.after[TEXT..TEXT + 2], DATA);
}

#[test]
fn an_overlap_with_out_creates_nothing() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));
    let out = sandbox.path("out");
    let first = single("first", spec(SIG_PATTERN, &[1, 1, 1, 1]));
    let second = single("second", spec("{ ad be }", &[2, 2, 2]));

    let err = Patcher::target(&target)
        .out(&out)
        .apply([first, second])
        .unwrap_err();

    assert!(matches!(err, Error::Patches(ref errors) if errors.len() == 1));
    assert_eq!(sandbox.names(), ["target"]);
}

#[test]
fn a_corrupt_rules_blob_panics_naming_the_likely_cause_and_writes_nothing() {
    let sandbox = Sandbox::new();
    let bytes = arm64(&[TEXT]);
    let target = sandbox.file("target", &bytes);
    let corrupt = patch("p", vec![variant(corrupt_scope(Select::Any), "r0")]);

    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        Patcher::target(&target).apply([corrupt])
    }));

    let payload = outcome.expect_err("a corrupt blob must panic");
    let message = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .expect("a text panic payload");
    assert!(message.contains("bytra-build"), "{message}");
    assert_eq!(read(&target), bytes);
}

#[test]
fn a_corrupt_rules_blob_of_a_scope_no_slice_selects_is_never_loaded() {
    let corrupt = patch(
        "p",
        vec![variant(corrupt_scope(Select::Exact(Arch::X86_64)), "r0")],
    );
    let run = run(&arm64(&[TEXT]), [corrupt]);
    assert_eq!(
        run.failures(),
        vec![("p", None, PatchErrorKind::NotApplicable)]
    );
}
