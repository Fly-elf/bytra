//! Where the result goes: in place or to `out`, and what stays untouched.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use bytra::{Arch, Matches, Patcher};

use crate::harness::*;
use crate::support::patches::*;

const DATA: &[u8] = &[0x11, 0x22];

fn sig_patch() -> &'static bytra::Patch {
    single("p", spec(SIG_PATTERN, DATA))
}

#[test]
fn in_place_overwrites_the_matched_bytes_and_nothing_else() {
    let run = run(&arm64(&[TEXT]), [sig_patch()]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(run.changed(), vec![TEXT, TEXT + 1]);
    assert_eq!(&run.after[TEXT..TEXT + 2], DATA);
    assert_eq!(&run.after[TEXT + 2..TEXT + 4], &SIG[2..]);
}

#[test]
fn in_place_without_writes_leaves_the_file_alone() {
    let sandbox = Sandbox::new();
    let bytes = arm64(&[]);
    let target = sandbox.file("target", &bytes);
    let before = fs::metadata(&target).unwrap().modified().unwrap();

    let report = Patcher::target(&target)
        .skip_unmatched()
        .apply([sig_patch()])
        .unwrap();

    assert_eq!(
        entries(&report),
        vec![("p", Arch::Arm64, bytra::Status::Skipped)]
    );
    assert_eq!(read(&target), bytes);
    assert_eq!(fs::metadata(&target).unwrap().modified().unwrap(), before);
}

#[test]
fn out_gets_the_patched_copy_and_the_target_stays_untouched() {
    let sandbox = Sandbox::new();
    let bytes = arm64(&[TEXT]);
    let target = sandbox.file("target", &bytes);
    let out = sandbox.path("out");

    let report = Patcher::target(&target)
        .out(&out)
        .apply([sig_patch()])
        .unwrap();

    assert_eq!(entries(&report), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(read(&target), bytes);
    let patched = read(&out);
    assert_eq!(changed(&bytes, &patched), vec![TEXT, TEXT + 1]);
    assert_eq!(&patched[TEXT..TEXT + 2], DATA);
}

#[test]
fn out_replaces_an_existing_file() {
    let sandbox = Sandbox::new();
    let bytes = arm64(&[TEXT]);
    let target = sandbox.file("target", &bytes);
    let out = sandbox.file("out", b"stale contents, shorter and different");

    Patcher::target(&target)
        .out(&out)
        .apply([sig_patch()])
        .unwrap();

    let patched = read(&out);
    assert_eq!(patched.len(), bytes.len());
    assert_eq!(&patched[TEXT..TEXT + 2], DATA);
}

#[test]
fn out_without_writes_is_a_plain_copy() {
    let sandbox = Sandbox::new();
    let bytes = arm64(&[]);
    let target = sandbox.file("target", &bytes);
    let out = sandbox.path("out");

    let report = Patcher::target(&target)
        .out(&out)
        .skip_unmatched()
        .apply([sig_patch()])
        .unwrap();

    assert_eq!(
        entries(&report),
        vec![("p", Arch::Arm64, bytra::Status::Skipped)]
    );
    assert_eq!(read(&out), bytes);
    assert_eq!(read(&target), bytes);
}

#[test]
fn out_without_writes_replaces_an_existing_file_too() {
    let sandbox = Sandbox::new();
    let bytes = arm64(&[]);
    let target = sandbox.file("target", &bytes);
    let out = sandbox.file("out", b"stale");

    Patcher::target(&target)
        .out(&out)
        .skip_unmatched()
        .apply([sig_patch()])
        .unwrap();

    assert_eq!(read(&out), bytes);
}

#[test]
fn out_with_no_patches_is_a_plain_copy() {
    let sandbox = Sandbox::new();
    let bytes = arm64(&[TEXT]);
    let target = sandbox.file("target", &bytes);
    let out = sandbox.path("out");

    let report = Patcher::target(&target)
        .out(&out)
        .apply(Vec::<&bytra::Patch>::new())
        .unwrap();

    assert!(report.entries().is_empty());
    assert_eq!(read(&out), bytes);
}

#[test]
fn a_successful_run_with_out_leaves_no_temporary_file() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));
    let out = sandbox.path("out");

    Patcher::target(&target)
        .out(&out)
        .apply([sig_patch()])
        .unwrap();

    assert_eq!(sandbox.names(), ["out", "target"]);
}

#[test]
fn a_failed_run_with_out_creates_nothing() {
    let sandbox = Sandbox::new();
    let bytes = arm64(&[]);
    let target = sandbox.file("target", &bytes);
    let out = sandbox.path("out");

    let err = Patcher::target(&target)
        .out(&out)
        .apply([sig_patch()])
        .unwrap_err();

    assert_eq!(
        failures(&err),
        vec![("p", Some(Arch::Arm64), match_count(Matches::All, 0))]
    );
    assert_eq!(sandbox.names(), ["target"]);
    assert_eq!(read(&target), bytes);
}

#[test]
fn a_failed_run_leaves_an_existing_out_as_it_was() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[]));
    let out = sandbox.file("out", b"previous result");

    Patcher::target(&target)
        .out(&out)
        .apply([sig_patch()])
        .unwrap_err();

    assert_eq!(read(&out), b"previous result");
    assert_eq!(sandbox.names(), ["out", "target"]);
}

#[test]
fn a_failed_run_in_place_writes_nothing_even_for_patches_that_match() {
    let good = single("good", spec(SIG_PATTERN, DATA));
    let bad = single("bad", spec("{ 01 02 03 04 05 }", DATA));
    let run = run(&arm64(&[TEXT]), [good, bad]);
    assert_eq!(
        run.failures(),
        vec![("bad", Some(Arch::Arm64), match_count(Matches::All, 0))]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn applying_twice_in_place_finds_nothing_to_match_the_second_time() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));
    let first = Patcher::target(&target).apply([sig_patch()]);
    assert!(first.is_ok());

    let err = Patcher::target(&target).apply([sig_patch()]).unwrap_err();
    assert_eq!(
        failures(&err),
        vec![("p", Some(Arch::Arm64), match_count(Matches::All, 0))]
    );

    let report = Patcher::target(&target)
        .skip_unmatched()
        .apply([sig_patch()])
        .unwrap();
    assert_eq!(
        entries(&report),
        vec![("p", Arch::Arm64, bytra::Status::Skipped)]
    );
}

#[test]
fn building_a_patcher_touches_no_file() {
    let sandbox = Sandbox::new();
    let missing = sandbox.path("missing");
    let out = sandbox.path("out");

    let patcher = Patcher::target(&missing).out(&out).skip_unmatched();
    let copy = patcher.clone();
    drop((patcher, copy));

    assert!(sandbox.names().is_empty());
}

#[test]
fn paths_may_be_given_as_str_string_path_or_path_buf() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));
    let text = target.to_str().unwrap().to_owned();
    let out: PathBuf = sandbox.path("out");

    for patcher in [
        Patcher::target(&target),
        Patcher::target(target.clone()),
        Patcher::target(text.as_str()),
        Patcher::target(text.clone()),
    ] {
        let report = patcher
            .out(&out)
            .skip_unmatched()
            .apply([sig_patch()])
            .unwrap();
        assert_eq!(report.entries().len(), 1);
    }
    Patcher::target(&target)
        .out(out.to_str().unwrap())
        .apply([sig_patch()])
        .unwrap();
    Patcher::target(&target)
        .out(out.to_str().unwrap().to_owned())
        .apply([sig_patch()])
        .unwrap();
}

const MODES: [u32; 5] = [0o755, 0o644, 0o600, 0o444, 0o555];

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn out_keeps_the_mode_of_the_target_whatever_it_is() {
    for target_mode in MODES {
        let sandbox = Sandbox::new();
        let target = sandbox.file("target", &arm64(&[TEXT]));
        set_mode(&target, target_mode);
        let out = sandbox.path("out");

        Patcher::target(&target)
            .out(&out)
            .apply([sig_patch()])
            .unwrap();

        assert_eq!(mode(&out), target_mode, "{target_mode:o}");
        assert_eq!(mode(&target), target_mode, "{target_mode:o}");
        assert_eq!(&read(&out)[TEXT..TEXT + 2], DATA, "{target_mode:o}");
    }
}

#[test]
fn out_without_writes_keeps_the_mode_of_the_target_too() {
    for target_mode in MODES {
        let sandbox = Sandbox::new();
        let target = sandbox.file("target", &arm64(&[]));
        set_mode(&target, target_mode);
        let out = sandbox.path("out");

        Patcher::target(&target)
            .out(&out)
            .skip_unmatched()
            .apply([sig_patch()])
            .unwrap();

        assert_eq!(mode(&out), target_mode, "{target_mode:o}");
    }
}

#[test]
fn out_replacing_a_file_takes_the_mode_of_the_target_not_of_the_old_file() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));
    set_mode(&target, 0o755);
    let out = sandbox.file("out", b"stale");
    set_mode(&out, 0o600);

    Patcher::target(&target)
        .out(&out)
        .apply([sig_patch()])
        .unwrap();

    assert_eq!(mode(&out), 0o755);
}

#[test]
fn a_read_only_output_can_be_replaced_by_a_later_run() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));
    set_mode(&target, 0o444);
    let out = sandbox.path("out");

    for _ in 0..2 {
        Patcher::target(&target)
            .out(&out)
            .apply([sig_patch()])
            .unwrap();
        assert_eq!(mode(&out), 0o444);
    }
}

#[test]
fn in_place_keeps_the_mode_of_the_target() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));
    set_mode(&target, 0o755);

    Patcher::target(&target).apply([sig_patch()]).unwrap();

    assert_eq!(mode(&target), 0o755);
}

#[test]
fn a_failed_run_with_a_read_only_target_leaves_no_temporary_file() {
    let sandbox = Sandbox::new();
    let target = sandbox.file("target", &arm64(&[TEXT]));
    set_mode(&target, 0o444);
    let out = sandbox.path("out");
    fs::create_dir(&out).unwrap();

    let err = Patcher::target(&target)
        .out(&out)
        .apply([sig_patch()])
        .unwrap_err();

    assert!(matches!(err, bytra::Error::Io { ref path, .. } if *path == out));
    assert_eq!(sandbox.names(), ["out", "target"]);
    assert_eq!(mode(&target), 0o444);
}
