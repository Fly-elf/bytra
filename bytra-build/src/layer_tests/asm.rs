use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

use crate::asm::{Isa, assemble, llc_path};
use crate::error::{AsmError, AsmErrorKind};

const ISOLATED: &str = "BYTRA_ASM_LAYER_TEST_ISOLATED";

fn llc() -> PathBuf {
    match llc_path() {
        Ok(path) if path.is_file() => path,
        Ok(path) => panic!(
            "llc missing at {}: run `rustup component add llvm-tools`",
            path.display()
        ),
        Err(error) => panic!("cannot locate llc: {error:?}"),
    }
}

fn assembled(isa: Isa, stubs: &[&str]) -> Vec<Vec<u8>> {
    match assemble(&llc(), isa, stubs) {
        Ok(bytes) => bytes,
        Err(errors) => panic!("expected bytes for {stubs:?}, got {errors:?}"),
    }
}

fn failed(isa: Isa, stubs: &[&str]) -> Vec<AsmError> {
    match assemble(&llc(), isa, stubs) {
        Err(mut errors) => {
            errors.sort_by_key(|error| {
                let line = match error.kind {
                    AsmErrorKind::Syntax { line, .. } => line,
                    _ => 0,
                };
                (error.stub, line)
            });
            errors
        }
        Ok(bytes) => panic!("expected errors for {stubs:?}, got {bytes:?}"),
    }
}

fn syntax(stub: usize, line: usize, column: usize, message: &str) -> AsmError {
    AsmError {
        stub: Some(stub),
        kind: AsmErrorKind::Syntax {
            line,
            column,
            message: message.to_owned(),
        },
    }
}

fn blamed(stub: usize, kind: AsmErrorKind) -> AsmError {
    AsmError {
        stub: Some(stub),
        kind,
    }
}

fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write the script");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("make it executable");
    path
}

/// Runs `body` in a fresh copy of this test binary with `env` applied (`None` removes the variable),
/// so tests can change the environment without racing the rest of the suite.
fn isolated(test: &str, env: &[(&str, Option<&str>)], body: impl FnOnce()) {
    if std::env::var_os(ISOLATED).is_some() {
        body();
        return;
    }
    let module = module_path!().split_once("::").expect("crate prefix").1;
    let mut command = Command::new(std::env::current_exe().expect("test binary"));
    command
        .args(["--exact", &format!("{module}::{test}"), "--test-threads=1"])
        .env(ISOLATED, "1");
    for (key, value) in env {
        match value {
            Some(value) => command.env(key, value),
            None => command.env_remove(key),
        };
    }
    let output = command.output().expect("spawn the test binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "isolated test failed\n--- stdout\n{stdout}\n--- stderr\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

const FAKE_RUSTC: &str = r#"case "$*" in
  *sysroot*) echo /fake/sysroot ;;
  *vV*|*verbose*) printf 'rustc 1.0.0 (fake)\nbinary: rustc\nhost: fake-host\nrelease: 1.0.0\n' ;;
esac"#;

fn expected_llc(host: &str) -> PathBuf {
    Path::new("/fake/sysroot")
        .join("lib/rustlib")
        .join(host)
        .join("bin/llc")
}

fn assert_locate_error(result: Result<PathBuf, AsmError>) {
    match result {
        Err(AsmError {
            stub: None,
            kind: AsmErrorKind::Locate(reason),
        }) => assert!(!reason.is_empty(), "the reason is empty"),
        other => panic!("expected a Locate error without a stub, got {other:?}"),
    }
}

#[test]
fn llc_path_points_at_the_installed_llc() {
    let path = llc_path().expect("llc_path");
    assert_eq!(path.file_name().and_then(|n| n.to_str()), Some("llc"));
    assert!(path.is_file(), "{} does not exist", path.display());
}

#[test]
fn llc_path_joins_sysroot_and_host_from_the_environment() {
    let dir = tempfile::tempdir().expect("temp dir");
    let rustc = script(dir.path(), "rustc", FAKE_RUSTC);
    isolated(
        "llc_path_joins_sysroot_and_host_from_the_environment",
        &[("RUSTC", rustc.to_str()), ("HOST", Some("my-host"))],
        || assert_eq!(llc_path().expect("llc_path"), expected_llc("my-host")),
    );
}

#[test]
fn llc_path_reads_the_host_from_rustc_when_host_is_unset() {
    let dir = tempfile::tempdir().expect("temp dir");
    let rustc = script(dir.path(), "rustc", FAKE_RUSTC);
    isolated(
        "llc_path_reads_the_host_from_rustc_when_host_is_unset",
        &[("RUSTC", rustc.to_str()), ("HOST", None)],
        || assert_eq!(llc_path().expect("llc_path"), expected_llc("fake-host")),
    );
}

#[test]
fn llc_path_does_not_need_rustc_version_when_host_is_set() {
    let dir = tempfile::tempdir().expect("temp dir");
    let rustc = script(
        dir.path(),
        "rustc",
        r#"case "$*" in *sysroot*) echo /fake/sysroot ;; *) exit 1 ;; esac"#,
    );
    isolated(
        "llc_path_does_not_need_rustc_version_when_host_is_set",
        &[("RUSTC", rustc.to_str()), ("HOST", Some("my-host"))],
        || assert_eq!(llc_path().expect("llc_path"), expected_llc("my-host")),
    );
}

#[test]
fn llc_path_does_not_check_the_file_exists() {
    let dir = tempfile::tempdir().expect("temp dir");
    let rustc = script(dir.path(), "rustc", FAKE_RUSTC);
    isolated(
        "llc_path_does_not_check_the_file_exists",
        &[("RUSTC", rustc.to_str()), ("HOST", Some("my-host"))],
        || assert!(!llc_path().expect("llc_path").exists()),
    );
}

#[test]
fn llc_path_fails_when_rustc_cannot_be_spawned() {
    isolated(
        "llc_path_fails_when_rustc_cannot_be_spawned",
        &[
            ("RUSTC", Some("/nonexistent/rustc")),
            ("HOST", Some("my-host")),
        ],
        || assert_locate_error(llc_path()),
    );
}

#[test]
fn llc_path_fails_when_rustc_exits_with_an_error() {
    isolated(
        "llc_path_fails_when_rustc_exits_with_an_error",
        &[("RUSTC", Some("/usr/bin/false")), ("HOST", Some("my-host"))],
        || assert_locate_error(llc_path()),
    );
}

#[test]
fn llc_path_fails_when_rustc_prints_no_host() {
    let dir = tempfile::tempdir().expect("temp dir");
    let rustc = script(
        dir.path(),
        "rustc",
        r#"case "$*" in
  *sysroot*) echo /fake/sysroot ;;
  *) printf 'rustc 1.0.0 (fake)\nbinary: rustc\nrelease: 1.0.0\n' ;;
esac"#,
    );
    isolated(
        "llc_path_fails_when_rustc_prints_no_host",
        &[("RUSTC", rustc.to_str()), ("HOST", None)],
        || assert_locate_error(llc_path()),
    );
}

#[test]
fn llc_path_fails_when_rustc_version_fails_and_host_is_unset() {
    let dir = tempfile::tempdir().expect("temp dir");
    let rustc = script(
        dir.path(),
        "rustc",
        r#"case "$*" in *sysroot*) echo /fake/sysroot ;; *) exit 1 ;; esac"#,
    );
    isolated(
        "llc_path_fails_when_rustc_version_fails_and_host_is_unset",
        &[("RUSTC", rustc.to_str()), ("HOST", None)],
        || assert_locate_error(llc_path()),
    );
}

#[test]
fn arm64_mov_and_ret_assemble_to_their_encoding() {
    let bytes = assembled(Isa::Arm64, &["mov w0, #1\nret"]);
    assert_eq!(
        bytes,
        vec![vec![0x20, 0x00, 0x80, 0x52, 0xC0, 0x03, 0x5F, 0xD6]]
    );
}

#[test]
fn x86_64_mov_and_ret_assemble_to_their_encoding() {
    let bytes = assembled(Isa::X86_64, &["mov eax, 1\nret"]);
    assert_eq!(bytes, vec![vec![0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]]);
}

#[test]
fn no_stubs_give_no_bytes_without_running_llc() {
    let missing = Path::new("/nonexistent/llc");
    assert_eq!(assemble(missing, Isa::Arm64, &[]), Ok(vec![]));
    assert_eq!(assemble(missing, Isa::X86_64, &[]), Ok(vec![]));
}

#[test]
fn bytes_come_back_per_stub_in_order() {
    let bytes = assembled(Isa::Arm64, &["nop", "mov w0, #1\nret", "ret"]);
    assert_eq!(
        bytes,
        vec![
            vec![0x1F, 0x20, 0x03, 0xD5],
            vec![0x20, 0x00, 0x80, 0x52, 0xC0, 0x03, 0x5F, 0xD6],
            vec![0xC0, 0x03, 0x5F, 0xD6],
        ]
    );
}

#[test]
fn x86_64_stubs_are_neither_padded_nor_merged() {
    let bytes = assembled(Isa::X86_64, &["nop", "ret", "nop\nnop\nnop"]);
    assert_eq!(bytes, vec![vec![0x90], vec![0xC3], vec![0x90, 0x90, 0x90]]);
}

#[test]
fn many_stubs_keep_their_own_sections() {
    let sources: Vec<String> = (0..12).map(|i| format!(".byte {i}")).collect();
    let stubs: Vec<&str> = sources.iter().map(String::as_str).collect();
    let expected: Vec<Vec<u8>> = (0..12).map(|i| vec![i]).collect();
    assert_eq!(assembled(Isa::X86_64, &stubs), expected);
    assert_eq!(assembled(Isa::Arm64, &stubs), expected);
}

#[test]
fn att_syntax_stub_does_not_leak_into_the_next_stub() {
    let att = ".att_syntax\nmovl $1, %eax\nret";
    let intel = "mov eax, 1\nret";
    let encoded = vec![0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3];

    assert_eq!(
        assembled(Isa::X86_64, &[att, intel]),
        vec![encoded.clone(), encoded.clone()]
    );
    assert_eq!(
        assembled(Isa::X86_64, &[intel, att, intel]),
        vec![encoded.clone(), encoded.clone(), encoded]
    );
}

#[test]
fn arm64_accepts_instructions_gated_behind_cpu_features() {
    let bytes = assembled(Isa::Arm64, &["ldraa x0, [x1]", "pacibsppc", "retab"]);
    assert_eq!(
        bytes,
        vec![
            vec![0x20, 0x04, 0x20, 0xF8],
            vec![0xFE, 0xA7, 0xC1, 0xDA],
            vec![0xFF, 0x0F, 0x5F, 0xD6],
        ]
    );
}

#[test]
fn x86_64_accepts_extension_instructions() {
    let bytes = assembled(Isa::X86_64, &["vpaddd zmm0, zmm1, zmm2", "endbr64"]);
    assert_eq!(
        bytes,
        vec![
            vec![0x62, 0xF1, 0x75, 0x48, 0xFE, 0xC2],
            vec![0xF3, 0x0F, 0x1E, 0xFA],
        ]
    );
}

#[test]
fn local_labels_resolve_inside_a_stub() {
    let bytes = assembled(
        Isa::X86_64,
        &["jmp 1f\nnop\n1:\nret", "jmp 1f\nnop\n1:\nret"],
    );
    assert_eq!(bytes, vec![vec![0xEB, 0x01, 0x90, 0xC3]; 2]);

    let bytes = assembled(Isa::Arm64, &["b 1f\nnop\n1:\nret", "b 1f\nnop\n1:\nret"]);
    let branch = vec![
        0x02, 0x00, 0x00, 0x14, 0x1F, 0x20, 0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6,
    ];
    assert_eq!(bytes, vec![branch.clone(), branch]);
}

#[test]
fn quotes_and_backslashes_reach_the_assembler_unchanged() {
    let bytes = assembled(Isa::X86_64, &[r#".ascii "a\"b\\c""#]);
    assert_eq!(bytes, vec![vec![0x61, 0x22, 0x62, 0x5C, 0x63]]);

    let bytes = assembled(Isa::Arm64, &[r#"ret // "quoted" and \ back"#]);
    assert_eq!(bytes, vec![vec![0xC0, 0x03, 0x5F, 0xD6]]);
}

#[test]
fn non_ascii_comments_are_accepted() {
    let bytes = assembled(Isa::Arm64, &["ret // naïve ✓"]);
    assert_eq!(bytes, vec![vec![0xC0, 0x03, 0x5F, 0xD6]]);
}

#[test]
fn blank_lines_and_a_trailing_newline_are_ignored() {
    let bytes = assembled(Isa::Arm64, &["mov w0, #1\n\nret\n"]);
    assert_eq!(
        bytes,
        vec![vec![0x20, 0x00, 0x80, 0x52, 0xC0, 0x03, 0x5F, 0xD6]]
    );
}

#[test]
fn x86_64_syntax_error_has_its_own_line_column_and_message() {
    let errors = failed(Isa::X86_64, &["mov eax, 1\n  bogus eax\nret"]);
    assert_eq!(
        errors,
        vec![syntax(0, 2, 3, "invalid instruction mnemonic 'bogus'")]
    );
}

#[test]
fn arm64_syntax_error_has_its_own_line_column_and_message() {
    let errors = failed(Isa::Arm64, &["nop\nbogus x0"]);
    assert_eq!(
        errors,
        vec![syntax(0, 2, 1, "unrecognized instruction mnemonic")]
    );
}

#[test]
fn syntax_errors_of_two_stubs_name_their_stub_and_line() {
    let errors = failed(
        Isa::Arm64,
        &["nop\nbogus x0", "ret", "ret\nret\n    bogus x1"],
    );
    assert_eq!(
        errors,
        vec![
            syntax(0, 2, 1, "unrecognized instruction mnemonic"),
            syntax(2, 3, 5, "unrecognized instruction mnemonic"),
        ]
    );
}

#[test]
fn x86_64_syntax_errors_of_two_stubs_name_their_stub_and_line() {
    let errors = failed(Isa::X86_64, &["nop\nnop\nnop\nfoo eax", "ret", "bar eax"]);
    assert_eq!(
        errors,
        vec![
            syntax(0, 4, 1, "invalid instruction mnemonic 'foo'"),
            syntax(2, 1, 1, "invalid instruction mnemonic 'bar'"),
        ]
    );
}

#[test]
fn a_stub_after_a_long_stub_counts_its_lines_from_one() {
    let errors = failed(Isa::Arm64, &["nop\nnop\nnop\nnop\nnop", "bogus x0"]);
    assert_eq!(
        errors,
        vec![syntax(1, 1, 1, "unrecognized instruction mnemonic")]
    );
}

#[test]
fn x86_64_syntax_error_after_an_att_syntax_stub_keeps_its_line() {
    let errors = failed(Isa::X86_64, &[".att_syntax\nmovl $1, %eax", "bogus eax"]);
    assert_eq!(
        errors,
        vec![syntax(1, 1, 1, "invalid instruction mnemonic 'bogus'")]
    );
}

#[test]
fn every_syntax_error_of_one_stub_is_reported() {
    let errors = failed(Isa::X86_64, &["foo eax\nnop\nbar eax"]);
    assert_eq!(
        errors,
        vec![
            syntax(0, 1, 1, "invalid instruction mnemonic 'foo'"),
            syntax(0, 3, 1, "invalid instruction mnemonic 'bar'"),
        ]
    );
}

#[test]
fn a_syntax_error_at_a_high_stub_index_names_that_stub() {
    let mut sources = vec!["nop"; 11];
    sources.push("bogus x0");
    let errors = failed(Isa::Arm64, &sources);
    assert_eq!(
        errors,
        vec![syntax(11, 1, 1, "unrecognized instruction mnemonic")]
    );
}

#[test]
fn an_instruction_of_the_other_isa_is_a_syntax_error() {
    let errors = failed(Isa::Arm64, &["mov eax, 1"]);
    assert!(
        matches!(
            errors.as_slice(),
            [AsmError {
                stub: Some(0),
                kind: AsmErrorKind::Syntax { line: 1, .. }
            }]
        ),
        "{errors:?}"
    );

    let errors = failed(Isa::X86_64, &["mov w0, #1"]);
    assert!(
        matches!(
            errors.as_slice(),
            [AsmError {
                stub: Some(0),
                kind: AsmErrorKind::Syntax { line: 1, .. }
            }]
        ),
        "{errors:?}"
    );
}

#[test]
fn syntax_error_messages_carry_only_llcs_text() {
    for errors in [
        failed(Isa::Arm64, &["bogus x0"]),
        failed(Isa::X86_64, &["bogus eax"]),
    ] {
        let [
            AsmError {
                kind: AsmErrorKind::Syntax { message, .. },
                ..
            },
        ] = errors.as_slice()
        else {
            panic!("expected one syntax error, got {errors:?}");
        };
        assert!(!message.contains("<inline asm>"), "{message}");
        assert!(!message.starts_with("error:"), "{message}");
        assert!(!message.contains('\n'), "{message}");
    }
}

#[test]
fn an_empty_stub_is_reported() {
    let cases: [(Isa, &str); 4] = [
        (Isa::Arm64, ""),
        (Isa::X86_64, "   \n\t\n"),
        (Isa::Arm64, "// nothing to see"),
        (Isa::X86_64, ""),
    ];
    for (isa, stub) in cases {
        assert_eq!(
            failed(isa, &[stub]),
            vec![blamed(0, AsmErrorKind::Empty)],
            "{isa:?} {stub:?}"
        );
    }
}

#[test]
fn only_the_empty_stub_is_blamed() {
    let errors = failed(Isa::Arm64, &["ret", "", "ret"]);
    assert_eq!(errors, vec![blamed(1, AsmErrorKind::Empty)]);
}

#[test]
fn a_call_or_branch_to_an_outside_symbol_is_a_relocation() {
    let cases: [(Isa, &str); 4] = [
        (Isa::X86_64, "call external_fn"),
        (Isa::X86_64, "jmp external_fn"),
        (Isa::Arm64, "bl external_fn"),
        (Isa::Arm64, "b external_fn"),
    ];
    for (isa, stub) in cases {
        assert_eq!(
            failed(isa, &[stub]),
            vec![blamed(0, AsmErrorKind::Relocation)],
            "{isa:?} {stub:?}"
        );
    }
}

#[test]
fn a_relocation_is_blamed_on_its_own_stub_only() {
    let mut sources = vec!["ret"; 12];
    sources[10] = "bl external_fn";
    let errors = failed(Isa::Arm64, &sources);
    assert_eq!(errors, vec![blamed(10, AsmErrorKind::Relocation)]);
}

#[test]
fn a_stub_ending_in_a_text_section_leaves_its_own() {
    let errors = failed(Isa::X86_64, &["ret\n.text"]);
    assert_eq!(errors, vec![blamed(0, AsmErrorKind::LeavesSection)]);

    let errors = failed(Isa::Arm64, &["ret", "ret\n.text"]);
    assert_eq!(errors, vec![blamed(1, AsmErrorKind::LeavesSection)]);
}

#[test]
fn a_stub_ending_in_a_data_section_leaves_its_own() {
    let cases: [(Isa, &str); 2] = [
        (Isa::X86_64, "nop\n.data\n.byte 1"),
        (Isa::Arm64, "nop\n.section .rodata\n.word 1"),
    ];
    for (isa, stub) in cases {
        assert_eq!(
            failed(isa, &[stub]),
            vec![blamed(0, AsmErrorKind::LeavesSection)],
            "{isa:?} {stub:?}"
        );
    }
}

#[test]
fn a_stub_ending_in_another_stubs_section_leaves_its_own() {
    let errors = failed(
        Isa::X86_64,
        &["ret", ".section .text.p0,\"ax\",@progbits\nnop"],
    );
    assert_eq!(errors, vec![blamed(1, AsmErrorKind::LeavesSection)]);
}

#[test]
fn bytes_in_another_section_are_blamed_on_their_stub_once() {
    let cases: [(Isa, &str); 2] = [
        (Isa::X86_64, "ret\n.pushsection .data\n.byte 1\n.popsection"),
        (Isa::Arm64, "ret\n.pushsection .data\n.word 1\n.popsection"),
    ];
    for (isa, stub) in cases {
        let errors = failed(isa, &[stub]);
        assert_eq!(
            errors,
            vec![blamed(0, AsmErrorKind::LeavesSection)],
            "{isa:?} {stub:?}"
        );
    }
}

#[test]
fn errors_of_different_stubs_are_collected_together() {
    let errors = failed(Isa::X86_64, &["", "call external_fn", "ret\n.text", "ret"]);
    assert_eq!(
        errors,
        vec![
            blamed(0, AsmErrorKind::Empty),
            blamed(1, AsmErrorKind::Relocation),
            blamed(2, AsmErrorKind::LeavesSection),
        ]
    );
}

#[test]
fn a_missing_llc_is_reported_with_its_path_and_no_stub() {
    let dir = tempfile::tempdir().expect("temp dir");
    let missing = dir.path().join("llc");
    for stubs in [&["ret"][..], &["bogus x0", ""][..]] {
        let errors = assemble(&missing, Isa::Arm64, stubs).expect_err("llc is missing");
        assert_eq!(
            errors,
            vec![AsmError {
                stub: None,
                kind: AsmErrorKind::LlcMissing(missing.clone())
            }]
        );
    }
}

#[test]
fn an_llc_that_fails_without_blaming_a_stub_gives_a_run_error_per_stub() {
    let errors =
        assemble(Path::new("/usr/bin/false"), Isa::Arm64, &["ret", "nop"]).expect_err("llc fails");
    assert!(
        matches!(
            errors.as_slice(),
            [
                AsmError { stub: Some(0), kind: AsmErrorKind::Run(first) },
                AsmError { stub: Some(1), kind: AsmErrorKind::Run(second) },
            ] if !first.is_empty() && !second.is_empty()
        ),
        "{errors:?}"
    );
}

#[test]
fn an_llc_that_cannot_be_executed_is_a_run_error() {
    let dir = tempfile::tempdir().expect("temp dir");
    let errors = assemble(dir.path(), Isa::X86_64, &["ret"]).expect_err("llc is a directory");
    assert!(
        matches!(
            errors.as_slice(),
            [AsmError {
                stub: Some(0),
                kind: AsmErrorKind::Run(_)
            }]
        ),
        "{errors:?}"
    );
}

#[test]
fn a_non_executable_llc_gives_a_run_error_per_stub() {
    let dir = tempfile::tempdir().expect("temp dir");
    let errors =
        assemble(dir.path(), Isa::Arm64, &["ret", "nop", "ret"]).expect_err("not executable");
    let stubs: Vec<_> = errors.iter().map(|error| error.stub).collect();
    assert_eq!(stubs, vec![Some(0), Some(1), Some(2)], "{errors:?}");
    assert!(
        errors
            .iter()
            .all(|e| matches!(e.kind, AsmErrorKind::Run(_)))
    );
}

#[test]
fn a_syntax_error_does_not_hide_the_errors_of_other_stubs() {
    let errors = failed(
        Isa::X86_64,
        &[
            "bogus eax",
            "",
            "call external_fn",
            "ret\n.text",
            "ret",
            "nop\nfoo eax",
        ],
    );
    assert_eq!(
        errors,
        vec![
            syntax(0, 1, 1, "invalid instruction mnemonic 'bogus'"),
            blamed(1, AsmErrorKind::Empty),
            blamed(2, AsmErrorKind::Relocation),
            blamed(3, AsmErrorKind::LeavesSection),
            syntax(5, 2, 1, "invalid instruction mnemonic 'foo'"),
        ]
    );
}

#[test]
fn a_stub_with_a_syntax_error_has_no_other_error() {
    let errors = failed(Isa::Arm64, &["bl external_fn\nbogus x0", "bogus x0\n.text"]);
    assert_eq!(
        errors,
        vec![
            syntax(0, 2, 1, "unrecognized instruction mnemonic"),
            syntax(1, 1, 1, "unrecognized instruction mnemonic"),
        ]
    );
}

#[test]
fn the_same_named_label_in_two_stubs_assembles() {
    let x86 = ".Lend:\njmp .Lend";
    let bytes = assembled(
        Isa::X86_64,
        &[x86, x86, "loop:\njmp loop", "loop:\njmp loop"],
    );
    assert_eq!(bytes, vec![vec![0xEB, 0xFE]; 4]);

    let arm = "b .Lend\nnop\n.Lend:\nret";
    let bytes = assembled(Isa::Arm64, &[arm, arm]);
    let encoded = vec![
        0x02, 0x00, 0x00, 0x14, 0x1F, 0x20, 0x03, 0xD5, 0xC0, 0x03, 0x5F, 0xD6,
    ];
    assert_eq!(bytes, vec![encoded.clone(), encoded]);
}

fn assert_tmp_is_empty(tmp: &TempDir) {
    let left: Vec<_> = fs::read_dir(tmp.path())
        .expect("read the temp dir")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

#[test]
fn the_temp_dir_is_removed_after_a_successful_run() {
    let tmp = tempfile::tempdir().expect("temp dir");
    isolated(
        "the_temp_dir_is_removed_after_a_successful_run",
        &[("TMPDIR", tmp.path().to_str())],
        || {
            let llc = llc();
            assert_eq!(
                assemble(&llc, Isa::Arm64, &["ret"]),
                Ok(vec![vec![0xC0, 0x03, 0x5F, 0xD6]])
            );
            assert_eq!(assemble(&llc, Isa::X86_64, &["ret"]), Ok(vec![vec![0xC3]]));
        },
    );
    assert_tmp_is_empty(&tmp);
}

#[test]
fn the_temp_dir_is_removed_after_failed_runs() {
    let tmp = tempfile::tempdir().expect("temp dir");
    isolated(
        "the_temp_dir_is_removed_after_failed_runs",
        &[("TMPDIR", tmp.path().to_str())],
        || {
            let llc = llc();
            assert!(assemble(&llc, Isa::Arm64, &["bogus x0"]).is_err());
            assert!(assemble(&llc, Isa::Arm64, &["bl external_fn"]).is_err());
            assert!(assemble(&llc, Isa::Arm64, &[""]).is_err());
            assert!(assemble(Path::new("/nonexistent/llc"), Isa::Arm64, &["ret"]).is_err());
            assert!(assemble(Path::new("/usr/bin/false"), Isa::Arm64, &["ret"]).is_err());
        },
    );
    assert_tmp_is_empty(&tmp);
}

#[test]
fn an_unterminated_conditional_is_a_run_error_for_its_stub() {
    let errors = failed(Isa::Arm64, &["ret", "nop\n.if 1"]);
    assert!(
        matches!(
            errors.as_slice(),
            [AsmError { stub: Some(1), kind: AsmErrorKind::Run(reason) }]
                if reason.contains("unmatched")
        ),
        "{errors:?}"
    );
}

#[test]
fn an_llc_that_writes_no_object_is_a_run_error_for_each_stub() {
    let errors = assemble(Path::new("/usr/bin/true"), Isa::X86_64, &["ret", "nop"])
        .expect_err("no object file");
    assert!(
        matches!(
            errors.as_slice(),
            [
                AsmError {
                    stub: Some(0),
                    kind: AsmErrorKind::Run(_)
                },
                AsmError {
                    stub: Some(1),
                    kind: AsmErrorKind::Run(_)
                },
            ]
        ),
        "{errors:?}"
    );
}

#[test]
fn an_unusable_temp_dir_is_a_run_error_for_each_stub() {
    let missing = Path::new("/nonexistent/tmp");
    isolated(
        "an_unusable_temp_dir_is_a_run_error_for_each_stub",
        &[("TMPDIR", missing.to_str())],
        || {
            let errors = assemble(
                Path::new("/nonexistent/llc"),
                Isa::Arm64,
                &["ret", "nop", "ret"],
            )
            .expect_err("no temp dir");
            let stubs: Vec<_> = errors.iter().map(|error| error.stub).collect();
            assert_eq!(stubs, vec![Some(0), Some(1), Some(2)], "{errors:?}");
            assert!(
                errors
                    .iter()
                    .all(|e| matches!(e.kind, AsmErrorKind::Run(_)))
            );
        },
    );
}

#[test]
fn llc_path_fails_when_rustc_prints_invalid_utf8() {
    let dir = tempfile::tempdir().expect("temp dir");
    let rustc = script(dir.path(), "rustc", r"printf '\377\376'");
    isolated(
        "llc_path_fails_when_rustc_prints_invalid_utf8",
        &[("RUSTC", rustc.to_str()), ("HOST", Some("my-host"))],
        || assert_locate_error(llc_path()),
    );
}

#[test]
fn an_llc_that_prints_an_unparseable_error_is_a_run_error_with_its_text() {
    let errors =
        assemble(Path::new("/bin/ls"), Isa::Arm64, &["ret"]).expect_err("ls rejects the flags");
    assert!(
        matches!(
            errors.as_slice(),
            [AsmError { stub: Some(0), kind: AsmErrorKind::Run(reason) }] if reason.contains("ls")
        ),
        "{errors:?}"
    );
}
