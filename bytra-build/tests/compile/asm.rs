//! `compile` with `asm` patches: bytes assembled by the toolchain's `llc`, diagnostics mapped to the
//! config file. Needs `llvm-tools` (`rustup component add llvm-tools`).

use std::collections::BTreeSet;

use crate::harness::*;

const ARM64_MOV_RET: &str = "20 00 80 52 c0 03 5f d6";
const X86_64_MOV_RET: &str = "b8 01 00 00 00 c3";

fn patch(name: &str, arch: &str, signature: &str, content: &str) -> String {
    format!("[{name}]\narch = \"{arch}\"\nsignature = \"{signature}\"\n{content}\n\n")
}

fn generated_for(config: &str) -> String {
    let krate = Crate::with_config(config);
    krate.compile(CONFIG).unwrap_ok();
    krate.generated()
}

#[test]
fn an_arm64_asm_patch_generates_the_same_module_as_its_bytes_as_data() {
    let asm = patch("p", "arm64", "01 02", "asm = \"mov w0, #1\\nret\"");
    let data = patch(
        "p",
        "arm64",
        "01 02",
        &format!("data = \"{ARM64_MOV_RET}\""),
    );

    assert_eq!(generated_for(&asm), generated_for(&data));
}

#[test]
fn an_x86_64_asm_patch_generates_the_same_module_as_its_bytes_as_data() {
    let asm = patch("p", "x86_64", "01 02", "asm = \"mov eax, 1\\nret\"");
    let data = patch(
        "p",
        "x86_64",
        "01 02",
        &format!("data = \"{X86_64_MOV_RET}\""),
    );

    assert_eq!(generated_for(&asm), generated_for(&data));
}

#[test]
fn asm_and_data_patches_of_both_isas_mix_in_one_config() {
    let asm = [
        patch("a", "arm64", "01", "asm = \"mov w0, #1\\nret\""),
        patch("b", "x86_64", "02", "asm = \"mov eax, 1\\nret\""),
        patch("c", "arm64", "03", "data = \"aa bb\""),
        patch("d", "x86_64h", "04", "asm = \"nop\\nret\""),
        patch("e", "arm64e", "05", "asm = '''\n// no-op\nnop\n'''"),
    ]
    .concat();
    let data = [
        patch("a", "arm64", "01", &format!("data = \"{ARM64_MOV_RET}\"")),
        patch("b", "x86_64", "02", &format!("data = \"{X86_64_MOV_RET}\"")),
        patch("c", "arm64", "03", "data = \"aa bb\""),
        patch("d", "x86_64h", "04", "data = \"90 c3\""),
        patch("e", "arm64e", "05", "data = \"1f 20 03 d5\""),
    ]
    .concat();

    assert_eq!(generated_for(&asm), generated_for(&data));
}

#[test]
fn an_asm_patch_writes_the_same_files_as_a_data_patch() {
    let krate = Crate::with_config(&patch("p", "arm64", "01 02", "asm = \"ret\""));

    krate.compile(CONFIG).unwrap_ok();

    assert_eq!(
        Crate::entries(&krate.bytra_dir()),
        BTreeSet::from(["patches.rs", "scope_0.yarac"].map(String::from))
    );
    assert_eq!(Crate::entries(&krate.out_dir()).len(), 1);
}

#[test]
fn an_asm_compile_reruns_only_for_the_config_file() {
    let krate = Crate::with_config(&patch("p", "arm64", "01 02", "asm = \"ret\""));

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        outcome.cargo_lines,
        [format!("cargo::rerun-if-changed={CONFIG}")]
    );
}

#[test]
fn a_rebuild_reassembles_the_changed_asm() {
    let krate = Crate::with_config(&patch("p", "arm64", "01 02", "asm = \"ret\""));
    krate.compile(CONFIG).unwrap_ok();
    krate.write(CONFIG, &patch("p", "arm64", "01 02", "asm = \"nop\""));

    krate.compile(CONFIG).unwrap_ok();

    let expected = generated_for(&patch("p", "arm64", "01 02", "data = \"1f 20 03 d5\""));
    assert_eq!(krate.generated(), expected);
}

#[test]
fn a_syntax_error_is_reported_at_its_place_in_the_string() {
    let config = "\
[p]
arch = \"arm64\"
signature = \"01 02\"
asm = '''
nop
  bogus x0
'''
";
    let krate = Crate::with_config(config);

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:6:3: unrecognized instruction mnemonic"
    );
}

#[test]
fn a_syntax_error_in_a_single_line_string_points_into_the_line() {
    let krate =
        Crate::with_config("[p]\narch = \"x86_64\"\nsignature = \"01\"\nasm = \"  bogus eax\"\n");

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:4:10: invalid instruction mnemonic 'bogus'"
    );
}

#[test]
fn a_syntax_error_in_an_escaped_string_points_at_the_start_of_the_value() {
    let krate = Crate::with_config(&patch("p", "arm64", "01", "asm = \"nop\\nbogus x0\""));

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:4:7: unrecognized instruction mnemonic"
    );
}

#[test]
fn other_asm_failures_are_reported_at_the_start_of_the_value() {
    let cases = [
        (
            "arm64",
            "\"bl external_fn\"",
            "`asm` calls or branches outside itself: only self-contained code is supported",
        ),
        ("x86_64", "\"  \"", "`asm` assembles to no bytes"),
        (
            "arm64",
            "\"ret\\n.text\"",
            "`asm` leaves its section: write only the code to patch in",
        ),
    ];
    for (arch, literal, message) in cases {
        let krate = Crate::with_config(&patch("p", arch, "01", &format!("asm = {literal}")));

        let outcome = krate.compile(CONFIG);

        assert_eq!(
            outcome.unwrap_err().display,
            format!("patches.toml:4:7: {message}"),
            "{literal}"
        );
    }
}

#[test]
fn asm_errors_of_both_isas_come_out_in_source_order() {
    let config = [
        patch("a", "x86_64", "01", "asm = \"bogus eax\""),
        patch("b", "arm64", "02", "asm = \"bogus x0\""),
        patch("c", "x86_64", "03", "asm = \"  \""),
    ]
    .concat();
    let krate = Crate::with_config(&config);

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:4:9: invalid instruction mnemonic 'bogus'\n\
         patches.toml:9:9: unrecognized instruction mnemonic\n\
         patches.toml:14:7: `asm` assembles to no bytes"
    );
}

#[test]
fn rule_and_asm_errors_are_reported_together_in_source_order() {
    let config = [
        patch("a", "arm64", "4", "data = \"90\""),
        patch("b", "arm64", "01", "asm = \"bogus x0\""),
    ]
    .concat();
    let krate = Crate::with_config(&config);

    let outcome = krate.compile(CONFIG);

    let lines = outcome.unwrap_err().lines();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        ["patches.toml:3:13: ", "patches.toml:3:14: "]
            .iter()
            .any(|prefix| lines[0].starts_with(prefix)),
        "{}",
        lines[0]
    );
    assert_eq!(
        lines[1],
        "patches.toml:9:9: unrecognized instruction mnemonic"
    );
}

#[test]
fn config_errors_hide_asm_diagnostics() {
    let config = [
        patch("a", "arm64", "01", "asm = \"bogus x0\""),
        patch("b", "arm64", "02", "asm = \"ret\"\ncolour = \"red\""),
    ]
    .concat();
    let krate = Crate::with_config(&config);

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:10:1: unknown key `colour`"
    );
}

#[test]
fn nothing_is_written_when_the_asm_is_rejected() {
    let krate = Crate::with_config(&patch("p", "arm64", "01", "asm = \"bogus x0\""));

    krate.compile(CONFIG).unwrap_err();

    assert!(Crate::entries(&krate.out_dir()).is_empty());
}

#[test]
fn asm_without_arch_is_a_config_error_at_the_asm_key() {
    let krate = Crate::with_config("[p]\nsignature = \"01\"\nasm = \"ret\"\n");

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:3:1: `asm` needs `arch`"
    );
}

#[test]
fn data_and_asm_together_are_a_config_error_at_the_second_key() {
    let both = |first: &str, second: &str| {
        format!("[p]\narch = \"arm64\"\nsignature = \"01\"\n{first}\n{second}\n")
    };
    let cases = [
        (both("data = \"90\"", "asm = \"ret\""), 5),
        (both("asm = \"ret\"", "data = \"90\""), 5),
    ];
    for (config, line) in cases {
        let krate = Crate::with_config(&config);

        let outcome = krate.compile(CONFIG);

        assert_eq!(
            outcome.unwrap_err().display,
            format!("patches.toml:{line}:1: `data` and `asm` exclude each other"),
            "{config}"
        );
    }
}

#[test]
fn a_patch_with_neither_data_nor_asm_is_reported_at_the_patch_name() {
    let krate = Crate::with_config("[p]\nsignature = \"01\"\n");

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:1:2: missing `data` or `asm`"
    );
}
