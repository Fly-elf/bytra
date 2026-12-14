//! `compile` with `.yar` rule files, `data` and `asm` files and typed values: the module they
//! generate, the `cargo::rerun-if-changed` lines for the files read, and the diagnostics across
//! the config, the rule files and the assembly files. The `asm` cases need `llvm-tools`.

use std::{collections::BTreeSet, fs};

use crate::harness::*;

const ONE: &str = "rule one { strings: $a = { 01 02 } condition: $a }\n";
const TWO: &str = "rule two { strings: $a = { 03 04 } condition: $a }\n";

fn generated_for(config: &str, files: &[(&str, &[u8])]) -> String {
    let krate = Crate::with_config(config);
    for (rel, contents) in files {
        let path = krate.root().join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }
    krate.compile(CONFIG).unwrap_ok();
    krate.generated()
}

fn io_error(krate: &Crate, rel: &str) -> String {
    fs::read(krate.root().join(rel)).unwrap_err().to_string()
}

#[test]
fn a_rule_file_and_a_data_file_generate_the_module_of_their_inline_equivalents() {
    let files = "\
rules = \"rules\"
data = \"data\"

[p]
signature = \"@one.yar\"
data = \"@blob.bin\"
";
    let inline = "[p]\nsignature = \"01 02\"\ndata = \"aa bb cc\"\n";

    let from_files = generated_for(
        files,
        &[
            ("rules/one.yar", ONE.as_bytes()),
            ("data/blob.bin", b"\xaa\xbb\xcc"),
        ],
    );

    assert_eq!(from_files, generated_for(inline, &[]));
}

#[test]
fn a_binary_data_file_is_written_byte_for_byte() {
    let krate = Crate::with_config("[p]\nsignature = \"01\"\ndata = \"@blob.bin\"\n");
    fs::write(
        krate.root().join("blob.bin"),
        [0x00, 0xff, 0x0a, 0x0d, 0x0a, 0xc3, 0x28],
    )
    .unwrap();
    let inline = "[p]\nsignature = \"01\"\ndata = \"00 ff 0a 0d 0a c3 28\"\n";

    krate.compile(CONFIG).unwrap_ok();

    assert_eq!(krate.generated(), generated_for(inline, &[]));
}

#[test]
fn every_spelling_of_a_file_value_generates_the_same_module() {
    let both = format!("{ONE}{TWO}");
    let files: [(&str, &[u8]); 2] = [("r.yar", both.as_bytes()), ("blob.bin", b"\x09\x08")];
    let at = "[p]\nsignature = \"@r.yar::two\"\ndata = \"@blob.bin\"\n";
    let table = "[p]\nsignature = { file = \"r.yar::two\" }\ndata = { file = \"blob.bin\" }\n";
    let inline = "[p]\nsignature = \"03 04\"\ndata = \"09 08\"\n";

    let expected = generated_for(inline, &[]);

    assert_eq!(generated_for(at, &files), expected);
    assert_eq!(generated_for(table, &files), expected);
}

#[test]
fn the_rules_file_holds_the_cut_rule_with_its_condition() {
    let yar = "rule counted { strings: $a = { 07 } condition: #a == 2 }\n";
    let krate = Crate::with_config("[p]\nsignature = \"@counted.yar\"\ndata = \"01\"\n");
    krate.write("counted.yar", yar);

    krate.compile(CONFIG).unwrap_ok();

    assert!(krate.matching_rules("scope_0.yarac", &[0x07]).is_empty());
    assert_eq!(
        krate.matching_rules("scope_0.yarac", &[0x07, 0x00, 0x07]),
        BTreeSet::from(["p0".to_owned()])
    );
}

#[test]
fn rules_cut_from_one_file_and_inline_rules_share_a_scope_blob() {
    let config = "\
[a]
signature = \"@r.yar::one\"
data = \"aa\"

[b]
signature = \"@r.yar::two\"
data = \"bb\"

[c]
signature = { rule = \"rule anything { strings: $a = \\\"hi\\\" condition: $a }\" }
data = \"cc\"

[d]
signature = \"05\"
data = \"dd\"
";
    let krate = Crate::with_config(config);
    krate.write("r.yar", &format!("{ONE}{TWO}"));

    krate.compile(CONFIG).unwrap_ok();

    assert_eq!(
        krate.matching_rules("scope_0.yarac", b"\x03\x04 hi"),
        BTreeSet::from(["p1".to_owned(), "p2".to_owned()])
    );
    assert_eq!(
        krate.matching_rules("scope_0.yarac", b"\x01\x02\x05"),
        BTreeSet::from(["p0".to_owned(), "p3".to_owned()])
    );
}

#[test]
fn typed_values_generate_the_module_of_their_byte_forms() {
    let typed = "\
[a]
signature = { text = \"needle\" }
data = { u32 = 0x01020304 }

[b]
signature = { u32 = \"0x78563412\" }
data = { text = \"hi\" }

[c]
signature = { u64 = 1 }
data = { u64 = \"0x0102030405060708\" }
";
    let bytes = "\
[a]
signature = \"6e 65 65 64 6c 65\"
data = \"04 03 02 01\"

[b]
signature = \"12 34 56 78\"
data = \"68 69\"

[c]
signature = \"01 00 00 00 00 00 00 00\"
data = \"08 07 06 05 04 03 02 01\"
";

    assert_eq!(generated_for(typed, &[]), generated_for(bytes, &[]));
}

#[test]
fn an_asm_file_generates_the_module_of_its_bytes_as_data() {
    let config = "\
data = \"stubs\"

[a]
arch = \"arm64\"
signature = \"01\"
asm = \"@ret.s\"

[b]
arch = \"x86_64\"
signature = \"02\"
asm = { file = \"ret.x86.s\" }
";
    let bytes = "\
[a]
arch = \"arm64\"
signature = \"01\"
data = \"c0 03 5f d6\"

[b]
arch = \"x86_64\"
signature = \"02\"
data = \"c3\"
";

    let from_files = generated_for(
        config,
        &[("stubs/ret.s", b"ret\n"), ("stubs/ret.x86.s", b"ret\n")],
    );

    assert_eq!(from_files, generated_for(bytes, &[]));
}

#[test]
fn a_successful_compile_reruns_for_every_file_it_read_once_in_reference_order() {
    let config = "\
rules = \"rules\"
data = \"data\"

[a]
signature = \"@both.yar::one\"
data = \"01\"

[b]
signature = \"02 0a\"
data = \"@blob.bin\"

[c]
signature = \"@both.yar::two\"
data = \"03\"

[d]
arch = \"arm64\"
signature = \"05 0a\"
asm = \"@ret.s\"

[e]
signature = \"06 0a\"
data = \"@other.bin\"

[f]
signature = \"07 0a\"
data = \"@blob.bin\"
";
    let krate = Crate::with_config(config);
    krate.write("rules/both.yar", &format!("{ONE}{TWO}"));
    krate.write("data/blob.bin", "\u{1}");
    krate.write("data/ret.s", "ret\n");
    krate.write("data/other.bin", "\u{2}");

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        outcome.cargo_lines,
        [
            "cargo::rerun-if-changed=patches.toml",
            "cargo::rerun-if-changed=rules/both.yar",
            "cargo::rerun-if-changed=data/blob.bin",
            "cargo::rerun-if-changed=data/ret.s",
            "cargo::rerun-if-changed=data/other.bin",
        ]
    );
}

#[test]
fn files_are_listed_in_the_order_the_patches_first_name_them() {
    let config = "\
[a]
signature = \"01\"
data = \"@z.bin\"

[b]
signature = \"02\"
data = \"@m.bin\"

[c]
signature = \"03\"
data = \"@z.bin\"

[d]
signature = \"04\"
data = \"@a.bin\"
";
    let krate = Crate::with_config(config);
    for name in ["z.bin", "m.bin", "a.bin"] {
        krate.write(name, "\u{1}");
    }

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(outcome.rerun(), [CONFIG, "z.bin", "m.bin", "a.bin"]);
}

#[test]
fn inline_values_rerun_only_for_the_config_file() {
    let krate = Crate::with_config(
        "[p]\nsignature = { rule = \"rule r { strings: $a = { 01 } condition: $a }\" }\ndata = { text = \"hi\" }\n",
    );

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(outcome.rerun(), [CONFIG]);
}

#[test]
fn base_dirs_and_rerun_paths_follow_the_dir_of_the_config_given() {
    let krate = Crate::new();
    krate.write(
        "config/nested.toml",
        "rules = \"r\"\ndata = \"d\"\n[p]\nsignature = \"@one.yar\"\ndata = \"@blob.bin\"\n",
    );
    krate.write("config/r/one.yar", ONE);
    krate.write("config/d/blob.bin", "\u{1}");

    let outcome = krate.compile("config/nested.toml");

    outcome.unwrap_ok();
    assert_eq!(
        outcome.rerun(),
        [
            "config/nested.toml",
            "config/r/one.yar",
            "config/d/blob.bin"
        ]
    );
}

#[test]
fn an_absolute_config_path_resolves_files_next_to_it() {
    let krate = Crate::new();
    krate.write(
        "nested/patches.toml",
        "[p]\nsignature = \"@one.yar\"\ndata = \"@blob.bin\"\n",
    );
    krate.write("nested/one.yar", ONE);
    krate.write("nested/blob.bin", "\u{1}");
    let config = krate.root().join("nested/patches.toml");

    let outcome = krate.compile(&config);

    outcome.unwrap_ok();
    let rerun = outcome.rerun();
    assert_eq!(rerun[0], config.to_str().unwrap());
    assert_eq!(rerun.len(), 3, "{rerun:?}");
    let mut files = rerun[1..].to_vec();
    files.sort();
    assert!(
        files[0].ends_with("blob.bin") && files[1].ends_with("one.yar"),
        "{rerun:?}"
    );
}

#[test]
fn a_failed_compile_with_files_involved_reruns_for_the_config_only() {
    let cases = [
        (
            "missing data file",
            "[p]\nsignature = \"01\"\ndata = \"@nope.bin\"\n",
        ),
        (
            "missing rule file",
            "[p]\nsignature = \"@nope.yar\"\ndata = \"01\"\n",
        ),
    ];
    for (case, config) in cases {
        let krate = Crate::with_config(config);

        let outcome = krate.compile(CONFIG);

        outcome.unwrap_err();
        assert_eq!(
            outcome.rerun(),
            [CONFIG],
            "{case}: {:?}",
            outcome.cargo_lines
        );
    }
}

#[test]
fn a_failed_compile_writes_nothing() {
    let krate = Crate::with_config("[p]\nsignature = \"@one.yar\"\ndata = \"@missing.bin\"\n");
    krate.write("one.yar", ONE);

    krate.compile(CONFIG).unwrap_err();

    assert!(Crate::entries(&krate.out_dir()).is_empty());
}

#[test]
fn a_missing_data_file_is_reported_at_its_value_with_the_io_error() {
    let krate =
        Crate::with_config("data = \"data\"\n\n[p]\nsignature = \"01\"\ndata = \"@nope.bin\"\n");

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        format!(
            "patches.toml:5:8: cannot read `data/nope.bin`: {}",
            io_error(&krate, "data/nope.bin")
        )
    );
}

#[test]
fn an_empty_data_file_is_reported_at_its_value() {
    let krate = Crate::with_config("[p]\nsignature = \"01\"\ndata = { file = \"empty.bin\" }\n");
    krate.write("empty.bin", "");

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:3:8: `empty.bin` is empty"
    );
}

#[test]
fn a_rule_file_that_is_not_utf8_is_reported_at_its_value() {
    let krate = Crate::with_config("[p]\nsignature = \"@bad.yar\"\ndata = \"01\"\n");
    fs::write(krate.root().join("bad.yar"), [0xff, 0xfe]).unwrap();

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:2:13: `bad.yar` is not UTF-8"
    );
}

#[test]
fn a_rule_file_with_the_wrong_number_of_rules_is_reported_at_its_value() {
    let cases = [
        ("\"@f.yar\"", "", "no rule found"),
        ("\"@f.yar\"", "both", "found 2 rules, expected one"),
        ("\"@f.yar::three\"", "both", "no rule `three`"),
    ];
    for (literal, kind, message) in cases {
        let krate = Crate::with_config(&format!("[p]\nsignature = {literal}\ndata = \"01\"\n"));
        krate.write(
            "f.yar",
            &if kind == "both" {
                format!("{ONE}{TWO}")
            } else {
                String::new()
            },
        );

        let outcome = krate.compile(CONFIG);

        assert_eq!(
            outcome.unwrap_err().display,
            format!("patches.toml:2:13: {message}"),
            "{literal} {kind}"
        );
    }
}

#[test]
fn a_rule_file_error_is_reported_at_its_line_and_column_in_the_file() {
    let krate =
        Crate::with_config("rules = \"rules\"\n[p]\nsignature = \"@f.yar::ok\"\ndata = \"01\"\n");
    krate.write(
        "rules/f.yar",
        "// header\nrule ok { strings: $a = { 01 } condition: $a }\n\nrule bad {\n  strings: $a = {4}\n  condition: $a\n}\n",
    );

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "rules/f.yar:5:18: expecting BYTE or `(`, found `4`"
    );
}

#[test]
fn a_rule_file_named_by_several_patches_reports_its_errors_once() {
    let config = "\
[a]
signature = \"@f.yar\"
data = \"01\"

[b]
signature = { file = \"f.yar\" }
data = \"02\"
";
    let krate = Crate::with_config(config);
    krate.write(
        "f.yar",
        "import \"pe\"\nrule a { strings: $a = { 01 } condition: $a }\n",
    );

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "f.yar:1:1: `import` is not supported: no YARA modules are available"
    );
}

#[test]
fn a_rejected_rule_is_reported_at_its_identifier_in_the_file() {
    let krate = Crate::with_config("[p]\nsignature = \"@f.yar\"\ndata = \"01\"\n");
    krate.write(
        "f.yar",
        "\nprivate rule hidden { strings: $a = { 01 } condition: $a }\n",
    );

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "f.yar:2:14: `private` rules are not supported: they never report a match"
    );
}

const NO_TARGET: &str =
    "a rule needs a pattern that is not `private`: the patch writes at their matches";

#[test]
fn a_rule_file_without_a_target_pattern_is_reported_at_its_identifier() {
    let cases = [
        "\nrule bare { condition: true }\n",
        "\nrule hidden { strings: $a = { 01 } private condition: $a }\n",
        "\nrule hidden { strings: $a = { 01 } private $b = \"x\" private condition: $a or $b }\n",
    ];
    for yar in cases {
        let krate = Crate::with_config("[p]\nsignature = \"@f.yar\"\ndata = \"01\"\n");
        krate.write("f.yar", yar);

        let outcome = krate.compile(CONFIG);

        assert_eq!(
            outcome.unwrap_err().display,
            format!("f.yar:2:6: {NO_TARGET}"),
            "{yar:?}"
        );
        assert!(!krate.bytra_dir().join("patches.rs").exists(), "{yar:?}");
    }
}

#[test]
fn an_inline_rule_without_a_target_pattern_is_reported_inside_the_toml_string() {
    let config = "[p]\nsignature = { rule = \'\'\'\nrule hidden {\n  strings: $a = { 01 } private\n  condition: $a\n}\n\'\'\' }\ndata = \"02\"\n";
    let krate = Crate::with_config(config);

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        format!("patches.toml:3:6: {NO_TARGET}")
    );
}

#[test]
fn a_rule_file_with_several_patterns_compiles_and_matches_any_of_them() {
    let yar = "rule alt { strings: $a = { 01 02 } $b = \"hi\" condition: $a or $b }\n";
    let krate = Crate::with_config("[p]\nsignature = \"@alt.yar\"\ndata = \"01\"\n");
    krate.write("alt.yar", yar);

    krate.compile(CONFIG).unwrap_ok();

    let only = BTreeSet::from(["p0".to_owned()]);
    assert_eq!(krate.matching_rules("scope_0.yarac", b"\x01\x02"), only);
    assert_eq!(krate.matching_rules("scope_0.yarac", b"say hi"), only);
    assert!(krate.matching_rules("scope_0.yarac", b"\x01 ho").is_empty());
}

#[test]
fn an_inline_rule_with_several_patterns_compiles_and_matches_any_of_them() {
    let config = "[p]\nsignature = { rule = \"rule alt { strings: $a = { 01 02 } $b = \\\"hi\\\" condition: $a or $b }\" }\ndata = \"01\"\n";
    let krate = Crate::with_config(config);

    krate.compile(CONFIG).unwrap_ok();

    let only = BTreeSet::from(["p0".to_owned()]);
    assert_eq!(krate.matching_rules("scope_0.yarac", b"\x01\x02"), only);
    assert_eq!(krate.matching_rules("scope_0.yarac", b"say hi"), only);
    assert!(krate.matching_rules("scope_0.yarac", b"\x01 ho").is_empty());
}

#[test]
fn a_private_pattern_gates_the_rule_in_a_file_and_inline() {
    let gated =
        "rule gated { strings: $ctx = \"ctx\" private $t = { 01 02 } condition: $ctx and $t }";
    let config = format!(
        "[a]\nsignature = \"@gated.yar\"\ndata = \"01\"\n\n[b]\nsignature = {{ rule = \'\'\'\n{gated}\n\'\'\' }}\ndata = \"02\"\n"
    );
    let krate = Crate::with_config(&config);
    krate.write("gated.yar", gated);

    krate.compile(CONFIG).unwrap_ok();

    let both = BTreeSet::from(["p0".to_owned(), "p1".to_owned()]);
    assert_eq!(krate.matching_rules("scope_0.yarac", b"ctx\x01\x02"), both);
    assert!(
        krate
            .matching_rules("scope_0.yarac", b"\x01\x02")
            .is_empty()
    );
    assert!(krate.matching_rules("scope_0.yarac", b"ctx").is_empty());
}

#[test]
fn a_multi_pattern_rule_generates_the_module_of_a_single_pattern_one() {
    let multi = "[p]\nsignature = \"@alt.yar\"\ndata = \"aa bb\"\n";
    let single = "[p]\nsignature = \"01 02\"\ndata = \"aa bb\"\n";
    let yar = "rule alt { strings: $a = { 01 02 } $b = { 03 04 } condition: any of them }\n";

    let generated = generated_for(multi, &[("alt.yar", yar.as_bytes())]);

    assert_eq!(generated, generated_for(single, &[]));
}

#[test]
fn rules_with_several_patterns_and_single_pattern_ones_share_a_scope_blob() {
    let config = "\
[a]
signature = \"@r.yar::alt\"
data = \"aa\"

[b]
signature = \"@r.yar::one\"
data = \"bb\"

[c]
signature = \"05\"
data = \"cc\"
";
    let krate = Crate::with_config(config);
    krate.write(
        "r.yar",
        &format!("rule alt {{ strings: $a = {{ 07 }} $b = {{ 08 }} condition: $a and $b }}\n{ONE}"),
    );

    krate.compile(CONFIG).unwrap_ok();

    assert_eq!(
        krate.matching_rules("scope_0.yarac", b"\x07\x08\x01\x02\x05"),
        BTreeSet::from(["p0".to_owned(), "p1".to_owned(), "p2".to_owned()])
    );
    assert_eq!(
        krate.matching_rules("scope_0.yarac", b"\x07\x01\x02"),
        BTreeSet::from(["p1".to_owned()])
    );
}

#[test]
fn an_unknown_identifier_in_a_cut_rule_is_reported_where_the_file_writes_it() {
    let krate = Crate::with_config("[p]\nsignature = \"@f.yar::main\"\ndata = \"01\"\n");
    krate.write(
        "f.yar",
        "rule helper { strings: $a = { 02 } condition: $a }\n\nrule main { strings: $a = { 01 } condition: $a and helper }\n",
    );

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "f.yar:3:52: unknown identifier `helper`: this identifier has not been declared"
    );
}

#[test]
fn an_inline_rule_error_is_reported_inside_the_toml_string() {
    let config = "[p]\nsignature = { rule = '''\nrule r {\n  strings: $a = { 01 }\n  condition: $a and nope\n}\n''' }\ndata = \"02\"\n";
    let krate = Crate::with_config(config);

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:5:21: unknown identifier `nope`: this identifier has not been declared"
    );
}

#[test]
fn an_asm_file_syntax_error_is_reported_at_its_line_and_column_in_the_file() {
    let krate = Crate::with_config(
        "data = \"stubs\"\n[p]\narch = \"arm64\"\nsignature = \"01\"\nasm = \"@code.s\"\n",
    );
    krate.write("stubs/code.s", "nop\n  bogus x0\n");

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "stubs/code.s:2:3: unrecognized instruction mnemonic"
    );
}

#[test]
fn other_asm_file_errors_are_reported_at_the_toml_value() {
    let krate = Crate::with_config(
        "[p]\narch = \"arm64\"\nsignature = \"01\"\nasm = { file = \"code.s\" }\n",
    );
    krate.write("code.s", "bl external_fn\n");

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:4:7: `asm` calls or branches outside itself: only self-contained code is supported"
    );
}

#[test]
fn diagnostics_of_the_config_and_every_file_come_out_sorted_by_file_line_and_column() {
    let config = "\
rules = \"rules\"
data = \"stubs\"

[a]
signature = \"@a.yar\"
data = \"01\"

[b]
arch = \"arm64\"
signature = \"@b.yar\"
asm = \"@b.s\"

[c]
signature = \"@missing.yar\"
data = \"@missing.bin\"
";
    let krate = Crate::with_config(config);
    krate.write(
        "rules/a.yar",
        "rule a {\n  strings: $a = {4}\n  condition: $a\n}\n",
    );
    krate.write(
        "rules/b.yar",
        "rule b {\n  strings: $a = { 01 }\n  condition: $a and nope\n}\n",
    );
    krate.write("stubs/b.s", "nop\n  bogus x0\n");

    let outcome = krate.compile(CONFIG);

    let failure = outcome.unwrap_err();
    let lines = failure.lines();
    assert_eq!(lines.len(), 5, "{}", failure.display);
    assert_eq!(
        lines[0],
        format!(
            "patches.toml:14:13: cannot read `rules/missing.yar`: {}",
            io_error(&krate, "rules/missing.yar")
        )
    );
    assert_eq!(
        lines[1],
        format!(
            "patches.toml:15:8: cannot read `stubs/missing.bin`: {}",
            io_error(&krate, "stubs/missing.bin")
        )
    );
    assert_eq!(
        lines[2],
        "rules/a.yar:2:18: expecting BYTE or `(`, found `4`"
    );
    assert_eq!(
        lines[3],
        "rules/b.yar:3:21: unknown identifier `nope`: this identifier has not been declared"
    );
    assert_eq!(lines[4], "stubs/b.s:2:3: unrecognized instruction mnemonic");
}

#[test]
fn a_config_error_hides_the_file_errors() {
    let config = "[a]\nsignature = \"@missing.yar\"\ndata = \"@missing.bin\"\nfoo = 1\n";
    let krate = Crate::with_config(config);

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:4:1: unknown key `foo`"
    );
}
