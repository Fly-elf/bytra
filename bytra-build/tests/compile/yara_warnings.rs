//! YARA-X compiler warnings through `compile`: printed as `cargo::warning=` at the signature,
//! the compile still succeeds.

use crate::harness::*;

const SLOW_MESSAGE: &str = "slow pattern: this pattern may slow down the scan";

/// `{00 [1-10] 01}`: a jump after a one-byte prefix makes YARA-X flag a slow pattern.
const SLOW_SIGNATURE: &str = "[p]\nsignature = \"00 [1-10] 01\"\ndata = \"90\"\n";

fn warnings(cargo_lines: &[String]) -> Vec<&str> {
    cargo_lines
        .iter()
        .filter_map(|line| line.strip_prefix("cargo::warning="))
        .collect()
}

/// `line` without a `patches.toml:2:<13 or 14>: ` prefix: the value starts at the quote or just
/// after it.
fn at_signature_value(line: &str) -> &str {
    ["patches.toml:2:13: ", "patches.toml:2:14: "]
        .iter()
        .find_map(|prefix| line.strip_prefix(prefix))
        .unwrap_or_else(|| panic!("not at the signature value: {line}"))
}

#[test]
fn a_slow_signature_prints_a_cargo_warning_at_the_signature_value_and_still_succeeds() {
    let krate = Crate::with_config(SLOW_SIGNATURE);

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    let printed = warnings(&outcome.cargo_lines);
    assert_eq!(printed.len(), 1, "{:?}", outcome.cargo_lines);
    assert_eq!(at_signature_value(printed[0]), SLOW_MESSAGE);
    assert_eq!(
        krate.matching_rules("scope_0.yarac", &[0x00, 0x55, 0x01]),
        ["p0".to_owned()].into()
    );
}

#[test]
fn a_clean_signature_prints_no_warning() {
    let outcome = Crate::with_config(MINIMAL).compile(CONFIG);

    outcome.unwrap_ok();
    assert!(
        warnings(&outcome.cargo_lines).is_empty(),
        "{:?}",
        outcome.cargo_lines
    );
}

#[test]
fn every_slow_signature_warns_at_its_own_value_in_source_order() {
    let config = "\
[a]
signature = \"00 [1-10] 01\"
data = \"90\"

[b]
signature = \"90 91\"
data = \"90\"

[c]
signature = \"02 [1-10] 03\"
data = \"90\"
";

    let outcome = Crate::with_config(config).compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        warnings(&outcome.cargo_lines)
            .iter()
            .map(|line| line.split_once(": ").expect("located"))
            .collect::<Vec<_>>(),
        [
            ("patches.toml:2:13", SLOW_MESSAGE),
            ("patches.toml:10:13", SLOW_MESSAGE)
        ]
    );
}

#[test]
fn a_slow_rule_in_a_yar_file_warns_at_its_place_in_the_file() {
    let krate = Crate::with_config("[p]\nsignature = \"@f.yar\"\ndata = \"90\"\n");
    krate.write(
        "f.yar",
        "// header\nrule slow { strings: $a = {00 [1-10] 01} condition: $a }\n",
    );

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        warnings(&outcome.cargo_lines),
        [format!("f.yar:2:27: {SLOW_MESSAGE}")],
        "{:?}",
        outcome.cargo_lines
    );
}

#[test]
fn a_slow_inline_rule_warns_inside_the_toml_string() {
    let config = "[p]\nsignature = { rule = '''\nrule r {\n  strings: $a = {00 [1-10] 01}\n  condition: $a\n}\n''' }\ndata = \"90\"\n";

    let outcome = Crate::with_config(config).compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        warnings(&outcome.cargo_lines),
        [format!("patches.toml:4:17: {SLOW_MESSAGE}")],
        "{:?}",
        outcome.cargo_lines
    );
}

#[test]
fn compiler_warnings_come_before_short_expect_warnings() {
    let config = "\
[a]
signature = \"00 [1-10] 01\"
data = \"01 02 03 04\"
expect = \"01 02\"

[b]
signature = \"02 [1-10] 03\"
data = \"90\"
";

    let outcome = Crate::with_config(config).compile(CONFIG);

    outcome.unwrap_ok();
    let printed = warnings(&outcome.cargo_lines);
    assert_eq!(
        printed,
        [
            format!("patches.toml:2:13: {SLOW_MESSAGE}"),
            format!("patches.toml:7:13: {SLOW_MESSAGE}"),
            "patches.toml:4:10: `expect` is 2 bytes, shorter than the 4 bytes written".to_owned(),
        ],
        "{:?}",
        outcome.cargo_lines
    );
}

#[test]
fn a_failed_compile_prints_no_compiler_warning() {
    let config = "\
[a]
signature = \"00 [1-10] 01\"
data = \"90\"

[b]
signature = \"4\"
data = \"90\"
";
    let krate = Crate::with_config(config);

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_err();
    assert!(
        warnings(&outcome.cargo_lines).is_empty(),
        "{:?}",
        outcome.cargo_lines
    );
    assert!(Crate::entries(&krate.out_dir()).is_empty());
}

#[test]
fn a_slow_signature_repeated_in_one_scope_warns_once_at_its_first_use() {
    let config = "\
[a]
signature = \"00 [1-10] 01\"
data = \"90\"

[b]
signature = \"00 [1-10] 01\"
data = \"91\"
";

    let outcome = Crate::with_config(config).compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        warnings(&outcome.cargo_lines),
        [format!("patches.toml:2:13: {SLOW_MESSAGE}")],
        "{:?}",
        outcome.cargo_lines
    );
}
