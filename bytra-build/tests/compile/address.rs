//! `address` and `expect` through `compile`: the module they generate, the warning for a short
//! `expect`, the files they rerun for and the diagnostics of the invalid combinations.

use std::collections::BTreeSet;

use crate::harness::*;

const ADDRESS: &str = "[p]\narch = \"arm64\"\naddress = \"0x100100000\"\ndata = \"40 00 00 00\"\n";

fn generated_for(config: &str) -> String {
    let krate = Crate::with_config(config);
    krate.compile(CONFIG).unwrap_ok();
    krate.generated()
}

/// The numbers written as `Locator::Address(0x…)` in `src`, in order.
fn addresses(src: &str) -> Vec<u64> {
    let squeezed = squeeze(src);
    squeezed
        .match_indices("Locator::Address(0x")
        .map(|(at, found)| {
            let rest = &squeezed[at + found.len()..];
            let digits = &rest[..rest.find(')').expect("closing parenthesis")];
            u64::from_str_radix(&digits.replace('_', ""), 16).expect("hex digits")
        })
        .collect()
}

/// `squeeze` with the `Option` path spelled out or not.
fn bare(src: &str) -> String {
    squeeze(src).replace("::core::option::Option::", "")
}

fn warnings(cargo_lines: &[String]) -> Vec<&str> {
    cargo_lines
        .iter()
        .filter_map(|line| line.strip_prefix("cargo::warning="))
        .collect()
}

#[test]
fn an_address_patch_generates_a_locator_address() {
    let src = generated_for(ADDRESS);

    assert_eq!(addresses(&src), [0x1_0010_0000], "{src}");
    let squeezed = squeeze(&src);
    assert!(
        squeezed.contains(
            "select:::bytra::__private::Select::Family(::bytra::__private::Family::Arm64)"
        ),
        "{squeezed}"
    );
    assert!(squeezed.contains("pubconstP:&::bytra::Patch"), "{squeezed}");
}

#[test]
fn an_address_patch_has_no_rule_scope_or_signature_option_in_the_module() {
    let squeezed = squeeze(&generated_for(ADDRESS));

    for forbidden in [
        "static",
        "__scopes",
        "scope:",
        "rule:",
        "offset:",
        "matches:",
        "skip_unmatched",
        "Locator::Signature",
    ] {
        assert!(!squeezed.contains(forbidden), "{forbidden}: {squeezed}");
    }
}

#[test]
fn an_address_only_config_writes_no_rules_file() {
    let krate = Crate::with_config(ADDRESS);

    krate.compile(CONFIG).unwrap_ok();

    assert_eq!(Crate::entries(&krate.out_dir()), set(&["bytra"]));
    assert_eq!(Crate::entries(&krate.bytra_dir()), set(&["patches.rs"]));
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|&name| name.to_owned()).collect()
}

#[test]
fn address_and_signature_patches_share_one_config() {
    let krate = Crate::with_config(
        "[a]\nsignature = \"AA BB\"\ndata = \"01\"\n\n[b]\narch = \"x86_64\"\naddress = 4096\ndata = \"02\"\n",
    );

    krate.compile(CONFIG).unwrap_ok();

    assert_eq!(
        Crate::entries(&krate.bytra_dir()),
        set(&["patches.rs", "scope_0.yarac"])
    );
    let src = krate.generated();
    assert_eq!(addresses(&src), [4096], "{src}");
    assert_eq!(
        krate.matching_rules("scope_0.yarac", &[0xaa, 0xbb]).len(),
        1
    );
}

#[test]
fn every_spelling_of_an_address_generates_the_same_module() {
    let config =
        |address: &str| format!("[p]\narch = \"x86_64\"\naddress = {address}\ndata = \"90\"\n");
    let expected = generated_for(&config("4096"));

    for spelling in ["0x1000", "\"0x1000\"", "\"0x10_00\"", "4_096"] {
        assert_eq!(generated_for(&config(spelling)), expected, "{spelling}");
    }
    assert_eq!(addresses(&expected), [4096]);
}

#[test]
fn the_largest_address_is_generated_whole() {
    let src = generated_for(
        "[p]\narch = \"arm64\"\naddress = \"0xffff_ffff_ffff_ffff\"\ndata = \"90\"\n",
    );

    assert_eq!(addresses(&src), [u64::MAX], "{src}");
}

#[test]
fn every_arch_selects_its_runtime_form_for_an_address_patch() {
    let cases = [
        ("arm64", "Select::Family(::bytra::__private::Family::Arm64)"),
        (
            "x86_64",
            "Select::Family(::bytra::__private::Family::X86_64)",
        ),
        ("arm64e", "Select::Exact(::bytra::Arch::Arm64e)"),
        ("arm64e.x1", "Select::Exact(::bytra::Arch::Arm64eX1)"),
        ("x86_64h", "Select::Exact(::bytra::Arch::X86_64h)"),
    ];
    for (arch, runtime) in cases {
        let src = generated_for(&format!(
            "[p]\narch = \"{arch}\"\naddress = 4096\ndata = \"90\"\n"
        ));
        let expected = format!("select:::bytra::__private::{runtime}");
        assert!(squeeze(&src).contains(&expected), "{arch}: {src}");
    }
}

#[test]
fn a_signature_variant_selects_by_its_arch_too() {
    let cases = [
        ("", "Select::Any"),
        (
            "arch = \"arm64\"\n",
            "Select::Family(::bytra::__private::Family::Arm64)",
        ),
        (
            "arch = \"arm64e\"\n",
            "Select::Exact(::bytra::Arch::Arm64e)",
        ),
    ];
    for (arch, runtime) in cases {
        let src = generated_for(&format!(
            "[p]\n{arch}signature = \"90 90\"\ndata = \"90\"\n"
        ));
        let squeezed = squeeze(&src);
        let variant = &squeezed[squeezed.find("Variant{").expect("a variant")..];
        assert!(
            variant.starts_with(&format!("Variant{{select:::bytra::__private::{runtime}")),
            "{arch:?}: {variant}"
        );
    }
}

#[test]
fn a_patch_without_expect_generates_expect_none() {
    for config in [ADDRESS, MINIMAL] {
        let squeezed = bare(&generated_for(config));
        assert!(squeezed.contains("expect:None"), "{squeezed}");
        assert!(!squeezed.contains("Some("), "{squeezed}");
    }
}

#[test]
fn a_patch_with_expect_generates_a_some_byte_string() {
    let config = format!("{ADDRESS}expect = \"3f 00 00 00\"\n");

    let squeezed = bare(&generated_for(&config));

    assert!(squeezed.contains("expect:Some(b\""), "{squeezed}");
    assert!(!squeezed.contains("expect:None"), "{squeezed}");
}

#[test]
fn every_spelling_of_an_expect_generates_the_same_module() {
    let config = |expect: &str| format!("{ADDRESS}expect = {expect}\n");
    let expected = generated_for(&config("\"3f 00 00 00\""));

    for spelling in [
        "{ hex = \"3f000000\" }",
        "{ u32 = 63 }",
        "{ u32 = \"0x3f\" }",
    ] {
        assert_eq!(generated_for(&config(spelling)), expected, "{spelling}");
    }
    assert_ne!(expected, generated_for(ADDRESS));
}

#[test]
fn an_expect_file_generates_the_module_of_its_bytes_inline() {
    let krate = Crate::with_config(&format!("{ADDRESS}expect = \"@old.bin\"\n"));
    krate.write("old.bin", "\u{3f}\u{0}\u{0}\u{0}");

    krate.compile(CONFIG).unwrap_ok();

    let inline = generated_for(&format!("{ADDRESS}expect = \"3f 00 00 00\"\n"));
    assert_eq!(krate.generated(), inline);
}

#[test]
fn an_expect_file_is_resolved_against_the_data_setting() {
    let krate = Crate::with_config(&format!(
        "data = \"blobs\"\n{ADDRESS}expect = \"@old.bin\"\n"
    ));
    krate.write("blobs/old.bin", "\u{3f}\u{0}\u{0}\u{0}");

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(outcome.rerun(), [CONFIG, "blobs/old.bin"]);
}

#[test]
fn an_expect_file_is_rerun_after_the_config_and_other_files_once() {
    let config = "\
[a]
arch = \"arm64\"
address = 1
data = \"@new.bin\"
expect = \"@old.bin\"

[b]
arch = \"arm64\"
address = 2
data = \"@new.bin\"
expect = \"@old.bin\"
";
    let krate = Crate::with_config(config);
    krate.write("new.bin", "\u{1}\u{2}");
    krate.write("old.bin", "\u{3}\u{4}");

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    let rerun = outcome.rerun();
    assert_eq!(rerun[0], CONFIG);
    assert_eq!(rerun.len(), 3, "{rerun:?}");
    assert!(
        rerun.contains(&"new.bin") && rerun.contains(&"old.bin"),
        "{rerun:?}"
    );
}

#[test]
fn inline_address_and_expect_rerun_only_for_the_config() {
    let outcome =
        Crate::with_config(&format!("{ADDRESS}expect = \"3f 00 00 00\"\n")).compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(outcome.rerun(), [CONFIG]);
}

#[test]
fn a_short_expect_prints_a_cargo_warning_and_still_succeeds() {
    let krate = Crate::with_config(&format!("{ADDRESS}expect = \"3f 00\"\n"));

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        warnings(&outcome.cargo_lines),
        ["patches.toml:5:10: `expect` is 2 bytes, shorter than the 4 bytes written"],
        "{:?}",
        outcome.cargo_lines
    );
    assert_eq!(Crate::entries(&krate.bytra_dir()), set(&["patches.rs"]));
}

#[test]
fn a_short_expect_in_a_signature_patch_warns_too() {
    let config = "[p]\nsignature = \"90 91\"\ndata = \"01 02 03 04\"\nexpect = \"01 02\"\n";

    let outcome = Crate::with_config(config).compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        warnings(&outcome.cargo_lines),
        ["patches.toml:4:10: `expect` is 2 bytes, shorter than the 4 bytes written"]
    );
}

#[test]
fn every_short_expect_warns_in_source_order() {
    let config = "\
[a]
arch = \"arm64\"
address = 1
data = \"01 02 03\"
expect = \"01 02\"

[b]
arch = \"arm64\"
address = 2
data = \"01 02\"
expect = \"01 02\"

[c]
signature = \"AA BB\"
data = \"01 02 03 04\"
expect = \"01 02\"
";

    let outcome = Crate::with_config(config).compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        warnings(&outcome.cargo_lines),
        [
            "patches.toml:5:10: `expect` is 2 bytes, shorter than the 3 bytes written",
            "patches.toml:16:10: `expect` is 2 bytes, shorter than the 4 bytes written",
        ]
    );
}

#[test]
fn an_expect_as_long_as_or_longer_than_the_data_prints_no_warning() {
    for expect in ["3f 00 00 00", "3f 00 00 00 01"] {
        let outcome =
            Crate::with_config(&format!("{ADDRESS}expect = \"{expect}\"\n")).compile(CONFIG);

        outcome.unwrap_ok();
        assert!(
            warnings(&outcome.cargo_lines).is_empty(),
            "{expect}: {:?}",
            outcome.cargo_lines
        );
    }
}

#[test]
fn a_config_without_expect_prints_only_the_rerun_line() {
    let outcome = Crate::with_config(ADDRESS).compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        outcome.cargo_lines,
        [format!("cargo::rerun-if-changed={CONFIG}")]
    );
}

#[test]
fn a_failed_compile_prints_no_warning_and_writes_nothing() {
    let config = "\
[a]
arch = \"arm64\"
address = 1
data = \"01 02 03\"
expect = \"01 02\"

[b]
data = \"90\"
";
    let krate = Crate::with_config(config);

    let outcome = krate.compile(CONFIG);

    let failure = outcome.unwrap_err();
    assert_eq!(
        failure.display,
        "patches.toml:7:2: missing `signature` or `address`"
    );
    assert!(
        warnings(&outcome.cargo_lines).is_empty(),
        "{:?}",
        outcome.cargo_lines
    );
    assert!(Crate::entries(&krate.out_dir()).is_empty());
}

#[test]
fn a_signature_next_to_an_address_is_reported_at_the_second_key() {
    let config = "[p]\narch = \"arm64\"\naddress = 4096\nsignature = \"90\"\ndata = \"90\"\n";

    let outcome = Crate::with_config(config).compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:4:1: `signature` and `address` exclude each other"
    );
}

#[test]
fn an_address_without_arch_is_reported_at_the_address_key() {
    let config = "[p]\naddress = 4096\ndata = \"90\"\n";

    let outcome = Crate::with_config(config).compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:2:1: `address` needs `arch`"
    );
}

#[test]
fn a_patch_with_neither_signature_nor_address_is_reported_at_the_patch_name() {
    let outcome = Crate::with_config("[p]\ndata = \"90\"\n").compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:1:2: missing `signature` or `address`"
    );
}

#[test]
fn every_key_an_address_excludes_is_reported_at_its_line() {
    let config = "\
[p]
arch = \"arm64\"
address = 4096
data = \"90\"
offset = 4
segment = \"__TEXT\"
matches = 2
skip_unmatched = true
";

    let outcome = Crate::with_config(config).compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "\
patches.toml:5:1: `address` excludes `offset`
patches.toml:6:1: `address` excludes `segment`
patches.toml:7:1: `address` excludes `matches`
patches.toml:8:1: `address` excludes `skip_unmatched`"
    );
}

#[test]
fn a_bad_address_is_reported_at_its_value() {
    let cases = ["-1", "1.5", "\"0x1_0000_0000_0000_0000\"", "\"4096\""];
    for literal in cases {
        let config = format!("[p]\narch = \"arm64\"\naddress = {literal}\ndata = \"90\"\n");

        let outcome = Crate::with_config(&config).compile(CONFIG);

        assert_eq!(
            outcome.unwrap_err().display,
            "patches.toml:3:11: `address` must be an integer or a \"0x…\" string from 0 to 0xffffffffffffffff",
            "{literal}"
        );
    }
}

#[test]
fn a_bad_expect_names_expect_and_not_data() {
    let config = "[p]\narch = \"arm64\"\naddress = 1\ndata = \"90\"\nexpect = \"zz\"\n";

    let outcome = Crate::with_config(config).compile(CONFIG);

    let display = &outcome.unwrap_err().display;
    assert!(
        display.starts_with("patches.toml:5:10: invalid hex in `expect`"),
        "{display}"
    );
}

#[test]
fn an_empty_expect_is_reported_at_its_value() {
    let config = "[p]\narch = \"arm64\"\naddress = 1\ndata = \"90\"\nexpect = \"\"\n";

    let outcome = Crate::with_config(config).compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:5:10: `expect` must not be empty"
    );
}

#[test]
fn a_missing_expect_file_is_reported_at_its_value_with_the_io_error() {
    let krate = Crate::with_config(&format!("{ADDRESS}expect = \"@nope.bin\"\n"));
    let io = std::fs::read(krate.root().join("nope.bin"))
        .unwrap_err()
        .to_string();

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        format!("patches.toml:5:10: cannot read `nope.bin`: {io}")
    );
    assert_eq!(outcome.rerun(), [CONFIG]);
}

#[test]
fn an_empty_expect_file_is_reported_at_its_value() {
    let krate = Crate::with_config(&format!("{ADDRESS}expect = {{ file = \"empty.bin\" }}\n"));
    krate.write("empty.bin", "");

    let outcome = krate.compile(CONFIG);

    let display = &outcome.unwrap_err().display;
    assert!(display.starts_with("patches.toml:5:10: "), "{display}");
    assert!(display.contains("empty"), "{display}");
}

#[test]
fn nothing_is_written_when_an_address_patch_is_rejected() {
    let cases = [
        "[p]\naddress = 1\ndata = \"90\"\n",
        "[p]\narch = \"arm64\"\naddress = -1\ndata = \"90\"\n",
        "[p]\narch = \"arm64\"\naddress = 1\nsignature = \"90\"\ndata = \"90\"\n",
        "[p]\narch = \"arm64\"\naddress = 1\ndata = \"90\"\nexpect = \"zz\"\n",
    ];
    for config in cases {
        let krate = Crate::with_config(config);

        krate.compile(CONFIG).unwrap_err();

        assert!(
            Crate::entries(&krate.out_dir()).is_empty(),
            "{config:?} wrote {:?}",
            Crate::entries(&krate.out_dir())
        );
    }
}

#[test]
fn the_address_errors_of_several_patches_are_all_reported() {
    let config = "\
[a]
address = 1
data = \"90\"

[b]
arch = \"arm64\"
address = -1
data = \"90\"
";

    let outcome = Crate::with_config(config).compile(CONFIG);

    let failure = outcome.unwrap_err();
    let lines = failure.lines();
    assert_eq!(lines.len(), 2, "{}", failure.display);
    assert_eq!(lines[0], "patches.toml:2:1: `address` needs `arch`");
    assert!(lines[1].starts_with("patches.toml:7:11: "), "{}", lines[1]);
}
