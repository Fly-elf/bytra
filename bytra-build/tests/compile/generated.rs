//! What a successful `compile` leaves in `OUT_DIR`.

use std::collections::BTreeSet;

use crate::harness::*;

/// Three patches over two scopes: `a` and `c` share (any arch, whole slice), `b` is arm64 only.
const TWO_SCOPES: &str = r#"
[a]
signature = "AA BB AA BB"
data = "00"

[b]
arch = "arm64"
signature = "CC DD CC DD"
data = "00"

[c]
signature = "EE FF EE FF"
data = "00"
"#;

/// Rules file names a generated module points at (string literals ending in `.yarac`).
fn rules_files(src: &str) -> BTreeSet<String> {
    let squeezed = squeeze(src);
    squeezed
        .match_indices(".yarac\"")
        .map(|(end, _)| {
            let start = squeezed[..end].rfind('"').expect("opening quote") + 1;
            format!("{}.yarac", &squeezed[start..end])
        })
        .collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|&name| name.to_owned()).collect()
}

#[test]
fn a_valid_config_writes_the_module_and_one_rules_file_per_scope() {
    let krate = Crate::with_config(TWO_SCOPES);

    krate.compile(CONFIG).unwrap_ok();

    assert_eq!(Crate::entries(&krate.out_dir()), set(&["bytra"]));
    assert_eq!(
        Crate::entries(&krate.bytra_dir()),
        set(&["patches.rs", "scope_0.yarac", "scope_1.yarac"])
    );
}

#[test]
fn the_module_points_at_every_rules_file_it_wrote() {
    let krate = Crate::with_config(TWO_SCOPES);

    krate.compile(CONFIG).unwrap_ok();

    assert_eq!(
        rules_files(&krate.generated()),
        set(&["scope_0.yarac", "scope_1.yarac"])
    );
}

#[test]
fn scopes_are_numbered_in_first_occurrence_order() {
    let krate = Crate::with_config(TWO_SCOPES);

    krate.compile(CONFIG).unwrap_ok();

    let hits = |file: &str, data: &[u8]| krate.matching_rules(file, data).len();
    let (a, b, c) = (
        [0xaa, 0xbb, 0xaa, 0xbb],
        [0xcc, 0xdd, 0xcc, 0xdd],
        [0xee, 0xff, 0xee, 0xff],
    );
    assert_eq!(hits("scope_0.yarac", &a), 1);
    assert_eq!(hits("scope_0.yarac", &c), 1);
    assert_eq!(hits("scope_0.yarac", &b), 0);
    assert_eq!(hits("scope_1.yarac", &b), 1);
    assert_eq!(hits("scope_1.yarac", &a), 0);
    assert_eq!(hits("scope_1.yarac", &c), 0);
}

#[test]
fn the_variant_names_the_rule_of_its_blob_that_finds_its_signature() {
    let krate = Crate::with_config(
        "[p]\nsignature = \"DE AD BE EF\"\ndata = \"00\"\n\n[q]\nsignature = \"CA FE\"\ndata = \"00\"\n",
    );

    krate.compile(CONFIG).unwrap_ok();

    let squeezed = squeeze(&krate.generated());
    let rules = quoted_after(&squeezed, "rule:\"");
    assert_eq!(rules.len(), 2, "{squeezed}");
    let file = "scope_0.yarac";
    let found = krate.matching_rules(file, &[0, 0xde, 0xad, 0xbe, 0xef, 0]);
    assert_eq!(found, set(&[rules[0]]));
    let found = krate.matching_rules(file, &[0, 0xca, 0xfe, 0]);
    assert_eq!(found, set(&[rules[1]]));
    assert!(krate.matching_rules(file, &[0; 16]).is_empty());
}

#[test]
fn the_module_checks_the_bytra_version_against_this_crate() {
    let krate = Crate::with_config(MINIMAL);

    krate.compile(CONFIG).unwrap_ok();

    let expected = format!("const_:()=::bytra::__private::check_version(\"{VERSION}\");");
    let squeezed = squeeze(&krate.generated());
    assert!(squeezed.starts_with(&expected), "{squeezed}");
}

#[test]
fn every_arch_and_area_maps_to_its_runtime_selector() {
    let select = |inner: &str| format!("select:::bytra::__private::Select::{inner},");
    let area = |inner: &str| format!("area:::bytra::__private::Area::{inner},");
    let cases = [
        ("", select("Any"), area("Whole")),
        (
            "arch = \"arm64\"",
            select("Family(::bytra::__private::Family::Arm64)"),
            area("Whole"),
        ),
        (
            "arch = \"x86_64\"",
            select("Family(::bytra::__private::Family::X86_64)"),
            area("Whole"),
        ),
        (
            "arch = \"arm64e\"",
            select("Exact(::bytra::Arch::Arm64e)"),
            area("Whole"),
        ),
        (
            "arch = \"arm64e.x1\"",
            select("Exact(::bytra::Arch::Arm64eX1)"),
            area("Whole"),
        ),
        (
            "arch = \"x86_64h\"",
            select("Exact(::bytra::Arch::X86_64h)"),
            area("Whole"),
        ),
        (
            "segment = \"__TEXT\"",
            select("Any"),
            area("Places(&[::bytra::__private::Place::Segment(\"__TEXT\")])"),
        ),
        (
            "segment = [\"__TEXT\", \"__DATA\"]",
            select("Any"),
            area(
                "Places(&[::bytra::__private::Place::Segment(\"__TEXT\"),::bytra::__private::Place::Segment(\"__DATA\")])",
            ),
        ),
        (
            "segment = \"__TEXT,__text\"",
            select("Any"),
            area("Places(&[::bytra::__private::Place::Section(\"__TEXT\",\"__text\")])"),
        ),
        (
            "arch = \"arm64\"\nsegment = [\"__TEXT,__text\", \"__TEXT,__const\"]",
            select("Family(::bytra::__private::Family::Arm64)"),
            area(
                "Places(&[::bytra::__private::Place::Section(\"__TEXT\",\"__text\"),::bytra::__private::Place::Section(\"__TEXT\",\"__const\")])",
            ),
        ),
        (
            "segment = [\"__DATA\", \"__TEXT,__text\", \"__AUTH\"]",
            select("Any"),
            area(
                "Places(&[::bytra::__private::Place::Segment(\"__DATA\"),::bytra::__private::Place::Section(\"__TEXT\",\"__text\"),::bytra::__private::Place::Segment(\"__AUTH\")])",
            ),
        ),
    ];
    for (keys, select, area) in cases {
        let krate = Crate::with_config(&format!(
            "[p]\n{keys}\nsignature = \"90 90\"\ndata = \"90\"\n"
        ));

        krate.compile(CONFIG).unwrap_ok();

        let squeezed = squeeze(&krate.generated());
        assert!(
            squeezed.contains(&select),
            "{keys:?}: {select} in {squeezed}"
        );
        assert!(squeezed.contains(&area), "{keys:?}: {area} in {squeezed}");
    }
}

#[test]
fn a_config_using_every_key_matches_its_snapshot() {
    let krate = Crate::with_config(
        r#"
[whole_any]
description = "Any slice, the whole slice."
signature = "AA BB"
data = "01 02"

[arm64_text]
description = """
Two lines
of description."""
arch = "arm64"
segment = "__TEXT,__text"
signature = "{ 40 05 80 52 }"
offset = -4
data = "60 0C 80 52"
matches = 1

[x86-segments]
arch = "x86_64"
segment = ["__TEXT", "__DATA,__const"]
signature = '"MARK"'
offset = "0x10"
data = "63"
matches = "first"
skip_unmatched = true

[arm64e_regex]
arch = "arm64e"
segment = ["__TEXT,__const", "__DATA,__const"]
signature = "/BYTRA-[0-9]{4}/"
data = "39 39"
matches = "all"

[x1]
arch = "arm64e.x1"
signature = "11 22"
data = "33"

[haswell]
arch = "x86_64h"
segment = "__TEXT"
signature = "44 55"
offset = 2
data = "66"
skip_unmatched = false

[shares_whole_any]
signature = "CC DD"
data = "00"
"#,
    );

    krate.compile(CONFIG).unwrap_ok();

    insta::assert_snapshot!(krate.generated());
}

#[test]
fn an_empty_config_generates_only_the_version_check() {
    let krate = Crate::with_config("");

    krate.compile(CONFIG).unwrap_ok();

    assert_eq!(Crate::entries(&krate.bytra_dir()), set(&["patches.rs"]));
    assert_eq!(
        squeeze(&krate.generated()),
        format!("const_:()=::bytra::__private::check_version(\"{VERSION}\");")
    );
}

#[test]
fn a_relative_path_is_taken_from_the_build_script_directory() {
    let krate = Crate::new();
    krate.write("config/nested.toml", MINIMAL);

    krate.compile("config/nested.toml").unwrap_ok();

    assert!(squeeze(&krate.generated()).contains("pubconstP:&::bytra::Patch"));
}

#[test]
fn an_absolute_path_works_from_any_directory() {
    let krate = Crate::new();
    let elsewhere = krate.temp().join("elsewhere.toml");
    std::fs::write(&elsewhere, MINIMAL).unwrap();

    krate.compile(&elsewhere).unwrap_ok();

    assert!(squeeze(&krate.generated()).contains("pubconstP:&::bytra::Patch"));
}

#[test]
fn a_rebuild_replaces_the_generated_module() {
    let krate = Crate::with_config(MINIMAL);
    krate.compile(CONFIG).unwrap_ok();
    krate.write(
        CONFIG,
        "[renamed]\narch = \"arm64\"\nsignature = \"90 90\"\ndata = \"90\"\n",
    );

    krate.compile(CONFIG).unwrap_ok();

    let squeezed = squeeze(&krate.generated());
    assert!(squeezed.contains("pubconstRENAMED:"), "{squeezed}");
    assert!(!squeezed.contains("pubconstP:"), "{squeezed}");
    assert!(squeezed.contains("Family::Arm64"), "{squeezed}");
}
