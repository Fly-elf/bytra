//! Composite patches in the configuration: what `compile` accepts and how it reports the rest.
//! The generated code of composites is not read here.

use crate::harness::*;

const LEAVES: &str =
    "[a]\nsignature = \"90 90\"\ndata = \"90\"\n\n[b]\nsignature = \"91 91\"\ndata = \"91\"\n";

fn with_leaves(composites: &str) -> String {
    format!("{LEAVES}\n{composites}")
}

fn failure_lines(config: &str) -> Vec<String> {
    let krate = Crate::with_config(config);
    let outcome = krate.compile(CONFIG);
    outcome
        .unwrap_err()
        .lines()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_composite_of_known_patches_compiles() {
    let config = with_leaves("[both]\ndescription = \"a and b\"\npatches = [\"a\", \"b\"]\n");
    let krate = Crate::with_config(&config);

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
}

#[test]
fn a_composite_of_composites_compiles() {
    let config = with_leaves(
        "[inner]\npatches = [\"a\"]\n\n[outer]\npatches = [\"inner\", \"b\"]\n\n[again]\npatches = [\"outer\", \"a\"]\n",
    );
    let krate = Crate::with_config(&config);

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
}

#[test]
fn a_composite_listed_before_its_children_compiles() {
    let config = format!("[all]\npatches = [\"a\", \"b\"]\n\n{LEAVES}");
    let krate = Crate::with_config(&config);

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
}

#[test]
fn an_empty_patches_array_is_reported_at_the_array() {
    let lines = failure_lines("[c]\npatches = []\n");

    assert_eq!(lines, ["patches.toml:2:11: `patches` must not be empty"]);
}

#[test]
fn a_foreign_key_of_a_composite_is_reported_at_the_key() {
    let lines = failure_lines(&with_leaves("[c]\npatches = [\"a\"]\nsignature = \"90\"\n"));

    assert_eq!(
        lines,
        [
            "patches.toml:11:1: a composite holds only `description` and `patches`: remove `signature`"
        ]
    );
}

#[test]
fn a_sub_table_of_a_composite_is_reported_at_its_name() {
    let lines = failure_lines(&with_leaves(
        "[c]\npatches = [\"a\"]\n\n[c.arm64]\ndata = \"90\"\n",
    ));

    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("patches.toml:12:"), "{}", lines[0]);
    assert!(
        lines[0].ends_with("a composite holds only `description` and `patches`: remove `arm64`"),
        "{}",
        lines[0]
    );
}

#[test]
fn patches_that_is_not_an_array_is_reported_at_its_value() {
    let lines = failure_lines("[c]\npatches = \"a\"\n");

    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("patches.toml:2:11: ") || lines[0].starts_with("patches.toml:2:12: "),
        "{}",
        lines[0]
    );
    assert!(
        lines[0].ends_with("`patches` must be an array of patch names"),
        "{}",
        lines[0]
    );
}

#[test]
fn an_entry_that_is_not_a_string_is_reported_at_the_entry() {
    let lines = failure_lines(&with_leaves("[c]\npatches = [\"a\", 2]\n"));

    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("patches.toml:10:17: "), "{}", lines[0]);
    assert!(
        lines[0].ends_with("an array of patch names"),
        "{}",
        lines[0]
    );
}

#[test]
fn an_entry_from_another_file_is_reported_as_unsupported() {
    let lines = failure_lines(&with_leaves("[c]\npatches = [\"a\", \"other.toml::p\"]\n"));

    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("patches.toml:10:1"), "{}", lines[0]);
    assert!(
        lines[0].ends_with("patches from other files (`file.toml::patch`) are not supported yet"),
        "{}",
        lines[0]
    );
}

#[test]
fn a_repeated_entry_is_reported_at_the_later_one() {
    let lines = failure_lines(&with_leaves("[c]\npatches = [\"a\", \"b\", \"a\"]\n"));

    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("patches.toml:10:22: ")
            || lines[0].starts_with("patches.toml:10:23: "),
        "{}",
        lines[0]
    );
    assert!(
        lines[0].ends_with("`patches` lists `a` twice"),
        "{}",
        lines[0]
    );
}

#[test]
fn a_description_that_is_not_a_string_is_reported() {
    let lines = failure_lines(&with_leaves("[c]\ndescription = 1\npatches = [\"a\"]\n"));

    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("patches.toml:10:"), "{}", lines[0]);
    assert!(lines[0].contains("description"), "{}", lines[0]);
}

#[test]
fn every_composite_error_is_reported_one_per_line_in_source_order() {
    let config = "[first]\npatches = []\n\n[second]\nbogus = 1\npatches = [\"x\", \"x\"]\n";

    let lines = failure_lines(config);

    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[0], "patches.toml:2:11: `patches` must not be empty");
    assert!(lines[1].starts_with("patches.toml:5:1: "), "{}", lines[1]);
    assert!(lines[1].ends_with("remove `bogus`"), "{}", lines[1]);
    assert!(lines[2].starts_with("patches.toml:6:"), "{}", lines[2]);
    assert!(
        lines[2].ends_with("`patches` lists `x` twice"),
        "{}",
        lines[2]
    );
}

#[test]
fn a_composite_error_and_a_leaf_error_are_both_reported() {
    let config = "[leaf]\nsignature = \"90\"\ndata = \"90\"\ncolour = 1\n\n[c]\npatches = []\n";

    let lines = failure_lines(config);

    assert_eq!(
        lines,
        [
            "patches.toml:4:1: unknown key `colour`",
            "patches.toml:7:11: `patches` must not be empty",
        ]
    );
}

#[test]
fn an_unknown_patch_name_is_reported_at_its_entry() {
    let lines = failure_lines(&with_leaves("[c]\npatches = [\"a\", \"missing\"]\n"));

    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("patches.toml:10:17: ")
            || lines[0].starts_with("patches.toml:10:18: "),
        "{}",
        lines[0]
    );
    assert!(
        lines[0].ends_with("unknown patch `missing`"),
        "{}",
        lines[0]
    );
}

#[test]
fn every_unknown_patch_name_is_reported_one_per_line() {
    let config = with_leaves("[x]\npatches = [\"ghost\"]\n\n[y]\npatches = [\"a\", \"phantom\"]\n");

    let lines = failure_lines(&config);

    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].ends_with("unknown patch `ghost`"), "{}", lines[0]);
    assert!(lines[0].starts_with("patches.toml:10:"), "{}", lines[0]);
    assert!(
        lines[1].ends_with("unknown patch `phantom`"),
        "{}",
        lines[1]
    );
    assert!(lines[1].starts_with("patches.toml:13:"), "{}", lines[1]);
}

#[test]
fn a_two_composite_cycle_is_reported_once() {
    let config = "[a]\npatches = [\"b\"]\n\n[b]\npatches = [\"a\"]\n";

    let lines = failure_lines(config);

    assert_eq!(lines.len(), 1, "{lines:?}");
    let message = lines[0].split_once(": ").expect("location prefix").1;
    assert!(
        matches!(
            message,
            "composites form a cycle: a → b → a" | "composites form a cycle: b → a → b"
        ),
        "{message}"
    );
    let line = if message.ends_with("a → b → a") {
        5
    } else {
        2
    };
    let prefix = format!("patches.toml:{line}:");
    assert!(lines[0].starts_with(&prefix), "{}", lines[0]);
}

#[test]
fn a_composite_naming_itself_is_reported_as_a_cycle() {
    let lines = failure_lines(&with_leaves("[a_self]\npatches = [\"a\", \"a_self\"]\n"));

    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("patches.toml:10:"), "{}", lines[0]);
    assert!(
        lines[0].ends_with("composites form a cycle: a_self → a_self"),
        "{}",
        lines[0]
    );
}
