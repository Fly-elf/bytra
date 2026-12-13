//! Composite patches in the configuration: what `compile` accepts, the code it generates for them
//! and how it reports the rest.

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

/// The squeezed generated source of `config`, which must compile.
fn generated_squeezed(config: &str) -> String {
    let krate = Crate::with_config(config);
    krate.compile(CONFIG).unwrap_ok();
    squeeze(&krate.generated())
}

fn group_item(constant: &str, name: &str, leaves: &str) -> String {
    format!(
        "#[allow(dead_code)]pubconst{constant}:&::bytra::Patch=&::bytra::__private::group(\"{name}\",const{{&[{leaves}]}});"
    )
}

#[test]
fn a_composite_generates_a_group_of_its_leaf_constants() {
    let src = generated_squeezed(&with_leaves("[both]\npatches = [\"a\", \"b\"]\n"));

    assert!(src.contains(&group_item("BOTH", "both", "A,B")), "{src}");
}

#[test]
fn a_composite_description_becomes_its_doc_comment() {
    let src = generated_squeezed(&with_leaves(
        "[both]\ndescription = \"Both of them.\"\npatches = [\"a\", \"b\"]\n",
    ));

    let item = format!("///Bothofthem.{}", group_item("BOTH", "both", "A,B"));
    assert!(src.contains(&item), "{src}");
}

#[test]
fn a_composite_without_a_description_has_no_doc_comment() {
    let src = generated_squeezed(&with_leaves("[both]\npatches = [\"a\", \"b\"]\n"));

    assert!(!src.contains("///"), "{src}");
    assert!(src.contains(&group_item("BOTH", "both", "A,B")), "{src}");
}

#[test]
fn nested_composites_list_their_leaves_flattened_in_first_reached_order() {
    let src = generated_squeezed(&with_leaves(
        "[inner]\npatches = [\"b\", \"a\"]\n\n[outer]\npatches = [\"a\", \"inner\"]\n",
    ));

    assert!(src.contains(&group_item("INNER", "inner", "B,A")), "{src}");
    assert!(src.contains(&group_item("OUTER", "outer", "A,B")), "{src}");
}

#[test]
fn a_leaf_reached_twice_through_composites_is_listed_once() {
    let src = generated_squeezed(&with_leaves(
        "[left]\npatches = [\"a\"]\n\n[right]\npatches = [\"b\", \"a\"]\n\n[top]\npatches = [\"left\", \"right\", \"b\"]\n",
    ));

    assert!(src.contains(&group_item("TOP", "top", "A,B")), "{src}");
}

#[test]
fn a_composite_listed_before_its_children_still_names_their_constants() {
    let config = format!("[all]\npatches = [\"b\", \"a\"]\n\n{LEAVES}");

    let src = generated_squeezed(&config);

    assert!(src.contains(&group_item("ALL", "all", "B,A")), "{src}");
}

#[test]
fn every_group_follows_every_leaf_constant() {
    let config = format!(
        "[first]\npatches = [\"a\"]\n\n{LEAVES}\n[second]\npatches = [\"first\", \"b\"]\n\n[c]\nsignature = \"92 92\"\ndata = \"92\"\n"
    );

    let src = generated_squeezed(&config);

    let position = |constant: &str| {
        src.find(&format!("pubconst{constant}:"))
            .unwrap_or_else(|| panic!("{constant} missing in {src}"))
    };
    let last_leaf = ["A", "B", "C"].map(position).into_iter().max().unwrap();
    assert!(position("FIRST") > last_leaf, "{src}");
    assert!(position("SECOND") > position("FIRST"), "{src}");
}

#[test]
fn composite_names_are_written_as_given_and_constants_as_identifiers() {
    let config = format!("{LEAVES}\n[fix-all]\npatches = [\"a\", \"b\"]\n");

    let src = generated_squeezed(&config);

    assert!(
        src.contains(&group_item("FIX_ALL", "fix-all", "A,B")),
        "{src}"
    );
}

#[test]
fn a_leaf_name_with_a_dash_is_listed_by_its_constant() {
    let config = "[x-y]\nsignature = \"90 90\"\ndata = \"90\"\n\n[c]\npatches = [\"x-y\"]\n";

    let src = generated_squeezed(config);

    assert!(src.contains(&group_item("C", "c", "X_Y")), "{src}");
}

#[test]
fn a_chain_of_composites_ending_at_an_unknown_name_is_reported_at_the_last_entry() {
    let lines = failure_lines("[a]\npatches = [\"b\"]\n\n[b]\npatches = [\"c\"]\n");

    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].ends_with("unknown patch `c`"), "{}", lines[0]);
    assert!(lines[0].starts_with("patches.toml:5:"), "{}", lines[0]);
}

#[test]
fn composites_add_no_scope_or_rules_file() {
    let krate = Crate::with_config(&with_leaves("[both]\npatches = [\"a\", \"b\"]\n"));
    let leaves_only = Crate::with_config(LEAVES);

    krate.compile(CONFIG).unwrap_ok();
    leaves_only.compile(CONFIG).unwrap_ok();

    assert_eq!(
        Crate::entries(&krate.bytra_dir()),
        Crate::entries(&leaves_only.bytra_dir())
    );
}

const DASHED_LEAF: &str = "[a-b]\nsignature = \"90 90\"\ndata = \"90\"\n\n";

#[test]
fn a_composite_constant_colliding_with_a_leaf_is_reported_at_the_composite_name() {
    let config = format!("{DASHED_LEAF}[a_b]\npatches = [\"a-b\"]\n");

    let lines = failure_lines(&config);

    assert_eq!(
        lines,
        ["patches.toml:5:2: patch names `a_b` and `a-b` give the same constant"]
    );
}

#[test]
fn a_composite_is_the_later_name_even_when_it_is_written_first() {
    let config = format!("[a_b]\npatches = [\"a-b\"]\n\n{DASHED_LEAF}");

    let lines = failure_lines(&config);

    assert_eq!(
        lines,
        ["patches.toml:1:2: patch names `a_b` and `a-b` give the same constant"]
    );
}

#[test]
fn two_composites_with_the_same_constant_are_reported_at_the_later_one() {
    let config = format!("{LEAVES}\n[c-d]\npatches = [\"a\"]\n\n[c_d]\npatches = [\"b\"]\n");

    let lines = failure_lines(&config);

    assert_eq!(
        lines,
        ["patches.toml:12:2: patch names `c_d` and `c-d` give the same constant"]
    );
}

#[test]
fn an_invalid_composite_name_is_reported_at_the_composite_name() {
    let config = with_leaves("[1st]\npatches = [\"a\"]\n");

    let lines = failure_lines(&config);

    assert_eq!(
        lines,
        [
            "patches.toml:9:2: patch name `1st` must start with a letter or `_` and use only `A-Z a-z 0-9 _ -`"
        ]
    );
}

#[test]
fn every_name_error_of_leaves_and_composites_is_reported_in_source_order() {
    let config = "[1a]\nsignature = \"90\"\ndata = \"90\"\n\n[2b]\npatches = [\"1a\"]\n\n[x-y]\nsignature = \"90\"\ndata = \"90\"\n\n[x_y]\npatches = [\"x-y\"]\n";

    let lines = failure_lines(config);

    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[0].starts_with("patches.toml:1:2: "), "{}", lines[0]);
    assert!(lines[1].starts_with("patches.toml:5:2: "), "{}", lines[1]);
    assert!(lines[2].starts_with("patches.toml:12:2: "), "{}", lines[2]);
}

#[test]
fn a_composite_name_error_writes_nothing() {
    let krate = Crate::with_config(&with_leaves("[1st]\npatches = [\"a\"]\n"));

    krate.compile(CONFIG).unwrap_err();

    assert!(!krate.bytra_dir().exists());
}

#[test]
fn name_errors_wait_until_the_composites_flatten() {
    let config = with_leaves("[1st]\npatches = [\"missing\"]\n");

    let lines = failure_lines(&config);

    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].ends_with("unknown patch `missing`"),
        "{}",
        lines[0]
    );
}
