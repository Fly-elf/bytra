//! `compile` failures and how `Error` prints them.

use crate::harness::*;

const UNKNOWN_KEY: &str = "[p]\nsignature = \"90 90\"\ndata = \"90\"\ncolour = \"red\"\n";

/// Line 4: unknown key in `a`; line 5: `b` lacks `data`.
const TWO_CONFIG_ERRORS: &str =
    "[a]\nsignature = \"90\"\ndata = \"90\"\nfoo = 1\n[b]\nsignature = \"90\"\n";

/// `{ 4 }` is not a valid hex pattern.
const BAD_SIGNATURE: &str = "[p]\nsignature = \"4\"\ndata = \"90\"\n";

const INVALID_NAME: &str = "[1abc]\nsignature = \"90\"\ndata = \"90\"\n";

const COLLIDING_NAMES: &str =
    "[a-b]\nsignature = \"90\"\ndata = \"90\"\n[a_b]\nsignature = \"90\"\ndata = \"90\"\n";

const INVALID_NAME_MESSAGE: &str = "must start with a letter or `_` and use only `A-Z a-z 0-9 _ -`";

#[test]
fn a_config_error_is_reported_at_its_location() {
    let krate = Crate::with_config(UNKNOWN_KEY);

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:4:1: unknown key `colour`"
    );
}

#[test]
fn every_config_error_is_reported_one_per_line_in_source_order() {
    let krate = Crate::with_config(TWO_CONFIG_ERRORS);

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:4:1: unknown key `foo`\npatches.toml:5:2: missing `data` or `asm`"
    );
}

#[test]
fn debug_prints_the_same_text_as_display() {
    let krate = Crate::with_config(TWO_CONFIG_ERRORS);

    let outcome = krate.compile(CONFIG);

    let failure = outcome.unwrap_err();
    assert_eq!(failure.debug, failure.display);
}

#[test]
fn a_rule_error_is_reported_at_the_signature_value() {
    let krate = Crate::with_config(BAD_SIGNATURE);

    let outcome = krate.compile(CONFIG);

    let lines = outcome.unwrap_err().lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let message = ["patches.toml:2:13: ", "patches.toml:2:14: "]
        .iter()
        .find_map(|prefix| lines[0].strip_prefix(prefix))
        .unwrap_or_else(|| panic!("not at the signature value: {}", lines[0]));
    assert!(!message.trim().is_empty(), "{}", lines[0]);
}

#[test]
fn an_invalid_patch_name_is_reported_at_the_patch_key() {
    let krate = Crate::with_config(INVALID_NAME);

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        format!("patches.toml:1:2: patch name `1abc` {INVALID_NAME_MESSAGE}")
    );
}

#[test]
fn colliding_patch_names_are_reported_at_the_later_patch() {
    let krate = Crate::with_config(COLLIDING_NAMES);

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:4:2: patch names `a_b` and `a-b` give the same constant"
    );
}

#[test]
fn every_name_error_is_reported() {
    let krate = Crate::with_config(
        "[1a]\nsignature = \"90\"\ndata = \"90\"\n[2b]\nsignature = \"90\"\ndata = \"90\"\n",
    );

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        format!(
            "patches.toml:1:2: patch name `1a` {INVALID_NAME_MESSAGE}\n\
             patches.toml:4:2: patch name `2b` {INVALID_NAME_MESSAGE}"
        )
    );
}

#[test]
fn name_errors_wait_until_the_config_loads() {
    let krate = Crate::with_config(&format!("{INVALID_NAME}{UNKNOWN_KEY}"));

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:7:1: unknown key `colour`"
    );
}

#[test]
fn a_missing_config_is_an_io_error_without_location() {
    let krate = Crate::new();

    let outcome = krate.compile("missing.toml");

    let lines = outcome.unwrap_err().lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let reason = lines[0]
        .strip_prefix("missing.toml: ")
        .unwrap_or_else(|| panic!("not `<path>: <io error>`: {}", lines[0]));
    assert!(!reason.trim().is_empty(), "{}", lines[0]);
}

#[test]
fn an_unset_out_dir_is_reported_without_location() {
    let krate = Crate::with_config(MINIMAL);

    let outcome = krate.compile_with(CONFIG, OutDir::Unset);

    assert_eq!(
        outcome.unwrap_err().display,
        "OUT_DIR is not set: call bytra_build::compile from a build script"
    );
}

#[test]
fn an_unwritable_out_dir_is_an_io_error_naming_the_path() {
    let krate = Crate::with_config(MINIMAL);
    let not_a_dir = krate.temp().join("file");
    std::fs::write(&not_a_dir, "").unwrap();

    let outcome = krate.compile_with(CONFIG, OutDir::At(&not_a_dir));

    let lines = outcome.unwrap_err().lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let prefix = not_a_dir.display().to_string();
    let rest = lines[0]
        .strip_prefix(&prefix)
        .unwrap_or_else(|| panic!("does not name {prefix}: {}", lines[0]));
    let (_, reason) = rest
        .split_once(": ")
        .unwrap_or_else(|| panic!("not `<path>: <io error>`: {}", lines[0]));
    assert!(!reason.trim().is_empty(), "{}", lines[0]);
}

#[test]
fn nothing_is_written_when_there_are_diagnostics() {
    for config in [UNKNOWN_KEY, BAD_SIGNATURE, INVALID_NAME, COLLIDING_NAMES] {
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
fn a_failed_write_is_an_io_error_naming_the_file() {
    let krate = Crate::with_config("");
    let blocked = krate.bytra_dir().join("patches.rs");
    std::fs::create_dir_all(&blocked).unwrap();

    let outcome = krate.compile(CONFIG);

    let lines = outcome.unwrap_err().lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let prefix = format!("{}: ", blocked.display());
    let reason = lines[0]
        .strip_prefix(&prefix)
        .unwrap_or_else(|| panic!("does not name {}: {}", blocked.display(), lines[0]));
    assert!(!reason.trim().is_empty(), "{}", lines[0]);
}
