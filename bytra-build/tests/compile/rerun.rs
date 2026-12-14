//! The `cargo::rerun-if-changed` lines `compile` prints.

use crate::harness::*;

#[test]
fn a_successful_compile_reruns_when_the_config_changes() {
    let krate = Crate::with_config(MINIMAL);

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        outcome.cargo_lines,
        [format!("cargo::rerun-if-changed={CONFIG}")]
    );
}

#[test]
fn a_failed_compile_still_reruns_when_the_config_changes() {
    let cases = [
        ("config error", Some("[p]\nsignature = \"90\"\n")),
        (
            "rule error",
            Some("[p]\nsignature = \"4\"\ndata = \"90\"\n"),
        ),
        (
            "name error",
            Some("[1p]\nsignature = \"90\"\ndata = \"90\"\n"),
        ),
        ("missing file", None),
    ];
    for (case, config) in cases {
        let krate = Crate::new();
        if let Some(config) = config {
            krate.write(CONFIG, config);
        }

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
fn the_rerun_path_is_the_path_given() {
    let krate = Crate::new();
    krate.write("config/nested.toml", MINIMAL);

    let outcome = krate.compile("config/nested.toml");

    outcome.unwrap_ok();
    assert_eq!(outcome.rerun(), ["config/nested.toml"]);
}
