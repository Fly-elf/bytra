//! The `info` line `compile` logs at the start of every call.

use std::path::Path;

use log::Level;

use crate::harness::*;

/// Configs that fail at each stage, and a missing file.
const FAILURES: [(&str, Option<&str>); 4] = [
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

fn crate_for(config: Option<&str>) -> Crate {
    let krate = Crate::new();
    if let Some(config) = config {
        krate.write(CONFIG, config);
    }
    krate
}

#[test]
fn a_compile_logs_the_config_and_the_out_dir() {
    let krate = Crate::with_config(MINIMAL);

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        outcome.info_lines(),
        [format!(
            "compiling patches.toml into {}",
            krate.out_dir().display()
        )]
    );
}

#[test]
fn the_config_path_is_logged_as_given() {
    let krate = Crate::new();
    krate.write("config/nested.toml", MINIMAL);
    let absolute = krate.root().join("config/nested.toml");
    let out_dir = krate.out_dir();
    let out_dir = out_dir.display();

    for path in [Path::new("config/nested.toml"), &absolute] {
        let outcome = krate.compile(path);

        outcome.unwrap_ok();
        assert_eq!(
            outcome.info_lines(),
            [format!("compiling {} into {out_dir}", path.display())]
        );
    }
}

#[test]
fn the_out_dir_is_logged_as_set() {
    let krate = Crate::with_config(MINIMAL);
    let out_dir = krate.temp().join("other out");
    std::fs::create_dir(&out_dir).unwrap();

    let outcome = krate.compile_with(CONFIG, OutDir::At(&out_dir));

    outcome.unwrap_ok();
    assert_eq!(
        outcome.info_lines(),
        [format!("compiling patches.toml into {}", out_dir.display())]
    );
}

#[test]
fn an_unset_out_dir_is_logged_and_the_call_still_fails() {
    let krate = Crate::with_config(MINIMAL);

    let outcome = krate.compile_with(CONFIG, OutDir::Unset);

    outcome.unwrap_err();
    assert_eq!(
        outcome.info_lines(),
        ["compiling patches.toml (OUT_DIR not set)"]
    );
}

#[test]
fn a_failed_compile_still_logs_its_info_line() {
    for (case, config) in FAILURES {
        let krate = crate_for(config);

        let outcome = krate.compile(CONFIG);

        outcome.unwrap_err();
        assert_eq!(
            outcome.info_lines(),
            [format!(
                "compiling patches.toml into {}",
                krate.out_dir().display()
            )],
            "{case}"
        );
    }
}

#[test]
fn the_info_line_is_the_first_record_of_the_call() {
    let krate = Crate::with_config(MINIMAL);

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    let first = outcome.log.first().expect("at least the info line");
    assert_eq!(first.level, Level::Info, "{:?}", outcome.log);
    assert!(first.message.starts_with("compiling "), "{first:?}");
}

#[test]
fn compile_never_logs_warnings_or_errors() {
    let cases = [("success", Some(MINIMAL))].into_iter().chain(FAILURES);
    for (case, config) in cases {
        let krate = crate_for(config);

        let outcome = krate.compile(CONFIG);

        let loud: Vec<_> = outcome
            .log
            .iter()
            .filter(|record| record.level <= Level::Warn)
            .collect();
        assert!(loud.is_empty(), "{case}: {loud:?}");
    }
}
