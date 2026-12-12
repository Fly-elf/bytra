use std::collections::BTreeMap;
use std::ops::Range;

use crate::error::RuleError;
use crate::rules::{Body, Rule, compile};

fn rule<'a>(ident: &'a str, pattern: &'a str) -> Rule<'a> {
    Rule {
        ident,
        body: Body::Pattern(pattern),
    }
}

fn built(rules: &[Rule<'_>]) -> Vec<u8> {
    match compile(rules) {
        Ok(blob) => blob,
        Err(errors) => panic!("expected a blob, got {errors:?}"),
    }
}

fn failed(rules: &[Rule<'_>]) -> Vec<RuleError> {
    match compile(rules) {
        Err(errors) => errors,
        Ok(blob) => panic!("expected errors, got a blob of {} bytes", blob.len()),
    }
}

fn hits(blob: &[u8], data: &[u8]) -> BTreeMap<String, Vec<Range<usize>>> {
    let rules = yara_x::Rules::deserialize(blob).expect("the blob loads in yara-x");
    let mut scanner = yara_x::Scanner::new(&rules);
    let results = scanner.scan(data).expect("scan");
    results
        .matching_rules()
        .map(|rule| {
            let mut ranges: Vec<_> = rule
                .patterns()
                .flat_map(|pattern| pattern.matches().map(|m| m.range()).collect::<Vec<_>>())
                .collect();
            ranges.sort_by_key(|r| r.start);
            (rule.identifier().to_owned(), ranges)
        })
        .collect()
}

#[test]
fn compile_builds_a_blob_that_yara_x_loads_and_matches() {
    let blob = built(&[rule("p0", "{48 89}")]);

    let found = hits(&blob, &[0x00, 0x48, 0x89, 0x00, 0x48, 0x89]);
    assert_eq!(found.len(), 1);
    assert_eq!(found["p0"], vec![1..3, 4..6]);
}

#[test]
fn compile_keeps_a_rule_silent_when_its_pattern_is_absent() {
    let blob = built(&[rule("p0", "{48 89}")]);

    assert!(hits(&blob, &[0x00, 0x48, 0x90, 0x89]).is_empty());
}

#[test]
fn compile_names_each_rule_by_its_identifier() {
    let blob = built(&[
        rule("p0", "{01 02}"),
        rule("p1", "{03 04}"),
        rule("p2", "{05 06}"),
    ]);

    let found = hits(&blob, &[0x05, 0x06, 0x01, 0x02, 0x09]);
    assert_eq!(
        found.keys().map(String::as_str).collect::<Vec<_>>(),
        ["p0", "p2"]
    );
    assert_eq!(found["p0"], vec![2..4]);
    assert_eq!(found["p2"], vec![0..2]);
}

#[test]
fn compile_accepts_every_pattern_kind() {
    let cases: [(&str, &[u8], Range<usize>); 5] = [
        ("{ 48 89 }", b"..\x48\x89..", 2..4),
        ("{ 48 ?? 89 }", b"\x48\xee\x89", 0..3),
        ("{ 48 [1-2] 89 }", b".\x48\x00\x89", 1..4),
        ("\"needle\"", b"hay needle hay", 4..10),
        ("/ab+c/", b"xxabbbcxx", 2..7),
    ];
    for (pattern, data, expected) in cases {
        let blob = built(&[rule("p0", pattern)]);
        let found = hits(&blob, data);
        assert_eq!(found["p0"], vec![expected], "pattern {pattern}");
    }
}

#[test]
fn compile_reports_every_overlapping_hit() {
    let blob = built(&[rule("p0", "{90 90}")]);

    let found = hits(&blob, &[0x90; 4]);
    assert_eq!(found["p0"], vec![0..2, 1..3, 2..4]);
}

#[test]
fn compile_lets_rules_share_a_pattern() {
    let blob = built(&[rule("p0", "{aa bb}"), rule("p1", "{aa bb}")]);

    let found = hits(&blob, &[0xaa, 0xbb]);
    assert_eq!(found["p0"], vec![0..2]);
    assert_eq!(found["p1"], vec![0..2]);
}

#[test]
fn compile_rejects_a_malformed_hex_pattern_with_the_yara_text() {
    let errors = failed(&[rule("p0", "{4}")]);

    assert_eq!(
        errors,
        [RuleError {
            rule: 0,
            message: "syntax error: expecting BYTE or `(`, found `4`".into(),
            offset: None,
        }]
    );
}

#[test]
fn compile_rejects_each_kind_of_broken_pattern() {
    let cases = [
        (
            "{ 48 4 }",
            "syntax error: expecting `[`, BYTE, `(` or `}`, found `4`",
        ),
        ("{}", "syntax error: expecting BYTE or `(`, found `}`"),
        ("\"abc", "syntax error: unclosed literal string"),
        ("/ab", "syntax error: unclosed regular expression"),
        ("/a(/", "invalid regular expression: unclosed group"),
        (
            "48 89",
            "syntax error: expecting STRING, regexp or `{`, found `48`",
        ),
    ];
    for (pattern, message) in cases {
        let errors = failed(&[rule("p0", pattern)]);
        assert_eq!(errors.len(), 1, "pattern {pattern}: {errors:?}");
        assert_eq!(errors[0].rule, 0, "pattern {pattern}");
        assert_eq!(errors[0].message, message, "pattern {pattern}");
    }
}

#[test]
fn compile_rejects_a_pattern_that_parses_but_is_invalid() {
    let errors = failed(&[rule("p0", "{ 48 [3-1] 89 }")]);

    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].rule, 0);
    assert!(
        errors[0].message.starts_with("invalid pattern"),
        "{}",
        errors[0].message
    );
    assert!(
        errors[0]
            .message
            .ends_with("lower bound (3) is greater than upper bound (1)"),
        "{}",
        errors[0].message
    );
}

#[test]
fn compile_collects_every_failing_pattern_by_index() {
    let errors = failed(&[
        rule("p0", "{01 02}"),
        rule("p1", "{4}"),
        rule("p2", "{03 04}"),
        rule("p3", "\"abc"),
        rule("p4", "/a(/"),
    ]);

    let indexes: Vec<_> = errors.iter().map(|e| e.rule).collect();
    assert_eq!(indexes, [1, 3, 4]);
    assert_eq!(
        errors[0].message,
        "syntax error: expecting BYTE or `(`, found `4`"
    );
    assert_eq!(errors[1].message, "syntax error: unclosed literal string");
    assert_eq!(
        errors[2].message,
        "invalid regular expression: unclosed group"
    );
}

#[test]
fn compile_reports_a_failing_first_and_last_rule() {
    let errors = failed(&[rule("p0", "{4}"), rule("p1", "{01}"), rule("p2", "{5}")]);

    let indexes: Vec<_> = errors.iter().map(|e| e.rule).collect();
    assert_eq!(indexes, [0, 2]);
}

#[test]
fn compile_fails_when_every_rule_fails() {
    let errors = failed(&[rule("p0", "{4}"), rule("p1", "{5}")]);

    assert_eq!(errors.len(), 2);
}

#[test]
fn rule_error_displays_its_message() {
    let errors = failed(&[rule("p0", "{4}")]);

    assert_eq!(
        errors[0].to_string(),
        "syntax error: expecting BYTE or `(`, found `4`"
    );
}

#[test]
fn compile_of_no_rules_gives_a_valid_empty_blob() {
    let blob = built(&[]);

    assert!(hits(&blob, &[0x00, 0x01]).is_empty());
}
