use std::collections::BTreeMap;
use std::ops::Range;

use crate::error::{CutError, CutErrorKind, RuleError};
use crate::rules::{Body, CutRule, Rule, YarFile, compile};

fn rule<'a>(ident: &'a str, pattern: &'a str) -> Rule<'a> {
    Rule {
        ident,
        body: Body::Pattern(pattern),
    }
}

fn source_rule<'a>(ident: &'a str, text: &'a str) -> Rule<'a> {
    Rule {
        ident,
        body: Body::Source(text),
    }
}

fn built(rules: &[Rule<'_>]) -> Vec<u8> {
    match compile(rules) {
        Ok(compiled) => compiled.blob,
        Err(errors) => panic!("expected a blob, got {errors:?}"),
    }
}

fn failed(rules: &[Rule<'_>]) -> Vec<RuleError> {
    match compile(rules) {
        Err(errors) => errors,
        Ok(compiled) => panic!(
            "expected errors, got a blob of {} bytes",
            compiled.blob.len()
        ),
    }
}

fn warned(rules: &[Rule<'_>]) -> Vec<RuleError> {
    match compile(rules) {
        Ok(compiled) => compiled.warnings,
        Err(errors) => panic!("expected a blob, got {errors:?}"),
    }
}

const SLOW: &str = "{00 [1-10] 01}";
const SLOW_B: &str = "{02 [1-10] 03}";
const SLOW_C: &str = "{04 [1-10] 05}";
const SLOW_MESSAGE: &str = "slow pattern: this pattern may slow down the scan";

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

fn parse_ok(source: &str) -> YarFile<'_> {
    match YarFile::parse(source) {
        Ok(file) => file,
        Err(errors) => panic!("expected a parsed file, got {errors:?}"),
    }
}

fn parse_errors(source: &str) -> Vec<CutError> {
    match YarFile::parse(source) {
        Err(mut errors) => {
            errors.sort_by_key(|e| e.span.as_ref().map(|s| (s.start, s.end)));
            errors
        }
        Ok(_) => panic!("expected parse errors for {source:?}"),
    }
}

fn cut_ok(source: &str, rule: Option<&str>, ident: &str) -> CutRule {
    match parse_ok(source).cut(rule, ident) {
        Ok(cut) => cut,
        Err(error) => panic!("expected a cut rule, got {error:?}"),
    }
}

fn cut_err(source: &str, rule: Option<&str>) -> CutError {
    match parse_ok(source).cut(rule, "r0") {
        Err(error) => error,
        Ok(cut) => panic!("expected a cut error, got the text {:?}", cut.text),
    }
}

fn span_of(source: &str, needle: &str) -> Range<usize> {
    let start = source.find(needle).expect("needle in source");
    start..start + needle.len()
}

fn err(span: Option<Range<usize>>, kind: CutErrorKind) -> CutError {
    CutError { span, kind }
}

const ONE: &str = "rule one { strings: $a = { 01 02 } condition: $a }";
const TWO: &str = "rule two { strings: $a = { 03 04 } condition: $a }";

#[test]
fn parse_accepts_a_file_with_one_rule() {
    assert!(YarFile::parse(ONE).is_ok());
}

#[test]
fn parse_accepts_a_file_with_several_rules() {
    let source = format!("{ONE}\n\n{TWO}\n");

    assert!(YarFile::parse(&source).is_ok());
}

#[test]
fn parse_accepts_sources_without_rules() {
    for source in ["", "\n\n", "// only a comment\n", "/* block */"] {
        assert!(YarFile::parse(source).is_ok(), "source {source:?}");
    }
}

#[test]
fn parse_reports_a_syntax_error_at_the_offending_token() {
    let source = "rule a { strings: $a = {4} condition: $a }";

    let errors = parse_errors(source);

    assert_eq!(
        errors,
        [err(
            Some(span_of(source, "4")),
            CutErrorKind::Syntax("expecting BYTE or `(`, found `4`".into())
        )]
    );
}

#[test]
fn parse_reports_an_unclosed_rule_at_the_end_of_the_source() {
    let source = "rule a { condition: true";

    let errors = parse_errors(source);

    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(matches!(errors[0].kind, CutErrorKind::Syntax(_)));
    assert_eq!(
        errors[0].span,
        Some(source.len()..source.len()),
        "{errors:?}"
    );
}

#[test]
fn parse_collects_the_errors_of_every_broken_rule() {
    let source = "rule a { strings: $a = {4} condition: $a }\n\
                  rule b { strings: $a = {5} condition: $a }";

    let errors = parse_errors(source);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert_eq!(errors[0].span, Some(span_of(source, "4")));
    assert_eq!(errors[1].span, Some(span_of(source, "5")));
    assert!(matches!(errors[0].kind, CutErrorKind::Syntax(_)));
    assert!(matches!(errors[1].kind, CutErrorKind::Syntax(_)));
}

#[test]
fn parse_reports_a_syntax_error_in_the_second_rule_only() {
    let source = format!("{ONE}\nrule bad {{ condition: }}");

    let errors = parse_errors(&source);

    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(matches!(errors[0].kind, CutErrorKind::Syntax(_)));
    assert!(errors[0].span.as_ref().unwrap().start >= ONE.len());
}

#[test]
fn parse_rejects_an_import_at_its_statement() {
    let source = format!("import \"pe\"\n{ONE}");

    let errors = parse_errors(&source);

    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].kind, CutErrorKind::Import);
    let span = errors[0].span.clone().expect("import has a span");
    assert_eq!(source[span].trim(), "import \"pe\"");
}

#[test]
fn parse_reports_each_import() {
    let source = format!("import \"pe\"\nimport \"elf\"\n{ONE}");

    let errors = parse_errors(&source);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().all(|e| e.kind == CutErrorKind::Import));
    let texts: Vec<_> = errors
        .iter()
        .map(|e| source[e.span.clone().unwrap()].trim())
        .collect();
    assert_eq!(texts, ["import \"pe\"", "import \"elf\""]);
}

#[test]
fn parse_rejects_an_include_at_its_statement() {
    let source = format!("include \"other.yar\"\n{ONE}");

    let errors = parse_errors(&source);

    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].kind, CutErrorKind::Include);
    let span = errors[0].span.clone().expect("include has a span");
    assert_eq!(source[span].trim(), "include \"other.yar\"");
}

#[test]
fn parse_rejects_an_import_even_when_the_file_has_no_rule() {
    let errors = parse_errors("import \"pe\"\n");

    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].kind, CutErrorKind::Import);
}

#[test]
fn parse_collects_imports_includes_and_syntax_errors_together() {
    let source = "import \"pe\"\ninclude \"x.yar\"\nrule a { strings: $a = {4} condition: $a }";

    let errors = parse_errors(source);

    let kinds: Vec<_> = errors
        .iter()
        .map(|e| match e.kind {
            CutErrorKind::Import => "import",
            CutErrorKind::Include => "include",
            CutErrorKind::Syntax(_) => "syntax",
            ref other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(kinds, ["import", "include", "syntax"]);
}

#[test]
fn cut_returns_the_only_rule_renamed() {
    let cut = cut_ok(ONE, None, "r0");

    assert_eq!(
        cut.text,
        "rule r0 { strings: $a = { 01 02 } condition: $a }"
    );
}

#[test]
fn cut_leaves_out_what_surrounds_the_rule() {
    let source = format!("// header\n\n/* lead */\n{ONE}\n// trailer\n");

    let cut = cut_ok(&source, None, "r0");

    assert_eq!(
        cut.text,
        "rule r0 { strings: $a = { 01 02 } condition: $a }"
    );
}

#[test]
fn cut_keeps_the_rule_body_as_written() {
    let source = "rule only : tag1 tag2 {\n\
                  \tmeta:\n\
                  \t\tauthor = \"x\"\n\
                  \t// inside\n\
                  \tstrings:\n\
                  \t\t$a = { 48 ?? [1-2] ( 89 | 8b ) }\n\
                  \tcondition:\n\
                  \t\t$a at 0 or filesize > 4\n\
                  }";

    let cut = cut_ok(&format!("\n{source}\n"), None, "gen");

    assert_eq!(cut.text, source.replacen("only", "gen", 1));
}

#[test]
fn cut_replaces_only_the_identifier() {
    let source = "rule a { meta: note = \"rule a\" strings: $a = \"a\" condition: $a }";

    let cut = cut_ok(source, None, "r0");

    assert_eq!(
        cut.text,
        "rule r0 { meta: note = \"rule a\" strings: $a = \"a\" condition: $a }"
    );
}

#[test]
fn cut_accepts_any_pattern_kind() {
    let cases = [
        ("{ 48 89 }", b"\x00\x48\x89".as_slice(), "r0"),
        ("\"needle\" nocase", b"a NEEDLE b", "r0"),
        ("/ab+c/", b"xabbbc", "r0"),
    ];
    for (pattern, data, ident) in cases {
        let source = format!("rule src {{ strings: $a = {pattern} condition: $a }}");
        let cut = cut_ok(&source, None, ident);
        let blob = built(&[source_rule(ident, &cut.text)]);

        assert_eq!(hits(&blob, data).len(), 1, "pattern {pattern}");
    }
}

#[test]
fn cut_picks_the_named_rule_from_several() {
    let source = format!("{ONE}\n{TWO}");

    let first = cut_ok(&source, Some("one"), "r0");
    let second = cut_ok(&source, Some("two"), "r1");

    assert_eq!(
        first.text,
        "rule r0 { strings: $a = { 01 02 } condition: $a }"
    );
    assert_eq!(
        second.text,
        "rule r1 { strings: $a = { 03 04 } condition: $a }"
    );
}

#[test]
fn cut_ignores_the_problems_of_the_other_rules() {
    let source = format!(
        "private rule hidden {{ condition: true }}\n\
         global rule gate {{ strings: $a = {{ 09 }} $b = {{ 0a }} condition: $a }}\n\
         {ONE}"
    );

    let cut = cut_ok(&source, Some("one"), "r0");

    assert_eq!(
        cut.text,
        "rule r0 { strings: $a = { 01 02 } condition: $a }"
    );
}

#[test]
fn cut_takes_the_first_of_two_rules_with_the_same_name() {
    let source = "rule dup { strings: $a = { 01 } condition: $a }\n\
                  rule dup { strings: $a = { 02 } condition: $a }";

    let cut = cut_ok(source, Some("dup"), "r0");

    assert_eq!(cut.text, "rule r0 { strings: $a = { 01 } condition: $a }");
}

#[test]
fn cut_can_run_again_on_the_same_file() {
    let source = format!("{ONE}\n{TWO}");
    let file = parse_ok(&source);

    let a = file.cut(Some("one"), "first").expect("cut");
    let b = file.cut(Some("one"), "second_longer").expect("cut");
    let c = file.cut(Some("two"), "first").expect("cut");

    assert_eq!(
        a.text,
        "rule first { strings: $a = { 01 02 } condition: $a }"
    );
    assert_eq!(
        b.text,
        "rule second_longer { strings: $a = { 01 02 } condition: $a }"
    );
    assert_eq!(
        c.text,
        "rule first { strings: $a = { 03 04 } condition: $a }"
    );
}

#[test]
fn cut_reports_a_file_without_rules() {
    for source in ["", "// nothing\n"] {
        let file = parse_ok(source);

        assert_eq!(
            file.cut(None, "r0").err(),
            Some(err(None, CutErrorKind::NoRules)),
            "source {source:?}"
        );
    }
}

#[test]
fn cut_reports_several_rules_when_none_is_named() {
    let source = format!("{ONE}\n{TWO}\n{ONE}");

    assert_eq!(
        cut_err(&source, None),
        err(None, CutErrorKind::ManyRules(3))
    );
}

#[test]
fn cut_reports_two_rules_when_none_is_named() {
    let source = format!("{ONE}\n{TWO}");

    assert_eq!(
        cut_err(&source, None),
        err(None, CutErrorKind::ManyRules(2))
    );
}

#[test]
fn cut_reports_an_unknown_rule_name() {
    let source = format!("{ONE}\n{TWO}");

    assert_eq!(
        cut_err(&source, Some("three")),
        err(None, CutErrorKind::NotFound("three".into()))
    );
}

#[test]
fn cut_matches_rule_names_exactly() {
    for name in ["On", "one ", "ONE", "on", "onee", ""] {
        assert_eq!(
            cut_err(ONE, Some(name)),
            err(None, CutErrorKind::NotFound(name.into())),
            "name {name:?}"
        );
    }
}

#[test]
fn cut_reports_a_named_rule_in_a_file_without_rules() {
    assert_eq!(
        cut_err("// nothing\n", Some("one")),
        err(None, CutErrorKind::NotFound("one".into()))
    );
}

#[test]
fn cut_rejects_a_global_rule_at_its_identifier() {
    let source = "global rule gate { strings: $a = { 01 } condition: $a }";

    assert_eq!(
        cut_err(source, None),
        err(Some(span_of(source, "gate")), CutErrorKind::Global)
    );
}

#[test]
fn cut_rejects_a_private_rule_at_its_identifier() {
    let source = "private rule hidden { strings: $a = { 01 } condition: $a }";

    assert_eq!(
        cut_err(source, None),
        err(Some(span_of(source, "hidden")), CutErrorKind::Private)
    );
}

#[test]
fn cut_rejects_a_named_global_rule_among_others() {
    let source = format!("{ONE}\nglobal rule gate {{ strings: $a = {{ 01 }} condition: $a }}");

    assert_eq!(
        cut_err(&source, Some("gate")),
        err(Some(span_of(&source, "gate")), CutErrorKind::Global)
    );
}

#[test]
fn cut_rejects_a_rule_without_patterns() {
    let source = "rule empty { condition: true }";

    assert_eq!(
        cut_err(source, None),
        err(
            Some(span_of(source, "empty")),
            CutErrorKind::NoTargetPattern
        )
    );
}

#[test]
fn cut_rejects_a_rule_whose_patterns_are_all_private() {
    let cases = [
        "rule hidden { strings: $a = { 01 } private condition: $a }",
        "rule hidden { strings: $a = { 01 } private $b = \"x\" private condition: any of them }",
        "rule hidden { strings: $a = \"x\" ascii private $b = /y+/ private condition: all of them }",
        "rule hidden { strings: $a = \"x\" private ascii condition: $a }",
    ];
    for source in cases {
        assert_eq!(
            cut_err(source, None),
            err(
                Some(span_of(source, "hidden")),
                CutErrorKind::NoTargetPattern
            ),
            "source {source:?}"
        );
    }
}

#[test]
fn cut_rejects_a_chosen_rule_without_a_target_pattern_at_its_identifier() {
    let source = format!(
        "{ONE}\nrule only_private {{ strings: $a = {{ 01 }} private condition: $a }}\n{TWO}"
    );

    assert_eq!(
        cut_err(&source, Some("only_private")),
        err(
            Some(span_of(&source, "only_private")),
            CutErrorKind::NoTargetPattern
        )
    );
    cut_ok(&source, Some("one"), "r0");
    cut_ok(&source, Some("two"), "r1");
}

#[test]
fn cut_accepts_a_rule_with_several_patterns() {
    let source = "rule many { strings: $a = { 01 } $b = \"x\" $c = /y+/ condition: any of them }";

    let cut = cut_ok(source, None, "r0");

    assert_eq!(
        cut.text,
        "rule r0 { strings: $a = { 01 } $b = \"x\" $c = /y+/ condition: any of them }"
    );
}

#[test]
fn cut_accepts_two_patterns_in_the_chosen_rule_of_a_file() {
    let source =
        format!("{ONE}\nrule two_pat {{ strings: $a = {{ 01 }} $b = {{ 02 }} condition: $a }}");

    let cut = cut_ok(&source, Some("two_pat"), "r0");

    assert_eq!(
        cut.text,
        "rule r0 { strings: $a = { 01 } $b = { 02 } condition: $a }"
    );
}

#[test]
fn cut_accepts_private_patterns_next_to_a_plain_one() {
    let cases = [
        "rule r { strings: $ctx = { 01 } private $t = { 02 } condition: $ctx and $t }",
        "rule r { strings: $t = { 02 } $ctx = \"ctx\" private condition: $ctx and $t }",
        "rule r { strings: $a = \"a\" private $t = \"t\" $b = \"b\" private condition: all of them }",
    ];
    for source in cases {
        let cut = cut_ok(source, None, "gen");

        assert_eq!(cut.text, source.replacen("rule r ", "rule gen ", 1));
    }
}

#[test]
fn cut_accepts_a_rule_with_several_plain_patterns_and_modifiers() {
    let source = "rule r { strings: $a = \"x\" nocase $b = \"x\" wide $c = { 0a ?? 0b } condition: any of them }";

    let cut = cut_ok(source, None, "gen");

    assert_eq!(cut.text, source.replacen("rule r ", "rule gen ", 1));
}

#[test]
fn cut_does_not_take_the_word_private_in_a_literal_or_comment_for_the_modifier() {
    let cases = [
        "rule r { strings: $a = \"private\" condition: $a }",
        "rule r { strings: $a = { 01 } // private\n condition: $a }",
        "rule r { strings: $a = /private/ condition: $a }",
    ];
    for source in cases {
        let cut = cut_ok(source, None, "gen");

        assert_eq!(cut.text, source.replacen("rule r ", "rule gen ", 1));
    }
}

#[test]
fn a_cut_rule_with_several_patterns_keeps_its_condition_and_matches_every_pattern() {
    let source = "rule multi { strings: $a = { 01 } $b = { 02 } condition: $a or $b }";
    let cut = cut_ok(source, None, "r0");
    let blob = built(&[source_rule("r0", &cut.text)]);

    assert_eq!(
        hits(&blob, &[0x09, 0x02, 0x00, 0x01])["r0"],
        vec![1..2, 3..4]
    );
    assert!(hits(&blob, &[0x09]).is_empty());
}

#[test]
fn a_cut_rule_with_a_private_pattern_reports_the_plain_matches_only() {
    let source =
        "rule gated { strings: $ctx = \"ctx\" private $t = { 02 } condition: $ctx and $t }";
    let cut = cut_ok(source, None, "r0");
    let blob = built(&[source_rule("r0", &cut.text)]);

    let found = hits(&blob, b"ctx\x02");
    assert_eq!(found["r0"], vec![3..4]);
    assert!(hits(&blob, b"\x02").is_empty());
    assert!(hits(&blob, b"ctx").is_empty());
}

#[test]
fn parse_reports_lexical_and_literal_errors_as_syntax_errors_at_the_token() {
    let cases = [
        (
            "rule a { condition: 99999999999999999999 == 1 }",
            "99999999999999999999",
        ),
        ("rule a { strings: $a = \"x\\q\" condition: $a }", "\\q"),
        ("rule a { strings: $a = /x/q condition: $a }", "q c"),
    ];
    for (source, token) in cases {
        let errors = parse_errors(source);

        assert_eq!(errors.len(), 1, "source {source:?}: {errors:?}");
        assert!(matches!(errors[0].kind, CutErrorKind::Syntax(_)));
        let span = span_of(source, token);
        let expected = if token == "q c" {
            span.start..span.start + 1
        } else {
            span
        };
        assert_eq!(errors[0].span, Some(expected), "source {source:?}");
    }
}

#[test]
fn cut_checks_global_before_private_before_the_target_pattern() {
    let cases = [
        (
            "private global rule a { condition: true }",
            CutErrorKind::Global,
        ),
        ("global rule a { condition: true }", CutErrorKind::Global),
        (
            "private rule a { strings: $a = { 01 } $b = { 02 } condition: $a }",
            CutErrorKind::Private,
        ),
        (
            "private rule a { strings: $a = { 01 } private condition: $a }",
            CutErrorKind::Private,
        ),
        (
            "global rule a { strings: $a = { 01 } private condition: $a }",
            CutErrorKind::Global,
        ),
    ];
    for (source, kind) in cases {
        let start = source.find("rule a").unwrap() + "rule ".len();

        assert_eq!(
            cut_err(source, None),
            err(Some(start..start + 1), kind),
            "source {source:?}"
        );
    }
}

#[test]
fn cut_keeps_the_whitespace_between_the_keyword_and_the_identifier() {
    let source = "rule\n\t  spaced\t{ strings: $a = { 01 } condition: $a }";

    let cut = cut_ok(source, None, "gen");

    assert_eq!(
        cut.text,
        "rule\n\t  gen\t{ strings: $a = { 01 } condition: $a }"
    );
    let at = |needle: &str| cut.text.find(needle).unwrap();
    assert_eq!(cut.source_offset(at("{")), source.find('{').unwrap());
    assert_eq!(cut.source_offset(at("gen")), source.find("spaced").unwrap());
}

#[test]
fn cut_error_displays_its_kind() {
    let source = "rule empty { condition: true }";

    assert_eq!(
        cut_err(source, None).to_string(),
        "a rule needs a pattern that is not `private`: the patch writes at their matches"
    );
    assert_eq!(cut_err("", None).to_string(), "no rule found");
}

#[test]
fn a_cut_rule_compiles_alone_and_matches_under_its_new_name() {
    let source = format!("{ONE}\n{TWO}");
    let cut = cut_ok(&source, Some("two"), "gen_7");

    let blob = built(&[source_rule("gen_7", &cut.text)]);

    let found = hits(&blob, &[0x00, 0x03, 0x04]);
    assert_eq!(found.len(), 1);
    assert_eq!(found["gen_7"], vec![1..3]);
}

#[test]
fn a_cut_rule_keeps_its_condition() {
    let source = "rule counted { strings: $a = { 07 } condition: #a == 2 }";
    let cut = cut_ok(source, None, "r0");
    let blob = built(&[source_rule("r0", &cut.text)]);

    assert!(hits(&blob, &[0x07]).is_empty());
    assert_eq!(hits(&blob, &[0x07, 0x00, 0x07]).len(), 1);
}

#[test]
fn rules_cut_from_one_file_compile_together_with_pattern_rules() {
    let source = format!("{ONE}\n{TWO}");
    let a = cut_ok(&source, Some("one"), "r0");
    let b = cut_ok(&source, Some("two"), "r1");

    let blob = built(&[
        source_rule("r0", &a.text),
        rule("p2", "{05 06}"),
        source_rule("r1", &b.text),
    ]);

    let found = hits(&blob, &[0x03, 0x04, 0x05, 0x06, 0x01, 0x02]);
    assert_eq!(
        found.keys().map(String::as_str).collect::<Vec<_>>(),
        ["p2", "r0", "r1"]
    );
    assert_eq!(found["r0"], vec![4..6]);
    assert_eq!(found["r1"], vec![0..2]);
}

fn assert_maps_back(source: &str, name: &str, ident: &str) {
    let cut = cut_ok(source, Some(name), ident);
    let header = format!("rule {name}");
    let rule_start = source.find(&header).expect("rule in source");
    let ident_start = rule_start + "rule ".len();
    let ident_in_text = 5..5 + ident.len();
    let rule_len = cut.text.len() + name.len() - ident.len();

    for (i, byte) in cut.text.bytes().enumerate() {
        let mapped = cut.source_offset(i);
        if ident_in_text.contains(&i) {
            assert_eq!(mapped, ident_start, "offset {i} inside the identifier");
        } else {
            assert_eq!(
                source.as_bytes()[mapped],
                byte,
                "offset {i} of {:?} maps to {mapped}",
                cut.text
            );
        }
    }
    assert_eq!(
        cut.source_offset(cut.text.len()),
        rule_start + rule_len,
        "the end of the text maps to the end of the rule"
    );
}

#[test]
fn source_offset_maps_back_with_a_longer_identifier() {
    assert_maps_back(ONE, "one", "generated_identifier_0");
}

#[test]
fn source_offset_maps_back_with_a_shorter_identifier() {
    let source = "rule a_rather_long_name { strings: $a = { 01 } condition: $a }";

    assert_maps_back(source, "a_rather_long_name", "r");
}

#[test]
fn source_offset_maps_back_with_an_identifier_of_the_same_length() {
    assert_maps_back(ONE, "one", "abc");
}

#[test]
fn source_offset_maps_back_for_a_rule_in_the_middle_of_a_file() {
    let source = format!("// head\n{ONE}\n\n{TWO}\n// tail");

    assert_maps_back(&source, "two", "gen_0001");
}

#[test]
fn source_offset_counts_bytes_after_multibyte_text() {
    let source = format!("// caffè, naïve, 日本語\n{ONE}\n");

    assert_maps_back(&source, "one", "r0");
}

#[test]
fn source_offset_maps_the_rule_start_to_the_rule_start_in_the_source() {
    let source = format!("// head\n\n{ONE}");
    let cut = cut_ok(&source, None, "r0");

    assert_eq!(cut.source_offset(0), "// head\n\n".len());
}

#[test]
fn source_offset_maps_any_offset_in_the_identifier_to_its_start() {
    let source = format!("// head\n{ONE}");
    let ident_start = source.find("one").unwrap();
    let cut = cut_ok(&source, None, "long_generated");

    for offset in 5..5 + "long_generated".len() {
        assert_eq!(cut.source_offset(offset), ident_start, "offset {offset}");
    }
}

#[test]
fn source_offset_shifts_the_offset_just_after_the_identifier() {
    let source = ONE;
    let cut = cut_ok(source, None, "long_generated");
    let after_in_text = 5 + "long_generated".len();

    assert_eq!(cut.source_offset(after_in_text), "rule one".len());
}

#[test]
fn a_compile_error_in_a_cut_rule_points_back_into_the_file() {
    let source = "rule helper { strings: $a = { 02 } condition: $a }\n\
                  rule main { strings: $a = { 01 } condition: $a and helper }";
    let cut = cut_ok(source, Some("main"), "r0");

    let errors = failed(&[source_rule("r0", &cut.text)]);

    assert_eq!(errors.len(), 1, "{errors:?}");
    let offset = errors[0].offset.expect("a source error has an offset");
    assert_eq!(&cut.text[offset..offset + "helper".len()], "helper");
    let mapped = cut.source_offset(offset);
    assert_eq!(
        mapped,
        source.rfind("helper").unwrap(),
        "points at the reference, not at the rule of the same name"
    );
}

#[test]
fn compile_adds_a_source_rule_as_is() {
    let text = "rule own_name { strings: $a = { 0a 0b } condition: $a }";

    let blob = built(&[source_rule("ignored", text)]);

    let found = hits(&blob, &[0x0a, 0x0b]);
    assert_eq!(found.keys().collect::<Vec<_>>(), ["own_name"]);
    assert_eq!(found["own_name"], vec![0..2]);
}

#[test]
fn compile_mixes_source_and_pattern_rules() {
    let blob = built(&[
        rule("p0", "{01 02}"),
        source_rule("s1", "rule s1 { strings: $a = \"hi\" condition: $a }"),
        rule("p2", "{03 04}"),
    ]);

    let found = hits(&blob, b"..hi\x01\x02");
    assert_eq!(
        found.keys().map(String::as_str).collect::<Vec<_>>(),
        ["p0", "s1"]
    );
    assert_eq!(found["s1"], vec![2..4]);
}

#[test]
fn compile_locates_a_source_error_at_its_first_label() {
    let text = "rule r0 { strings: $a = {4} condition: $a }";

    let errors = failed(&[source_rule("r0", text)]);

    assert_eq!(
        errors,
        [RuleError {
            rule: 0,
            message: "syntax error: expecting BYTE or `(`, found `4`".into(),
            offset: Some(text.find('4').unwrap()),
        }]
    );
}

#[test]
fn compile_locates_an_unknown_identifier_in_a_source_rule() {
    let text = "rule r0 { strings: $a = { 01 } condition: $a and other }";

    let errors = failed(&[source_rule("r0", text)]);

    assert_eq!(
        errors,
        [RuleError {
            rule: 0,
            message: "unknown identifier `other`: this identifier has not been declared".into(),
            offset: Some(text.find("other").unwrap()),
        }]
    );
}

#[test]
fn compile_indexes_source_errors_among_pattern_rules() {
    let text = "rule r1 { strings: $a = {4} condition: $a }";

    let errors = failed(&[
        rule("p0", "{5}"),
        source_rule("r1", text),
        rule("p2", "{01}"),
        source_rule("r3", "rule r3 { strings: $a = { 01 } condition: $a }"),
    ]);

    let located: Vec<_> = errors.iter().map(|e| (e.rule, e.offset)).collect();
    assert_eq!(located, [(0, None), (1, Some(text.find('4').unwrap()))]);
}

#[test]
fn compile_leaves_the_offset_of_a_pattern_error_empty() {
    let errors = failed(&[rule("p0", "\"abc")]);

    assert_eq!(errors[0].offset, None);
}

#[test]
fn compile_collects_every_failing_source_rule() {
    let errors = failed(&[
        source_rule("r0", "rule r0 { strings: $a = {4} condition: $a }"),
        source_rule("r1", "rule r1 { strings: $a = {5} condition: $a }"),
    ]);

    assert_eq!(errors.iter().map(|e| e.rule).collect::<Vec<_>>(), [0, 1]);
    assert!(errors.iter().all(|e| e.offset.is_some()));
}

#[test]
fn compile_rejects_a_condition_naming_another_rule_of_the_same_call() {
    let text = "rule r1 { strings: $a = { 02 } condition: $a and p0 }";

    let errors = failed(&[rule("p0", "{01}"), source_rule("r1", text)]);

    assert_eq!(
        errors,
        [RuleError {
            rule: 1,
            message: "unknown identifier `p0`: this identifier has not been declared".into(),
            offset: Some(text.find("p0").unwrap()),
        }]
    );
}

#[test]
fn compile_forwards_a_warning_of_a_pattern_rule_without_an_offset() {
    let warnings = warned(&[rule("p0", SLOW)]);

    assert_eq!(
        warnings,
        [RuleError {
            rule: 0,
            message: SLOW_MESSAGE.into(),
            offset: None,
        }]
    );
}

#[test]
fn compile_forwards_a_warning_of_a_source_rule_at_its_first_label() {
    let text = format!("rule r0 {{ strings: $a = {SLOW} condition: $a }}");

    let warnings = warned(&[source_rule("r0", &text)]);

    assert_eq!(
        warnings,
        [RuleError {
            rule: 0,
            message: SLOW_MESSAGE.into(),
            offset: Some(text.find(SLOW).unwrap()),
        }]
    );
}

#[test]
fn compile_gives_no_warning_for_clean_rules() {
    let warnings = warned(&[
        rule("p0", "{01 02}"),
        rule("p1", "\"needle\""),
        source_rule("s2", "rule s2 { strings: $a = { 03 04 05 } condition: $a }"),
    ]);

    assert_eq!(warnings, []);
}

#[test]
fn compile_gives_no_warning_for_no_rules() {
    assert_eq!(warned(&[]), []);
}

#[test]
fn compile_still_builds_the_blob_of_a_warned_rule() {
    let compiled = match compile(&[rule("p0", SLOW)]) {
        Ok(compiled) => compiled,
        Err(errors) => panic!("expected a blob, got {errors:?}"),
    };

    assert_eq!(compiled.warnings.len(), 1);
    let found = hits(&compiled.blob, &[0x00, 0x55, 0x01]);
    assert_eq!(found["p0"], vec![0..3]);
}

#[test]
fn compile_attributes_each_warning_to_the_rule_that_emitted_it() {
    let slow_source = format!("rule s3 {{ strings: $a = {SLOW_B} condition: $a }}");

    let warnings = warned(&[
        rule("p0", "{01 02}"),
        rule("p1", SLOW),
        source_rule("s2", "rule s2 { strings: $a = { 03 04 05 } condition: $a }"),
        source_rule("s3", &slow_source),
        rule("p4", SLOW_C),
    ]);

    let located: Vec<_> = warnings.iter().map(|w| (w.rule, w.offset)).collect();
    assert_eq!(
        located,
        [
            (1, None),
            (3, Some(slow_source.find(SLOW_B).unwrap())),
            (4, None)
        ]
    );
    assert!(warnings.iter().all(|w| w.message == SLOW_MESSAGE));
}

#[test]
fn compile_does_not_repeat_the_warning_of_an_earlier_rule() {
    let warnings = warned(&[
        rule("p0", SLOW),
        rule("p1", "{01 02}"),
        rule("p2", "{03 04}"),
    ]);

    assert_eq!(warnings.iter().map(|w| w.rule).collect::<Vec<_>>(), [0]);
}

#[test]
fn compile_warns_once_for_a_pattern_repeated_within_the_call() {
    let warnings = warned(&[rule("p0", SLOW), rule("p1", SLOW), rule("p2", SLOW_B)]);

    assert_eq!(warnings.iter().map(|w| w.rule).collect::<Vec<_>>(), [0, 2]);
}

#[test]
fn compile_forwards_every_warning_of_one_rule() {
    let text = format!("rule r0 {{ strings: $a = {SLOW} $b = /a.*/ condition: $a and $b }}");

    let warnings = warned(&[source_rule("r0", &text), rule("p1", SLOW_B)]);

    let located: Vec<_> = warnings.iter().map(|w| w.rule).collect();
    assert_eq!(located, [0, 0, 1]);
    assert!(warnings.iter().all(|w| w.message == SLOW_MESSAGE));
    assert_eq!(warnings[0].offset, Some(text.find(SLOW).unwrap()));
    assert_eq!(warnings[2].offset, None);
}

#[test]
fn compile_reports_only_the_errors_when_a_warned_rule_sits_beside_a_failing_one() {
    let errors = failed(&[rule("p0", SLOW), rule("p1", "{4}"), rule("p2", SLOW)]);

    assert_eq!(errors.iter().map(|e| e.rule).collect::<Vec<_>>(), [1]);
    assert_eq!(
        errors[0].message,
        "syntax error: expecting BYTE or `(`, found `4`"
    );
}
