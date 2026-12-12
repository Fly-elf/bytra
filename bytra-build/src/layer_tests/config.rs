use std::ops::Range;

use crate::config::{
    Arch, Area, Config, Content, Matches, PatchDef, Signature, Spanned, Value, parse,
};
use crate::error::{ConfigError, ConfigErrorKind as Kind};

const SIG: &str = r#"signature = "48 89""#;
const DATA: &str = r#"data = "90""#;

fn doc(lines: &[&str]) -> String {
    format!("[p]\n{}\n", lines.join("\n"))
}

fn with(line: &str) -> String {
    doc(&[SIG, DATA, line])
}

fn with_sig(line: &str) -> String {
    doc(&[line, DATA])
}

fn with_data(line: &str) -> String {
    doc(&[SIG, line])
}

fn ok(src: &str) -> Config {
    match parse(src) {
        Ok(config) => config,
        Err(errors) => panic!("expected Ok for {src:?}, got {errors:?}"),
    }
}

fn one(src: &str) -> PatchDef {
    let mut config = ok(src);
    assert_eq!(config.patches.len(), 1, "patches of {src:?}");
    config.patches.remove(0)
}

fn errs(src: &str) -> Vec<ConfigError> {
    match parse(src) {
        Err(errors) => errors,
        Ok(config) => panic!(
            "expected errors for {src:?}, parsed {} patches",
            config.patches.len()
        ),
    }
}

fn single_error(src: &str) -> ConfigError {
    let mut errors = errs(src);
    assert_eq!(errors.len(), 1, "errors of {src:?}: {errors:?}");
    errors.remove(0)
}

fn range_of(src: &str, fragment: &str) -> Range<usize> {
    let start = src
        .find(fragment)
        .unwrap_or_else(|| panic!("{fragment:?} not in {src:?}"));
    assert_eq!(
        src.matches(fragment).count(),
        1,
        "{fragment:?} is not unique in {src:?}"
    );
    start..start + fragment.len()
}

fn table_key(src: &str, name: &str) -> Range<usize> {
    let header = format!("[{name}]");
    let start = range_of(src, &header).start + 1;
    start..start + name.len()
}

fn assert_within(src: &str, span: &Range<usize>, fragment: &str) {
    let outer = range_of(src, fragment);
    assert!(
        !span.is_empty() && outer.start <= span.start && span.end <= outer.end,
        "span {span:?} ({:?}) not inside {fragment:?} at {outer:?}",
        src.get(span.clone())
    );
}

fn assert_value_span(src: &str, span: &Range<usize>, literal: &str) {
    let outer = range_of(src, literal);
    let inner = outer.start + 1..outer.end - 1;
    assert!(
        *span == outer || *span == inner,
        "span {span:?} ({:?}) is not the value {literal:?} at {outer:?}",
        src.get(span.clone())
    );
}

fn assert_key_span(src: &str, span: &Range<usize>, key: &str) {
    assert_eq!(src.get(span.clone()), Some(key), "span {span:?}");
}

fn pattern(signature: &Signature) -> &Spanned<String> {
    match signature {
        Signature::Pattern(pattern) => pattern,
        other => panic!("expected a pattern, got {other:?}"),
    }
}

fn signature_of(literal: &str) -> String {
    pattern(&one(&with_sig(&format!("signature = {literal}"))).signature)
        .value
        .clone()
}

fn data_of(literal: &str) -> Vec<u8> {
    match one(&with_data(&format!("data = {literal}"))).content {
        Content::Data(Value::Inline(data)) => data,
        other => panic!("expected data, got {other:?}"),
    }
}

fn text(src: &str, spanned: &Spanned<String>) -> String {
    src[spanned.span.clone()].to_owned()
}

#[test]
fn parse_reads_a_minimal_patch_with_defaults() {
    let src = doc(&[SIG, DATA]);
    let patch = one(&src);

    assert_eq!(patch.name.value, "p");
    assert_key_span(&src, &patch.name.span, "p");
    assert_eq!(pattern(&patch.signature).value, "{48 89}");
    assert_value_span(&src, &pattern(&patch.signature).span, r#""48 89""#);
    assert_eq!(patch.description, None);
    assert_eq!(patch.arch, None);
    assert_eq!(patch.area, None);
    assert_eq!(patch.offset, 0);
    assert_eq!(patch.content, Content::Data(Value::Inline(vec![0x90])));
    assert_eq!(patch.matches, Matches::All);
    assert!(!patch.skip_unmatched);
}

#[test]
fn parse_reads_every_option_of_a_patch() {
    let src = r#"
[everything]
description = "does it all"
arch = "arm64e"
section = "__TEXT,__text"
signature = "{ 1f 20 03 d5 }"
offset = -4
data = "c0 03 5f d6"
matches = 2
skip_unmatched = true
"#;
    let patch = one(src);

    assert_eq!(patch.name.value, "everything");
    assert_eq!(patch.description.as_deref(), Some("does it all"));
    assert_eq!(patch.arch, Some(Arch::Arm64e));
    assert_eq!(
        patch.area,
        Some(Area::Sections(vec![("__TEXT".into(), "__text".into())]))
    );
    assert_eq!(pattern(&patch.signature).value, "{ 1f 20 03 d5 }");
    assert_eq!(patch.offset, -4);
    assert_eq!(
        patch.content,
        Content::Data(Value::Inline(vec![0xc0, 0x03, 0x5f, 0xd6]))
    );
    assert_eq!(patch.matches, Matches::Exactly(2));
    assert!(patch.skip_unmatched);
}

#[test]
fn parse_returns_patches_in_file_order() {
    let src = "[zeta]\nsignature = \"01\"\ndata = \"02\"\n\n\
               [alpha]\nsignature = \"03\"\ndata = \"04\"\n\n\
               [mid]\nsignature = \"05\"\ndata = \"06\"\n";
    let config = ok(src);

    let names: Vec<_> = config
        .patches
        .iter()
        .map(|p| p.name.value.as_str())
        .collect();
    assert_eq!(names, ["zeta", "alpha", "mid"]);
    for patch in &config.patches {
        assert_eq!(text(src, &patch.name), patch.name.value);
    }
    assert_eq!(
        config.patches[1].content,
        Content::Data(Value::Inline(vec![0x04]))
    );
}

#[test]
fn parse_accepts_an_empty_document() {
    assert!(ok("").patches.is_empty());
}

#[test]
fn parse_accepts_a_document_of_comments_only() {
    assert!(
        ok("# nothing here\n\n   # still nothing\n")
            .patches
            .is_empty()
    );
}

#[test]
fn parse_accepts_names_with_dashes_and_underscores() {
    let src = "[no-op_1]\nsignature = \"01\"\ndata = \"02\"\n";
    assert_eq!(one(src).name.value, "no-op_1");
}

#[test]
fn parse_reports_a_toml_syntax_error_with_its_span() {
    let src = "[p]\nsignature = \"48 89\"\ndata = = \"90\"\n";
    let errors = errs(src);

    let syntax: Vec<_> = errors
        .iter()
        .filter(|e| matches!(e.kind, Kind::Syntax(_)))
        .collect();
    assert!(!syntax.is_empty(), "no syntax error in {errors:?}");
    let data_line = range_of(src, "data = = \"90\"");
    for error in syntax {
        assert!(error.span.end <= src.len());
        assert!(
            data_line.start <= error.span.start && error.span.start <= data_line.end,
            "span {:?} not on the broken line",
            error.span
        );
    }
}

#[test]
fn parse_reports_an_unclosed_table_header_as_syntax() {
    let errors = errs("[p\nsignature = \"48\"\ndata = \"90\"\n");
    assert!(errors.iter().any(|e| matches!(e.kind, Kind::Syntax(_))));
}

#[test]
fn parse_reports_a_repeated_table_as_syntax() {
    let src = "[p]\nsignature = \"48\"\ndata = \"90\"\n\n[p]\nsignature = \"49\"\ndata = \"91\"\n";
    let errors = errs(src);
    assert!(errors.iter().any(|e| matches!(e.kind, Kind::Syntax(_))));
}

#[test]
fn parse_reports_a_repeated_key_as_syntax() {
    let errors = errs(&doc(&[SIG, SIG, DATA]));
    assert!(errors.iter().any(|e| matches!(e.kind, Kind::Syntax(_))));
}

#[test]
fn parse_reports_a_non_table_top_level_key() {
    let cases = [
        ("answer = 42", "answer"),
        ("answer = \"text\"", "answer"),
        ("answer = true", "answer"),
        ("answer = [1, 2]", "answer"),
    ];
    for (line, name) in cases {
        let src = format!("{line}\n\n{}", doc(&[SIG, DATA]));
        let error = single_error(&src);
        assert_eq!(error.kind, Kind::NotATable(name.into()), "{line}");
        assert_within(&src, &error.span, line);
    }
}

#[test]
fn parse_reads_a_key_after_a_header_as_part_of_that_patch() {
    let src = format!("{}\nanswer = 42\n", doc(&[SIG, DATA]));
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::UnknownKey("answer".into()));
    assert_key_span(&src, &error.span, "answer");
}

#[test]
fn parse_reports_keys_of_later_features_as_unknown() {
    for key in ["address", "expect"] {
        let src = with(&format!("{key} = \"x\""));
        let error = single_error(&src);
        assert_eq!(error.kind, Kind::UnknownKey(key.into()), "{key}");
        assert_key_span(&src, &error.span, key);
    }
}

#[test]
fn parse_reports_an_arch_variant_sub_table_as_an_unknown_key() {
    let src = format!("{}\n[p.arm64]\ndata = \"91\"\n", doc(&[SIG, DATA]));
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::UnknownKey("arm64".into()));
    assert_key_span(&src, &error.span, "arm64");
}

#[test]
fn parse_reads_a_patch_written_as_an_inline_table() {
    let src = "p = { signature = \"48 89\", data = \"90\", offset = 2 }\n";
    let patch = one(src);

    assert_eq!(patch.name.value, "p");
    assert_key_span(src, &patch.name.span, "p");
    assert_eq!(pattern(&patch.signature).value, "{48 89}");
    assert_eq!(patch.content, Content::Data(Value::Inline(vec![0x90])));
    assert_eq!(patch.offset, 2);
}

#[test]
fn parse_reports_the_errors_of_an_inline_table_patch() {
    let src = "p = { signature = \"48\", bogus = 1 }\n";
    let errors = errs(src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    let unknown = errors
        .iter()
        .find(|e| e.kind == Kind::UnknownKey("bogus".into()))
        .expect("unknown key");
    assert_key_span(src, &unknown.span, "bogus");
    let missing = errors
        .iter()
        .find(|e| e.kind == Kind::MissingContent)
        .expect("missing content");
    assert_key_span(src, &missing.span, "p");
}

#[test]
fn parse_keeps_file_order_between_tables_and_inline_patches() {
    let src = "z = { signature = \"01\", data = \"02\" }\n\n\
               [a]\nsignature = \"03\"\ndata = \"04\"\n";
    let names: Vec<_> = ok(src).patches.into_iter().map(|p| p.name.value).collect();
    assert_eq!(names, ["z", "a"]);
}

#[test]
fn parse_treats_arch_values_as_case_sensitive() {
    for value in ["ARM64", "Arm64", "X86_64", "arm64E", "Arm64e.x1"] {
        let error = single_error(&with(&format!("arch = \"{value}\"")));
        assert_eq!(
            error.kind,
            Kind::UnknownArch(value.into()),
            "arch = {value}"
        );
    }
}

#[test]
fn parse_takes_quoted_patch_names_as_written() {
    let src = "[\"my patch\"]\nsignature = \"48\"\ndata = \"90\"\n";
    assert_eq!(one(src).name.value, "my patch");

    let src = "[\"1st-patch\"]\nsignature = \"48\"\ndata = \"90\"\n";
    assert_eq!(one(src).name.value, "1st-patch");
}

#[test]
fn parse_rejects_whitespace_inside_a_hex_byte() {
    for value in ["9 0", "de a d", "90 9 0"] {
        let src = with_data(&format!("data = \"{value}\""));
        let error = single_error(&src);
        assert!(
            matches!(error.kind, Kind::BadHex { key: "data", .. }),
            "data = {value:?}: {error:?}"
        );
    }
}

#[test]
fn parse_reports_an_unknown_key_at_the_key() {
    let src = with("bogus = 1");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::UnknownKey("bogus".into()));
    assert_key_span(&src, &error.span, "bogus");
}

#[test]
fn parse_reports_every_unknown_key() {
    let src = with("first_bad = 1\nsecond_bad = \"x\"");
    let errors = errs(&src);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(
        errors
            .iter()
            .any(|e| e.kind == Kind::UnknownKey("first_bad".into()))
    );
    assert!(
        errors
            .iter()
            .any(|e| e.kind == Kind::UnknownKey("second_bad".into()))
    );
}

#[test]
fn parse_reports_a_misspelled_key_and_the_missing_one() {
    let src = doc(&["signatur = \"48 89\"", DATA]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    let unknown = errors
        .iter()
        .find(|e| e.kind == Kind::UnknownKey("signatur".into()))
        .expect("unknown key error");
    assert_key_span(&src, &unknown.span, "signatur");
    let missing = errors
        .iter()
        .find(|e| e.kind == Kind::MissingKey("signature"))
        .expect("missing key error");
    assert_eq!(missing.span, table_key(&src, "p"));
}

#[test]
fn parse_reports_a_missing_signature_at_the_table_key() {
    let src = doc(&[DATA]);
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::MissingKey("signature"));
    assert_eq!(error.span, table_key(&src, "p"));
}

#[test]
fn parse_reports_missing_content_at_the_table_key() {
    let src = doc(&[SIG]);
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::MissingContent);
    assert_eq!(error.span, table_key(&src, "p"));
}

#[test]
fn parse_reports_both_missing_keys_of_an_empty_patch() {
    let src = "[p]\n";
    let errors = errs(src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(
        errors
            .iter()
            .any(|e| e.kind == Kind::MissingKey("signature"))
    );
    assert!(errors.iter().any(|e| e.kind == Kind::MissingContent));
    for error in &errors {
        assert_eq!(error.span, table_key(src, "p"));
    }
}

#[test]
fn parse_reports_a_wrong_value_type_for_every_key() {
    let cases: [(&str, &str); 11] = [
        ("description = 1", "description"),
        ("arch = 1", "arch"),
        ("segment = 1", "segment"),
        ("segment = [1]", "segment"),
        ("section = 1", "section"),
        ("section = [1]", "section"),
        ("offset = true", "offset"),
        ("matches = true", "matches"),
        ("matches = \"some\"", "matches"),
        ("skip_unmatched = \"yes\"", "skip_unmatched"),
        ("skip_unmatched = 1", "skip_unmatched"),
    ];
    for (line, key) in cases {
        let src = with(line);
        let error = single_error(&src);
        assert!(
            matches!(error.kind, Kind::WrongType { key: k, .. } if k == key),
            "{line}: {error:?}"
        );
        assert_within(&src, &error.span, line);
    }
}

#[test]
fn parse_reports_a_wrong_type_for_a_non_string_signature_and_data() {
    let src = with_sig("signature = 5");
    let error = single_error(&src);
    assert!(
        matches!(
            error.kind,
            Kind::WrongType {
                key: "signature",
                ..
            }
        ),
        "{error:?}"
    );
    assert_within(&src, &error.span, "signature = 5");

    let src = with_data("data = 5");
    let error = single_error(&src);
    assert!(
        matches!(error.kind, Kind::WrongType { key: "data", .. }),
        "{error:?}"
    );
    assert_within(&src, &error.span, "data = 5");

    let src = with_data("data = [1, 2]");
    let error = single_error(&src);
    assert!(
        matches!(error.kind, Kind::WrongType { key: "data", .. }),
        "{error:?}"
    );
}

#[test]
fn parse_reports_a_table_value_on_other_keys_as_wrong_type() {
    let cases = [
        ("description = { text = \"x\" }", "description"),
        ("arch = { name = \"arm64\" }", "arch"),
        ("offset = { u32 = 1 }", "offset"),
        ("matches = { first = true }", "matches"),
        ("skip_unmatched = { yes = true }", "skip_unmatched"),
    ];
    for (line, key) in cases {
        let src = with(line);
        let error = single_error(&src);
        assert!(
            matches!(error.kind, Kind::WrongType { key: k, .. } if k == key),
            "{line}: {error:?}"
        );
    }
}

#[test]
fn parse_reports_a_table_value_on_data_and_signature_as_unsupported() {
    let src = with_data("data = { hex = \"90\" }");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::TableValueUnsupported);
    assert_within(&src, &error.span, "data = { hex = \"90\" }");

    let src = with_sig("signature = { hex = \"48 89\" }");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::TableValueUnsupported);
    assert_within(&src, &error.span, "signature = { hex = \"48 89\" }");

    let src = with_data("data = { u32 = 1 }");
    assert_eq!(single_error(&src).kind, Kind::TableValueUnsupported);
}

#[test]
fn parse_reports_a_file_reference_in_data_as_unsupported() {
    let src = with_data("data = \"@patch.bin\"");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::FileValueUnsupported);
    assert_within(&src, &error.span, "data = \"@patch.bin\"");
}

#[test]
fn parse_reports_a_file_reference_in_signature_as_unsupported() {
    let src = with_sig("signature = \"@rules/check.yar\"");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::FileValueUnsupported);
    assert_within(&src, &error.span, "signature = \"@rules/check.yar\"");

    let src = with_sig("signature = \"@rules/check.yar::rule\"");
    assert_eq!(single_error(&src).kind, Kind::FileValueUnsupported);
}

#[test]
fn parse_reports_segment_and_section_together_as_a_conflict() {
    let src = with("segment = \"__TEXT\"\nsection = \"__TEXT,__text\"");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::AreaConflict);
    assert!(error.span.end <= src.len() && !error.span.is_empty());
}

#[test]
fn parse_reports_a_conflict_between_array_forms_of_segment_and_section() {
    let src = with("segment = [\"__TEXT\", \"__DATA\"]\nsection = [\"__TEXT,__text\"]");
    assert_eq!(single_error(&src).kind, Kind::AreaConflict);
}

#[test]
fn parse_reads_every_arch_value() {
    let cases = [
        ("arm64", Arch::Arm64),
        ("x86_64", Arch::X86_64),
        ("arm64e", Arch::Arm64e),
        ("arm64e.x1", Arch::Arm64eX1),
        ("x86_64h", Arch::X86_64h),
    ];
    for (value, expected) in cases {
        let patch = one(&with(&format!("arch = \"{value}\"")));
        assert_eq!(patch.arch, Some(expected), "arch = {value}");
    }
}

#[test]
fn parse_reports_an_unknown_arch_at_its_value() {
    let src = with("arch = \"arm32\"");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::UnknownArch("arm32".into()));
    assert_within(&src, &error.span, "arch = \"arm32\"");
}

#[test]
fn parse_reports_other_unknown_arch_spellings() {
    for value in ["", "x86", "i386", "arm64e.x2", "x86-64", "arm64 "] {
        let error = single_error(&with(&format!("arch = \"{value}\"")));
        assert_eq!(
            error.kind,
            Kind::UnknownArch(value.into()),
            "arch = {value:?}"
        );
    }
}

#[test]
fn parse_reads_a_segment_name() {
    let patch = one(&with("segment = \"__TEXT\""));
    assert_eq!(patch.area, Some(Area::Segments(vec!["__TEXT".into()])));
}

#[test]
fn parse_reads_an_array_of_segments_in_order() {
    let patch = one(&with("segment = [\"__TEXT\", \"__DATA\", \"__AUTH\"]"));
    assert_eq!(
        patch.area,
        Some(Area::Segments(vec![
            "__TEXT".into(),
            "__DATA".into(),
            "__AUTH".into()
        ]))
    );
}

#[test]
fn parse_reads_a_section_name() {
    let patch = one(&with("section = \"__TEXT,__text\""));
    assert_eq!(
        patch.area,
        Some(Area::Sections(vec![("__TEXT".into(), "__text".into())]))
    );
}

#[test]
fn parse_reads_an_array_of_sections_in_order() {
    let patch = one(&with("section = [\"__TEXT,__text\", \"__DATA,__const\"]"));
    assert_eq!(
        patch.area,
        Some(Area::Sections(vec![
            ("__TEXT".into(), "__text".into()),
            ("__DATA".into(), "__const".into()),
        ]))
    );
}

#[test]
fn parse_reports_a_malformed_section_as_wrong_type() {
    for value in ["__TEXT", "__TEXT,__text,extra", ",__text", "__TEXT,", ","] {
        let src = with(&format!("section = \"{value}\""));
        let error = single_error(&src);
        assert!(
            matches!(error.kind, Kind::WrongType { key: "section", .. }),
            "section = {value:?}: {error:?}"
        );
    }
}

#[test]
fn parse_reports_a_malformed_section_inside_an_array() {
    let src = with("section = [\"__TEXT,__text\", \"__DATA\"]");
    let error = single_error(&src);
    assert!(
        matches!(error.kind, Kind::WrongType { key: "section", .. }),
        "{error:?}"
    );
}

#[test]
fn parse_wraps_bare_hex_signatures_in_braces() {
    assert_eq!(signature_of("\"48 89 e5\""), "{48 89 e5}");
    assert_eq!(signature_of("\"4889e5\""), "{4889e5}");
    assert_eq!(signature_of("\"48 ?? e5\""), "{48 ?? e5}");
    assert_eq!(signature_of("\"48 [2-4] e5\""), "{48 [2-4] e5}");
}

#[test]
fn parse_keeps_a_braced_hex_signature_as_it_is() {
    assert_eq!(signature_of("\"{48 89 e5}\""), "{48 89 e5}");
    assert_eq!(
        signature_of("\"{ 48 ?? (e5 | e6) }\""),
        "{ 48 ?? (e5 | e6) }"
    );
}

#[test]
fn parse_keeps_a_text_signature_as_it_is() {
    assert_eq!(signature_of(r#"'"hello"'"#), "\"hello\"");
    assert_eq!(signature_of(r#""\"hello\" nocase""#), "\"hello\" nocase");
}

#[test]
fn parse_keeps_a_regex_signature_as_it_is() {
    assert_eq!(signature_of(r#"'/ab+c/'"#), "/ab+c/");
    assert_eq!(signature_of(r#"'/a\x00b/s'"#), "/a\\x00b/s");
}

#[test]
fn parse_does_not_validate_signature_patterns() {
    assert_eq!(signature_of("\"{ 4 }\""), "{ 4 }");
    assert_eq!(signature_of("\"/(unclosed/\""), "/(unclosed/");
}

#[test]
fn parse_spans_the_signature_value() {
    let cases = [
        r#""48 89 e5""#,
        r#""{ 48 89 }""#,
        r#"'"text"'"#,
        r#"'/re+/'"#,
    ];
    for literal in cases {
        let src = with_sig(&format!("signature = {literal}"));
        let patch = one(&src);
        assert_value_span(&src, &pattern(&patch.signature).span, literal);
    }
}

#[test]
fn parse_spans_each_patch_name_at_its_table_key() {
    let src = "[first]\nsignature = \"01\"\ndata = \"02\"\n\n[second]\nsignature = \"03\"\ndata = \"04\"\n";
    let config = ok(src);

    assert_eq!(config.patches[0].name.span, table_key(src, "first"));
    assert_eq!(config.patches[1].name.span, table_key(src, "second"));
}

#[test]
fn parse_reads_integer_offsets() {
    for (literal, expected) in [
        ("0", 0),
        ("16", 16),
        ("-16", -16),
        ("0x10", 16),
        ("1_000", 1000),
    ] {
        let patch = one(&with(&format!("offset = {literal}")));
        assert_eq!(patch.offset, expected, "offset = {literal}");
    }
}

#[test]
fn parse_reads_numeric_string_offsets() {
    let cases = [
        ("16", 16),
        ("0", 0),
        ("-16", -16),
        ("0x10", 16),
        ("0x1f", 31),
        ("-0x10", -16),
        ("0x101205cf4", 0x1_0120_5cf4),
    ];
    for (value, expected) in cases {
        let patch = one(&with(&format!("offset = \"{value}\"")));
        assert_eq!(patch.offset, expected, "offset = {value:?}");
    }
}

#[test]
fn parse_reports_a_bad_offset_with_the_expected_wording() {
    let literals = [
        "\"abc\"", "\"\"", "\"0x\"", "\"-\"", "\"1.5\"", "\"0xzz\"", "\"--1\"", "1.5", "true",
        "[1]",
    ];
    for literal in literals {
        let src = with(&format!("offset = {literal}"));
        let error = single_error(&src);
        assert_eq!(
            error.kind,
            Kind::WrongType {
                key: "offset",
                expected: "an integer or a numeric string"
            },
            "offset = {literal}"
        );
        assert_within(&src, &error.span, &format!("offset = {literal}"));
    }
}

#[test]
fn parse_decodes_hex_data() {
    let cases: [(&str, Vec<u8>); 6] = [
        ("\"90\"", vec![0x90]),
        ("\"9090\"", vec![0x90, 0x90]),
        ("\"de ad be ef\"", vec![0xde, 0xad, 0xbe, 0xef]),
        ("\"DEADBEEF\"", vec![0xde, 0xad, 0xbe, 0xef]),
        ("\"De aD\"", vec![0xde, 0xad]),
        ("\"de\\tad  be\\nef\"", vec![0xde, 0xad, 0xbe, 0xef]),
    ];
    for (literal, expected) in cases {
        assert_eq!(data_of(literal), expected, "data = {literal}");
    }
}

#[test]
fn parse_decodes_a_long_data_string() {
    let hex = "00 ".repeat(255) + "ff";
    let data = data_of(&format!("\"{hex}\""));
    assert_eq!(data.len(), 256);
    assert_eq!(data[0], 0);
    assert_eq!(data[255], 0xff);
}

#[test]
fn parse_reports_bad_hex_in_data() {
    let values = ["9", "abc", "zz", "9?", "0x90", "90 9g", "90,91", "-1"];
    for value in values {
        let src = with_data(&format!("data = \"{value}\""));
        let error = single_error(&src);
        assert!(
            matches!(error.kind, Kind::BadHex { key: "data", .. }),
            "data = {value:?}: {error:?}"
        );
        assert_within(&src, &error.span, &format!("data = \"{value}\""));
    }
}

#[test]
fn parse_reports_empty_data() {
    for value in ["", " ", "   \t "] {
        let src = with_data(&format!("data = \"{value}\""));
        let error = single_error(&src);
        assert_eq!(error.kind, Kind::Empty("data"), "data = {value:?}");
        assert_within(&src, &error.span, &format!("data = \"{value}\""));
    }
}

#[test]
fn parse_reads_matches_keywords_and_counts() {
    let cases = [
        ("\"all\"", Matches::All),
        ("\"first\"", Matches::First),
        ("1", Matches::Exactly(1)),
        ("2", Matches::Exactly(2)),
        ("100", Matches::Exactly(100)),
    ];
    for (literal, expected) in cases {
        let patch = one(&with(&format!("matches = {literal}")));
        assert_eq!(patch.matches, expected, "matches = {literal}");
    }
}

#[test]
fn parse_reports_zero_matches() {
    let src = with("matches = 0");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::ZeroMatches);
    assert_within(&src, &error.span, "matches = 0");
}

#[test]
fn parse_reports_other_matches_values_as_wrong_type() {
    for literal in ["\"some\"", "\"\"", "1.5", "false", "-1", "[1]"] {
        let src = with(&format!("matches = {literal}"));
        let error = single_error(&src);
        assert!(
            matches!(error.kind, Kind::WrongType { key: "matches", .. }),
            "matches = {literal}: {error:?}"
        );
    }
}

#[test]
fn parse_reads_skip_unmatched_flags() {
    assert!(one(&with("skip_unmatched = true")).skip_unmatched);
    assert!(!one(&with("skip_unmatched = false")).skip_unmatched);
}

#[test]
fn parse_reads_a_description_verbatim() {
    let patch = one(&with("description = \"Skips the licence check\""));
    assert_eq!(
        patch.description.as_deref(),
        Some("Skips the licence check")
    );

    let patch = one(&with("description = \"\""));
    assert_eq!(patch.description.as_deref(), Some(""));
}

#[test]
fn parse_reads_a_multiline_description() {
    let patch = one(&with("description = \"\"\"\nfirst\nsecond\"\"\""));
    assert_eq!(patch.description.as_deref(), Some("first\nsecond"));
}

#[test]
fn parse_collects_the_errors_of_several_patches() {
    let src = "\
[a]
signature = \"48\"
data = \"zz\"

[b]
signature = \"48\"

[c]
signature = \"48\"
data = \"90\"
";
    let errors = errs(src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    let bad_hex = errors
        .iter()
        .find(|e| matches!(e.kind, Kind::BadHex { .. }))
        .expect("bad hex of a");
    assert_within(src, &bad_hex.span, "data = \"zz\"");
    let missing = errors
        .iter()
        .find(|e| e.kind == Kind::MissingContent)
        .expect("missing content of b");
    assert_eq!(missing.span, table_key(src, "b"));
}

#[test]
fn parse_collects_every_error_of_one_patch() {
    let src = "\
[p]
signature = \"48\"
data = \"\"
matches = 0
arch = \"mips\"
bogus = 1
";
    let errors = errs(src);

    assert_eq!(errors.len(), 4, "{errors:?}");
    assert!(errors.iter().any(|e| e.kind == Kind::Empty("data")));
    assert!(errors.iter().any(|e| e.kind == Kind::ZeroMatches));
    assert!(
        errors
            .iter()
            .any(|e| e.kind == Kind::UnknownArch("mips".into()))
    );
    assert!(
        errors
            .iter()
            .any(|e| e.kind == Kind::UnknownKey("bogus".into()))
    );
}

#[test]
fn parse_reports_an_empty_data_next_to_a_missing_signature() {
    let errors = errs(&doc(&["data = \"\""]));
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().any(|e| e.kind == Kind::Empty("data")));
    assert!(
        errors
            .iter()
            .any(|e| e.kind == Kind::MissingKey("signature"))
    );
}

#[test]
fn parse_keeps_valid_patches_from_hiding_later_errors() {
    let src = "\
[good]
signature = \"48\"
data = \"90\"

[bad]
signature = \"48\"
data = \"90\"
matches = 0

[worse]
signature = \"48\"
data = \"9\"
";
    let errors = errs(src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    let zero = errors.iter().find(|e| e.kind == Kind::ZeroMatches).unwrap();
    assert_within(src, &zero.span, "matches = 0");
    let hex = errors
        .iter()
        .find(|e| matches!(e.kind, Kind::BadHex { .. }))
        .unwrap();
    assert_within(src, &hex.span, "data = \"9\"");
}

#[test]
fn parse_reports_a_non_table_key_alongside_patch_errors() {
    let src = "\
answer = 1

[p]
signature = \"48\"
";
    let errors = errs(src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(
        errors
            .iter()
            .any(|e| e.kind == Kind::NotATable("answer".into()))
    );
    assert!(errors.iter().any(|e| e.kind == Kind::MissingContent));
}

#[test]
fn parse_reports_byte_spans_after_multibyte_characters() {
    let src =
        "[p]\ndescription = \"caffè ☕ ñandú\"\nsignature = \"48\"\ndata = \"90\"\nbogus = 1\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::UnknownKey("bogus".into()));
    assert_key_span(src, &error.span, "bogus");
}

#[test]
fn parse_reads_a_multibyte_description() {
    let patch = one(&with("description = \"caffè ☕\""));
    assert_eq!(patch.description.as_deref(), Some("caffè ☕"));
}

#[test]
fn parse_handles_crlf_line_endings() {
    let src = "[p]\r\nsignature = \"48 89\"\r\ndata = \"90\"\r\nbogus = 1\r\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::UnknownKey("bogus".into()));
    assert_key_span(src, &error.span, "bogus");
}

#[test]
fn parse_reports_out_of_range_integers_as_wrong_type() {
    let cases = [
        ("matches = 99999999999999999999", "matches"),
        ("offset = 99999999999999999999", "offset"),
        ("offset = \"99999999999999999999\"", "offset"),
        ("offset = \"-0x8000000000000001\"", "offset"),
        ("offset = \"0x8000000000000000\"", "offset"),
    ];
    for (line, key) in cases {
        let error = single_error(&with(line));
        assert!(
            matches!(error.kind, Kind::WrongType { key: k, .. } if k == key),
            "{line}: {error:?}"
        );
    }
}

#[test]
fn parse_reads_offsets_at_the_i64_limits() {
    let cases = [
        ("\"9223372036854775807\"", i64::MAX),
        ("\"0x7fffffffffffffff\"", i64::MAX),
        ("\"-9223372036854775808\"", i64::MIN),
        ("\"-0x8000000000000000\"", i64::MIN),
        ("-9223372036854775808", i64::MIN),
    ];
    for (literal, expected) in cases {
        let patch = one(&with(&format!("offset = {literal}")));
        assert_eq!(patch.offset, expected, "offset = {literal}");
    }
}

const ARCH: &str = r#"arch = "arm64""#;

fn with_asm(line: &str) -> String {
    doc(&[SIG, ARCH, line])
}

fn asm_of(literal: &str) -> Spanned<String> {
    let src = with_asm(&format!("asm = {literal}"));
    match one(&src).content {
        Content::Asm(Value::Inline(asm)) => asm,
        other => panic!("expected asm, got {other:?}"),
    }
}

fn assert_exact_value_span(src: &str, span: &Range<usize>, literal: &str) {
    assert_eq!(*span, range_of(src, literal), "span of {literal}");
}

#[test]
fn parse_reads_an_asm_patch() {
    let src = doc(&[SIG, ARCH, "asm = \"mov x0, #1\""]);
    let patch = one(&src);

    assert_eq!(patch.arch, Some(Arch::Arm64));
    let Content::Asm(Value::Inline(asm)) = patch.content else {
        panic!("expected asm");
    };
    assert_eq!(asm.value, "mov x0, #1");
    assert_exact_value_span(&src, &asm.span, "\"mov x0, #1\"");
}

#[test]
fn parse_spans_the_asm_value_with_its_delimiters() {
    let cases = [
        r#""nop""#,
        r#"'nop'"#,
        "\"\"\"\nnop\nret\n\"\"\"",
        "'''\nnop\nret\n'''",
    ];
    for literal in cases {
        let src = with_asm(&format!("asm = {literal}"));
        let Content::Asm(Value::Inline(asm)) = one(&src).content else {
            panic!("expected asm for {literal:?}");
        };
        assert_exact_value_span(&src, &asm.span, literal);
    }
}

#[test]
fn parse_takes_the_asm_text_as_it_is() {
    assert_eq!(asm_of("\"  nop  \"").value, "  nop  ");
    assert_eq!(asm_of("\"\\tnop\\n\"").value, "\tnop\n");
    assert_eq!(
        asm_of("'mov x0, #1 ; \"q\" \\n'").value,
        "mov x0, #1 ; \"q\" \\n"
    );
    assert_eq!(asm_of("\"nop\\n  ret\"").value, "nop\n  ret");
}

#[test]
fn parse_keeps_the_lines_of_a_multiline_asm_string() {
    assert_eq!(
        asm_of("'''\nmov x0, #1\n    ret\n'''").value,
        "mov x0, #1\n    ret\n"
    );
    assert_eq!(
        asm_of("\"\"\"\nmov x0, #1\nret\"\"\"").value,
        "mov x0, #1\nret"
    );
}

#[test]
fn parse_does_not_check_the_asm_syntax() {
    assert_eq!(
        asm_of("\"this is not assembly\"").value,
        "this is not assembly"
    );
}

#[test]
fn parse_accepts_empty_and_blank_asm() {
    for value in ["", " ", "  \\t \\n "] {
        let literal = format!("\"{value}\"");
        let asm = asm_of(&literal);
        assert!(asm.value.trim().is_empty(), "asm = {literal}");
    }
    assert_eq!(asm_of("\"\"").value, "");
    assert_eq!(asm_of("\"   \"").value, "   ");
}

#[test]
fn parse_accepts_asm_with_every_arch_value() {
    let cases = [
        ("arm64", Arch::Arm64),
        ("x86_64", Arch::X86_64),
        ("arm64e", Arch::Arm64e),
        ("arm64e.x1", Arch::Arm64eX1),
        ("x86_64h", Arch::X86_64h),
    ];
    for (value, expected) in cases {
        let patch = one(&doc(&[
            SIG,
            &format!("arch = \"{value}\""),
            "asm = \"nop\"",
        ]));
        assert_eq!(patch.arch, Some(expected), "arch = {value}");
        assert!(matches!(patch.content, Content::Asm(_)), "arch = {value}");
    }
}

#[test]
fn parse_accepts_asm_next_to_the_other_options() {
    let src = r#"
[p]
description = "returns one"
arch = "x86_64"
section = "__TEXT,__text"
signature = "{ 48 89 }"
offset = 4
asm = "mov eax, 1"
matches = "first"
skip_unmatched = true
"#;
    let patch = one(src);

    assert_eq!(patch.arch, Some(Arch::X86_64));
    assert_eq!(patch.offset, 4);
    assert_eq!(patch.matches, Matches::First);
    assert!(patch.skip_unmatched);
    assert_eq!(
        patch.content,
        Content::Asm(Value::Inline(Spanned {
            value: "mov eax, 1".into(),
            span: range_of(src, "\"mov eax, 1\""),
        }))
    );
}

#[test]
fn parse_reads_an_asm_patch_written_as_an_inline_table() {
    let src = "p = { signature = \"48\", arch = \"arm64\", asm = \"ret\" }\n";
    let Content::Asm(Value::Inline(asm)) = one(src).content else {
        panic!("expected asm");
    };

    assert_eq!(asm.value, "ret");
    assert_exact_value_span(src, &asm.span, "\"ret\"");
}

#[test]
fn parse_mixes_data_and_asm_patches_in_one_file() {
    let src = "\
[a]
signature = \"01\"
data = \"02\"

[b]
signature = \"03\"
arch = \"arm64\"
asm = \"ret\"

[c]
signature = \"05\"
data = \"06\"
";
    let config = ok(src);

    assert_eq!(
        config.patches[0].content,
        Content::Data(Value::Inline(vec![0x02]))
    );
    assert!(matches!(config.patches[1].content, Content::Asm(_)));
    assert_eq!(
        config.patches[2].content,
        Content::Data(Value::Inline(vec![0x06]))
    );
}

#[test]
fn parse_reports_a_file_reference_in_asm_as_unsupported() {
    for value in ["@patch.s", "@"] {
        let src = with_asm(&format!("asm = \"{value}\""));
        let error = single_error(&src);
        assert_eq!(error.kind, Kind::FileValueUnsupported, "asm = {value:?}");
        assert_within(&src, &error.span, &format!("asm = \"{value}\""));
    }
}

#[test]
fn parse_reports_a_table_value_on_asm_as_unsupported() {
    let src = with_asm("asm = { text = \"nop\" }");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::TableValueUnsupported);
    assert_within(&src, &error.span, "asm = { text = \"nop\" }");
}

#[test]
fn parse_reports_a_non_string_asm_as_wrong_type() {
    for literal in ["1", "true", "1.5", "[\"nop\"]", "[]"] {
        let src = with_asm(&format!("asm = {literal}"));
        let error = single_error(&src);
        assert_eq!(
            error.kind,
            Kind::WrongType {
                key: "asm",
                expected: "a string"
            },
            "asm = {literal}"
        );
        assert_within(&src, &error.span, &format!("asm = {literal}"));
    }
}

#[test]
fn parse_reports_data_after_asm_as_a_conflict_at_the_data_key() {
    let src = doc(&[SIG, ARCH, "asm = \"nop\"", "data = \"90\""]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::ContentConflict);
    assert_key_span(&src, &error.span, "data");
}

#[test]
fn parse_reports_asm_after_data_as_a_conflict_at_the_asm_key() {
    let src = doc(&[SIG, ARCH, "data = \"90\"", "asm = \"nop\""]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::ContentConflict);
    assert_key_span(&src, &error.span, "asm");
}

#[test]
fn parse_reports_a_content_conflict_inside_an_inline_table() {
    let src = "p = { signature = \"48\", arch = \"arm64\", asm = \"ret\", data = \"90\" }\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::ContentConflict);
    assert_key_span(src, &error.span, "data");
}

#[test]
fn parse_reports_the_conflict_and_the_missing_arch_of_asm_and_data_together() {
    let src = doc(&[SIG, "data = \"90\"", "asm = \"nop\""]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    let conflict = errors
        .iter()
        .find(|e| e.kind == Kind::ContentConflict)
        .expect("content conflict");
    assert_key_span(&src, &conflict.span, "asm");
    assert!(errors.iter().any(|e| e.kind == Kind::AsmNeedsArch));
}

#[test]
fn parse_reports_asm_without_arch_at_the_asm_key() {
    let src = doc(&[SIG, "asm = \"nop\""]);
    let error = single_error(&src);
    let key = range_of(&src, "asm");

    assert_eq!(error.kind, Kind::AsmNeedsArch);
    assert_eq!(error.span.start, key.start, "span {:?}", error.span);
    assert_within(&src, &error.span, "asm = \"nop\"");
}

#[test]
fn parse_reports_asm_without_arch_in_an_inline_table() {
    let src = "p = { signature = \"48\", asm = \"ret\" }\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::AsmNeedsArch);
    assert_eq!(error.span.start, range_of(src, "asm").start);
    assert_within(src, &error.span, "asm = \"ret\"");
}

#[test]
fn parse_reports_a_missing_signature_next_to_asm() {
    let src = doc(&[ARCH, "asm = \"nop\""]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::MissingKey("signature"));
    assert_eq!(error.span, table_key(&src, "p"));
}

#[test]
fn parse_collects_every_error_of_an_asm_patch() {
    let src = "\
[p]
signature = \"48\"
asm = \"nop\"
matches = 0
bogus = 1
";
    let errors = errs(src);

    assert_eq!(errors.len(), 3, "{errors:?}");
    assert!(errors.iter().any(|e| e.kind == Kind::AsmNeedsArch));
    assert!(errors.iter().any(|e| e.kind == Kind::ZeroMatches));
    assert!(
        errors
            .iter()
            .any(|e| e.kind == Kind::UnknownKey("bogus".into()))
    );
}

#[test]
fn parse_reports_the_asm_errors_of_several_patches() {
    let src = "\
[a]
signature = \"48\"
asm = \"nop\"

[b]
signature = \"48\"
arch = \"arm64\"
asm = \"nop\"

[c]
signature = \"48\"
asm = 1
arch = \"arm64\"
";
    let errors = errs(src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().any(|e| e.kind == Kind::AsmNeedsArch));
    assert!(
        errors
            .iter()
            .any(|e| matches!(e.kind, Kind::WrongType { key: "asm", .. }))
    );
}

#[test]
fn parse_still_reports_missing_content_for_a_patch_with_only_arch() {
    let src = doc(&[SIG, ARCH]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::MissingContent);
    assert_eq!(error.span, table_key(&src, "p"));
}

#[test]
fn parse_reports_missing_content_next_to_an_unknown_key() {
    let src = doc(&[SIG, "bogus = 1"]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().any(|e| e.kind == Kind::MissingContent));
    assert!(
        errors
            .iter()
            .any(|e| e.kind == Kind::UnknownKey("bogus".into()))
    );
}

#[test]
fn parse_reports_asm_text_with_multibyte_characters_at_exact_spans() {
    let src = "[p]\nsignature = \"48\"\narch = \"arm64\"\nasm = \"nop ; caffè ☕\"\nbogus = 1\n";
    let errors = errs(src);

    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_key_span(src, &errors[0].span, "bogus");
}

#[test]
fn parse_does_not_ask_for_arch_again_when_the_arch_is_invalid() {
    for line in ["arch = \"mips\"", "arch = 1"] {
        let src = doc(&[SIG, line, "asm = \"nop\""]);
        let errors = errs(&src);

        assert_eq!(errors.len(), 1, "{line}: {errors:?}");
        assert_ne!(errors[0].kind, Kind::AsmNeedsArch, "{line}");
    }
}

#[test]
fn parse_reports_a_bad_data_next_to_the_content_conflict() {
    let src = doc(&[SIG, ARCH, "data = \"zz\"", "asm = \"nop\""]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().any(|e| e.kind == Kind::ContentConflict));
    assert!(
        errors
            .iter()
            .any(|e| matches!(e.kind, Kind::BadHex { key: "data", .. }))
    );
}
