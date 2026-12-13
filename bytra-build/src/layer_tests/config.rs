use std::{ops::Range, path::PathBuf};

use crate::config::{
    Arch, CompositeDef, Config, Content, Include, Locator, Matches, PatchDef, Place, Qualified,
    Reference, Settings, Signature, Spanned, Value, VariantDef, parse,
};
use crate::error::{ConfigError, ConfigErrorKind as Kind};

const SIG: &str = r#"signature = "48 89""#;
const DATA: &str = r#"data = "90""#;

#[derive(Debug, Clone)]
struct Flat {
    name: Spanned<String>,
    description: Option<String>,
    arch: Option<Arch>,
    locator: Locator,
    content: Content,
    expect: Option<Spanned<Value<Vec<u8>>>>,
}

fn flat(patch: &PatchDef) -> Flat {
    assert_eq!(
        patch.variants.len(),
        1,
        "variants of {:?}",
        patch.name.value
    );
    let variant = patch.variants[0].clone();
    Flat {
        name: patch.name.clone(),
        description: patch.description.clone(),
        arch: variant.arch,
        locator: variant.locator,
        content: variant.content,
        expect: variant.expect,
    }
}

trait SignaturePatch {
    fn signature(&self) -> Signature;
    fn area(&self) -> Vec<Place>;
    fn offset(&self) -> i64;
    fn matches(&self) -> Matches;
    fn skip_unmatched(&self) -> bool;
}

impl SignaturePatch for Flat {
    fn signature(&self) -> Signature {
        match &self.locator {
            Locator::Signature { signature, .. } => signature.clone(),
            other => panic!("expected a signature locator, got {other:?}"),
        }
    }

    fn area(&self) -> Vec<Place> {
        match &self.locator {
            Locator::Signature { area, .. } => area.clone(),
            other => panic!("expected a signature locator, got {other:?}"),
        }
    }

    fn offset(&self) -> i64 {
        match &self.locator {
            Locator::Signature { offset, .. } => *offset,
            other => panic!("expected a signature locator, got {other:?}"),
        }
    }

    fn matches(&self) -> Matches {
        match &self.locator {
            Locator::Signature { matches, .. } => *matches,
            other => panic!("expected a signature locator, got {other:?}"),
        }
    }

    fn skip_unmatched(&self) -> bool {
        match &self.locator {
            Locator::Signature { skip_unmatched, .. } => *skip_unmatched,
            other => panic!("expected a signature locator, got {other:?}"),
        }
    }
}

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

fn one(src: &str) -> Flat {
    let mut config = ok(src);
    assert_eq!(config.patches.len(), 1, "patches of {src:?}");
    flat(&config.patches.remove(0))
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
    pattern(&one(&with_sig(&format!("signature = {literal}"))).signature())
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
    assert_eq!(pattern(&patch.signature()).value, "{48 89}");
    assert_value_span(&src, &pattern(&patch.signature()).span, r#""48 89""#);
    assert_eq!(patch.description, None);
    assert_eq!(patch.arch, None);
    assert!(patch.area().is_empty());
    assert_eq!(patch.offset(), 0);
    assert_eq!(patch.content, Content::Data(Value::Inline(vec![0x90])));
    assert_eq!(patch.matches(), Matches::All);
    assert!(!patch.skip_unmatched());
}

#[test]
fn parse_reads_every_option_of_a_patch() {
    let src = r#"
[everything]
description = "does it all"
arch = "arm64e"
segment = "__TEXT,__text"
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
        patch.area(),
        vec![Place::Section("__TEXT".into(), "__text".into())]
    );
    assert_eq!(pattern(&patch.signature()).value, "{ 1f 20 03 d5 }");
    assert_eq!(patch.offset(), -4);
    assert_eq!(
        patch.content,
        Content::Data(Value::Inline(vec![0xc0, 0x03, 0x5f, 0xd6]))
    );
    assert_eq!(patch.matches(), Matches::Exactly(2));
    assert!(patch.skip_unmatched());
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
        flat(&config.patches[1]).content,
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
fn parse_reads_a_patch_written_as_an_inline_table() {
    let src = "p = { signature = \"48 89\", data = \"90\", offset = 2 }\n";
    let patch = one(src);

    assert_eq!(patch.name.value, "p");
    assert_key_span(src, &patch.name.span, "p");
    assert_eq!(pattern(&patch.signature()).value, "{48 89}");
    assert_eq!(patch.content, Content::Data(Value::Inline(vec![0x90])));
    assert_eq!(patch.offset(), 2);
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
        .find(|e| e.kind == Kind::MissingLocator)
        .expect("missing key error");
    assert_eq!(missing.span, table_key(&src, "p"));
}

#[test]
fn parse_reports_a_missing_signature_at_the_table_key() {
    let src = doc(&[DATA]);
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::MissingLocator);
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
    assert!(errors.iter().any(|e| e.kind == Kind::MissingLocator));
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
        ("segment = true", "segment"),
        ("segment = { name = \"__TEXT\" }", "segment"),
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
    let expected = "a string or a one-key table";

    let src = with_sig("signature = 5");
    let error = single_error(&src);
    assert_eq!(
        error.kind,
        Kind::WrongType {
            key: "signature",
            expected
        }
    );
    assert_within(&src, &error.span, "signature = 5");

    let src = with_data("data = 5");
    let error = single_error(&src);
    assert_eq!(
        error.kind,
        Kind::WrongType {
            key: "data",
            expected
        }
    );
    assert_within(&src, &error.span, "data = 5");

    let src = with_data("data = [1, 2]");
    let error = single_error(&src);
    assert_eq!(
        error.kind,
        Kind::WrongType {
            key: "data",
            expected
        }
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
fn parse_reports_the_section_key_as_unknown() {
    let src = with("section = \"__TEXT,__text\"");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::UnknownKey("section".into()));
    assert_key_span(&src, &error.span, "section");
}

#[test]
fn parse_reports_the_section_key_as_unknown_next_to_segment() {
    let src = with("segment = \"__TEXT\"\nsection = [\"__TEXT,__text\"]");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::UnknownKey("section".into()));
    assert_key_span(&src, &error.span, "section");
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
    assert_eq!(patch.area(), vec![Place::Segment("__TEXT".into())]);
}

#[test]
fn parse_reads_an_array_of_segments_in_order() {
    let patch = one(&with("segment = [\"__TEXT\", \"__DATA\", \"__AUTH\"]"));
    assert_eq!(
        patch.area(),
        vec![
            Place::Segment("__TEXT".into()),
            Place::Segment("__DATA".into()),
            Place::Segment("__AUTH".into()),
        ]
    );
}

#[test]
fn parse_reads_a_section_as_segment_comma_section() {
    let patch = one(&with("segment = \"__TEXT,__text\""));
    assert_eq!(
        patch.area(),
        vec![Place::Section("__TEXT".into(), "__text".into())]
    );
}

#[test]
fn parse_reads_an_array_of_sections_in_order() {
    let patch = one(&with("segment = [\"__TEXT,__text\", \"__DATA,__const\"]"));
    assert_eq!(
        patch.area(),
        vec![
            Place::Section("__TEXT".into(), "__text".into()),
            Place::Section("__DATA".into(), "__const".into()),
        ]
    );
}

#[test]
fn parse_reads_a_mixed_list_of_segments_and_sections_in_file_order() {
    let patch = one(&with(
        "segment = [\"__DATA\", \"__TEXT,__text\", \"__AUTH\", \"__LINKEDIT,__x\"]",
    ));
    assert_eq!(
        patch.area(),
        vec![
            Place::Segment("__DATA".into()),
            Place::Section("__TEXT".into(), "__text".into()),
            Place::Segment("__AUTH".into()),
            Place::Section("__LINKEDIT".into(), "__x".into()),
        ]
    );
}

#[test]
fn parse_accepts_sections_of_one_segment_listed_together() {
    let patch = one(&with(
        "segment = [\"__TEXT,__text\", \"__TEXT,__const\", \"__TEXT,__cstring\"]",
    ));
    assert_eq!(
        patch.area(),
        vec![
            Place::Section("__TEXT".into(), "__text".into()),
            Place::Section("__TEXT".into(), "__const".into()),
            Place::Section("__TEXT".into(), "__cstring".into()),
        ]
    );
}

#[test]
fn parse_accepts_a_segment_next_to_sections_of_other_segments() {
    let patch = one(&with("segment = [\"__DATA\", \"__TEXT,__text\"]"));
    assert_eq!(
        patch.area(),
        vec![
            Place::Segment("__DATA".into()),
            Place::Section("__TEXT".into(), "__text".into()),
        ]
    );
}

#[test]
fn parse_reads_a_one_entry_array_like_the_bare_string() {
    for entry in ["__TEXT", "__TEXT,__text"] {
        let bare = one(&with(&format!("segment = \"{entry}\""))).area();
        let array = one(&with(&format!("segment = [\"{entry}\"]"))).area();
        assert_eq!(bare, array, "{entry}");
    }
}

const SEGMENT_EXPECTED: &str = "a \"SEGMENT\" or \"SEGMENT,section\" string, or an array of them";

fn segment_wrong_type() -> Kind {
    Kind::WrongType {
        key: "segment",
        expected: SEGMENT_EXPECTED,
    }
}

#[test]
fn parse_reports_a_malformed_section_as_wrong_type_at_the_value() {
    for value in ["__TEXT,__text,extra", ",__text", "__TEXT,", ",", "a,b,"] {
        let line = format!("segment = \"{value}\"");
        let src = with(&line);
        let error = single_error(&src);
        assert_eq!(error.kind, segment_wrong_type(), "{line}");
        assert_within(&src, &error.span, &line);
    }
}

#[test]
fn parse_reports_a_malformed_entry_of_an_array_at_that_entry() {
    for value in ["__TEXT,", ",__text", "a,b,c"] {
        let literal = format!("\"{value}\"");
        let src = with(&format!("segment = [\"__DATA\", {literal}, \"__AUTH\"]"));
        let error = single_error(&src);
        assert_eq!(error.kind, segment_wrong_type(), "{value}");
        assert_within(&src, &error.span, &literal);
    }
}

#[test]
fn parse_reports_an_empty_segment_array_as_wrong_type_at_the_value() {
    let src = with("segment = []");
    let error = single_error(&src);
    assert_eq!(error.kind, segment_wrong_type());
    assert_within(&src, &error.span, "segment = []");
}

#[test]
fn parse_reports_a_non_string_entry_of_a_segment_array_as_wrong_type() {
    for entry in ["1", "true", "[\"__TEXT\"]", "{ a = 1 }"] {
        let src = with(&format!("segment = [\"__TEXT\", {entry}]"));
        let error = single_error(&src);
        assert_eq!(error.kind, segment_wrong_type(), "{entry}");
    }
}

fn nth_range(src: &str, fragment: &str, nth: usize) -> Range<usize> {
    let start = src
        .match_indices(fragment)
        .nth(nth)
        .unwrap_or_else(|| panic!("{fragment:?} #{nth} not in {src:?}"))
        .0;
    start..start + fragment.len()
}

fn assert_at_entry(src: &str, error: &ConfigError, literal: &str, nth: usize) {
    let outer = nth_range(src, literal, nth);
    assert!(
        !error.span.is_empty() && outer.start <= error.span.start && error.span.end <= outer.end,
        "span {:?} ({:?}) is not entry #{nth} {literal:?} at {outer:?}",
        error.span,
        src.get(error.span.clone())
    );
}

#[test]
fn parse_reports_a_repeated_segment_at_the_later_entry() {
    let src = with("segment = [\"__TEXT\", \"__DATA\", \"__TEXT\"]");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::AreaDuplicate("__TEXT".into()));
    assert_at_entry(&src, &error, "\"__TEXT\"", 1);
}

#[test]
fn parse_reports_a_repeated_section_at_the_later_entry() {
    let src = with("segment = [\"__TEXT,__text\", \"__TEXT,__const\", \"__TEXT,__text\"]");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::AreaDuplicate("__TEXT,__text".into()));
    assert_at_entry(&src, &error, "\"__TEXT,__text\"", 1);
}

#[test]
fn parse_reports_adjacent_repeated_entries() {
    let src = with("segment = [\"__DATA\", \"__DATA\"]");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::AreaDuplicate("__DATA".into()));
    assert_at_entry(&src, &error, "\"__DATA\"", 1);
}

#[test]
fn parse_reports_a_section_after_its_own_segment_as_an_overlap() {
    let src = with("segment = [\"__TEXT\", \"__TEXT,__text\"]");
    let error = single_error(&src);
    assert_eq!(
        error.kind,
        Kind::AreaOverlap {
            segment: "__TEXT".into(),
            section: "__text".into()
        }
    );
    assert_at_entry(&src, &error, "\"__TEXT,__text\"", 0);
}

#[test]
fn parse_reports_a_segment_after_one_of_its_sections_as_an_overlap() {
    let src = with("segment = [\"__TEXT,__text\", \"__TEXT\"]");
    let error = single_error(&src);
    assert_eq!(
        error.kind,
        Kind::AreaOverlap {
            segment: "__TEXT".into(),
            section: "__text".into()
        }
    );
    assert_at_entry(&src, &error, "\"__TEXT\"", 0);
}

#[test]
fn parse_reports_an_overlap_across_unrelated_entries() {
    let src = with("segment = [\"__DATA,__const\", \"__AUTH\", \"__DATA\", \"__LINKEDIT\"]");
    let error = single_error(&src);
    assert_eq!(
        error.kind,
        Kind::AreaOverlap {
            segment: "__DATA".into(),
            section: "__const".into()
        }
    );
    assert_at_entry(&src, &error, "\"__DATA\"", 0);
}

#[test]
fn parse_returns_only_the_first_error_of_the_segment_key() {
    let src = with("segment = [\"__TEXT\", \"__TEXT\", \"__TEXT,__text\", \"__TEXT\"]");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::AreaDuplicate("__TEXT".into()));
    assert_at_entry(&src, &error, "\"__TEXT\"", 1);
}

#[test]
fn parse_reports_a_malformed_entry_before_a_later_duplicate() {
    let src = with("segment = [\"__TEXT,\", \"__DATA\", \"__DATA\"]");
    let error = single_error(&src);
    assert_eq!(error.kind, segment_wrong_type());
}

#[test]
fn parse_reports_an_empty_name_as_wrong_type() {
    for value in ["", ",", ",x", "x,"] {
        let line = format!("segment = \"{value}\"");
        let src = with(&line);
        let error = single_error(&src);
        assert_eq!(error.kind, segment_wrong_type(), "{line}");
        assert_within(&src, &error.span, &line);
    }
}

#[test]
fn parse_reports_an_empty_name_inside_an_array_at_that_entry() {
    for value in ["", ",", ",x", "x,"] {
        let literal = format!("\"{value}\"");
        let src = with(&format!("segment = [\"__DATA\", {literal}]"));
        let error = single_error(&src);
        assert_eq!(error.kind, segment_wrong_type(), "{value:?}");
        assert_at_entry(&src, &error, &literal, 0);
    }
}

#[test]
fn parse_reports_a_duplicate_before_a_later_malformed_entry() {
    let src = with("segment = [\"__DATA\", \"__DATA\", \"__TEXT,\"]");
    let error = single_error(&src);
    assert_eq!(error.kind, Kind::AreaDuplicate("__DATA".into()));
    assert_at_entry(&src, &error, "\"__DATA\"", 1);
}

#[test]
fn parse_reports_an_overlap_before_a_later_malformed_entry() {
    let src = with("segment = [\"__DATA\", \"__DATA,__const\", \",\"]");
    let error = single_error(&src);
    assert_eq!(
        error.kind,
        Kind::AreaOverlap {
            segment: "__DATA".into(),
            section: "__const".into()
        }
    );
}

#[test]
fn parse_reports_an_area_error_next_to_the_errors_of_other_keys() {
    let src = with("segment = [\"__TEXT\", \"__TEXT,__text\"]\nbogus = 1");
    let errors = errs(&src);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(
        errors
            .iter()
            .any(|e| matches!(e.kind, Kind::AreaOverlap { .. }))
    );
    assert!(
        errors
            .iter()
            .any(|e| e.kind == Kind::UnknownKey("bogus".into()))
    );
}

#[test]
fn parse_does_not_mix_entries_of_different_patches() {
    let src = "\
[a]\nsignature = \"01\"\ndata = \"02\"\nsegment = \"__TEXT\"\n\
[b]\nsignature = \"03\"\ndata = \"04\"\nsegment = \"__TEXT,__text\"\n";
    let config = ok(src);
    assert_eq!(
        flat(&config.patches[0]).area(),
        vec![Place::Segment("__TEXT".into())]
    );
    assert_eq!(
        flat(&config.patches[1]).area(),
        vec![Place::Section("__TEXT".into(), "__text".into())]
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
        assert_value_span(&src, &pattern(&patch.signature()).span, literal);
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
        assert_eq!(patch.offset(), expected, "offset = {literal}");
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
        assert_eq!(patch.offset(), expected, "offset = {value:?}");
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
        assert_eq!(patch.matches(), expected, "matches = {literal}");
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
    assert!(one(&with("skip_unmatched = true")).skip_unmatched());
    assert!(!one(&with("skip_unmatched = false")).skip_unmatched());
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
    assert!(errors.iter().any(|e| e.kind == Kind::MissingLocator));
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
        assert_eq!(patch.offset(), expected, "offset = {literal}");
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
segment = "__TEXT,__text"
signature = "{ 48 89 }"
offset = 4
asm = "mov eax, 1"
matches = "first"
skip_unmatched = true
"#;
    let patch = one(src);

    assert_eq!(patch.arch, Some(Arch::X86_64));
    assert_eq!(patch.offset(), 4);
    assert_eq!(patch.matches(), Matches::First);
    assert!(patch.skip_unmatched());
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
        flat(&config.patches[0]).content,
        Content::Data(Value::Inline(vec![0x02]))
    );
    assert!(matches!(flat(&config.patches[1]).content, Content::Asm(_)));
    assert_eq!(
        flat(&config.patches[2]).content,
        Content::Data(Value::Inline(vec![0x06]))
    );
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
                expected: "a string or a one-key table"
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

    assert_eq!(error.kind, Kind::MissingLocator);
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

fn with_settings(lines: &[&str]) -> String {
    format!("{}\n\n{}", lines.join("\n"), doc(&[SIG, DATA]))
}

fn settings_of(lines: &[&str]) -> Settings {
    ok(&with_settings(lines)).settings
}

fn path_of(value: &str) -> PathBuf {
    PathBuf::from(value)
}

fn assert_contains(src: &str, span: &Range<usize>, fragment: &str) {
    let inner = range_of(src, fragment);
    assert!(
        span.start <= inner.start && inner.end <= span.end && span.end <= src.len(),
        "span {span:?} ({:?}) does not cover {fragment:?} at {inner:?}",
        src.get(span.clone())
    );
}

fn hex_digits(pattern: &str) -> String {
    let inner = pattern
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .unwrap_or_else(|| panic!("{pattern:?} is not a braced hex pattern"));
    inner
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase()
}

fn signature_value(literal: &str) -> Signature {
    one(&with_sig(&format!("signature = {literal}"))).signature()
}

fn data_value(literal: &str) -> Value<Vec<u8>> {
    match one(&with_data(&format!("data = {literal}"))).content {
        Content::Data(value) => value,
        other => panic!("expected data, got {other:?}"),
    }
}

fn asm_value(literal: &str) -> Value<Spanned<String>> {
    match one(&with_asm(&format!("asm = {literal}"))).content {
        Content::Asm(value) => value,
        other => panic!("expected asm, got {other:?}"),
    }
}

fn signature_file(signature: Signature) -> (Spanned<PathBuf>, Option<String>) {
    match signature {
        Signature::File { path, rule } => (path, rule),
        other => panic!("expected a file signature, got {other:?}"),
    }
}

/// The value a table literal such as `{ file = "x" }` wraps; a bare literal is its own value.
fn inner_of(literal: &str) -> &str {
    match literal.strip_prefix("{ ") {
        Some(table) => {
            let (_, value) = table.split_once(" = ").expect("a key and a value");
            value.strip_suffix(" }").expect("a closed table")
        }
        None => literal,
    }
}

fn data_error(literal: &str) -> (String, ConfigError) {
    let src = with_data(&format!("data = {literal}"));
    let error = single_error(&src);
    (src, error)
}

fn signature_error(literal: &str) -> (String, ConfigError) {
    let src = with_sig(&format!("signature = {literal}"));
    let error = single_error(&src);
    (src, error)
}

fn asm_error(literal: &str) -> (String, ConfigError) {
    let src = with_asm(&format!("asm = {literal}"));
    let error = single_error(&src);
    (src, error)
}

#[test]
fn parse_leaves_the_settings_at_their_default_when_absent() {
    assert_eq!(ok("").settings, Settings::default());
    assert_eq!(ok(&doc(&[SIG, DATA])).settings, Settings::default());
    assert_eq!(Settings::default().rules, None);
    assert_eq!(Settings::default().data, None);
}

#[test]
fn parse_reads_the_rules_and_data_settings() {
    let src = with_settings(&["rules = \"rules\"", "data = \"payloads\""]);
    let config = ok(&src);

    let rules = config.settings.rules.expect("rules setting");
    assert_eq!(rules.value, path_of("rules"));
    assert_value_span(&src, &rules.span, "\"rules\"");
    let data = config.settings.data.expect("data setting");
    assert_eq!(data.value, path_of("payloads"));
    assert_value_span(&src, &data.span, "\"payloads\"");
    assert_eq!(config.patches.len(), 1);
}

#[test]
fn parse_reads_each_setting_on_its_own() {
    let settings = settings_of(&["rules = \"r\""]);
    assert_eq!(settings.rules.map(|s| s.value), Some(path_of("r")));
    assert_eq!(settings.data, None);

    let settings = settings_of(&["data = \"d\""]);
    assert_eq!(settings.rules, None);
    assert_eq!(settings.data.map(|s| s.value), Some(path_of("d")));
}

#[test]
fn parse_keeps_setting_paths_as_written() {
    let cases = [
        "rules",
        "./rules",
        "../shared/rules",
        "/abs/rules",
        "sub/dir/",
        "a b",
        ".",
    ];
    for value in cases {
        let settings = settings_of(&[&format!("rules = \"{value}\"")]);
        assert_eq!(
            settings.rules.map(|s| s.value),
            Some(path_of(value)),
            "rules = {value:?}"
        );
    }
}

#[test]
fn parse_reads_settings_in_any_order_and_after_comments() {
    let src = with_settings(&["# where things live", "data = \"d\"", "", "rules = \"r\""]);
    let settings = ok(&src).settings;

    assert_eq!(settings.rules.map(|s| s.value), Some(path_of("r")));
    assert_eq!(settings.data.map(|s| s.value), Some(path_of("d")));
}

#[test]
fn parse_reads_settings_next_to_patches_in_file_order() {
    let src = "rules = \"r\"\n\n[a]\nsignature = \"01\"\ndata = \"02\"\n\n[b]\nsignature = \"03\"\ndata = \"04\"\n";
    let config = ok(src);

    let names: Vec<_> = config
        .patches
        .iter()
        .map(|p| p.name.value.as_str())
        .collect();
    assert_eq!(names, ["a", "b"]);
    assert_eq!(config.settings.rules.map(|s| s.value), Some(path_of("r")));
}

#[test]
fn parse_reads_a_document_of_settings_only() {
    let config = ok("rules = \"r\"\ndata = \"d\"\n");

    assert!(config.patches.is_empty());
    assert!(config.settings.rules.is_some() && config.settings.data.is_some());
}

#[test]
fn parse_reports_a_setting_that_is_not_a_string_as_wrong_type() {
    let literals = ["5", "true", "1.5", "[\"a\"]", "[]"];
    for key in ["rules", "data"] {
        for literal in literals {
            let line = format!("{key} = {literal}");
            let src = with_settings(&[&line]);
            let error = single_error(&src);
            assert_eq!(
                error.kind,
                Kind::WrongType {
                    key: if key == "rules" { "rules" } else { "data" },
                    expected: "a path string"
                },
                "{line}"
            );
            assert_within(&src, &error.span, &line);
        }
    }
}

#[test]
fn parse_reports_an_empty_setting_path() {
    for key in ["rules", "data"] {
        let line = format!("{key} = \"\"");
        let src = with_settings(&[&line]);
        let error = single_error(&src);
        let expected = if key == "rules" {
            Kind::EmptyPath("rules")
        } else {
            Kind::EmptyPath("data")
        };
        assert_eq!(error.kind, expected, "{line}");
        assert_exact_value_span(&src, &error.span, "\"\"");
    }
}

#[test]
fn parse_reports_every_bad_setting_together() {
    let src = with_settings(&["rules = 5", "data = \"\""]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(
        errors
            .iter()
            .any(|e| matches!(e.kind, Kind::WrongType { key: "rules", .. }))
    );
    assert!(errors.iter().any(|e| e.kind == Kind::EmptyPath("data")));
}

#[test]
fn parse_reports_a_bad_setting_next_to_a_bad_patch() {
    let src = "rules = 5\n\n[p]\nsignature = \"48\"\n";
    let errors = errs(src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(
        errors
            .iter()
            .any(|e| matches!(e.kind, Kind::WrongType { key: "rules", .. }))
    );
    assert!(errors.iter().any(|e| e.kind == Kind::MissingContent));
}

#[test]
fn parse_still_reports_other_top_level_keys_as_not_a_table() {
    let src = with_settings(&["rules = \"r\"", "include_dir = \"x\"", "extra = 1"]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    for name in ["include_dir", "extra"] {
        let error = errors
            .iter()
            .find(|e| e.kind == Kind::NotATable(name.into()))
            .unwrap_or_else(|| panic!("no NotATable({name}) in {errors:?}"));
        assert_key_span(&src, &error.span, name);
    }
}

#[test]
fn parse_reports_a_table_named_like_a_setting_as_reserved() {
    for name in ["rules", "data", "include"] {
        let src = format!("[{name}]\nsignature = \"48\"\ndata = \"90\"\n");
        let error = single_error(&src);
        assert_eq!(error.kind, Kind::ReservedName(name.into()), "[{name}]");
        assert_eq!(error.span, table_key(&src, name), "[{name}]");
    }
}

#[test]
fn parse_does_not_read_a_reserved_table_as_a_patch() {
    let src = "[rules]\nbogus = 1\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::ReservedName("rules".into()));
}

#[test]
fn parse_reports_an_inline_table_named_like_a_setting_as_reserved() {
    for name in ["rules", "data", "include"] {
        let src = format!("{name} = {{ signature = \"48\", data = \"90\" }}\n");
        let error = single_error(&src);
        assert_eq!(error.kind, Kind::ReservedName(name.into()), "{name}");
        assert_key_span(&src, &error.span, name);
    }
}

#[test]
fn parse_reports_a_reserved_table_next_to_a_valid_patch() {
    let src = "[good]\nsignature = \"48\"\ndata = \"90\"\n\n[include]\nsignature = \"49\"\ndata = \"91\"\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::ReservedName("include".into()));
}

#[test]
fn parse_reads_a_setting_key_after_a_header_as_an_unknown_patch_key() {
    let src = format!("{}\nrules = \"x\"\n", doc(&[SIG, DATA]));
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::UnknownKey("rules".into()));
    assert_key_span(&src, &error.span, "rules");
}

#[test]
fn parse_reads_a_string_signature_file_reference() {
    let src = with_sig("signature = \"@rules/check.yar\"");
    let (path, rule) = signature_file(one(&src).signature());

    assert_eq!(path.value, path_of("rules/check.yar"));
    assert_eq!(rule, None);
    assert_value_span(&src, &path.span, "\"@rules/check.yar\"");
}

#[test]
fn parse_splits_a_signature_file_reference_at_the_rule_name() {
    let src = with_sig("signature = \"@rules/check.yar::licence\"");
    let (path, rule) = signature_file(one(&src).signature());

    assert_eq!(path.value, path_of("rules/check.yar"));
    assert_eq!(rule.as_deref(), Some("licence"));
    assert_value_span(&src, &path.span, "\"@rules/check.yar::licence\"");
}

#[test]
fn parse_splits_a_signature_file_reference_at_the_last_double_colon() {
    let (path, rule) = signature_file(signature_value("\"@a::b::c\""));

    assert_eq!(path.value, path_of("a::b"));
    assert_eq!(rule.as_deref(), Some("c"));
}

#[test]
fn parse_keeps_a_single_colon_in_a_signature_file_path() {
    let (path, rule) = signature_file(signature_value("\"@dir:one/check.yar\""));

    assert_eq!(path.value, path_of("dir:one/check.yar"));
    assert_eq!(rule, None);
}

#[test]
fn parse_reads_a_signature_file_table() {
    let src = with_sig("signature = { file = \"check.yar\" }");
    let (path, rule) = signature_file(one(&src).signature());

    assert_eq!(path.value, path_of("check.yar"));
    assert_eq!(rule, None);
    assert_contains(&src, &path.span, "\"check.yar\"");
    assert_within(&src, &path.span, "signature = { file = \"check.yar\" }");
}

#[test]
fn parse_splits_a_signature_file_table_at_the_rule_name() {
    let (path, rule) = signature_file(signature_value("{ file = \"check.yar::licence\" }"));

    assert_eq!(path.value, path_of("check.yar"));
    assert_eq!(rule.as_deref(), Some("licence"));
}

#[test]
fn parse_reads_the_same_file_from_the_string_and_the_table_form() {
    let (string_path, string_rule) = signature_file(signature_value("\"@v.yar::r\""));
    let (table_path, table_rule) = signature_file(signature_value("{ file = \"v.yar::r\" }"));

    assert_eq!(string_path.value, table_path.value);
    assert_eq!(string_rule, table_rule);
}

#[test]
fn parse_reports_an_empty_signature_file_path() {
    for literal in [
        "\"@\"",
        "\"@::rule\"",
        "\"@::\"",
        "{ file = \"\" }",
        "{ file = \"::rule\" }",
        "{ file = \"::\" }",
    ] {
        let (src, error) = signature_error(literal);
        assert_eq!(error.kind, Kind::EmptyPath("signature"), "{literal}");
        assert_exact_value_span(&src, &error.span, inner_of(literal));
    }
}

#[test]
fn parse_reports_an_empty_rule_name_in_a_signature_file() {
    for literal in ["\"@check.yar::\"", "{ file = \"check.yar::\" }"] {
        let (src, error) = signature_error(literal);
        assert_eq!(
            error.kind,
            Kind::WrongType {
                key: "signature",
                expected: "\"@file.yar::rule\" with a rule name"
            },
            "{literal}"
        );
        assert_exact_value_span(&src, &error.span, inner_of(literal));
    }
}

#[test]
fn parse_reads_a_signature_rule_table() {
    let rule = "rule r { strings: $a = { 48 89 } condition: $a }";
    let src = with_sig(&format!("signature = {{ rule = '{rule}' }}"));
    let Signature::Rule(found) = one(&src).signature() else {
        panic!("expected a rule");
    };

    assert_eq!(found.value, rule);
    assert_exact_value_span(&src, &found.span, &format!("'{rule}'"));
}

#[test]
fn parse_spans_a_signature_rule_with_its_delimiters() {
    let cases = [
        (
            "\"rule r { condition: true }\"",
            "rule r { condition: true }",
        ),
        ("'rule r { condition: true }'", "rule r { condition: true }"),
        (
            "'''\nrule r\n{\n    condition: true\n}\n'''",
            "rule r\n{\n    condition: true\n}\n",
        ),
        (
            "\"\"\"\nrule r\n{\n    condition: true\n}\n\"\"\"",
            "rule r\n{\n    condition: true\n}\n",
        ),
    ];
    for (literal, expected) in cases {
        let src = with_sig(&format!("signature = {{ rule = {literal} }}"));
        let Signature::Rule(found) = one(&src).signature() else {
            panic!("expected a rule for {literal:?}");
        };
        assert_eq!(found.value, expected, "{literal:?}");
        assert_exact_value_span(&src, &found.span, literal);
    }
}

#[test]
fn parse_does_not_validate_the_text_of_a_signature_rule() {
    let Signature::Rule(found) = signature_value("{ rule = \"not a rule at all\" }") else {
        panic!("expected a rule");
    };

    assert_eq!(found.value, "not a rule at all");
}

#[test]
fn parse_builds_a_hex_pattern_from_a_hex_table() {
    let src = with_sig("signature = { hex = \"48 89 e5\" }");
    let patch = one(&src);

    assert_eq!(pattern(&patch.signature()).value, "{48 89 e5}");
    assert_exact_value_span(
        &src,
        &pattern(&patch.signature()).span,
        "{ hex = \"48 89 e5\" }",
    );
}

#[test]
fn parse_treats_a_hex_table_like_the_bare_string() {
    for hex in [
        "4889e5",
        "48 ?? e5",
        "48 [2-4] e5",
        "{48 89 e5}",
        "{ 48 ?? (e5 | e6) }",
    ] {
        let table = signature_of(&format!("{{ hex = \"{hex}\" }}"));
        let bare = signature_of(&format!("\"{hex}\""));
        assert_eq!(table, bare, "hex = {hex:?}");
    }
}

#[test]
fn parse_builds_a_hex_pattern_from_a_text_table() {
    assert_eq!(signature_of("{ text = \"ab\" }"), "{ 61 62 }");
    assert_eq!(signature_of("{ text = \"AB\" }"), "{ 41 42 }");
    assert_eq!(signature_of("{ text = \"01\" }"), "{ 30 31 }");
}

#[test]
fn parse_does_not_quote_or_escape_a_text_signature() {
    assert_eq!(signature_of("{ text = 'a\"b' }"), "{ 61 22 62 }");
    assert_eq!(signature_of("{ text = 'a/b' }"), "{ 61 2f 62 }");
    assert_eq!(
        hex_digits(&signature_of("{ text = 'a\\b' }")),
        "615c62".to_owned()
    );
    assert_eq!(signature_of("{ text = \"a b\" }"), "{ 61 20 62 }");
}

#[test]
fn parse_encodes_a_text_signature_as_utf8() {
    assert_eq!(hex_digits(&signature_of("{ text = \"è\" }")), "c3a8");
    assert_eq!(hex_digits(&signature_of("{ text = \"☕\" }")), "e29895");
}

#[test]
fn parse_builds_a_regex_pattern_from_a_regex_table() {
    let src = with_sig("signature = { regex = 'ab+c' }");
    let patch = one(&src);

    assert_eq!(pattern(&patch.signature()).value, "/ab+c/");
    assert_exact_value_span(
        &src,
        &pattern(&patch.signature()).span,
        "{ regex = 'ab+c' }",
    );
}

#[test]
fn parse_escapes_the_slashes_of_a_regex_table() {
    let cases = [
        ("'a/b'", "/a\\/b/"),
        ("'/a/'", "/\\/a\\//"),
        ("'a//b'", "/a\\/\\/b/"),
        ("'a/b/c'", "/a\\/b\\/c/"),
    ];
    for (literal, expected) in cases {
        assert_eq!(
            signature_of(&format!("{{ regex = {literal} }}")),
            expected,
            "regex = {literal}"
        );
    }
}

#[test]
fn parse_keeps_an_already_escaped_slash_of_a_regex_table() {
    assert_eq!(signature_of("{ regex = 'a\\/b' }"), "/a\\/b/");
    assert_eq!(signature_of("{ regex = 'a\\/b/c' }"), "/a\\/b\\/c/");
}

#[test]
fn parse_leaves_other_regex_syntax_alone() {
    assert_eq!(
        signature_of("{ regex = '[0-9]\\.[0-9]+ \\(c\\) Acme' }"),
        "/[0-9]\\.[0-9]+ \\(c\\) Acme/"
    );
    assert_eq!(signature_of("{ regex = 'a\\x00b' }"), "/a\\x00b/");
}

#[test]
fn parse_builds_a_little_endian_pattern_from_a_u32_table() {
    let cases = [
        ("0", "00000000"),
        ("1", "01000000"),
        ("0xac3e0002", "02003eac"),
        ("0x12345678", "78563412"),
        ("4294967295", "ffffffff"),
        ("\"0x12345678\"", "78563412"),
        ("\"0x1234_5678\"", "78563412"),
        ("\"0xAC3E0002\"", "02003eac"),
        ("\"0xffff_ffff\"", "ffffffff"),
    ];
    for (literal, expected) in cases {
        let signature = signature_of(&format!("{{ u32 = {literal} }}"));
        assert_eq!(hex_digits(&signature), expected, "u32 = {literal}");
    }
}

#[test]
fn parse_builds_a_little_endian_pattern_from_a_u64_table() {
    let cases = [
        ("0", "0000000000000000"),
        ("1", "0100000000000000"),
        ("0x0102030405060708", "0807060504030201"),
        ("0x0000_0001_0400_0000", "0000000401000000"),
        ("9223372036854775807", "ffffffffffffff7f"),
        ("\"0x8000000000000000\"", "0000000000000080"),
        ("\"0xffff_ffff_ffff_ffff\"", "ffffffffffffffff"),
    ];
    for (literal, expected) in cases {
        let signature = signature_of(&format!("{{ u64 = {literal} }}"));
        assert_eq!(hex_digits(&signature), expected, "u64 = {literal}");
    }
}

#[test]
fn parse_spans_a_table_signature_pattern_as_the_whole_value() {
    for literal in [
        "{ hex = \"48 89\" }",
        "{ text = \"ab\" }",
        "{ regex = 'ab+' }",
        "{ u32 = 1 }",
        "{ u64 = 1 }",
    ] {
        let src = with_sig(&format!("signature = {literal}"));
        let patch = one(&src);
        assert_exact_value_span(&src, &pattern(&patch.signature()).span, literal);
    }
}

#[test]
fn parse_reports_an_empty_signature_value() {
    for literal in [
        "{ hex = \"\" }",
        "{ text = \"\" }",
        "{ regex = \"\" }",
        "{ rule = \"\" }",
        "{ hex = \"  \" }",
        "{ hex = \"\\t\\n\" }",
        "{ rule = \"   \" }",
        "{ rule = \"\\n\" }",
    ] {
        let (src, error) = signature_error(literal);
        assert_eq!(error.kind, Kind::Empty("signature"), "{literal}");
        assert_exact_value_span(&src, &error.span, inner_of(literal));
    }
}

#[test]
fn parse_reports_a_signature_table_that_is_not_one_key() {
    for literal in [
        "{}",
        "{ hex = \"48\", text = \"a\" }",
        "{ text = \"a\", bogus = 1 }",
        "{ file = \"a.yar\", rule = \"r\" }",
    ] {
        let (src, error) = signature_error(literal);
        assert_eq!(error.kind, Kind::OneKeyTable("signature"), "{literal}");
        assert_exact_value_span(&src, &error.span, literal);
    }
}

#[test]
fn parse_reports_an_unknown_signature_table_kind() {
    for kind in ["bogus", "asm", "string", "u16", "address", "HEX"] {
        let (src, error) = signature_error(&format!("{{ {kind} = \"x\" }}"));
        assert_eq!(
            error.kind,
            Kind::UnknownValueKind {
                key: "signature",
                kind: kind.into(),
                expected: "`hex`, `text`, `regex`, `u32`, `u64`, `rule` or `file`"
            },
            "{kind}"
        );
        assert_key_span(&src, &error.span, kind);
    }
}

#[test]
fn parse_reports_a_non_string_signature_table_value_at_the_inner_value() {
    for kind in ["hex", "text", "regex", "rule", "file"] {
        let (src, error) = signature_error(&format!("{{ {kind} = 7 }}"));
        assert_eq!(
            error.kind,
            Kind::WrongType {
                key: "signature",
                expected: "a string"
            },
            "{kind}"
        );
        assert_exact_value_span(&src, &error.span, "7");
    }
}

#[test]
fn parse_reports_a_bad_unsigned_integer_in_a_signature_table() {
    let cases = [
        ("u32", "-1"),
        ("u32", "4294967296"),
        ("u32", "\"0x1_0000_0000\""),
        ("u32", "\"12\""),
        ("u32", "\"0x\""),
        ("u32", "\"0xzz\""),
        ("u32", "\"\""),
        ("u32", "1.5"),
        ("u32", "true"),
        ("u32", "[1]"),
        ("u64", "-1"),
        ("u64", "\"0x1_0000_0000_0000_0000\""),
        ("u64", "\"18446744073709551615\""),
        ("u64", "\"0x\""),
        ("u64", "1.5"),
        ("u64", "false"),
    ];
    for (kind, literal) in cases {
        let (src, error) = signature_error(&format!("{{ {kind} = {literal} }}"));
        let expected = if kind == "u32" {
            Kind::Uint {
                kind: "u32",
                max: 0xffff_ffff,
            }
        } else {
            Kind::Uint {
                kind: "u64",
                max: u64::MAX,
            }
        };
        assert_eq!(error.kind, expected, "{kind} = {literal}");
        assert_exact_value_span(&src, &error.span, literal);
    }
}

#[test]
fn parse_keeps_a_string_signature_starting_with_a_quote_or_slash_verbatim() {
    assert_eq!(signature_of("'\"@not a file\"'"), "\"@not a file\"");
    assert_eq!(signature_of("\"/a@b/\""), "/a@b/");
}

#[test]
fn parse_reads_a_data_file_reference() {
    let src = with_data("data = \"@patch.bin\"");
    let Content::Data(Value::File(path)) = one(&src).content else {
        panic!("expected a data file");
    };

    assert_eq!(path.value, path_of("patch.bin"));
    assert_value_span(&src, &path.span, "\"@patch.bin\"");
}

#[test]
fn parse_keeps_a_data_file_path_as_written() {
    for path in [
        "sub/dir/patch.bin",
        "../up.bin",
        "/abs/p.bin",
        "a b.bin",
        "@x",
    ] {
        let Value::File(found) = data_value(&format!("\"@{path}\"")) else {
            panic!("expected a data file for {path:?}");
        };
        assert_eq!(found.value, path_of(path), "@{path}");
    }
}

#[test]
fn parse_reads_a_data_file_table() {
    let src = with_data("data = { file = \"patch.bin\" }");
    let Content::Data(Value::File(path)) = one(&src).content else {
        panic!("expected a data file");
    };

    assert_eq!(path.value, path_of("patch.bin"));
    assert_contains(&src, &path.span, "\"patch.bin\"");
    assert_within(&src, &path.span, "data = { file = \"patch.bin\" }");
}

#[test]
fn parse_reads_the_same_data_file_from_the_string_and_the_table_form() {
    let Value::File(from_string) = data_value("\"@p.bin\"") else {
        panic!("expected a file");
    };
    let Value::File(from_table) = data_value("{ file = \"p.bin\" }") else {
        panic!("expected a file");
    };

    assert_eq!(from_string.value, from_table.value);
}

#[test]
fn parse_reports_an_empty_data_file_path() {
    for literal in ["\"@\"", "{ file = \"\" }"] {
        let (src, error) = data_error(literal);
        assert_eq!(error.kind, Kind::EmptyPath("data"), "{literal}");
        assert_exact_value_span(&src, &error.span, inner_of(literal));
    }
}

#[test]
fn parse_reads_a_hex_data_table_like_the_bare_string() {
    for (hex, expected) in [
        ("90", vec![0x90]),
        ("de ad be ef", vec![0xde, 0xad, 0xbe, 0xef]),
        ("DEADBEEF", vec![0xde, 0xad, 0xbe, 0xef]),
    ] {
        assert_eq!(
            data_value(&format!("{{ hex = \"{hex}\" }}")),
            Value::Inline(expected),
            "hex = {hex}"
        );
    }
}

#[test]
fn parse_reports_bad_and_empty_hex_in_a_data_table() {
    for hex in ["9", "zz", "90 9g", "0x90"] {
        let (src, error) = data_error(&format!("{{ hex = \"{hex}\" }}"));
        assert!(
            matches!(error.kind, Kind::BadHex { key: "data", .. }),
            "hex = {hex:?}: {error:?}"
        );
        assert_exact_value_span(&src, &error.span, &format!("\"{hex}\""));
    }
    for hex in ["", "  "] {
        let (src, error) = data_error(&format!("{{ hex = \"{hex}\" }}"));
        assert_eq!(error.kind, Kind::Empty("data"), "hex = {hex:?}");
        assert_exact_value_span(&src, &error.span, &format!("\"{hex}\""));
    }
}

#[test]
fn parse_reads_a_text_data_table_as_utf8_without_a_terminator() {
    let cases: [(&str, Vec<u8>); 6] = [
        ("\"hi\"", vec![0x68, 0x69]),
        ("\"a\"", vec![0x61]),
        ("\"a b\"", vec![0x61, 0x20, 0x62]),
        ("\"a\\nb\"", vec![0x61, 0x0a, 0x62]),
        ("\"è\"", vec![0xc3, 0xa8]),
        ("'C:\\x'", vec![0x43, 0x3a, 0x5c, 0x78]),
    ];
    for (literal, expected) in cases {
        assert_eq!(
            data_value(&format!("{{ text = {literal} }}")),
            Value::Inline(expected),
            "text = {literal}"
        );
    }
}

#[test]
fn parse_reports_an_empty_text_data_table() {
    let (src, error) = data_error("{ text = \"\" }");

    assert_eq!(error.kind, Kind::Empty("data"));
    assert_exact_value_span(&src, &error.span, "\"\"");
}

#[test]
fn parse_reads_a_little_endian_u32_data_table() {
    let cases: [(&str, [u8; 4]); 9] = [
        ("0", [0, 0, 0, 0]),
        ("1", [1, 0, 0, 0]),
        ("0xac3e0003", [0x03, 0x00, 0x3e, 0xac]),
        ("0x12345678", [0x78, 0x56, 0x34, 0x12]),
        ("1_000", [0xe8, 0x03, 0, 0]),
        ("4294967295", [0xff; 4]),
        ("\"0x12345678\"", [0x78, 0x56, 0x34, 0x12]),
        ("\"0x1234_5678\"", [0x78, 0x56, 0x34, 0x12]),
        ("\"0xFFFF_FFFF\"", [0xff; 4]),
    ];
    for (literal, expected) in cases {
        assert_eq!(
            data_value(&format!("{{ u32 = {literal} }}")),
            Value::Inline(expected.to_vec()),
            "u32 = {literal}"
        );
    }
}

#[test]
fn parse_reads_a_little_endian_u64_data_table() {
    let cases: [(&str, [u8; 8]); 8] = [
        ("0", [0; 8]),
        ("1", [1, 0, 0, 0, 0, 0, 0, 0]),
        ("0x0102030405060708", [8, 7, 6, 5, 4, 3, 2, 1]),
        ("0x0000_0001_1000_0000", [0, 0, 0, 0x10, 1, 0, 0, 0]),
        (
            "9223372036854775807",
            [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
        ),
        ("\"0x8000000000000000\"", [0, 0, 0, 0, 0, 0, 0, 0x80]),
        ("\"0xffff_ffff_ffff_ffff\"", [0xff; 8]),
        ("\"0x1\"", [1, 0, 0, 0, 0, 0, 0, 0]),
    ];
    for (literal, expected) in cases {
        assert_eq!(
            data_value(&format!("{{ u64 = {literal} }}")),
            Value::Inline(expected.to_vec()),
            "u64 = {literal}"
        );
    }
}

#[test]
fn parse_reports_a_bad_unsigned_integer_in_a_data_table() {
    let cases = [
        ("u32", "-1"),
        ("u32", "4294967296"),
        ("u32", "\"0x1_0000_0000\""),
        ("u32", "\"12\""),
        ("u32", "\"0x\""),
        ("u32", "\"0x_12\""),
        ("u32", "\"0x12_\""),
        ("u32", "\"0xzz\""),
        ("u32", "\"-0x1\""),
        ("u32", "\"\""),
        ("u32", "1.5"),
        ("u32", "true"),
        ("u32", "[1]"),
        ("u64", "-1"),
        ("u64", "\"0x1_0000_0000_0000_0000\""),
        ("u64", "\"18446744073709551615\""),
        ("u64", "\"0x\""),
        ("u64", "\"0xg\""),
        ("u64", "1.5"),
        ("u64", "false"),
    ];
    for (kind, literal) in cases {
        let (src, error) = data_error(&format!("{{ {kind} = {literal} }}"));
        let expected = if kind == "u32" {
            Kind::Uint {
                kind: "u32",
                max: 0xffff_ffff,
            }
        } else {
            Kind::Uint {
                kind: "u64",
                max: u64::MAX,
            }
        };
        assert_eq!(error.kind, expected, "{kind} = {literal}");
        assert_exact_value_span(&src, &error.span, literal);
    }
}

#[test]
fn parse_reports_a_data_table_that_is_not_one_key() {
    for literal in [
        "{}",
        "{ hex = \"90\", text = \"a\" }",
        "{ u32 = 1, u64 = 2 }",
        "{ file = \"a.bin\", bogus = 1 }",
    ] {
        let (src, error) = data_error(literal);
        assert_eq!(error.kind, Kind::OneKeyTable("data"), "{literal}");
        assert_exact_value_span(&src, &error.span, literal);
    }
}

#[test]
fn parse_reports_an_unknown_data_table_kind() {
    for kind in ["bogus", "regex", "rule", "string", "u16", "asm", "Hex"] {
        let (src, error) = data_error(&format!("{{ {kind} = \"x\" }}"));
        assert_eq!(
            error.kind,
            Kind::UnknownValueKind {
                key: "data",
                kind: kind.into(),
                expected: "`hex`, `text`, `u32`, `u64` or `file`"
            },
            "{kind}"
        );
        assert_key_span(&src, &error.span, kind);
    }
}

#[test]
fn parse_reports_a_non_string_data_table_value_at_the_inner_value() {
    for kind in ["hex", "text", "file"] {
        let (src, error) = data_error(&format!("{{ {kind} = 7 }}"));
        assert_eq!(
            error.kind,
            Kind::WrongType {
                key: "data",
                expected: "a string"
            },
            "{kind}"
        );
        assert_exact_value_span(&src, &error.span, "7");
    }
    let (src, error) = data_error("{ text = true }");
    assert_eq!(
        error.kind,
        Kind::WrongType {
            key: "data",
            expected: "a string"
        }
    );
    assert_exact_value_span(&src, &error.span, "true");
}

#[test]
fn parse_reports_other_data_value_types_as_wrong_type() {
    for literal in ["5", "true", "1.5", "[\"90\"]", "[]"] {
        let (src, error) = data_error(literal);
        assert_eq!(
            error.kind,
            Kind::WrongType {
                key: "data",
                expected: "a string or a one-key table"
            },
            "data = {literal}"
        );
        assert_within(&src, &error.span, &format!("data = {literal}"));
    }
}

#[test]
fn parse_reads_a_data_table_in_an_inline_patch() {
    let src = "p = { signature = { text = \"ab\" }, data = { u32 = 1 } }\n";
    let patch = one(src);

    assert_eq!(pattern(&patch.signature()).value, "{ 61 62 }");
    assert_eq!(
        patch.content,
        Content::Data(Value::Inline(vec![1, 0, 0, 0]))
    );
}

#[test]
fn parse_reads_an_asm_file_reference() {
    let src = with_asm("asm = \"@patch.s\"");
    let Content::Asm(Value::File(path)) = one(&src).content else {
        panic!("expected an asm file");
    };

    assert_eq!(path.value, path_of("patch.s"));
    assert_value_span(&src, &path.span, "\"@patch.s\"");
}

#[test]
fn parse_reads_an_asm_file_table() {
    let src = with_asm("asm = { file = \"sub/patch.s\" }");
    let Content::Asm(Value::File(path)) = one(&src).content else {
        panic!("expected an asm file");
    };

    assert_eq!(path.value, path_of("sub/patch.s"));
    assert_contains(&src, &path.span, "\"sub/patch.s\"");
    assert_within(&src, &path.span, "asm = { file = \"sub/patch.s\" }");
}

#[test]
fn parse_reads_the_same_asm_file_from_the_string_and_the_table_form() {
    let Value::File(from_string) = asm_value("\"@p.s\"") else {
        panic!("expected a file");
    };
    let Value::File(from_table) = asm_value("{ file = \"p.s\" }") else {
        panic!("expected a file");
    };

    assert_eq!(from_string.value, from_table.value);
}

#[test]
fn parse_reports_an_empty_asm_file_path() {
    for literal in ["\"@\"", "{ file = \"\" }"] {
        let (src, error) = asm_error(literal);
        assert_eq!(error.kind, Kind::EmptyPath("asm"), "{literal}");
        assert_exact_value_span(&src, &error.span, inner_of(literal));
    }
}

#[test]
fn parse_reports_a_non_string_asm_file_value_at_the_inner_value() {
    let (src, error) = asm_error("{ file = 7 }");

    assert_eq!(
        error.kind,
        Kind::WrongType {
            key: "asm",
            expected: "a string"
        }
    );
    assert_exact_value_span(&src, &error.span, "7");
}

#[test]
fn parse_reports_an_unknown_asm_table_kind() {
    for kind in ["text", "hex", "bogus", "u32"] {
        let (src, error) = asm_error(&format!("{{ {kind} = \"nop\" }}"));
        assert_eq!(
            error.kind,
            Kind::UnknownValueKind {
                key: "asm",
                kind: kind.into(),
                expected: "`file`"
            },
            "{kind}"
        );
        assert_key_span(&src, &error.span, kind);
    }
}

#[test]
fn parse_still_asks_for_an_arch_when_asm_is_a_file() {
    for literal in ["\"@p.s\"", "{ file = \"p.s\" }"] {
        let src = doc(&[SIG, &format!("asm = {literal}")]);
        let error = single_error(&src);

        assert_eq!(error.kind, Kind::AsmNeedsArch, "{literal}");
        assert_eq!(error.span.start, range_of(&src, "asm").start);
    }
}

#[test]
fn parse_reports_a_data_file_next_to_asm_as_a_content_conflict() {
    let src = doc(&[SIG, ARCH, "data = \"@p.bin\"", "asm = \"@p.s\""]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::ContentConflict);
    assert_key_span(&src, &error.span, "asm");
}

#[test]
fn parse_reads_every_value_form_in_one_file() {
    let src = r#"
rules = "rules"
data = "data"

[a]
signature = "@a.yar::first"
data = "@a.bin"

[b]
signature = { regex = 'x/y' }
arch = "arm64"
asm = { file = "b.s" }

[c]
signature = { rule = "rule c { condition: true }" }
data = { u64 = 7 }
"#;
    let config = ok(src);

    assert_eq!(config.patches.len(), 3);
    assert!(config.settings.rules.is_some() && config.settings.data.is_some());
    assert!(matches!(
        flat(&config.patches[0]).signature(),
        Signature::File { .. }
    ));
    assert_eq!(
        pattern(&flat(&config.patches[1]).signature()).value,
        "/x\\/y/"
    );
    assert!(matches!(
        flat(&config.patches[1]).content,
        Content::Asm(Value::File(_))
    ));
    assert!(matches!(
        flat(&config.patches[2]).signature(),
        Signature::Rule(_)
    ));
    assert_eq!(
        flat(&config.patches[2]).content,
        Content::Data(Value::Inline(vec![7, 0, 0, 0, 0, 0, 0, 0]))
    );
}

#[test]
fn parse_collects_the_value_errors_of_one_patch() {
    let src = "\
[p]
signature = { bogus = \"x\" }
data = { u32 = -1 }
arch = \"arm64\"
";
    let errors = errs(src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().any(|e| matches!(
        e.kind,
        Kind::UnknownValueKind {
            key: "signature",
            ..
        }
    )));
    assert!(
        errors
            .iter()
            .any(|e| matches!(e.kind, Kind::Uint { kind: "u32", .. }))
    );
}

#[test]
fn parse_collects_the_value_errors_of_several_patches() {
    let src = "\
[a]
signature = \"@\"
data = \"90\"

[b]
signature = \"48\"
data = {}

[c]
signature = \"48\"
arch = \"arm64\"
asm = { text = \"nop\" }
";
    let errors = errs(src);

    assert_eq!(errors.len(), 3, "{errors:?}");
    assert!(
        errors
            .iter()
            .any(|e| e.kind == Kind::EmptyPath("signature"))
    );
    assert!(errors.iter().any(|e| e.kind == Kind::OneKeyTable("data")));
    assert!(
        errors
            .iter()
            .any(|e| matches!(e.kind, Kind::UnknownValueKind { key: "asm", .. }))
    );
}

#[test]
fn parse_reports_value_errors_at_byte_spans_after_multibyte_characters() {
    let src =
        "[p]\ndescription = \"caffè ☕\"\nsignature = \"48\"\ndata = { u32 = -1 }\nbogus = 1\n";
    let errors = errs(src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    let uint = errors
        .iter()
        .find(|e| matches!(e.kind, Kind::Uint { .. }))
        .expect("uint error");
    assert_within(src, &uint.span, "data = { u32 = -1 }");
    let unknown = errors
        .iter()
        .find(|e| e.kind == Kind::UnknownKey("bogus".into()))
        .expect("unknown key");
    assert_key_span(src, &unknown.span, "bogus");
}

#[test]
fn parse_reports_an_asm_table_that_is_not_one_key() {
    for literal in [
        "{}",
        "{ file = \"a.s\", text = \"nop\" }",
        "{ file = \"a.s\", file2 = \"b.s\" }",
    ] {
        let (src, error) = asm_error(literal);
        assert_eq!(error.kind, Kind::OneKeyTable("asm"), "{literal}");
        assert_exact_value_span(&src, &error.span, literal);
    }
}

#[test]
fn parse_does_not_count_whitespace_only_text_or_regex_as_empty() {
    assert_eq!(signature_of("{ text = \" \" }"), "{ 20 }");
    assert_eq!(signature_of("{ regex = \" \" }"), "/ /");
}

#[test]
fn parse_escapes_a_slash_after_an_even_run_of_backslashes() {
    assert_eq!(signature_of("{ regex = 'a\\\\/b' }"), "/a\\\\\\/b/");
    assert_eq!(signature_of("{ regex = 'a\\\\\\/b' }"), "/a\\\\\\/b/");
}

#[test]
fn parse_accepts_only_a_lowercase_0x_prefix_in_unsigned_strings() {
    for kind in ["u32", "u64"] {
        for literal in ["\"0X10\"", "\"0Xff\""] {
            let (src, error) = data_error(&format!("{{ {kind} = {literal} }}"));
            assert!(
                matches!(error.kind, Kind::Uint { .. }),
                "{kind} = {literal}"
            );
            assert_exact_value_span(&src, &error.span, literal);
            let (_, error) = signature_error(&format!("{{ {kind} = {literal} }}"));
            assert!(
                matches!(error.kind, Kind::Uint { .. }),
                "{kind} = {literal}"
            );
        }
    }
}

#[test]
fn parse_reports_a_non_string_setting_at_its_value() {
    for (line, literal) in [
        ("rules = 5", "5"),
        ("data = true", "true"),
        ("rules = [\"a\"]", "[\"a\"]"),
    ] {
        let src = with_settings(&[line]);
        let error = single_error(&src);
        assert!(matches!(error.kind, Kind::WrongType { .. }), "{line}");
        assert_exact_value_span(&src, &error.span, literal);
    }
}

fn address_doc(address: &str, extra: &[&str]) -> String {
    let address = format!("address = {address}");
    let mut lines = vec![ARCH, DATA, address.as_str()];
    lines.extend(extra);
    doc(&lines)
}

fn address_of(literal: &str) -> u64 {
    match one(&address_doc(literal, &[])).locator {
        Locator::Address(address) => address.value,
        other => panic!("expected an address locator, got {other:?}"),
    }
}

fn address_error(literal: &str) -> (String, ConfigError) {
    let src = address_doc(literal, &[]);
    let error = single_error(&src);
    (src, error)
}

fn expect_of(literal: &str) -> Spanned<Value<Vec<u8>>> {
    one(&with(&format!("expect = {literal}")))
        .expect
        .expect("an expect value")
}

fn expect_error(literal: &str) -> (String, ConfigError) {
    let src = with(&format!("expect = {literal}"));
    let error = single_error(&src);
    (src, error)
}

fn assert_starts_at_key(src: &str, span: &Range<usize>, key: &str, whole: &str) {
    assert_eq!(span.start, range_of(src, key).start, "span {span:?}");
    assert_within(src, span, whole);
}

#[test]
fn parse_reads_an_address_patch() {
    let src = address_doc("4096", &[]);
    let patch = one(&src);

    assert_eq!(patch.name.value, "p");
    assert_eq!(patch.arch, Some(Arch::Arm64));
    assert_eq!(patch.content, Content::Data(Value::Inline(vec![0x90])));
    assert_eq!(patch.expect, None);
    let Locator::Address(address) = patch.locator else {
        panic!("expected an address locator");
    };
    assert_eq!(address.value, 4096);
    assert_value_span(&src, &address.span, "4096");
}

#[test]
fn parse_reads_address_integers_and_strings() {
    let cases = [
        ("0", 0),
        ("1", 1),
        ("4096", 4096),
        ("0x1000", 0x1000),
        ("0x1_0010_0000", 0x1_0010_0000),
        ("1_000", 1000),
        ("9223372036854775807", i64::MAX as u64),
        ("\"0x0\"", 0),
        ("\"0x1000\"", 0x1000),
        ("\"0x100100000\"", 0x1_0010_0000),
        ("\"0x1_0010_0000\"", 0x1_0010_0000),
        ("\"0xDEAD_BEEF\"", 0xdead_beef),
        ("\"0x8000000000000000\"", 1 << 63),
        ("\"0xffff_ffff_ffff_ffff\"", u64::MAX),
    ];
    for (literal, expected) in cases {
        assert_eq!(address_of(literal), expected, "address = {literal}");
    }
}

#[test]
fn parse_spans_the_address_value() {
    for literal in ["4096", "0x1000", "\"0x100100000\""] {
        let src = address_doc(literal, &[]);
        let Locator::Address(address) = one(&src).locator else {
            panic!("expected an address locator");
        };
        assert_value_span(&src, &address.span, literal);
    }
}

#[test]
fn parse_reports_a_bad_address_at_its_value() {
    let cases = [
        "-1",
        "1.5",
        "true",
        "[1]",
        "{ u64 = 1 }",
        "\"\"",
        "\"12\"",
        "\"0x\"",
        "\"0xg\"",
        "\"0x_12\"",
        "\"0x12_\"",
        "\"-0x1\"",
        "\"0X10\"",
        "\"18446744073709551615\"",
        "\"0x1_0000_0000_0000_0000\"",
    ];
    for literal in cases {
        let (src, error) = address_error(literal);
        assert_eq!(
            error.kind,
            Kind::Uint {
                kind: "address",
                max: u64::MAX
            },
            "address = {literal}"
        );
        assert_exact_value_span(&src, &error.span, literal);
    }
}

#[test]
fn parse_accepts_an_address_patch_with_asm_content() {
    let src = doc(&[ARCH, "address = 4096", "asm = \"nop\""]);
    let patch = one(&src);

    assert!(matches!(patch.content, Content::Asm(Value::Inline(_))));
    assert!(matches!(patch.locator, Locator::Address(_)));
}

#[test]
fn parse_accepts_an_address_patch_with_a_description() {
    let patch = one(&address_doc("4096", &["description = \"fixed spot\""]));

    assert_eq!(patch.description.as_deref(), Some("fixed spot"));
}

#[test]
fn parse_accepts_every_arch_with_an_address() {
    for arch in ["arm64", "arm64e", "x86_64", "x86_64h"] {
        let src = doc(&[&format!("arch = \"{arch}\""), "address = 1", DATA]);
        assert!(
            matches!(one(&src).locator, Locator::Address(_)),
            "arch = {arch}"
        );
    }
}

#[test]
fn parse_reads_an_address_patch_written_as_an_inline_table() {
    let src = "p = { arch = \"arm64\", address = \"0x1000\", data = \"90\", expect = \"00\" }\n";
    let patch = one(src);

    let Locator::Address(address) = patch.locator else {
        panic!("expected an address locator");
    };
    assert_eq!(address.value, 0x1000);
    assert_eq!(
        patch.expect.map(|e| e.value),
        Some(Value::Inline(vec![0x00]))
    );
}

#[test]
fn parse_keeps_signature_and_address_patches_of_one_file_apart() {
    let src = "\
[a]\nsignature = \"48\"\ndata = \"90\"\n
[b]\narch = \"x86_64\"\naddress = 16\ndata = \"90\"\n";
    let config = ok(src);

    assert!(matches!(
        flat(&config.patches[0]).locator,
        Locator::Signature { .. }
    ));
    assert!(matches!(
        flat(&config.patches[1]).locator,
        Locator::Address(_)
    ));
}

#[test]
fn parse_reports_signature_before_address_as_a_conflict_at_the_address_key() {
    let src = doc(&[ARCH, DATA, SIG, "address = 4096"]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::LocatorConflict);
    assert_starts_at_key(&src, &error.span, "address", "address = 4096");
}

#[test]
fn parse_reports_address_before_signature_as_a_conflict_at_the_signature_key() {
    let src = doc(&[ARCH, DATA, "address = 4096", SIG]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::LocatorConflict);
    assert_starts_at_key(&src, &error.span, "signature", SIG);
}

#[test]
fn parse_reports_a_locator_conflict_inside_an_inline_table() {
    let src = "p = { arch = \"arm64\", signature = \"48\", address = 1, data = \"90\" }\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::LocatorConflict);
    assert_eq!(error.span.start, range_of(src, "address").start);
}

#[test]
fn parse_reports_a_locator_conflict_without_arch_only_once() {
    let src = doc(&[SIG, "address = 1", DATA]);
    let errors = errs(&src);

    assert!(errors.iter().any(|e| e.kind == Kind::LocatorConflict));
    assert_eq!(
        errors
            .iter()
            .filter(|e| e.kind == Kind::LocatorConflict)
            .count(),
        1,
        "{errors:?}"
    );
}

#[test]
fn parse_reports_an_address_without_arch_at_the_address_key() {
    let src = doc(&["address = 4096", DATA]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::AddressNeedsArch);
    assert_starts_at_key(&src, &error.span, "address", "address = 4096");
}

#[test]
fn parse_reports_an_address_without_arch_in_an_inline_table() {
    let src = "p = { address = 1, data = \"90\" }\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::AddressNeedsArch);
    assert_eq!(error.span.start, range_of(src, "address").start);
}

#[test]
fn parse_reports_an_address_with_asm_and_no_arch_as_both_errors() {
    let src = doc(&["address = 4096", "asm = \"nop\""]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().any(|e| e.kind == Kind::AddressNeedsArch));
    assert!(errors.iter().any(|e| e.kind == Kind::AsmNeedsArch));
}

#[test]
fn parse_reports_each_key_an_address_excludes_at_that_key() {
    let cases = [
        ("offset", "offset = 4"),
        ("segment", "segment = \"__TEXT\""),
        ("matches", "matches = \"first\""),
        ("skip_unmatched", "skip_unmatched = true"),
    ];
    for (key, line) in cases {
        let src = address_doc("4096", &[line]);
        let error = single_error(&src);

        assert_eq!(error.kind, Kind::AddressExcludes(key), "{line}");
        assert_starts_at_key(&src, &error.span, key, line);
    }
}

#[test]
fn parse_reports_an_excluded_key_even_with_its_default_value() {
    let cases = [
        ("offset", "offset = 0"),
        ("matches", "matches = \"all\""),
        ("skip_unmatched", "skip_unmatched = false"),
    ];
    for (key, line) in cases {
        let src = address_doc("4096", &[line]);
        let errors = errs(&src);

        assert!(
            errors.iter().any(|e| e.kind == Kind::AddressExcludes(key)),
            "{line}: {errors:?}"
        );
    }
}

#[test]
fn parse_reports_every_excluded_key_of_an_address_patch() {
    let src = address_doc(
        "4096",
        &[
            "offset = 4",
            "segment = \"__TEXT\"",
            "matches = 2",
            "skip_unmatched = true",
        ],
    );
    let errors = errs(&src);

    assert_eq!(errors.len(), 4, "{errors:?}");
    for key in ["offset", "segment", "matches", "skip_unmatched"] {
        let error = errors
            .iter()
            .find(|e| e.kind == Kind::AddressExcludes(key))
            .unwrap_or_else(|| panic!("no error for {key}: {errors:?}"));
        assert_eq!(error.span.start, range_of(&src, key).start, "{key}");
    }
}

#[test]
fn parse_reports_an_excluded_key_in_an_inline_address_patch() {
    let src = "p = { arch = \"arm64\", address = 1, data = \"90\", offset = 4 }\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::AddressExcludes("offset"));
    assert_eq!(error.span.start, range_of(src, "offset").start);
}

#[test]
fn parse_collects_the_arch_and_the_exclusion_errors_of_an_address_patch() {
    let src = doc(&["address = 1", DATA, "offset = 2"]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().any(|e| e.kind == Kind::AddressNeedsArch));
    assert!(
        errors
            .iter()
            .any(|e| e.kind == Kind::AddressExcludes("offset"))
    );
}

#[test]
fn parse_reports_a_missing_locator_for_a_patch_with_neither_key() {
    let src = doc(&[ARCH, DATA]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::MissingLocator);
    assert_eq!(error.span, table_key(&src, "p"));
}

#[test]
fn parse_reports_a_missing_locator_in_an_inline_table() {
    let src = "p = { data = \"90\" }\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::MissingLocator);
    assert_key_span(src, &error.span, "p");
}

#[test]
fn parse_reports_a_missing_locator_next_to_an_expect() {
    let src = doc(&[DATA, "expect = \"00\""]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::MissingLocator);
    assert_eq!(error.span, table_key(&src, "p"));
}

#[test]
fn parse_reports_a_missing_locator_and_missing_content_together() {
    let src = doc(&[ARCH]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().any(|e| e.kind == Kind::MissingLocator));
    assert!(errors.iter().any(|e| e.kind == Kind::MissingContent));
}

#[test]
fn parse_reports_missing_content_of_an_address_patch() {
    let src = doc(&[ARCH, "address = 1"]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::MissingContent);
    assert_eq!(error.span, table_key(&src, "p"));
}

#[test]
fn parse_does_not_let_an_address_patch_hide_the_errors_of_the_next_one() {
    let src = "\
[good]\narch = \"arm64\"\naddress = 1\ndata = \"90\"\n
[bad]\naddress = 2\ndata = \"90\"\n";
    let errors = errs(src);

    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].kind, Kind::AddressNeedsArch);
}

#[test]
fn parse_words_the_address_errors_after_the_keys() {
    let messages = [
        (
            Kind::LocatorConflict,
            "`signature` and `address` exclude each other",
        ),
        (Kind::MissingLocator, "missing `signature` or `address`"),
        (Kind::AddressNeedsArch, "`address` needs `arch`"),
        (
            Kind::AddressExcludes("offset"),
            "`address` excludes `offset`",
        ),
    ];
    for (kind, message) in messages {
        assert_eq!(kind.to_string(), message);
    }
}

#[test]
fn parse_leaves_a_signature_patch_without_expect_alone() {
    let patch = one(&doc(&[SIG, DATA]));

    assert_eq!(patch.expect, None);
}

#[test]
fn parse_reads_an_expect_hex_string() {
    let src = with("expect = \"3f 00 00 00\"");
    let expect = one(&src).expect.expect("an expect value");

    assert_eq!(expect.value, Value::Inline(vec![0x3f, 0, 0, 0]));
    assert_value_span(&src, &expect.span, "\"3f 00 00 00\"");
}

#[test]
fn parse_reads_expect_in_every_data_form() {
    let cases: [(&str, Value<Vec<u8>>); 8] = [
        ("\"de ad\"", Value::Inline(vec![0xde, 0xad])),
        ("\"DEAD\"", Value::Inline(vec![0xde, 0xad])),
        ("{ hex = \"de ad\" }", Value::Inline(vec![0xde, 0xad])),
        ("{ text = \"hi\" }", Value::Inline(vec![0x68, 0x69])),
        ("{ u32 = 63 }", Value::Inline(vec![63, 0, 0, 0])),
        (
            "{ u32 = \"0x1234_5678\" }",
            Value::Inline(vec![0x78, 0x56, 0x34, 0x12]),
        ),
        ("{ u64 = 1 }", Value::Inline(vec![1, 0, 0, 0, 0, 0, 0, 0])),
        (
            "{ u64 = \"0xffff_ffff_ffff_ffff\" }",
            Value::Inline(vec![0xff; 8]),
        ),
    ];
    for (literal, expected) in cases {
        assert_eq!(expect_of(literal).value, expected, "expect = {literal}");
    }
}

#[test]
fn parse_reads_an_expect_file_in_both_forms() {
    for literal in ["\"@old.bin\"", "{ file = \"old.bin\" }"] {
        let Value::File(path) = expect_of(literal).value else {
            panic!("expected a file for {literal}");
        };
        assert_eq!(path.value, path_of("old.bin"), "expect = {literal}");
    }
}

#[test]
fn parse_spans_an_expect_table_as_the_whole_value() {
    for literal in [
        "{ hex = \"de ad\" }",
        "{ u32 = 1 }",
        "{ file = \"old.bin\" }",
    ] {
        let src = with(&format!("expect = {literal}"));
        let expect = one(&src).expect.expect("an expect value");
        assert_exact_value_span(&src, &expect.span, literal);
    }
}

#[test]
fn parse_accepts_an_expect_of_any_length_against_the_data() {
    for expect in ["\"00\"", "\"00 00 00 00\"", "\"90\""] {
        let patch = one(&with(&format!("expect = {expect}")));
        assert!(patch.expect.is_some(), "expect = {expect}");
    }
}

#[test]
fn parse_reads_expect_next_to_asm_content() {
    let src = doc(&[SIG, ARCH, "asm = \"nop\"", "expect = \"1f 20 03 d5\""]);
    let patch = one(&src);

    assert!(matches!(patch.content, Content::Asm(_)));
    assert_eq!(
        patch.expect.map(|e| e.value),
        Some(Value::Inline(vec![0x1f, 0x20, 0x03, 0xd5]))
    );
}

#[test]
fn parse_reads_expect_on_an_address_patch() {
    let src = address_doc("4096", &["expect = \"00\""]);
    let patch = one(&src);

    assert!(matches!(patch.locator, Locator::Address(_)));
    assert_eq!(
        patch.expect.map(|e| e.value),
        Some(Value::Inline(vec![0x00]))
    );
}

#[test]
fn parse_does_not_mix_the_expect_of_different_patches() {
    let src = "\
[a]\nsignature = \"01\"\ndata = \"02\"\nexpect = \"03\"\n
[b]\nsignature = \"04\"\ndata = \"05\"\n";
    let config = ok(src);

    assert_eq!(
        flat(&config.patches[0]).expect.as_ref().map(|e| &e.value),
        Some(&Value::Inline(vec![3]))
    );
    assert_eq!(flat(&config.patches[1]).expect, None);
}

#[test]
fn parse_reports_bad_and_empty_hex_in_expect_naming_expect() {
    for hex in ["9", "abc", "zz", "0x90", "90 9g"] {
        let (src, error) = expect_error(&format!("\"{hex}\""));
        assert!(
            matches!(error.kind, Kind::BadHex { key: "expect", .. }),
            "expect = {hex:?}: {error:?}"
        );
        assert_within(&src, &error.span, &format!("expect = \"{hex}\""));
    }
    for hex in ["", " ", "  \t "] {
        let (src, error) = expect_error(&format!("\"{hex}\""));
        assert_eq!(error.kind, Kind::Empty("expect"), "expect = {hex:?}");
        assert_within(&src, &error.span, &format!("expect = \"{hex}\""));
    }
}

#[test]
fn parse_reports_bad_and_empty_hex_tables_in_expect() {
    for hex in ["9", "zz", "0x90"] {
        let (src, error) = expect_error(&format!("{{ hex = \"{hex}\" }}"));
        assert!(
            matches!(error.kind, Kind::BadHex { key: "expect", .. }),
            "hex = {hex:?}: {error:?}"
        );
        assert_exact_value_span(&src, &error.span, &format!("\"{hex}\""));
    }
    for hex in ["", "  "] {
        let (src, error) = expect_error(&format!("{{ hex = \"{hex}\" }}"));
        assert_eq!(error.kind, Kind::Empty("expect"), "hex = {hex:?}");
        assert_exact_value_span(&src, &error.span, &format!("\"{hex}\""));
    }
}

#[test]
fn parse_reports_an_empty_text_table_in_expect() {
    let (src, error) = expect_error("{ text = \"\" }");

    assert_eq!(error.kind, Kind::Empty("expect"));
    assert_exact_value_span(&src, &error.span, "\"\"");
}

#[test]
fn parse_reports_an_empty_expect_file_path() {
    for literal in ["\"@\"", "{ file = \"\" }"] {
        let (src, error) = expect_error(literal);
        assert_eq!(error.kind, Kind::EmptyPath("expect"), "{literal}");
        assert_exact_value_span(&src, &error.span, inner_of(literal));
    }
}

#[test]
fn parse_reports_other_expect_value_types_as_wrong_type() {
    for literal in ["5", "true", "1.5", "[\"90\"]", "[]"] {
        let src = with(&format!("expect = {literal}"));
        let error = single_error(&src);
        assert_eq!(
            error.kind,
            Kind::WrongType {
                key: "expect",
                expected: "a string or a one-key table"
            },
            "expect = {literal}"
        );
        assert_within(&src, &error.span, &format!("expect = {literal}"));
    }
}

#[test]
fn parse_reports_a_non_string_expect_table_value_as_wrong_type() {
    for kind in ["hex", "text", "file"] {
        let (src, error) = expect_error(&format!("{{ {kind} = 7 }}"));
        assert_eq!(
            error.kind,
            Kind::WrongType {
                key: "expect",
                expected: "a string"
            },
            "{kind}"
        );
        assert_exact_value_span(&src, &error.span, "7");
    }
}

#[test]
fn parse_reports_an_expect_table_that_is_not_one_key() {
    for literal in [
        "{}",
        "{ hex = \"90\", text = \"a\" }",
        "{ u32 = 1, u64 = 2 }",
    ] {
        let (src, error) = expect_error(literal);
        assert_eq!(error.kind, Kind::OneKeyTable("expect"), "{literal}");
        assert_exact_value_span(&src, &error.span, literal);
    }
}

#[test]
fn parse_reports_an_unknown_expect_table_kind() {
    for kind in ["bogus", "regex", "rule", "u16", "asm"] {
        let (src, error) = expect_error(&format!("{{ {kind} = \"x\" }}"));
        assert_eq!(
            error.kind,
            Kind::UnknownValueKind {
                key: "expect",
                kind: kind.into(),
                expected: "`hex`, `text`, `u32`, `u64` or `file`"
            },
            "{kind}"
        );
        assert_key_span(&src, &error.span, kind);
    }
}

#[test]
fn parse_reports_a_bad_unsigned_integer_in_an_expect_table() {
    let cases = [
        ("u32", "-1", 0xffff_ffff),
        ("u32", "4294967296", 0xffff_ffff),
        ("u32", "\"12\"", 0xffff_ffff),
        ("u64", "-1", u64::MAX),
        ("u64", "\"0x1_0000_0000_0000_0000\"", u64::MAX),
        ("u64", "1.5", u64::MAX),
    ];
    for (kind, literal, max) in cases {
        let (src, error) = expect_error(&format!("{{ {kind} = {literal} }}"));
        let expected_kind = if kind == "u32" { "u32" } else { "u64" };
        assert_eq!(
            error.kind,
            Kind::Uint {
                kind: expected_kind,
                max
            },
            "{kind} = {literal}"
        );
        assert_exact_value_span(&src, &error.span, literal);
    }
}

#[test]
fn parse_collects_the_errors_of_data_and_expect_together() {
    let src = doc(&[SIG, "data = \"zz\"", "expect = \"yy\""]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(
        errors
            .iter()
            .any(|e| matches!(e.kind, Kind::BadHex { key: "data", .. }))
    );
    assert!(
        errors
            .iter()
            .any(|e| matches!(e.kind, Kind::BadHex { key: "expect", .. }))
    );
}

#[test]
fn parse_reports_a_bad_address_next_to_a_bad_expect() {
    let src = doc(&[ARCH, DATA, "address = -1", "expect = \"zz\""]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().any(|e| matches!(
        e.kind,
        Kind::Uint {
            kind: "address",
            ..
        }
    )));
    assert!(
        errors
            .iter()
            .any(|e| matches!(e.kind, Kind::BadHex { key: "expect", .. }))
    );
}

#[test]
fn parse_still_names_data_in_data_errors_when_expect_is_present() {
    let src = doc(&[SIG, "data = \"zz\"", "expect = \"00\""]);
    let error = single_error(&src);

    assert!(matches!(error.kind, Kind::BadHex { key: "data", .. }));
}

const ALL_ARCHS: [(Arch, &str); 5] = [
    (Arch::Arm64, "arm64"),
    (Arch::X86_64, "x86_64"),
    (Arch::Arm64e, "arm64e"),
    (Arch::Arm64eX1, "arm64e.x1"),
    (Arch::X86_64h, "x86_64h"),
];

#[test]
fn arch_displays_its_toml_spelling() {
    for (arch, spelling) in ALL_ARCHS {
        assert_eq!(arch.to_string(), spelling);
    }
}

#[test]
fn arch_display_parses_back_to_the_same_arch() {
    for (arch, spelling) in ALL_ARCHS {
        let src = doc(&[&format!("arch = \"{arch}\""), SIG, DATA]);

        assert_eq!(one(&src).arch, Some(arch), "{spelling}");
    }
}

#[test]
fn config_error_displays_its_kind_alone_without_a_variant() {
    let error = ConfigError {
        span: 0..0,
        kind: Kind::MissingLocator,
        variant: None,
    };

    assert_eq!(error.to_string(), "missing `signature` or `address`");
}

#[test]
fn config_error_names_its_variant_after_its_kind() {
    for (arch, spelling) in ALL_ARCHS {
        let error = ConfigError {
            span: 0..0,
            kind: Kind::MissingContent,
            variant: Some(arch),
        };

        assert_eq!(
            error.to_string(),
            format!("missing `data` or `asm` (variant `{spelling}`)")
        );
    }
}

fn variant_doc(top: &[&str], variants: &[(&str, &[&str])]) -> String {
    let mut src = doc(top);
    for (arch, lines) in variants {
        let name = if arch.contains('.') {
            format!("\"{arch}\"")
        } else {
            (*arch).to_owned()
        };
        src.push_str(&format!("\n[p.{name}]\n{}\n", lines.join("\n")));
    }
    src
}

fn def(src: &str) -> PatchDef {
    let mut config = ok(src);
    assert_eq!(config.patches.len(), 1, "patches of {src:?}");
    config.patches.remove(0)
}

fn variant_archs(patch: &PatchDef) -> Vec<Option<Arch>> {
    patch.variants.iter().map(|v| v.arch).collect()
}

fn data_in(variant: &VariantDef) -> Vec<u8> {
    match &variant.content {
        Content::Data(Value::Inline(data)) => data.clone(),
        other => panic!("expected inline data, got {other:?}"),
    }
}

fn pattern_in(variant: &VariantDef) -> String {
    match &variant.locator {
        Locator::Signature {
            signature: Signature::Pattern(pattern),
            ..
        } => pattern.value.clone(),
        other => panic!("expected a pattern locator, got {other:?}"),
    }
}

fn options_in(variant: &VariantDef) -> (Vec<Place>, i64, Matches, bool) {
    match &variant.locator {
        Locator::Signature {
            area,
            offset,
            matches,
            skip_unmatched,
            ..
        } => (area.clone(), *offset, *matches, *skip_unmatched),
        other => panic!("expected a signature locator, got {other:?}"),
    }
}

fn address_in(variant: &VariantDef) -> u64 {
    match &variant.locator {
        Locator::Address(address) => address.value,
        other => panic!("expected an address locator, got {other:?}"),
    }
}

fn assert_on(src: &str, span: &Range<usize>, line: &str) {
    let whole = range_of(src, line);
    assert!(
        span.start == whole.start && span.end <= whole.end && !span.is_empty(),
        "span {span:?} ({:?}) does not start the line {line:?} at {whole:?}",
        src.get(span.clone())
    );
}

fn assert_variant_key(src: &str, span: &Range<usize>, arch: &str) {
    let quoted = arch.contains('.');
    let name = if quoted {
        format!("\"{arch}\"")
    } else {
        arch.to_owned()
    };
    let header = range_of(src, &format!("[p.{name}]"));
    let outer = header.start + 3..header.start + 3 + name.len();
    let inner = outer.start + usize::from(quoted)..outer.end - usize::from(quoted);
    assert!(
        *span == outer || *span == inner,
        "span {span:?} ({:?}) is not the key of variant {arch:?} at {outer:?}",
        src.get(span.clone())
    );
}

#[test]
fn parse_reads_a_patch_without_variants_as_one_variant() {
    let plain = def(&doc(&[SIG, DATA]));
    let with_arch = def(&doc(&[ARCH, SIG, DATA]));

    assert_eq!(variant_archs(&plain), [None]);
    assert_eq!(variant_archs(&with_arch), [Some(Arch::Arm64)]);
}

#[test]
fn parse_reads_each_variant_table_in_file_order() {
    let src = variant_doc(
        &["description = \"shared\""],
        &[
            ("x86_64", &[SIG, "data = \"01\""]),
            ("arm64", &[SIG, "data = \"02\""]),
        ],
    );
    let patch = def(&src);

    assert_eq!(patch.name.value, "p");
    assert_eq!(patch.description.as_deref(), Some("shared"));
    assert_eq!(
        variant_archs(&patch),
        [Some(Arch::X86_64), Some(Arch::Arm64)]
    );
    assert_eq!(data_in(&patch.variants[0]), [0x01]);
    assert_eq!(data_in(&patch.variants[1]), [0x02]);
}

#[test]
fn parse_reads_every_arch_value_as_a_variant_key() {
    let variants: Vec<_> = ALL_ARCHS
        .iter()
        .map(|(_, spelling)| (*spelling, [].as_slice()))
        .collect();
    let patch = def(&variant_doc(&[SIG, DATA], &variants));

    assert_eq!(variant_archs(&patch), ALL_ARCHS.map(|(arch, _)| Some(arch)));
}

#[test]
fn parse_reads_a_quoted_subtype_next_to_its_family_variant() {
    let patch = def(&variant_doc(
        &[SIG, DATA],
        &[
            ("arm64e", &["data = \"01\""]),
            ("arm64e.x1", &["data = \"02\""]),
        ],
    ));

    assert_eq!(
        variant_archs(&patch),
        [Some(Arch::Arm64e), Some(Arch::Arm64eX1)]
    );
    assert_eq!(data_in(&patch.variants[1]), [0x02]);
}

#[test]
fn parse_gives_an_empty_variant_the_shared_keys() {
    let src = variant_doc(
        &[
            "segment = \"__TEXT,__text\"",
            SIG,
            "offset = 4",
            DATA,
            "matches = 2",
            "skip_unmatched = true",
            "expect = \"aa\"",
        ],
        &[("arm64", &[]), ("x86_64", &[])],
    );
    let patch = def(&src);

    assert_eq!(patch.variants.len(), 2);
    for variant in &patch.variants {
        assert_eq!(pattern_in(variant), "{48 89}");
        assert_eq!(
            options_in(variant),
            (
                vec![Place::Section("__TEXT".into(), "__text".into())],
                4,
                Matches::Exactly(2),
                true
            )
        );
        assert_eq!(data_in(variant), [0x90]);
        assert_eq!(
            variant.expect.as_ref().map(|e| &e.value),
            Some(&Value::Inline(vec![0xaa]))
        );
    }
}

#[test]
fn parse_lets_a_variant_override_the_shared_signature_and_data() {
    let src = variant_doc(
        &[SIG, DATA],
        &[
            ("arm64", &["signature = \"01 02\"", "data = \"03\""]),
            ("x86_64", &[]),
        ],
    );
    let patch = def(&src);

    assert_eq!(pattern_in(&patch.variants[0]), "{01 02}");
    assert_eq!(data_in(&patch.variants[0]), [0x03]);
    assert_eq!(pattern_in(&patch.variants[1]), "{48 89}");
    assert_eq!(data_in(&patch.variants[1]), [0x90]);
}

#[test]
fn parse_lets_a_variant_override_each_locator_option() {
    let src = variant_doc(
        &[
            "segment = \"__TEXT\"",
            SIG,
            "offset = 4",
            DATA,
            "matches = 2",
            "skip_unmatched = false",
        ],
        &[
            (
                "arm64",
                &[
                    "segment = \"__DATA\"",
                    "offset = -8",
                    "matches = \"first\"",
                    "skip_unmatched = true",
                ],
            ),
            ("x86_64", &[]),
        ],
    );
    let patch = def(&src);

    assert_eq!(
        options_in(&patch.variants[0]),
        (
            vec![Place::Segment("__DATA".into())],
            -8,
            Matches::First,
            true
        )
    );
    assert_eq!(
        options_in(&patch.variants[1]),
        (
            vec![Place::Segment("__TEXT".into())],
            4,
            Matches::Exactly(2),
            false
        )
    );
}

#[test]
fn parse_keeps_the_shared_options_a_variant_does_not_name() {
    let src = variant_doc(
        &[
            "segment = \"__TEXT\"",
            SIG,
            "offset = 4",
            DATA,
            "matches = 2",
        ],
        &[("arm64", &["matches = 1"])],
    );
    let patch = def(&src);

    assert_eq!(
        options_in(&patch.variants[0]),
        (
            vec![Place::Segment("__TEXT".into())],
            4,
            Matches::Exactly(1),
            false
        )
    );
}

#[test]
fn parse_lets_a_variant_override_the_shared_expect() {
    let src = variant_doc(
        &[ARCH_FREE_ADDRESS, DATA, "expect = \"aa\""],
        &[("arm64", &["expect = \"bb\""]), ("x86_64", &[])],
    );
    let patch = def(&src);

    let expect = |i: usize| patch.variants[i].expect.as_ref().map(|e| e.value.clone());
    assert_eq!(expect(0), Some(Value::Inline(vec![0xbb])));
    assert_eq!(expect(1), Some(Value::Inline(vec![0xaa])));
}

const ARCH_FREE_ADDRESS: &str = "address = 4096";

#[test]
fn parse_accepts_a_variant_that_only_adds_an_expect() {
    let src = variant_doc(
        &[ARCH_FREE_ADDRESS, DATA],
        &[("arm64", &["expect = \"aa\""]), ("x86_64", &[])],
    );
    let patch = def(&src);

    assert!(patch.variants[0].expect.is_some());
    assert!(patch.variants[1].expect.is_none());
}

#[test]
fn parse_accepts_variants_that_carry_every_key_themselves() {
    let src = variant_doc(
        &[],
        &[
            ("arm64", &[SIG, DATA]),
            ("x86_64", &["signature = \"01\"", "asm = \"nop\""]),
        ],
    );
    let patch = def(&src);

    assert!(matches!(patch.variants[0].content, Content::Data(_)));
    assert!(matches!(patch.variants[1].content, Content::Asm(_)));
}

#[test]
fn parse_allows_every_variant_to_override_every_shared_key() {
    let src = variant_doc(
        &[SIG, DATA, "offset = 1"],
        &[
            (
                "arm64",
                &["signature = \"01\"", "data = \"02\"", "offset = 2"],
            ),
            (
                "x86_64",
                &["signature = \"03\"", "data = \"04\"", "offset = 3"],
            ),
        ],
    );
    let patch = def(&src);

    assert_eq!(options_in(&patch.variants[0]).1, 2);
    assert_eq!(options_in(&patch.variants[1]).1, 3);
}

#[test]
fn parse_mixes_signature_and_address_variants_of_one_patch() {
    let src = variant_doc(
        &[DATA],
        &[
            ("arm64", &["address = 4096"]),
            ("x86_64", &[SIG, "segment = \"__TEXT\""]),
        ],
    );
    let patch = def(&src);

    assert_eq!(address_in(&patch.variants[0]), 4096);
    assert_eq!(pattern_in(&patch.variants[1]), "{48 89}");
}

#[test]
fn parse_reads_variants_written_as_inline_tables() {
    let src = "\
[p]
signature = \"48 89\"
data = \"90\"
arm64 = { data = \"01\" }
\"arm64e.x1\" = { signature = \"02\" }
x86_64 = {}
";
    let patch = def(src);

    assert_eq!(
        variant_archs(&patch),
        [Some(Arch::Arm64), Some(Arch::Arm64eX1), Some(Arch::X86_64)]
    );
    assert_eq!(data_in(&patch.variants[0]), [0x01]);
    assert_eq!(pattern_in(&patch.variants[1]), "{02}");
    assert_eq!(data_in(&patch.variants[2]), [0x90]);
}

#[test]
fn parse_reads_variants_of_a_patch_written_as_one_inline_table() {
    let src =
        "p = { signature = \"48 89\", data = \"90\", arm64 = { data = \"01\" }, x86_64 = {} }\n";
    let patch = def(src);

    assert_eq!(
        variant_archs(&patch),
        [Some(Arch::Arm64), Some(Arch::X86_64)]
    );
    assert_eq!(data_in(&patch.variants[0]), [0x01]);
    assert_eq!(data_in(&patch.variants[1]), [0x90]);
}

#[test]
fn parse_reads_a_variant_written_with_dotted_keys() {
    let src = "[p]\nsignature = \"48 89\"\ndata = \"90\"\narm64.data = \"01\"\n";
    let patch = def(src);

    assert_eq!(variant_archs(&patch), [Some(Arch::Arm64)]);
    assert_eq!(data_in(&patch.variants[0]), [0x01]);
}

#[test]
fn parse_reads_a_patch_named_like_an_arch_as_a_patch() {
    let src = "[arm64]\nsignature = \"48 89\"\ndata = \"90\"\n";
    let patch = def(src);

    assert_eq!(patch.name.value, "arm64");
    assert_eq!(variant_archs(&patch), [None]);
}

#[test]
fn parse_reads_variant_and_plain_patches_of_one_file_in_order() {
    let src = "\
[a]
signature = \"01\"
data = \"02\"

[a.arm64]

[a.x86_64]

[b]
arch = \"arm64\"
signature = \"03\"
data = \"04\"
";
    let config = ok(src);

    assert_eq!(config.patches.len(), 2);
    assert_eq!(
        variant_archs(&config.patches[0]),
        [Some(Arch::Arm64), Some(Arch::X86_64)]
    );
    assert_eq!(variant_archs(&config.patches[1]), [Some(Arch::Arm64)]);
}

#[test]
fn parse_parses_a_shared_asm_once_where_it_is_written() {
    let src = variant_doc(&[SIG, "asm = \"nop\""], &[("arm64", &[]), ("x86_64", &[])]);
    let patch = def(&src);

    let asm = |i: usize| match &patch.variants[i].content {
        Content::Asm(Value::Inline(asm)) => asm.clone(),
        other => panic!("expected inline asm, got {other:?}"),
    };
    assert_eq!(asm(0), asm(1));
    assert_eq!(text(&src, &asm(0)), "\"nop\"");
    assert_within(&src, &asm(0).span, "asm = \"nop\"");
}

#[test]
fn parse_accepts_a_shared_address_without_a_top_arch() {
    let src = variant_doc(
        &[ARCH_FREE_ADDRESS, DATA],
        &[("arm64", &[]), ("x86_64", &[])],
    );
    let patch = def(&src);

    assert_eq!(address_in(&patch.variants[0]), 4096);
    assert_eq!(address_in(&patch.variants[1]), 4096);
}

#[test]
fn parse_reports_a_bad_shared_value_once_without_a_variant() {
    let src = variant_doc(&[SIG, "data = \"zz\""], &[("arm64", &[]), ("x86_64", &[])]);
    let error = single_error(&src);

    assert!(matches!(error.kind, Kind::BadHex { key: "data", .. }));
    assert_eq!(error.variant, None);
    assert_within(&src, &error.span, "data = \"zz\"");
}

#[test]
fn parse_reports_a_bad_value_inside_a_variant_at_that_value() {
    let src = variant_doc(
        &[SIG, DATA],
        &[("arm64", &["matches = 0"]), ("x86_64", &[])],
    );
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::ZeroMatches);
    assert_within(&src, &error.span, "matches = 0");
}

#[test]
fn parse_reports_the_same_bad_value_of_two_variants_twice() {
    let src = variant_doc(
        &[SIG, DATA],
        &[("arm64", &["matches = 0"]), ("x86_64", &["matches = 0"])],
    );
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().all(|e| e.kind == Kind::ZeroMatches));
    assert_ne!(errors[0].span, errors[1].span);
}

#[test]
fn parse_reports_an_unknown_key_inside_a_variant_at_the_key() {
    let src = variant_doc(&[SIG, DATA], &[("arm64", &["colour = \"red\""])]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::UnknownKey("colour".into()));
    assert_key_span(&src, &error.span, "colour");
}

#[test]
fn parse_reports_a_table_inside_a_variant_as_an_unknown_key() {
    let src = format!("{}\n[p.x86_64.colour]\n", variant_doc(&[SIG, DATA], &[]));
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::UnknownKey("colour".into()));
    assert_key_span(&src, &error.span, "colour");
}

#[test]
fn parse_reports_a_table_that_is_no_arch_as_an_unknown_variant() {
    for name in ["arm32", "colour", "ARM64", "arm64e_x1"] {
        let src = format!("{}\n[p.{name}]\n", doc(&[SIG, DATA]));
        let error = single_error(&src);

        assert_eq!(error.kind, Kind::UnknownVariant(name.into()), "{name}");
        assert_eq!(error.variant, None, "{name}");
        assert_key_span(&src, &error.span, name);
    }
}

#[test]
fn parse_reports_an_inline_table_that_is_no_arch_as_an_unknown_variant() {
    let src = "[p]\nsignature = \"48 89\"\ndata = \"90\"\narm32 = { data = \"01\" }\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::UnknownVariant("arm32".into()));
    assert_key_span(src, &error.span, "arm32");
}

#[test]
fn parse_reports_an_unknown_variant_next_to_good_ones() {
    let src = format!(
        "{}\n[p.arm32]\ndata = \"01\"\n",
        variant_doc(&[SIG, DATA], &[("arm64", &[])])
    );
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::UnknownVariant("arm32".into()));
}

#[test]
fn parse_reports_an_arch_named_key_that_is_no_table() {
    for (_, spelling) in ALL_ARCHS {
        for literal in ["5", "\"text\"", "[\"a\"]", "true"] {
            let line = format!("\"{spelling}\" = {literal}");
            let src = doc(&[SIG, DATA, &line]);
            let error = single_error(&src);

            assert!(
                matches!(
                    error.kind,
                    Kind::WrongType { key, expected: "a table" } if key == spelling
                ),
                "{line}: {:?}",
                error.kind
            );
            assert_eq!(error.variant, None, "{line}");
            assert_within(&src, &error.span, &line);
        }
    }
}

#[test]
fn parse_reports_an_unquoted_subtype_at_the_nested_table() {
    let src = format!("{}\n[p.arm64e.x1]\n", doc(&[SIG, DATA]));
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::SubtypeNeedsQuotes);
    assert_eq!(error.variant, None);
    assert_key_span(&src, &error.span, "x1");
}

#[test]
fn parse_reports_an_unquoted_subtype_next_to_its_family_variant() {
    let src = format!(
        "{}\n[p.arm64e.x1]\ndata = \"02\"\n",
        variant_doc(&[SIG, DATA], &[("arm64e", &["data = \"01\""])])
    );
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::SubtypeNeedsQuotes);
    assert_key_span(&src, &error.span, "x1");
}

#[test]
fn parse_reports_an_unquoted_subtype_written_as_inline_tables() {
    let src = "[p]\nsignature = \"48 89\"\ndata = \"90\"\narm64e = { x1 = { data = \"01\" } }\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::SubtypeNeedsQuotes);
    assert_key_span(src, &error.span, "x1");
}

#[test]
fn parse_reports_a_top_arch_in_a_patch_with_variants_at_the_arch_key() {
    let src = variant_doc(&[ARCH, SIG, DATA], &[("arm64", &[]), ("x86_64", &[])]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::ArchWithVariants);
    assert_eq!(error.variant, None);
    assert_on(&src, &error.span, ARCH);
    assert_key_span(&src, &error.span, "arch");
}

#[test]
fn parse_reports_a_top_arch_next_to_an_inline_variant() {
    let src = "[p]\narch = \"arm64\"\nsignature = \"48 89\"\ndata = \"90\"\narm64 = {}\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::ArchWithVariants);
    assert_key_span(src, &error.span, "arch");
}

#[test]
fn parse_reports_an_arch_inside_a_variant_at_the_arch_key() {
    for line in [ARCH, "arch = \"x86_64\""] {
        let src = variant_doc(&[SIG, DATA], &[("arm64", &[line])]);
        let error = single_error(&src);

        assert_eq!(error.kind, Kind::ArchInVariant, "{line}");
        assert_on(&src, &error.span, line);
        assert_key_span(&src, &error.span, "arch");
    }
}

#[test]
fn parse_reports_a_top_arch_and_a_variant_arch_separately() {
    let src = variant_doc(&[ARCH, SIG, DATA], &[("x86_64", &["arch = \"x86_64\""])]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().any(|e| e.kind == Kind::ArchWithVariants));
    assert!(errors.iter().any(|e| e.kind == Kind::ArchInVariant));
}

#[test]
fn parse_reports_a_description_inside_a_variant_at_the_key() {
    let line = "description = \"mine\"";
    let src = variant_doc(&[SIG, DATA], &[("arm64", &[line]), ("x86_64", &[])]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::DescriptionInVariant);
    assert_on(&src, &error.span, line);
    assert_key_span(&src, &error.span, "description");
}

#[test]
fn parse_reports_a_missing_locator_of_one_variant_at_its_key() {
    let src = variant_doc(&[DATA], &[("arm64", &[SIG]), ("x86_64", &[])]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::MissingLocator);
    assert_eq!(error.variant, Some(Arch::X86_64));
    assert_variant_key(&src, &error.span, "x86_64");
}

#[test]
fn parse_reports_a_missing_content_of_one_variant_at_its_key() {
    let src = variant_doc(&[SIG], &[("arm64", &[DATA]), ("arm64e.x1", &[])]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::MissingContent);
    assert_eq!(error.variant, Some(Arch::Arm64eX1));
    assert_variant_key(&src, &error.span, "arm64e.x1");
}

#[test]
fn parse_reports_both_missing_keys_of_a_bare_variant() {
    let src = variant_doc(&[], &[("arm64", &[SIG, DATA]), ("x86_64", &[])]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    for kind in [Kind::MissingLocator, Kind::MissingContent] {
        let error = errors
            .iter()
            .find(|e| e.kind == kind)
            .unwrap_or_else(|| panic!("no {kind:?} in {errors:?}"));
        assert_eq!(error.variant, Some(Arch::X86_64));
        assert_variant_key(&src, &error.span, "x86_64");
    }
}

#[test]
fn parse_reports_a_missing_key_once_per_variant_that_lacks_it() {
    let src = variant_doc(&[DATA], &[("arm64", &[]), ("x86_64", &[])]);
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().all(|e| e.kind == Kind::MissingLocator));
    let mut variants: Vec<_> = errors.iter().map(|e| e.variant).collect();
    variants.sort_by_key(|v| v.map(|a| a.to_string()));
    assert_eq!(variants, [Some(Arch::Arm64), Some(Arch::X86_64)]);
    for error in &errors {
        assert_variant_key(&src, &error.span, &error.variant.unwrap().to_string());
    }
}

#[test]
fn parse_reports_a_shared_signature_and_a_variant_address_as_a_locator_conflict() {
    let line = "address = 4096";
    let src = variant_doc(&[SIG, DATA], &[("arm64", &[line]), ("x86_64", &[])]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::LocatorConflict);
    assert_eq!(error.variant, Some(Arch::Arm64));
    assert_on(&src, &error.span, line);
}

#[test]
fn parse_reports_a_shared_address_and_a_variant_signature_as_a_locator_conflict() {
    let src = variant_doc(
        &[ARCH_FREE_ADDRESS, DATA],
        &[("arm64", &[SIG]), ("x86_64", &[])],
    );
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::LocatorConflict);
    assert_eq!(error.variant, Some(Arch::Arm64));
    assert_on(&src, &error.span, SIG);
}

#[test]
fn parse_reports_both_locators_of_one_variant_at_the_second_key() {
    let src = variant_doc(&[DATA], &[("x86_64", &[SIG, "address = 4096"])]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::LocatorConflict);
    assert_eq!(error.variant, Some(Arch::X86_64));
    assert_on(&src, &error.span, "address = 4096");
}

#[test]
fn parse_reports_a_shared_data_and_a_variant_asm_as_a_content_conflict() {
    let line = "asm = \"nop\"";
    let src = variant_doc(&[SIG, DATA], &[("arm64", &[line]), ("x86_64", &[])]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::ContentConflict);
    assert_eq!(error.variant, Some(Arch::Arm64));
    assert_on(&src, &error.span, line);
}

#[test]
fn parse_reports_a_shared_asm_and_a_variant_data_as_a_content_conflict() {
    let src = variant_doc(
        &[SIG, "asm = \"nop\""],
        &[("arm64", &[DATA]), ("x86_64", &[])],
    );
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::ContentConflict);
    assert_eq!(error.variant, Some(Arch::Arm64));
    assert_on(&src, &error.span, DATA);
}

#[test]
fn parse_reports_data_and_asm_of_one_variant_at_the_second_key() {
    let src = variant_doc(&[SIG], &[("arm64", &[DATA, "asm = \"nop\""])]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::ContentConflict);
    assert_eq!(error.variant, Some(Arch::Arm64));
    assert_on(&src, &error.span, "asm = \"nop\"");
}

#[test]
fn parse_reports_a_shared_option_that_a_variant_address_excludes_at_the_shared_key() {
    let cases = [
        ("offset", "offset = 4"),
        ("segment", "segment = \"__TEXT\""),
        ("matches", "matches = \"first\""),
        ("skip_unmatched", "skip_unmatched = true"),
    ];
    for (key, line) in cases {
        let src = variant_doc(
            &[DATA, line],
            &[("arm64", &["address = 4096"]), ("x86_64", &[SIG])],
        );
        let error = single_error(&src);

        assert_eq!(error.kind, Kind::AddressExcludes(key), "{line}");
        assert_eq!(error.variant, Some(Arch::Arm64), "{line}");
        assert_on(&src, &error.span, line);
    }
}

#[test]
fn parse_reports_a_shared_option_once_per_address_variant() {
    let line = "segment = \"__TEXT\"";
    let src = variant_doc(
        &[DATA, line],
        &[
            ("arm64", &["address = 4096"]),
            ("x86_64", &["address = 8192"]),
        ],
    );
    let errors = errs(&src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    for error in &errors {
        assert_eq!(error.kind, Kind::AddressExcludes("segment"));
        assert_on(&src, &error.span, line);
    }
    let mut variants: Vec<_> = errors.iter().map(|e| e.variant).collect();
    variants.sort_by_key(|v| v.map(|a| a.to_string()));
    assert_eq!(variants, [Some(Arch::Arm64), Some(Arch::X86_64)]);
}

#[test]
fn parse_reports_an_option_of_an_address_variant_at_its_own_key() {
    let src = variant_doc(&[DATA], &[("arm64", &["address = 4096", "offset = 4"])]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::AddressExcludes("offset"));
    assert_eq!(error.variant, Some(Arch::Arm64));
    assert_on(&src, &error.span, "offset = 4");
}

#[test]
fn parse_reports_an_option_of_a_variant_under_a_shared_address_at_its_own_key() {
    let line = "segment = \"__TEXT\"";
    let src = variant_doc(
        &[ARCH_FREE_ADDRESS, DATA],
        &[("arm64", &[line]), ("x86_64", &[])],
    );
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::AddressExcludes("segment"));
    assert_eq!(error.variant, Some(Arch::Arm64));
    assert_on(&src, &error.span, line);
}

#[test]
fn parse_keeps_the_shared_options_for_the_signature_variants_of_a_mixed_patch() {
    let src = variant_doc(
        &[DATA, "segment = \"__TEXT\""],
        &[("arm64", &[SIG]), ("x86_64", &[SIG])],
    );
    let patch = def(&src);

    assert_eq!(
        options_in(&patch.variants[0]).0,
        [Place::Segment("__TEXT".into())]
    );
}

#[test]
fn parse_reports_the_errors_of_several_patches_with_variants() {
    let src = "\
[a]
data = \"01\"

[a.arm64]

[b]
signature = \"02\"
data = \"03\"

[b.arm32]

[c]
signature = \"04\"
data = \"05\"
";
    let errors = errs(src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    let lines: Vec<_> = errors
        .iter()
        .map(|e| src[..e.span.start].matches('\n').count() + 1)
        .collect();
    assert_eq!(lines, [4, 10]);
    assert_eq!(errors[0].kind, Kind::MissingLocator);
    assert_eq!(errors[1].kind, Kind::UnknownVariant("arm32".into()));
}

#[test]
fn parse_reports_an_invalid_top_arch_beside_variants_only_as_a_top_arch() {
    let src = variant_doc(
        &["arch = \"arm32\"", SIG, DATA],
        &[("arm64", &[]), ("x86_64", &[])],
    );
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::ArchWithVariants);
    assert_key_span(&src, &error.span, "arch");
}

fn composite_doc(lines: &[&str]) -> String {
    format!("[c]\n{}\n", lines.join("\n"))
}

fn composite_of(src: &str) -> CompositeDef {
    let mut config = ok(src);
    assert!(config.patches.is_empty(), "leaves of {src:?}");
    assert_eq!(config.composites.len(), 1, "composites of {src:?}");
    config.composites.remove(0)
}

fn child_names(composite: &CompositeDef) -> Vec<&str> {
    composite
        .children
        .iter()
        .map(|child| match &child.value {
            Reference::Local(name) => name.as_str(),
            other => panic!("expected a local child, got {other:?}"),
        })
        .collect()
}

fn local(name: &str) -> Reference {
    Reference::Local(name.to_owned())
}

fn qualified_ref(file: &str, name: &str) -> Reference {
    Reference::Qualified(Qualified {
        file: PathBuf::from(file),
        name: name.to_owned(),
    })
}

fn children_of(composite: &CompositeDef) -> Vec<Reference> {
    composite.children.iter().map(|c| c.value.clone()).collect()
}

fn composite_errors(lines: &[&str]) -> (String, Vec<ConfigError>) {
    let src = composite_doc(lines);
    let errors = errs(&src);
    (src, errors)
}

fn composite_error(lines: &[&str]) -> (String, ConfigError) {
    let src = composite_doc(lines);
    let error = single_error(&src);
    (src, error)
}

#[test]
fn parse_reads_a_composite_with_its_children_in_list_order() {
    let src = composite_doc(&[r#"patches = ["zeta", "alpha", "mid"]"#]);
    let composite = composite_of(&src);

    assert_eq!(composite.name.value, "c");
    assert_key_span(&src, &composite.name.span, "c");
    assert_eq!(composite.description, None);
    assert_eq!(child_names(&composite), ["zeta", "alpha", "mid"]);
    for (child, name) in composite.children.iter().zip(["zeta", "alpha", "mid"]) {
        assert_value_span(&src, &child.span, &format!("\"{name}\""));
    }
}

#[test]
fn parse_reads_a_composite_description() {
    let src = composite_doc(&[r#"description = "Both fixes""#, r#"patches = ["a"]"#]);
    let composite = composite_of(&src);

    assert_eq!(composite.description.as_deref(), Some("Both fixes"));
    assert_eq!(child_names(&composite), ["a"]);
}

#[test]
fn parse_reads_a_description_after_the_patches_key() {
    let src = composite_doc(&[r#"patches = ["a"]"#, r#"description = "late""#]);
    let composite = composite_of(&src);

    assert_eq!(composite.description.as_deref(), Some("late"));
}

#[test]
fn parse_reads_a_multiline_patches_array_with_a_trailing_comma_and_comments() {
    let src = "[c]\npatches = [\n    \"a\", # first\n    \"b\",\n    \"c\",\n]\n";
    let composite = composite_of(src);

    assert_eq!(child_names(&composite), ["a", "b", "c"]);
    assert_value_span(src, &composite.children[1].span, "\"b\"");
    assert_value_span(src, &composite.children[2].span, "\"c\"");
}

#[test]
fn parse_reads_a_composite_with_a_single_child() {
    let composite = composite_of(&composite_doc(&[r#"patches = ["only"]"#]));

    assert_eq!(child_names(&composite), ["only"]);
}

#[test]
fn parse_reads_a_composite_with_dashes_in_the_name_and_children() {
    let src = "[hot-fix_1]\npatches = [\"no-op_1\", \"retry-limit\"]\n";
    let composite = composite_of(src);

    assert_eq!(composite.name.value, "hot-fix_1");
    assert_eq!(child_names(&composite), ["no-op_1", "retry-limit"]);
}

#[test]
fn parse_reads_a_composite_written_as_an_inline_table() {
    let src = "c = { description = \"d\", patches = [\"a\", \"b\"] }\n";
    let composite = composite_of(src);

    assert_eq!(composite.name.value, "c");
    assert_key_span(src, &composite.name.span, "c");
    assert_eq!(composite.description.as_deref(), Some("d"));
    assert_eq!(child_names(&composite), ["a", "b"]);
}

#[test]
fn parse_keeps_the_spans_of_children_with_multibyte_text_around_them() {
    let src = "[c]\ndescription = \"caffè ☕\"\npatches = [\"é_a\", \"b\"]\n";
    let composite = composite_of(src);

    assert_eq!(composite.description.as_deref(), Some("caffè ☕"));
    assert_value_span(src, &composite.children[0].span, "\"é_a\"");
    assert_value_span(src, &composite.children[1].span, "\"b\"");
}

#[test]
fn parse_does_not_check_that_a_child_exists_or_that_composites_nest_sanely() {
    let src = "[a]\npatches = [\"a\", \"missing\", \"b\"]\n\n[b]\npatches = [\"a\"]\n";
    let config = ok(src);

    assert!(config.patches.is_empty());
    assert_eq!(config.composites.len(), 2);
    assert_eq!(child_names(&config.composites[0]), ["a", "missing", "b"]);
}

#[test]
fn parse_returns_composites_apart_from_patches_each_in_file_order() {
    let src = "\
[leaf_one]
signature = \"01\"
data = \"02\"

[zeta]
patches = [\"leaf_one\"]

[leaf_two]
signature = \"03\"
data = \"04\"

[alpha]
description = \"second composite\"
patches = [\"zeta\", \"leaf_two\"]

[leaf_three]
signature = \"05\"
data = \"06\"
";
    let config = ok(src);

    let leaves: Vec<_> = config
        .patches
        .iter()
        .map(|p| p.name.value.as_str())
        .collect();
    assert_eq!(leaves, ["leaf_one", "leaf_two", "leaf_three"]);
    let composites: Vec<_> = config
        .composites
        .iter()
        .map(|c| c.name.value.as_str())
        .collect();
    assert_eq!(composites, ["zeta", "alpha"]);
    for composite in &config.composites {
        assert_eq!(text(src, &composite.name), composite.name.value);
    }
    assert_eq!(
        config.composites[1].description.as_deref(),
        Some("second composite")
    );
}

#[test]
fn parse_gives_a_document_without_composites_an_empty_composite_list() {
    assert!(ok(&doc(&[SIG, DATA])).composites.is_empty());
    assert!(ok("").composites.is_empty());
}

#[test]
fn parse_reads_a_table_without_patches_as_a_leaf() {
    let src = "[p]\ndescription = \"just text\"\n";
    let errors = errs(src);

    let kinds: Vec<_> = errors.iter().map(|e| e.kind.clone()).collect();
    assert_eq!(kinds, [Kind::MissingLocator, Kind::MissingContent]);
    assert!(
        errors
            .iter()
            .all(|e| !matches!(e.kind, Kind::CompositeKey(_) | Kind::Empty("patches")))
    );
}

#[test]
fn parse_reads_a_table_with_patches_beside_settings_in_the_same_file() {
    let src = "rules = \"rules.yar\"\ndata = \"blobs\"\n\n[c]\npatches = [\"a\"]\n";
    let config = ok(src);

    assert_eq!(config.composites.len(), 1);
    assert!(config.settings.rules.is_some());
    assert!(config.settings.data.is_some());
}

#[test]
fn parse_reports_a_reserved_name_before_reading_it_as_a_composite() {
    for name in ["rules", "data", "include"] {
        let src = format!("[{name}]\npatches = [\"a\"]\n");
        let error = single_error(&src);

        assert_eq!(error.kind, Kind::ReservedName(name.into()), "[{name}]");
        assert_eq!(error.span, table_key(&src, name), "[{name}]");
    }
}

#[test]
fn parse_does_not_read_a_top_level_patches_key_as_a_composite() {
    let src = "patches = [\"a\"]\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::NotATable("patches".into()));
    assert_key_span(src, &error.span, "patches");
}

#[test]
fn parse_reports_every_foreign_key_of_a_composite_at_its_key() {
    let (src, errors) = composite_errors(&[
        r#"patches = ["a"]"#,
        r#"signature = "48""#,
        r#"data = "90""#,
        "bogus = 1",
        "arch = \"arm64\"",
    ]);

    assert_eq!(errors.len(), 4, "{errors:?}");
    for (error, key) in errors.iter().zip(["signature", "data", "bogus", "arch"]) {
        assert_eq!(error.kind, Kind::CompositeKey(key.into()), "{key}");
        assert_key_span(&src, &error.span, key);
        assert_eq!(error.variant, None, "{key}");
    }
}

#[test]
fn parse_reports_a_foreign_key_that_comes_before_patches() {
    let (src, error) = composite_error(&["signature = \"48\"", r#"patches = ["a"]"#]);

    assert_eq!(error.kind, Kind::CompositeKey("signature".into()));
    assert_key_span(&src, &error.span, "signature");
}

#[test]
fn parse_reports_a_sub_table_of_a_composite_as_a_foreign_key() {
    let src = "[c]\npatches = [\"a\"]\n\n[c.arm64]\ndata = \"90\"\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::CompositeKey("arm64".into()));
    assert_key_span(src, &error.span, "arm64");
    assert_eq!(error.variant, None);
}

#[test]
fn parse_reports_an_inline_table_inside_a_composite_as_a_foreign_key() {
    let (src, error) = composite_error(&[r#"patches = ["a"]"#, "extra = { x = 1 }"]);

    assert_eq!(error.kind, Kind::CompositeKey("extra".into()));
    assert_key_span(&src, &error.span, "extra");
}

#[test]
fn parse_reports_a_patch_option_that_a_leaf_would_accept_as_a_composite_key() {
    for key in [
        "arch",
        "matches",
        "offset",
        "expect",
        "segment",
        "skip_unmatched",
    ] {
        let line = format!("{key} = 1");
        let (src, errors) = composite_errors(&[r#"patches = ["a"]"#, &line]);

        assert_eq!(errors.len(), 1, "{key}: {errors:?}");
        assert_eq!(errors[0].kind, Kind::CompositeKey(key.into()), "{key}");
        assert_key_span(&src, &errors[0].span, key);
    }
}

#[test]
fn parse_reports_patches_that_is_not_an_array_at_its_value() {
    let expected = "an array of patch names";
    let cases = ["\"a\"", "5", "true", "{ a = 1 }", "1.5"];
    for literal in cases {
        let line = format!("patches = {literal}");
        let (src, error) = composite_error(&[&line]);

        assert_eq!(
            error.kind,
            Kind::WrongType {
                key: "patches",
                expected
            },
            "{literal}"
        );
        assert_eq!(&src[error.span.clone()], literal, "{literal}");
        assert_eq!(error.variant, None);
    }
}

#[test]
fn parse_reports_an_entry_that_is_not_a_string_at_the_entry() {
    let expected = "an array of patch names";
    for literal in ["1", "true", "[\"b\"]", "{ n = \"b\" }", "2.5"] {
        let line = format!("patches = [\"a\", {literal}, \"c\"]");
        let (src, error) = composite_error(&[&line]);

        assert_eq!(
            error.kind,
            Kind::WrongType {
                key: "patches",
                expected
            },
            "{literal}"
        );
        assert_eq!(&src[error.span.clone()], literal, "{literal}");
    }
}

#[test]
fn parse_reports_every_entry_that_is_not_a_string() {
    let (src, errors) = composite_errors(&[r#"patches = [1, "a", true]"#]);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert_eq!(&src[errors[0].span.clone()], "1");
    assert_eq!(&src[errors[1].span.clone()], "true");
    for error in &errors {
        assert_eq!(
            error.kind,
            Kind::WrongType {
                key: "patches",
                expected: "an array of patch names"
            }
        );
    }
}

#[test]
fn parse_reports_an_empty_patches_array_at_the_array() {
    let (src, error) = composite_error(&["patches = []"]);

    assert_eq!(error.kind, Kind::Empty("patches"));
    assert_eq!(&src[error.span.clone()], "[]");
    assert_eq!(error.variant, None);
}

#[test]
fn parse_reports_an_empty_multiline_patches_array() {
    let src = "[c]\npatches = [\n  # nothing yet\n]\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::Empty("patches"));
    assert!(
        src[error.span.clone()].starts_with('['),
        "{:?}",
        &src[error.span.clone()]
    );
}

#[test]
fn parse_reports_a_repeated_entry_at_the_later_one() {
    let src = "[c]\npatches = [\"a\", \"b\", \"a\"]\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::ChildTwice("a".into()));
    let later = src.rfind("\"a\"").unwrap();
    assert!(
        error.span == (later..later + 3) || error.span == (later + 1..later + 2),
        "{:?}",
        error.span
    );
    assert_eq!(error.variant, None);
}

#[test]
fn parse_reports_an_entry_repeated_twice_once_per_later_copy() {
    let src = "[c]\npatches = [\"a\", \"a\", \"a\"]\n";
    let errors = errs(src);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(
        errors
            .iter()
            .all(|e| e.kind == Kind::ChildTwice("a".into()))
    );
    assert!(errors[0].span.start < errors[1].span.start);
    let first_copy = src.find("\"a\"").unwrap();
    assert!(errors.iter().all(|e| e.span.start > first_copy + 2));
}

#[test]
fn parse_reports_each_repeated_name_of_a_list() {
    let (_, errors) = composite_errors(&[r#"patches = ["a", "b", "b", "a"]"#]);

    let kinds: Vec<_> = errors.iter().map(|e| e.kind.clone()).collect();
    assert_eq!(
        kinds,
        [Kind::ChildTwice("b".into()), Kind::ChildTwice("a".into())]
    );
}

#[test]
fn parse_accepts_names_that_differ_only_by_case_as_distinct_children() {
    let composite = composite_of(&composite_doc(&[r#"patches = ["a", "A"]"#]));

    assert_eq!(child_names(&composite), ["a", "A"]);
}

#[test]
fn parse_accepts_the_same_child_in_two_composites() {
    let config = ok("[x]\npatches = [\"a\"]\n\n[y]\npatches = [\"a\"]\n");

    assert_eq!(config.composites.len(), 2);
}

#[test]
fn parse_reports_a_description_that_is_not_a_string_as_for_a_leaf() {
    for literal in ["1", "true", "[\"x\"]", "{ t = \"x\" }"] {
        let line = format!("description = {literal}");
        let (src, error) = composite_error(&[&line, r#"patches = ["a"]"#]);

        assert_eq!(
            error.kind,
            Kind::WrongType {
                key: "description",
                expected: "a string"
            },
            "{literal}"
        );
        assert_within(&src, &error.span, &line);
        assert_eq!(error.variant, None);
    }
}

#[test]
fn parse_collects_every_error_of_one_composite() {
    let src = "\
[c]
description = 1
extra = true
patches = [\"a\", \"a\", \"::b\", 3]
";
    let errors = errs(src);

    let kinds: Vec<_> = errors.iter().map(|e| e.kind.clone()).collect();
    assert_eq!(
        kinds,
        [
            Kind::WrongType {
                key: "description",
                expected: "a string"
            },
            Kind::CompositeKey("extra".into()),
            Kind::ChildTwice("a".into()),
            Kind::BadReference("::b".into()),
            Kind::WrongType {
                key: "patches",
                expected: "an array of patch names"
            },
        ]
    );
    assert!(errors.iter().all(|e| e.variant.is_none()));
}

#[test]
fn parse_collects_the_errors_of_composites_and_leaves_in_file_order() {
    let src = "\
[first]
patches = []

[leaf]
signature = \"48\"

[second]
bogus = 1
patches = [\"a\"]

[third]
patches = [\"b\", \"b\"]
";
    let errors = errs(src);

    let lines: Vec<_> = errors
        .iter()
        .map(|e| src[..e.span.start].matches('\n').count() + 1)
        .collect();
    assert_eq!(lines, [2, 4, 8, 12]);
    assert_eq!(errors[0].kind, Kind::Empty("patches"));
    assert_eq!(errors[1].kind, Kind::MissingContent);
    assert_eq!(errors[2].kind, Kind::CompositeKey("bogus".into()));
    assert_eq!(errors[3].kind, Kind::ChildTwice("b".into()));
}

#[test]
fn parse_reports_a_composite_error_next_to_a_valid_patch_and_composite() {
    let src = "\
[leaf]
signature = \"48\"
data = \"90\"

[good]
patches = [\"leaf\"]

[bad]
patches = []
";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::Empty("patches"));
}

#[test]
fn composite_errors_display_their_message_without_a_variant() {
    let cases = [
        (
            Kind::CompositeKey("signature".into()),
            "a composite holds only `description` and `patches`: remove `signature`",
        ),
        (Kind::ChildTwice("a".into()), "`patches` lists `a` twice"),
        (
            Kind::RenameTarget("net.toml".into()),
            "a rename takes `file.toml::patch`, got `net.toml`",
        ),
        (
            Kind::BadReference("::x".into()),
            "`::x` needs both a file and a patch name: `file.toml::patch`",
        ),
        (Kind::Empty("patches"), "`patches` must not be empty"),
    ];
    for (kind, message) in cases {
        let error = ConfigError {
            span: 0..0,
            kind,
            variant: None,
        };

        assert_eq!(error.to_string(), message);
    }
}

#[test]
fn parse_reports_the_errors_of_one_composite_in_the_file_order_of_their_keys() {
    let src = "\
[c]
patches = [\"a\", \"a\"]
extra = 1
description = 2
";
    let errors = errs(src);

    let kinds: Vec<_> = errors.iter().map(|e| e.kind.clone()).collect();
    assert_eq!(
        kinds,
        [
            Kind::ChildTwice("a".into()),
            Kind::CompositeKey("extra".into()),
            Kind::WrongType {
                key: "description",
                expected: "a string"
            },
        ]
    );
    let starts: Vec<_> = errors.iter().map(|e| e.span.start).collect();
    assert!(starts.is_sorted(), "{starts:?}");
}

#[test]
fn parse_reports_the_entries_of_one_list_in_list_order() {
    let src = "[c]\npatches = [true, \"a\", \"::y\", \"a\", 1]\n";
    let errors = errs(src);

    let kinds: Vec<_> = errors.iter().map(|e| e.kind.clone()).collect();
    assert_eq!(
        kinds,
        [
            Kind::WrongType {
                key: "patches",
                expected: "an array of patch names"
            },
            Kind::BadReference("::y".into()),
            Kind::ChildTwice("a".into()),
            Kind::WrongType {
                key: "patches",
                expected: "an array of patch names"
            },
        ]
    );
}

#[test]
fn parse_reads_an_empty_string_entry_as_a_name() {
    let composite = composite_of(&composite_doc(&[r#"patches = [""]"#]));

    assert_eq!(child_names(&composite), [""]);
}

#[test]
fn parse_reports_a_repeated_empty_string_entry_as_a_repeat() {
    let (_, error) = composite_error(&[r#"patches = ["", ""]"#]);

    assert_eq!(error.kind, Kind::ChildTwice(String::new()));
}

#[test]
fn parse_reports_a_foreign_key_and_an_empty_patches_array_together() {
    let (src, errors) = composite_errors(&["bogus = 1", "patches = []"]);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert_eq!(errors[0].kind, Kind::CompositeKey("bogus".into()));
    assert_key_span(&src, &errors[0].span, "bogus");
    assert_eq!(errors[1].kind, Kind::Empty("patches"));
}

const INCLUDE_EXPECTED: &str = "an array of files, directories and renames";
const RENAME_EXPECTED: &str = "a \"file.toml::patch\" string";

fn include_src(literal: &str) -> String {
    with_settings(&[&format!("include = {literal}")])
}

fn includes_of(literal: &str) -> (String, Vec<Include>) {
    let src = include_src(literal);
    let includes = ok(&src).includes;
    (src, includes)
}

fn include_errors(literal: &str) -> (String, Vec<ConfigError>) {
    let src = include_src(literal);
    let errors = errs(&src);
    (src, errors)
}

fn include_error(literal: &str) -> (String, ConfigError) {
    let src = include_src(literal);
    let error = single_error(&src);
    (src, error)
}

fn include_wrong_type() -> Kind {
    Kind::WrongType {
        key: "include",
        expected: INCLUDE_EXPECTED,
    }
}

fn rename_wrong_type() -> Kind {
    Kind::WrongType {
        key: "include",
        expected: RENAME_EXPECTED,
    }
}

fn path_entry(include: &Include) -> &Spanned<PathBuf> {
    match include {
        Include::Path(path) => path,
        other => panic!("expected a path entry, got {other:?}"),
    }
}

fn rename_entry(include: &Include) -> (&Spanned<String>, &Spanned<Qualified>) {
    match include {
        Include::Rename { name, target } => (name, target),
        other => panic!("expected a rename entry, got {other:?}"),
    }
}

fn assert_key_span_loose(src: &str, span: &Range<usize>, key: &str) {
    let quoted = format!("\"{key}\"");
    let found = src.get(span.clone());
    assert!(
        found == Some(key) || found == Some(quoted.as_str()),
        "span {span:?} ({found:?}) is not the key {key:?}"
    );
}

#[test]
fn parse_reads_no_includes_without_an_include_key() {
    assert!(ok(&doc(&[SIG, DATA])).includes.is_empty());
    assert!(ok(&with_settings(&["rules = \"r\""])).includes.is_empty());
}

#[test]
fn parse_reads_path_entries_in_file_order_with_their_spans() {
    let (src, includes) = includes_of(r#"["a.toml", "patches", "../shared/b.toml"]"#);

    let paths: Vec<_> = includes.iter().map(|i| &path_entry(i).value).collect();
    assert_eq!(
        paths,
        [
            &path_of("a.toml"),
            &path_of("patches"),
            &path_of("../shared/b.toml")
        ]
    );
    for (include, literal) in
        includes
            .iter()
            .zip(["\"a.toml\"", "\"patches\"", "\"../shared/b.toml\""])
    {
        assert_value_span(&src, &path_entry(include).span, literal);
    }
}

#[test]
fn parse_keeps_path_entries_as_written() {
    let literals = [
        "./a.toml",
        "sub//a.toml",
        "sub/../a.toml",
        "dir/",
        "/abs/a.toml",
        "é ☕.toml",
    ];
    let list = literals
        .iter()
        .map(|l| format!("\"{l}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let (_, includes) = includes_of(&format!("[{list}]"));

    let paths: Vec<_> = includes
        .iter()
        .map(|i| path_entry(i).value.clone())
        .collect();
    let expected: Vec<_> = literals.iter().map(|l| path_of(l)).collect();
    assert_eq!(paths, expected);
}

#[test]
fn parse_reads_an_empty_string_as_the_own_directory() {
    let src = include_src(r#"[""]"#);
    let includes = ok(&src).includes;

    assert_eq!(includes.len(), 1);
    assert_eq!(path_entry(&includes[0]).value, path_of(""));
    assert_value_span(&src, &path_entry(&includes[0]).span, "\"\"");
}

#[test]
fn parse_keeps_a_repeated_path_entry() {
    let (_, includes) = includes_of(r#"["a.toml", "a.toml"]"#);

    assert_eq!(includes.len(), 2);
    assert_eq!(
        path_entry(&includes[0]).value,
        path_entry(&includes[1]).value
    );
    assert!(path_entry(&includes[0]).span.start < path_entry(&includes[1]).span.start);
}

#[test]
fn parse_reads_a_rename_entry() {
    let src = include_src(r#"[{ old = "net-v1.toml::timeout" }]"#);
    let includes = ok(&src).includes;

    assert_eq!(includes.len(), 1);
    let (name, target) = rename_entry(&includes[0]);
    assert_eq!(name.value, "old");
    assert_key_span(&src, &name.span, "old");
    assert_eq!(
        target.value,
        Qualified {
            file: path_of("net-v1.toml"),
            name: "timeout".into()
        }
    );
    assert_value_span(&src, &target.span, "\"net-v1.toml::timeout\"");
}

#[test]
fn parse_reads_the_example_of_paths_and_a_rename_in_file_order() {
    let src = include_src(r#"["a.toml", "patches", { old = "net-v1.toml::timeout" }]"#);
    let includes = ok(&src).includes;

    assert_eq!(includes.len(), 3);
    assert_eq!(path_entry(&includes[0]).value, path_of("a.toml"));
    assert_eq!(path_entry(&includes[1]).value, path_of("patches"));
    let (name, target) = rename_entry(&includes[2]);
    assert_eq!(name.value, "old");
    assert_eq!(target.value.name, "timeout");
}

#[test]
fn parse_keeps_the_order_of_paths_and_renames_mixed() {
    let (_, includes) = includes_of(r#"[{ a = "x.toml::p" }, "b.toml", { c = "y.toml::q" }]"#);

    assert_eq!(includes.len(), 3);
    assert_eq!(rename_entry(&includes[0]).0.value, "a");
    assert_eq!(path_entry(&includes[1]).value, path_of("b.toml"));
    assert_eq!(rename_entry(&includes[2]).0.value, "c");
}

#[test]
fn parse_reads_a_rename_target_split_at_the_last_separator() {
    let cases = [
        ("a.toml::x", "a.toml", "x"),
        ("d/a.toml::x", "d/a.toml", "x"),
        ("../d/a.toml::x", "../d/a.toml", "x"),
        ("a::b::c", "a::b", "c"),
        ("./a.toml::x", "./a.toml", "x"),
    ];
    for (text, file, name) in cases {
        let (_, includes) = includes_of(&format!("[{{ n = \"{text}\" }}]"));

        let (_, target) = rename_entry(&includes[0]);
        assert_eq!(
            target.value,
            Qualified {
                file: path_of(file),
                name: name.into()
            },
            "{text}"
        );
    }
}

#[test]
fn parse_accepts_a_rename_to_a_name_that_is_not_checked_here() {
    let (src, includes) = includes_of(r#"[{ "new-name" = "x.toml::p" }, { "Ünï" = "y.toml::q" }]"#);

    let (first, _) = rename_entry(&includes[0]);
    let (second, _) = rename_entry(&includes[1]);
    assert_eq!(first.value, "new-name");
    assert_key_span_loose(&src, &first.span, "new-name");
    assert_eq!(second.value, "Ünï");
}

#[test]
fn parse_keeps_two_renames_of_one_key_and_two_renames_of_one_target() {
    let (_, includes) = includes_of(
        r#"[{ a = "x.toml::p" }, { a = "y.toml::q" }, { b = "x.toml::p" }, { c = "x.toml::p" }]"#,
    );

    assert_eq!(includes.len(), 4);
}

#[test]
fn parse_reads_a_multiline_include_array_with_comments_and_a_trailing_comma() {
    let src = "\
include = [
    \"a.toml\", # first
    { old = \"b.toml::p\" },
    # nothing here
    \"dir\",
]

[p]
signature = \"48\"
data = \"90\"
";
    let includes = ok(src).includes;

    assert_eq!(includes.len(), 3);
    assert_value_span(src, &path_entry(&includes[0]).span, "\"a.toml\"");
    assert_key_span(src, &rename_entry(&includes[1]).0.span, "old");
    assert_value_span(src, &rename_entry(&includes[1]).1.span, "\"b.toml::p\"");
    assert_value_span(src, &path_entry(&includes[2]).span, "\"dir\"");
}

#[test]
fn parse_reads_include_after_the_patches_and_next_to_the_other_settings() {
    let src = "\
rules = \"r\"

[p]
signature = \"48\"
data = \"90\"

[c]
patches = [\"p\"]
";
    let src = format!("{src}\n[q]\nsignature = \"49\"\ndata = \"91\"\n");
    let config = ok(&format!("include = [\"a.toml\"]\ndata = \"d\"\n{src}"));

    assert_eq!(config.includes.len(), 1);
    assert_eq!(config.settings.data.unwrap().value, path_of("d"));
    assert_eq!(config.settings.rules.unwrap().value, path_of("r"));
    assert_eq!(config.patches.len(), 2);
    assert_eq!(config.composites.len(), 1);
}

#[test]
fn parse_reports_an_include_that_is_not_an_array_at_its_value() {
    let cases = ["\"a.toml\"", "5", "true", "1.5"];
    for literal in cases {
        let (src, error) = include_error(literal);

        assert_eq!(error.kind, include_wrong_type(), "{literal}");
        assert_eq!(&src[error.span.clone()], literal, "{literal}");
        assert_eq!(error.variant, None);
    }
}

#[test]
fn parse_reports_an_empty_include_array_at_the_array() {
    let (src, error) = include_error("[]");

    assert_eq!(error.kind, Kind::Empty("include"));
    assert_eq!(&src[error.span.clone()], "[]");
}

#[test]
fn parse_reports_an_empty_multiline_include_array() {
    let src = with_settings(&["include = [\n  # nothing yet\n]"]);
    let error = single_error(&src);

    assert_eq!(error.kind, Kind::Empty("include"));
    assert!(src[error.span.clone()].starts_with('['));
}

#[test]
fn parse_reports_an_entry_that_is_neither_a_string_nor_a_table_at_the_entry() {
    for literal in ["1", "true", "2.5", "[\"b\"]", "[]"] {
        let (src, error) = include_error(&format!("[\"a.toml\", {literal}, \"c.toml\"]"));

        assert_eq!(error.kind, include_wrong_type(), "{literal}");
        assert_eq!(&src[error.span.clone()], literal, "{literal}");
    }
}

#[test]
fn parse_reports_every_entry_of_the_wrong_type() {
    let (src, errors) = include_errors(r#"[1, "a.toml", true]"#);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors.iter().all(|e| e.kind == include_wrong_type()));
    assert_eq!(&src[errors[0].span.clone()], "1");
    assert_eq!(&src[errors[1].span.clone()], "true");
}

#[test]
fn parse_reports_a_table_without_one_key_at_the_entry() {
    for literal in [
        "{}",
        r#"{ a = "x.toml::p", b = "y.toml::q" }"#,
        r#"{ a = "x.toml::p", b = "y.toml::q", c = "z.toml::r" }"#,
    ] {
        let (src, error) = include_error(&format!("[\"a.toml\", {literal}]"));

        assert_eq!(error.kind, Kind::OneKeyTable("rename"), "{literal}");
        assert_eq!(&src[error.span.clone()], literal, "{literal}");
    }
}

#[test]
fn parse_reports_a_reserved_rename_key_at_the_key() {
    for key in ["rules", "data", "include"] {
        let (src, error) = include_error(&format!("[{{ {key} = \"x.toml::p\" }}]"));

        assert_eq!(error.kind, Kind::ReservedName(key.into()), "{key}");
        assert_key_span_loose(&src, &error.span, key);
        assert!(src[error.span.clone()].contains(key));
    }
}

#[test]
fn parse_accepts_a_rename_key_that_only_contains_a_reserved_word() {
    let (_, includes) = includes_of(r#"[{ rules2 = "x.toml::p" }, { my_data = "y.toml::q" }]"#);

    assert_eq!(includes.len(), 2);
}

#[test]
fn parse_reports_a_rename_value_that_is_not_a_string() {
    for literal in [
        "5",
        "true",
        "1.5",
        "[\"x.toml::p\"]",
        "{ f = \"x.toml::p\" }",
    ] {
        let entry = format!("{{ old = {literal} }}");
        let (src, error) = include_error(&format!("[{entry}]"));

        assert_eq!(error.kind, rename_wrong_type(), "{literal}");
        assert_within(&src, &error.span, &entry);
    }
}

#[test]
fn parse_reports_a_dotted_rename_key_as_a_table_value() {
    let (_, error) = include_error(r#"[{ a.b = "x.toml::p" }]"#);

    assert_eq!(error.kind, rename_wrong_type());
}

#[test]
fn parse_reports_a_rename_value_without_a_separator_at_the_value() {
    for text in ["net.toml", "", "net.toml:p", "net.toml:", "a:b"] {
        let literal = format!("\"{text}\"");
        let (src, error) = include_error(&format!("[{{ old = {literal} }}]"));

        assert_eq!(error.kind, Kind::RenameTarget(text.into()), "{text:?}");
        assert_value_span(&src, &error.span, &literal);
    }
}

#[test]
fn parse_reports_a_rename_value_with_an_empty_file_or_name_at_the_value() {
    for text in ["::x", "a.toml::", "::", "a::b::", "::::"] {
        let literal = format!("\"{text}\"");
        let (src, error) = include_error(&format!("[{{ old = {literal} }}]"));

        assert_eq!(error.kind, Kind::BadReference(text.into()), "{text:?}");
        assert_value_span(&src, &error.span, &literal);
    }
}

#[test]
fn parse_reports_every_bad_include_entry_in_list_order() {
    let (src, errors) = include_errors(
        r#"["a.toml", 5, {}, { rules = "x.toml::p" }, { n = 1 }, { n = "plain" }, { n = "::x" }, "b.toml"]"#,
    );

    let kinds: Vec<_> = errors.iter().map(|e| e.kind.clone()).collect();
    assert_eq!(
        kinds,
        [
            include_wrong_type(),
            Kind::OneKeyTable("rename"),
            Kind::ReservedName("rules".into()),
            rename_wrong_type(),
            Kind::RenameTarget("plain".into()),
            Kind::BadReference("::x".into()),
        ]
    );
    let starts: Vec<_> = errors.iter().map(|e| e.span.start).collect();
    assert!(starts.is_sorted(), "{starts:?} in {src:?}");
    assert!(errors.iter().all(|e| e.variant.is_none()));
}

#[test]
fn parse_reports_a_bad_include_next_to_a_bad_patch_and_a_bad_setting() {
    let src = "\
rules = 5
include = [1]

[p]
signature = \"48\"
";
    let errors = errs(src);

    assert_eq!(errors.len(), 3, "{errors:?}");
    assert!(
        errors
            .iter()
            .any(|e| matches!(e.kind, Kind::WrongType { key: "rules", .. }))
    );
    assert!(errors.iter().any(|e| e.kind == include_wrong_type()));
    assert!(errors.iter().any(|e| e.kind == Kind::MissingContent));
}

#[test]
fn parse_reports_an_include_table_value_as_a_reserved_name() {
    let src = "include = { a = \"x.toml::p\" }\n\n[p]\nsignature = \"48\"\ndata = \"90\"\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::ReservedName("include".into()));
    assert_key_span(src, &error.span, "include");
}

#[test]
fn parse_reports_an_include_error_before_the_first_table() {
    let src = "include = []\n\n[p]\nsignature = \"48\"\ndata = \"90\"\n";
    let error = single_error(src);

    assert_eq!(error.kind, Kind::Empty("include"));
    assert_eq!(&src[error.span.clone()], "[]");
}

#[test]
fn parse_reads_a_qualified_composite_child_next_to_a_local_one() {
    let src = composite_doc(&[r#"patches = ["a", "x.toml::b"]"#]);
    let composite = composite_of(&src);

    assert_eq!(
        children_of(&composite),
        [local("a"), qualified_ref("x.toml", "b")]
    );
    assert_value_span(&src, &composite.children[0].span, "\"a\"");
    assert_value_span(&src, &composite.children[1].span, "\"x.toml::b\"");
}

#[test]
fn parse_reads_qualified_children_split_at_the_last_separator() {
    let cases = [
        ("dir/other.toml::p", "dir/other.toml", "p"),
        ("../up/other.toml::p", "../up/other.toml", "p"),
        ("./other.toml::p", "./other.toml", "p"),
        ("a::b::c", "a::b", "c"),
        ("p.toml::é☕", "p.toml", "é☕"),
    ];
    for (text, file, name) in cases {
        let composite = composite_of(&composite_doc(&[&format!("patches = [\"{text}\"]")]));

        assert_eq!(
            children_of(&composite),
            [qualified_ref(file, name)],
            "{text}"
        );
    }
}

#[test]
fn parse_reads_only_qualified_children() {
    let src = composite_doc(&[r#"patches = ["x.toml::a", "y.toml::a"]"#]);
    let composite = composite_of(&src);

    assert_eq!(
        children_of(&composite),
        [qualified_ref("x.toml", "a"), qualified_ref("y.toml", "a")]
    );
}

#[test]
fn parse_keeps_the_spans_of_qualified_children_in_a_multiline_list() {
    let src = "[c]\npatches = [\n    \"a\", # first\n    \"d/x.toml::b\",\n    \"é.toml::c\",\n]\n";
    let composite = composite_of(src);

    assert_eq!(composite.children.len(), 3);
    assert_value_span(src, &composite.children[1].span, "\"d/x.toml::b\"");
    assert_value_span(src, &composite.children[2].span, "\"é.toml::c\"");
}

#[test]
fn parse_reads_qualified_children_of_an_inline_table_composite() {
    let composite = composite_of("c = { patches = [\"x.toml::a\", \"b\"] }\n");

    assert_eq!(
        children_of(&composite),
        [qualified_ref("x.toml", "a"), local("b")]
    );
}

#[test]
fn parse_reports_a_qualified_child_with_an_empty_part_at_the_entry() {
    for text in ["::p", "p.toml::", "::", "a::b::", "p::::"] {
        let literal = format!("\"{text}\"");
        let line = format!("patches = [\"a\", {literal}]");
        let (src, error) = composite_error(&[&line]);

        assert_eq!(error.kind, Kind::BadReference(text.into()), "{text}");
        assert_value_span(&src, &error.span, &literal);
        assert_eq!(error.variant, None);
    }
}

#[test]
fn parse_reports_each_bad_qualified_child() {
    let (src, errors) = composite_errors(&[r#"patches = ["::a", "b", "y.toml::", "x.toml::c"]"#]);

    assert_eq!(errors.len(), 2, "{errors:?}");
    assert_eq!(errors[0].kind, Kind::BadReference("::a".into()));
    assert_eq!(errors[1].kind, Kind::BadReference("y.toml::".into()));
    assert_value_span(&src, &errors[0].span, "\"::a\"");
    assert_value_span(&src, &errors[1].span, "\"y.toml::\"");
}

#[test]
fn parse_reports_a_repeated_qualified_child_at_the_later_one() {
    let src = "[c]\npatches = [\"x.toml::b\", \"a\", \"x.toml::b\"]\n";
    let error = single_error(src);

    assert!(
        matches!(error.kind, Kind::ChildTwice(_)),
        "{:?}",
        error.kind
    );
    let later = src.rfind("\"x.toml::b\"").unwrap();
    assert!(
        error.span == (later..later + 11) || error.span == (later + 1..later + 10),
        "{:?}",
        error.span
    );
}

#[test]
fn parse_accepts_a_local_name_and_the_same_name_in_another_file() {
    let composite = composite_of(&composite_doc(&[
        r#"patches = ["x", "a.toml::x", "b.toml::x"]"#,
    ]));

    assert_eq!(
        children_of(&composite),
        [
            local("x"),
            qualified_ref("a.toml", "x"),
            qualified_ref("b.toml", "x")
        ]
    );
}

#[test]
fn parse_compares_qualified_children_as_written() {
    let composite = composite_of(&composite_doc(&[
        r#"patches = ["a.toml::x", "./a.toml::x", "a.toml::y"]"#,
    ]));

    assert_eq!(composite.children.len(), 3);
}

#[test]
fn parse_does_not_check_that_a_qualified_file_or_patch_exists() {
    let config = ok("[c]\npatches = [\"nowhere/none.toml::missing\"]\n");

    assert!(config.patches.is_empty());
    assert_eq!(config.composites.len(), 1);
}

#[test]
fn parse_reports_qualified_children_of_two_composites_independently() {
    let config = ok("[x]\npatches = [\"f.toml::a\"]\n\n[y]\npatches = [\"f.toml::a\"]\n");

    assert_eq!(config.composites.len(), 2);
}
