use crate::scan::{Hit, Rules};

fn blob(source: &str) -> Vec<u8> {
    let mut compiler = yara_x::Compiler::new();
    compiler.add_source(source).expect("test rules compile");
    compiler.build().serialize().expect("test rules serialize")
}

fn rules(source: &str) -> Rules {
    Rules::load(&blob(source))
}

fn hit(rule: &str, offset: usize) -> Hit {
    Hit {
        rule: rule.to_owned(),
        offset,
    }
}

fn sorted(mut hits: Vec<Hit>) -> Vec<Hit> {
    hits.sort_by(|a, b| (a.offset, &a.rule).cmp(&(b.offset, &b.rule)));
    hits
}

const HEX_AABB: &str = "rule p0 { strings: $a = { aa bb } condition: $a }";

#[test]
fn scan_reports_the_absolute_offset_of_a_match() {
    let data = [0, 0, 0xaa, 0xbb, 0];
    let hits = rules(HEX_AABB).scan(&data, 0..data.len());
    assert_eq!(hits, vec![hit("p0", 2)]);
}

#[test]
fn scan_offsets_are_relative_to_the_data_not_to_the_range() {
    let data = [0xaa, 0xbb, 0, 0, 0xaa, 0xbb, 0, 0];
    let hits = rules(HEX_AABB).scan(&data, 3..8);
    assert_eq!(hits, vec![hit("p0", 4)]);
}

#[test]
fn scan_reports_a_match_at_the_very_start_of_the_range() {
    let data = [0, 0, 0, 0xaa, 0xbb, 0];
    let hits = rules(HEX_AABB).scan(&data, 3..6);
    assert_eq!(hits, vec![hit("p0", 3)]);
}

#[test]
fn scan_reports_a_match_ending_at_the_end_of_the_range() {
    let data = [0, 0xaa, 0xbb, 0, 0];
    let hits = rules(HEX_AABB).scan(&data, 0..3);
    assert_eq!(hits, vec![hit("p0", 1)]);
}

#[test]
fn scan_ignores_matches_before_the_range() {
    let data = [0xaa, 0xbb, 0, 0, 0];
    assert!(rules(HEX_AABB).scan(&data, 2..5).is_empty());
}

#[test]
fn scan_ignores_matches_after_the_range() {
    let data = [0, 0, 0, 0xaa, 0xbb];
    assert!(rules(HEX_AABB).scan(&data, 0..3).is_empty());
}

#[test]
fn scan_ignores_a_match_straddling_the_start_of_the_range() {
    let data = [0xaa, 0xbb, 0, 0];
    assert!(rules(HEX_AABB).scan(&data, 1..4).is_empty());
}

#[test]
fn scan_ignores_a_match_straddling_the_end_of_the_range() {
    let data = [0, 0, 0xaa, 0xbb];
    assert!(rules(HEX_AABB).scan(&data, 0..3).is_empty());
}

#[test]
fn scan_returns_nothing_when_the_pattern_is_absent() {
    let data = [1, 2, 3, 4, 5, 6];
    assert!(rules(HEX_AABB).scan(&data, 0..data.len()).is_empty());
}

#[test]
fn scan_returns_nothing_on_empty_data() {
    assert!(rules(HEX_AABB).scan(&[], 0..0).is_empty());
}

#[test]
fn scan_returns_nothing_on_an_empty_range() {
    let data = [0xaa, 0xbb, 0xaa, 0xbb];
    assert!(rules(HEX_AABB).scan(&data, 2..2).is_empty());
}

#[test]
fn scan_reports_one_hit_per_match_of_a_pattern() {
    let data = [0xaa, 0xbb, 0, 0xaa, 0xbb, 0, 0, 0xaa, 0xbb];
    let hits = sorted(rules(HEX_AABB).scan(&data, 0..data.len()));
    assert_eq!(hits, vec![hit("p0", 0), hit("p0", 3), hit("p0", 7)]);
}

#[test]
fn scan_reports_every_start_of_overlapping_matches() {
    let data = [0x90; 4];
    let hits = sorted(
        rules("rule p0 { strings: $a = { 90 90 } condition: $a }").scan(&data, 0..data.len()),
    );
    assert_eq!(hits, vec![hit("p0", 0), hit("p0", 1), hit("p0", 2)]);
}

#[test]
fn scan_reports_overlapping_matches_with_a_wildcard_pattern() {
    let data = [0x90; 5];
    let hits = sorted(
        rules("rule p0 { strings: $a = { 90 ?? 90 } condition: $a }").scan(&data, 0..data.len()),
    );
    assert_eq!(hits, vec![hit("p0", 0), hit("p0", 1), hit("p0", 2)]);
}

#[test]
fn scan_reports_overlapping_matches_of_a_text_pattern() {
    let data = b"aaaa";
    let hits =
        sorted(rules(r#"rule p0 { strings: $a = "aa" condition: $a }"#).scan(data, 0..data.len()));
    assert_eq!(hits, vec![hit("p0", 0), hit("p0", 1), hit("p0", 2)]);
}

#[test]
fn scan_matches_a_hex_pattern_with_wildcards() {
    let data = [0x10, 0x11, 0x12, 0x10, 0xff, 0x12];
    let hits = sorted(
        rules("rule p0 { strings: $a = { 10 ?? 12 } condition: $a }").scan(&data, 0..data.len()),
    );
    assert_eq!(hits, vec![hit("p0", 0), hit("p0", 3)]);
}

#[test]
fn scan_matches_a_text_pattern() {
    let data = b"xx hello xx hello";
    let hits = sorted(
        rules(r#"rule p0 { strings: $a = "hello" condition: $a }"#).scan(data, 0..data.len()),
    );
    assert_eq!(hits, vec![hit("p0", 3), hit("p0", 12)]);
}

#[test]
fn scan_matches_a_regex_pattern() {
    let data = b"id=42;id=7;id=x;";
    let hits = sorted(
        rules(r"rule p0 { strings: $a = /id=[0-9]+;/ condition: $a }").scan(data, 0..data.len()),
    );
    assert_eq!(hits, vec![hit("p0", 0), hit("p0", 6)]);
}

#[test]
fn scan_reports_each_rule_under_its_identifier() {
    let source = "
        rule p0 { strings: $a = { 01 02 } condition: $a }
        rule p1 { strings: $a = { 03 04 } condition: $a }
    ";
    let data = [0x01, 0x02, 0x00, 0x03, 0x04];
    let hits = sorted(rules(source).scan(&data, 0..data.len()));
    assert_eq!(hits, vec![hit("p0", 0), hit("p1", 3)]);
}

#[test]
fn scan_reports_nothing_for_a_rule_that_does_not_match() {
    let source = "
        rule p0 { strings: $a = { 01 02 } condition: $a }
        rule p1 { strings: $a = { 99 99 } condition: $a }
    ";
    let data = [0x01, 0x02, 0x00];
    let hits = rules(source).scan(&data, 0..data.len());
    assert_eq!(hits, vec![hit("p0", 0)]);
}

#[test]
fn scan_reports_two_rules_matching_the_same_offset() {
    let source = "
        rule p0 { strings: $a = { 01 02 } condition: $a }
        rule p1 { strings: $a = { 01 ?? } condition: $a }
    ";
    let data = [0x00, 0x01, 0x02];
    let hits = sorted(rules(source).scan(&data, 0..data.len()));
    assert_eq!(hits, vec![hit("p0", 1), hit("p1", 1)]);
}

#[test]
fn scan_reports_the_matches_of_every_pattern_of_a_matching_rule() {
    let source = "rule r { strings: $a = { 01 02 } $b = { 03 04 } condition: $a and $b }";
    let data = [0x01, 0x02, 0x03, 0x04, 0x01, 0x02];
    let hits = sorted(rules(source).scan(&data, 0..data.len()));
    assert_eq!(hits, vec![hit("r", 0), hit("r", 2), hit("r", 4)]);
}

#[test]
fn scan_reports_no_hit_when_the_rule_condition_fails() {
    let source = "rule r { strings: $a = { 01 02 } $b = { 03 04 } condition: $a and $b }";
    let data = [0x01, 0x02, 0x00, 0x00];
    assert!(rules(source).scan(&data, 0..data.len()).is_empty());
}

const GATED: &str =
    "rule r { strings: $ctx = { 01 02 } private $t = { 03 04 } condition: $ctx and $t }";

#[test]
fn scan_reports_the_plain_pattern_of_a_rule_with_a_private_one() {
    let data = [0x01, 0x02, 0x00, 0x03, 0x04];
    let hits = sorted(rules(GATED).scan(&data, 0..data.len()));
    assert_eq!(hits, vec![hit("r", 3)]);
}

#[test]
fn scan_never_reports_the_matches_of_a_private_pattern() {
    let data = [
        0x01, 0x02, 0x03, 0x04, 0x01, 0x02, 0x00, 0x03, 0x04, 0x01, 0x02,
    ];
    let hits = sorted(rules(GATED).scan(&data, 0..data.len()));
    assert_eq!(hits, vec![hit("r", 2), hit("r", 7)]);
}

#[test]
fn scan_reports_nothing_when_only_the_private_pattern_matches() {
    let data = [0x01, 0x02, 0x00, 0x00];
    assert!(rules(GATED).scan(&data, 0..data.len()).is_empty());
}

#[test]
fn scan_reports_nothing_when_the_plain_pattern_matches_without_its_private_context() {
    let data = [0x00, 0x00, 0x03, 0x04];
    assert!(rules(GATED).scan(&data, 0..data.len()).is_empty());
}

#[test]
fn scan_gates_a_plain_pattern_on_a_private_one_in_the_scanned_range_only() {
    let data = [0x01, 0x02, 0x00, 0x00, 0x03, 0x04];
    assert!(rules(GATED).scan(&data, 2..data.len()).is_empty());
    assert_eq!(rules(GATED).scan(&data, 0..data.len()), vec![hit("r", 4)]);
}

#[test]
fn scan_reports_every_plain_pattern_of_a_rule_with_a_private_one() {
    let source = "rule r {
        strings: $ctx = \"ctx\" private $a = { 01 } $b = { 02 }
        condition: $ctx and ($a or $b)
    }";
    let data = b"ctx\x01\x02\x01";
    let hits = sorted(rules(source).scan(data, 0..data.len()));
    assert_eq!(hits, vec![hit("r", 3), hit("r", 4), hit("r", 5)]);
}

#[test]
fn scan_reports_nothing_when_every_pattern_is_private() {
    let source = "rule r { strings: $a = { 01 } private condition: $a }";
    let data = [0x01, 0x01];
    assert!(rules(source).scan(&data, 0..data.len()).is_empty());
}

#[test]
fn scan_reports_a_hit_per_pattern_when_two_patterns_match_at_one_offset() {
    let source = "rule r { strings: $a = { 01 02 } $b = { 01 ?? } condition: $a and $b }";
    let data = [0x00, 0x01, 0x02];
    let hits = sorted(rules(source).scan(&data, 0..data.len()));
    assert_eq!(hits, vec![hit("r", 1), hit("r", 1)]);
}

#[test]
fn scan_reports_no_hit_even_if_a_pattern_matches_when_the_condition_is_false() {
    let cases = [
        "rule r { strings: $a = { 01 02 } $b = { 03 04 } condition: $a and $b }",
        "rule r { strings: $a = { 01 02 } $b = { 03 04 } condition: #a == 2 or $b }",
        "rule r { strings: $a = { 01 02 } $b = { 03 04 } condition: $a at 1 or $b }",
        "rule r { strings: $a = { 01 02 } $b = { 03 04 } condition: filesize > 100 and any of them }",
        "rule r { strings: $a = { 01 02 } $b = { 03 04 } condition: not $a and $b }",
    ];
    let data = [0x01, 0x02, 0x00, 0x00];
    for source in cases {
        assert!(
            rules(source).scan(&data, 0..data.len()).is_empty(),
            "{source}"
        );
    }
}

#[test]
fn scan_reports_no_hit_for_a_rule_without_patterns() {
    let data = [1, 2, 3];
    assert!(
        rules("rule r { condition: true }")
            .scan(&data, 0..data.len())
            .is_empty()
    );
}

#[test]
fn scan_can_be_called_again_on_the_same_rules() {
    let rules = rules(HEX_AABB);
    let first = [0xaa, 0xbb, 0];
    let second = [0, 0, 0xaa, 0xbb];
    assert_eq!(rules.scan(&first, 0..3), vec![hit("p0", 0)]);
    assert_eq!(rules.scan(&second, 0..4), vec![hit("p0", 2)]);
    assert_eq!(rules.scan(&first, 0..3), vec![hit("p0", 0)]);
}

#[test]
fn scan_gives_the_same_hits_for_two_loads_of_one_blob() {
    let blob = blob(HEX_AABB);
    let data = [0xaa, 0xbb, 0, 0xaa, 0xbb];
    let a = sorted(Rules::load(&blob).scan(&data, 0..5));
    let b = sorted(Rules::load(&blob).scan(&data, 0..5));
    assert_eq!(a, b);
    assert_eq!(a, vec![hit("p0", 0), hit("p0", 3)]);
}

#[test]
fn scan_handles_a_large_buffer_with_matches_at_both_ends() {
    let mut data = vec![0u8; 1 << 20];
    data[..2].copy_from_slice(&[0xaa, 0xbb]);
    let last = data.len() - 2;
    data[last..].copy_from_slice(&[0xaa, 0xbb]);
    let hits = sorted(rules(HEX_AABB).scan(&data, 0..data.len()));
    assert_eq!(hits, vec![hit("p0", 0), hit("p0", last)]);
}

#[test]
fn scan_offsets_a_large_range_by_its_start() {
    let mut data = vec![0u8; 1 << 20];
    data[600_000..600_002].copy_from_slice(&[0xaa, 0xbb]);
    let hits = rules(HEX_AABB).scan(&data, 500_000..data.len());
    assert_eq!(hits, vec![hit("p0", 600_000)]);
}

#[test]
#[should_panic]
fn load_panics_on_a_blob_that_is_not_serialized_rules() {
    Rules::load(b"definitely not a rules blob");
}

#[test]
#[should_panic]
fn load_panics_on_an_empty_blob() {
    Rules::load(&[]);
}

#[test]
#[should_panic]
fn load_panics_on_a_truncated_blob() {
    let blob = blob(HEX_AABB);
    Rules::load(&blob[..blob.len() / 2]);
}

#[test]
#[should_panic]
fn load_panics_on_a_corrupted_blob() {
    let mut blob = blob(HEX_AABB);
    blob[..9].fill(0xff);
    Rules::load(&blob);
}

#[test]
#[should_panic]
fn scan_panics_when_the_range_ends_past_the_data() {
    let data = [0xaa, 0xbb];
    rules(HEX_AABB).scan(&data, 0..3);
}

#[test]
#[should_panic]
fn scan_panics_when_the_range_starts_past_the_data() {
    let data = [0xaa, 0xbb];
    rules(HEX_AABB).scan(&data, 3..3);
}

#[test]
#[should_panic]
fn scan_panics_on_a_reversed_range() {
    let data = [0xaa, 0xbb, 0xaa, 0xbb];
    #[expect(clippy::reversed_empty_ranges, reason = "deliberately invalid")]
    rules(HEX_AABB).scan(&data, 3..1);
}
