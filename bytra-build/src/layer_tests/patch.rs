use std::collections::BTreeMap;
use std::fs;
use std::ops::Range;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

use crate::config::{Arch, Matches, Place};
use crate::diagnostic::{Diagnostic, Location};
use crate::patch::{Locator, PatchSet, Scope, Variant};

const FILE_NAME: &str = "patches.toml";
const ISOLATED: &str = "BYTRA_PATCH_LAYER_TEST_ISOLATED";

trait SignatureVariant {
    fn scope(&self) -> usize;
    fn rule(&self) -> &str;
    fn offset(&self) -> i64;
    fn matches(&self) -> Matches;
    fn skip_unmatched(&self) -> bool;
}

impl SignatureVariant for Variant {
    fn scope(&self) -> usize {
        match &self.locator {
            Locator::Signature { scope, .. } => *scope,
            other => panic!("expected a signature locator, got {}", describe(other)),
        }
    }

    fn rule(&self) -> &str {
        match &self.locator {
            Locator::Signature { rule, .. } => rule,
            other => panic!("expected a signature locator, got {}", describe(other)),
        }
    }

    fn offset(&self) -> i64 {
        match &self.locator {
            Locator::Signature { offset, .. } => *offset,
            other => panic!("expected a signature locator, got {}", describe(other)),
        }
    }

    fn matches(&self) -> Matches {
        match &self.locator {
            Locator::Signature { matches, .. } => *matches,
            other => panic!("expected a signature locator, got {}", describe(other)),
        }
    }

    fn skip_unmatched(&self) -> bool {
        match &self.locator {
            Locator::Signature { skip_unmatched, .. } => *skip_unmatched,
            other => panic!("expected a signature locator, got {}", describe(other)),
        }
    }
}

fn describe(locator: &Locator) -> String {
    match locator {
        Locator::Signature { rule, .. } => format!("signature {rule}"),
        Locator::Address(address) => format!("address {address:#x}"),
    }
}

struct Fixture {
    _dir: TempDir,
    root: PathBuf,
}

fn fixture(src: &str) -> Fixture {
    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().join(FILE_NAME);
    fs::write(&root, src).expect("write the root file");
    Fixture { _dir: dir, root }
}

fn load_ok(src: &str) -> (Fixture, PatchSet) {
    let fx = fixture(src);
    match PatchSet::load(&fx.root) {
        Ok(set) => (fx, set),
        Err(diagnostics) => panic!("expected Ok for {src:?}, got {diagnostics:?}"),
    }
}

fn load_err(src: &str) -> (Fixture, Vec<Diagnostic>) {
    let fx = fixture(src);
    match PatchSet::load(&fx.root) {
        Err(diagnostics) => (fx, diagnostics),
        Ok(set) => panic!(
            "expected diagnostics for {src:?}, loaded {} patches",
            set.patches().len()
        ),
    }
}

fn hits(scope: &Scope, data: &[u8]) -> BTreeMap<String, Vec<Range<usize>>> {
    let rules = yara_x::Rules::deserialize(&scope.rules).expect("the blob loads in yara-x");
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

fn location(root: &Path, line: usize, column: usize) -> Option<Location> {
    Some(Location {
        path: root.to_path_buf(),
        line,
        column,
    })
}

fn assert_located(diagnostic: &Diagnostic, root: &Path, line: usize, columns: &[usize]) {
    let found = diagnostic
        .location
        .as_ref()
        .unwrap_or_else(|| panic!("no location: {diagnostic:?}"));
    assert_eq!(found.path, root, "{diagnostic:?}");
    assert_eq!(found.line, line, "{diagnostic:?}");
    assert!(
        columns.contains(&found.column),
        "column {} not in {columns:?}: {diagnostic:?}",
        found.column
    );
}

fn column_of(line: &str, fragment: &str) -> usize {
    let byte = line
        .find(fragment)
        .unwrap_or_else(|| panic!("{fragment:?} not in {line:?}"));
    line[..byte].chars().count() + 1
}

#[test]
fn load_reads_a_minimal_patch_with_defaults() {
    let (fx, set) = load_ok("[p]\nsignature = \"48 89\"\ndata = \"90\"\n");

    assert_eq!(set.patches().len(), 1);
    let patch = &set.patches()[0];
    assert_eq!(patch.name, "p");
    assert_eq!(patch.description, None);
    assert_eq!(Some(patch.location.clone()), location(&fx.root, 1, 2));

    assert_eq!(patch.variants.len(), 1);
    let variant = &patch.variants[0];
    assert_eq!(variant.scope(), 0);
    assert_eq!(variant.rule(), "p0");
    assert_eq!(variant.offset(), 0);
    assert_eq!(variant.data, vec![0x90]);
    assert_eq!(variant.matches(), Matches::All);
    assert!(!variant.skip_unmatched());

    assert_eq!(set.scopes().len(), 1);
    assert_eq!(set.scopes()[0].arch, None);
    assert!(set.scopes()[0].area.is_empty());
    let found = hits(&set.scopes()[0], &[0x00, 0x48, 0x89, 0x00]);
    assert_eq!(found["p0"], vec![1..3]);
    assert_eq!(set.files(), std::slice::from_ref(&fx.root));
}

#[test]
fn load_carries_every_option_into_the_patch_and_its_scope() {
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
    let (fx, set) = load_ok(src);

    let patch = &set.patches()[0];
    assert_eq!(patch.name, "everything");
    assert_eq!(patch.description.as_deref(), Some("does it all"));
    assert_eq!(Some(patch.location.clone()), location(&fx.root, 2, 2));
    let variant = &patch.variants[0];
    assert_eq!(variant.offset(), -4);
    assert_eq!(variant.data, vec![0xc0, 0x03, 0x5f, 0xd6]);
    assert_eq!(variant.matches(), Matches::Exactly(2));
    assert!(variant.skip_unmatched());

    let scope = &set.scopes()[0];
    assert_eq!(scope.arch, Some(Arch::Arm64e));
    assert_eq!(
        scope.area,
        vec![Place::Section("__TEXT".into(), "__text".into())]
    );
    let found = hits(scope, &[0x1f, 0x20, 0x03, 0xd5]);
    assert_eq!(found["p0"], vec![0..4]);
}

#[test]
fn load_carries_the_matches_option() {
    let cases = [
        ("", Matches::All),
        ("matches = \"all\"", Matches::All),
        ("matches = \"first\"", Matches::First),
        ("matches = 1", Matches::Exactly(1)),
        ("matches = 3", Matches::Exactly(3)),
    ];
    for (line, expected) in cases {
        let (_fx, set) = load_ok(&format!("[p]\nsignature = \"48\"\ndata = \"90\"\n{line}\n"));
        assert_eq!(set.patches()[0].variants[0].matches(), expected, "{line}");
    }
}

#[test]
fn load_carries_a_signed_and_a_string_offset() {
    let cases = [
        ("offset = 8", 8),
        ("offset = -8", -8),
        ("offset = \"-0x10\"", -16),
        ("offset = \"0x20\"", 32),
    ];
    for (line, expected) in cases {
        let (_fx, set) = load_ok(&format!("[p]\nsignature = \"48\"\ndata = \"90\"\n{line}\n"));
        assert_eq!(set.patches()[0].variants[0].offset(), expected, "{line}");
    }
}

#[test]
fn load_returns_patches_in_file_order_with_their_locations() {
    let src = "[zeta]\nsignature = \"01\"\ndata = \"02\"\n\n\
               [alpha]\nsignature = \"03\"\ndata = \"04\"\n\n\
               [mid]\nsignature = \"05\"\ndata = \"06\"\n";
    let (fx, set) = load_ok(src);

    let names: Vec<_> = set.patches().iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["zeta", "alpha", "mid"]);
    let locations: Vec<_> = set
        .patches()
        .iter()
        .map(|p| Some(p.location.clone()))
        .collect();
    assert_eq!(
        locations,
        [
            location(&fx.root, 1, 2),
            location(&fx.root, 5, 2),
            location(&fx.root, 9, 2),
        ]
    );
}

#[test]
fn load_locates_an_inline_table_patch_at_its_key() {
    let src =
        "a = { signature = \"01\", data = \"02\" }\nb = { signature = \"03\", data = \"04\" }\n";
    let (fx, set) = load_ok(src);

    assert_eq!(
        Some(set.patches()[0].location.clone()),
        location(&fx.root, 1, 1)
    );
    assert_eq!(
        Some(set.patches()[1].location.clone()),
        location(&fx.root, 2, 1)
    );
}

#[test]
fn load_accepts_an_empty_file() {
    let (fx, set) = load_ok("");

    assert!(set.patches().is_empty());
    assert!(set.scopes().is_empty());
    assert_eq!(set.files(), std::slice::from_ref(&fx.root));
}

#[test]
fn load_accepts_a_file_of_comments_only() {
    let (_fx, set) = load_ok("# nothing here\n");

    assert!(set.patches().is_empty());
    assert!(set.scopes().is_empty());
}

#[test]
fn load_accepts_every_signature_form() {
    let src = "\
a = { signature = \"48 89\", data = \"90\" }
b = { signature = \"{ 48 ?? 89 }\", data = \"90\" }
c = { signature = '\"needle\"', data = \"90\" }
d = { signature = '/ab+c/', data = \"90\" }
";
    let (_fx, set) = load_ok(src);

    assert_eq!(set.scopes().len(), 1);
    let found = hits(&set.scopes()[0], b"\x48\x89 needle abbc");
    assert_eq!(found["p0"], vec![0..2]);
    assert!(!found.contains_key("p1"));
    assert_eq!(found["p2"], vec![3..9]);
    assert_eq!(found["p3"], vec![10..14]);
}

#[test]
fn load_groups_patches_with_the_same_arch_and_area_into_one_scope() {
    let src = "\
a = { arch = \"arm64\", segment = \"__TEXT\", signature = \"01\", data = \"02\" }
b = { arch = \"arm64\", segment = \"__TEXT\", signature = \"03\", data = \"04\" }
";
    let (_fx, set) = load_ok(src);

    assert_eq!(set.scopes().len(), 1);
    assert_eq!(set.patches()[0].variants[0].scope(), 0);
    assert_eq!(set.patches()[1].variants[0].scope(), 0);
}

#[test]
fn load_separates_scopes_by_arch_and_area() {
    let cases: [(&str, &str, bool); 15] = [
        ("", "", true),
        ("arch = \"arm64\"", "arch = \"arm64\"", true),
        ("arch = \"arm64\"", "arch = \"x86_64\"", false),
        ("arch = \"arm64\"", "arch = \"arm64e\"", false),
        ("", "arch = \"arm64\"", false),
        ("segment = \"__TEXT\"", "segment = \"__TEXT\"", true),
        ("segment = \"__TEXT\"", "segment = \"__DATA\"", false),
        ("segment = \"__TEXT\"", "", false),
        ("segment = \"__TEXT\"", "segment = [\"__TEXT\"]", true),
        ("segment = \"__TEXT\"", "segment = \"__TEXT,__text\"", false),
        (
            "segment = \"__TEXT,__text\"",
            "segment = \"__TEXT,__text\"",
            true,
        ),
        (
            "segment = \"__TEXT,__text\"",
            "segment = \"__TEXT,__const\"",
            false,
        ),
        (
            "segment = [\"__DATA\", \"__TEXT,__text\"]",
            "segment = [\"__DATA\", \"__TEXT,__text\"]",
            true,
        ),
        (
            "segment = [\"__DATA\", \"__TEXT,__text\"]",
            "segment = [\"__TEXT,__text\", \"__DATA\"]",
            false,
        ),
        (
            "segment = [\"__DATA\", \"__TEXT,__text\"]",
            "segment = \"__DATA\"",
            false,
        ),
    ];
    for (first, second, shared) in cases {
        let src = format!(
            "a = {{ {first}{} signature = \"01\", data = \"02\" }}\n\
             b = {{ {second}{} signature = \"03\", data = \"04\" }}\n",
            if first.is_empty() { "" } else { "," },
            if second.is_empty() { "" } else { "," },
        );
        let (_fx, set) = load_ok(&src);
        let scopes: Vec<_> = set
            .patches()
            .iter()
            .map(|p| p.variants[0].scope())
            .collect();
        let expected = if shared { 1 } else { 2 };
        assert_eq!(set.scopes().len(), expected, "{first:?} vs {second:?}");
        assert_eq!(scopes[0] == scopes[1], shared, "{first:?} vs {second:?}");
    }
}

#[test]
fn load_compares_a_segment_list_as_written() {
    let src = "\
a = { segment = [\"__TEXT\", \"__DATA\"], signature = \"01\", data = \"02\" }
b = { segment = [\"__DATA\", \"__TEXT\"], signature = \"03\", data = \"04\" }
c = { segment = [\"__TEXT\", \"__DATA\"], signature = \"05\", data = \"06\" }
";
    let (_fx, set) = load_ok(src);

    assert_eq!(set.scopes().len(), 2);
    let indexes: Vec<_> = set
        .patches()
        .iter()
        .map(|p| p.variants[0].scope())
        .collect();
    assert_eq!(indexes, [0, 1, 0]);
}

#[test]
fn load_carries_a_mixed_segment_list_into_the_scope_in_file_order() {
    let src = "\
a = { segment = [\"__DATA\", \"__TEXT,__text\", \"__TEXT,__const\", \"__LINKEDIT\"], signature = \"01\", data = \"02\" }
";
    let (_fx, set) = load_ok(src);

    assert_eq!(
        set.scopes()[0].area,
        vec![
            Place::Segment("__DATA".into()),
            Place::Section("__TEXT".into(), "__text".into()),
            Place::Section("__TEXT".into(), "__const".into()),
            Place::Segment("__LINKEDIT".into()),
        ]
    );
}

#[test]
fn load_reports_a_segment_listed_with_its_own_section_at_the_entry() {
    let src = "\
a = { segment = [\"__TEXT\", \"__TEXT,__text\"], signature = \"01\", data = \"02\" }
";
    let (_fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:#?}");
    let message = &diagnostics[0].message;
    assert!(message.contains("__TEXT"), "{message}");
    assert_eq!(diagnostics[0].location.as_ref().unwrap().line, 1);
}

#[test]
fn load_reports_an_entry_listed_twice() {
    let src = "\
a = { segment = [\"__TEXT,__text\", \"__TEXT,__text\"], signature = \"01\", data = \"02\" }
";
    let (_fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:#?}");
    assert!(
        diagnostics[0].message.contains("__TEXT,__text"),
        "{diagnostics:#?}"
    );
}

#[test]
fn load_rejects_the_old_section_key() {
    let src = "\
a = { section = \"__TEXT,__text\", signature = \"01\", data = \"02\" }
";
    let (_fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:#?}");
    assert!(
        diagnostics[0].message.contains("section"),
        "{diagnostics:#?}"
    );
}

#[test]
fn load_reports_config_and_rule_errors_in_source_order_across_scopes() {
    let src = "\
a = { arch = \"x86_64\", signature = \"4\", data = \"01\" }
b = { arch = \"arm64\", signature = \"5\", data = \"02\" }
c = { arch = \"x86_64\", signature = \"6\", data = \"03\" }
";
    let (_fx, diagnostics) = load_err(src);

    let lines: Vec<_> = diagnostics
        .iter()
        .map(|d| d.location.as_ref().unwrap().line)
        .collect();
    assert_eq!(lines, [1, 2, 3]);
}

#[test]
fn load_orders_scopes_by_first_occurrence() {
    let src = "\
a = { arch = \"x86_64\", signature = \"01\", data = \"02\" }
b = { arch = \"arm64\", signature = \"03\", data = \"04\" }
c = { arch = \"x86_64\", signature = \"05\", data = \"06\" }
d = { signature = \"07\", data = \"08\" }
e = { arch = \"arm64\", signature = \"09\", data = \"0a\" }
";
    let (_fx, set) = load_ok(src);

    let archs: Vec<_> = set.scopes().iter().map(|s| s.arch).collect();
    assert_eq!(archs, [Some(Arch::X86_64), Some(Arch::Arm64), None]);
    let indexes: Vec<_> = set
        .patches()
        .iter()
        .map(|p| p.variants[0].scope())
        .collect();
    assert_eq!(indexes, [0, 1, 0, 2, 1]);
}

#[test]
fn load_points_each_variant_at_a_scope_that_matches_its_patch() {
    let src = "\
a = { arch = \"arm64\", signature = \"01\", data = \"02\" }
b = { arch = \"x86_64\", segment = [\"__TEXT\", \"__DATA\"], signature = \"03\", data = \"04\" }
c = { arch = \"arm64\", signature = \"05\", data = \"06\" }
";
    let (_fx, set) = load_ok(src);

    let scope_of = |i: usize| &set.scopes()[set.patches()[i].variants[0].scope()];
    assert_eq!(scope_of(0).arch, Some(Arch::Arm64));
    assert!(scope_of(0).area.is_empty());
    assert_eq!(scope_of(2).arch, Some(Arch::Arm64));
    assert_eq!(scope_of(1).arch, Some(Arch::X86_64));
    assert_eq!(
        scope_of(1).area,
        vec![
            Place::Segment("__TEXT".into()),
            Place::Segment("__DATA".into())
        ]
    );
}

#[test]
fn load_numbers_rule_identifiers_per_scope() {
    let src = "\
a = { arch = \"arm64\", signature = \"01\", data = \"02\" }
b = { arch = \"x86_64\", signature = \"03\", data = \"04\" }
c = { arch = \"arm64\", signature = \"05\", data = \"06\" }
d = { arch = \"x86_64\", signature = \"07\", data = \"08\" }
e = { arch = \"arm64\", signature = \"09\", data = \"0a\" }
";
    let (_fx, set) = load_ok(src);

    let rules: Vec<_> = set.patches().iter().map(|p| p.variants[0].rule()).collect();
    assert_eq!(rules, ["p0", "p0", "p1", "p1", "p2"]);
}

#[test]
fn load_compiles_each_scope_with_only_its_own_rules() {
    let src = "\
a = { arch = \"arm64\", signature = \"01 02\", data = \"00\" }
b = { arch = \"x86_64\", signature = \"03 04\", data = \"00\" }
c = { arch = \"arm64\", signature = \"05 06\", data = \"00\" }
";
    let (_fx, set) = load_ok(src);
    let data = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06];

    let arm = hits(&set.scopes()[0], &data);
    assert_eq!(arm.len(), 2);
    assert_eq!(arm["p0"], vec![0..2]);
    assert_eq!(arm["p1"], vec![4..6]);
    let x86 = hits(&set.scopes()[1], &data);
    assert_eq!(x86.len(), 1);
    assert_eq!(x86["p0"], vec![2..4]);
}

#[test]
fn load_gives_patches_that_share_a_signature_one_rule_each() {
    let src = "\
a = { signature = \"aa bb\", data = \"01\" }
b = { signature = \"aa bb\", data = \"02\" }
";
    let (_fx, set) = load_ok(src);

    let found = hits(&set.scopes()[0], &[0xaa, 0xbb]);
    assert_eq!(found["p0"], vec![0..2]);
    assert_eq!(found["p1"], vec![0..2]);
}

#[test]
fn load_lists_the_root_file_it_read() {
    let (fx, set) = load_ok("[p]\nsignature = \"48\"\ndata = \"90\"\n");

    assert_eq!(set.files().len(), 1);
    assert_eq!(set.files()[0], fx.root);
}

#[test]
fn load_reports_a_missing_root_file_without_a_location() {
    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().join("absent.toml");

    let Err(diagnostics) = PatchSet::load(&root) else {
        panic!("expected diagnostics");
    };

    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].location, None);
    let prefix = format!("{}: ", root.display());
    assert!(
        diagnostics[0].message.starts_with(&prefix),
        "{}",
        diagnostics[0].message
    );
    assert!(
        diagnostics[0].message.len() > prefix.len(),
        "the I/O error text is missing: {}",
        diagnostics[0].message
    );
}

#[test]
fn load_reports_a_root_that_is_a_directory_without_a_location() {
    let dir = tempfile::tempdir().expect("temp dir");

    let Err(diagnostics) = PatchSet::load(dir.path()) else {
        panic!("expected diagnostics");
    };

    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].location, None);
    assert!(
        diagnostics[0]
            .message
            .starts_with(&format!("{}: ", dir.path().display())),
        "{}",
        diagnostics[0].message
    );
}

#[test]
fn load_places_a_config_error_at_the_file_line_and_column() {
    let src = "[p]\nsignature = \"48\"\ndata = \"90\"\nbogus = 1\n";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_located(&diagnostics[0], &fx.root, 4, &[1]);
    assert_eq!(diagnostics[0].message, "unknown key `bogus`");
}

#[test]
fn load_places_a_missing_key_at_the_patch_key() {
    let src = "\n[p]\nsignature = \"48\"\n";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_located(&diagnostics[0], &fx.root, 2, &[2]);
    assert_eq!(diagnostics[0].message, "missing `data` or `asm`");
}

#[test]
fn load_counts_the_column_in_characters() {
    let line = "p = { description = \"àèì\", signature = \"48\", data = \"90\", bogus = 1 }";
    let (fx, diagnostics) = load_err(&format!("{line}\n"));

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let expected = column_of(line, "bogus");
    assert!(
        line.find("bogus").unwrap() > expected - 1,
        "bytes differ from chars"
    );
    assert_located(&diagnostics[0], &fx.root, 1, &[expected]);
}

#[test]
fn load_counts_lines_across_crlf_endings() {
    let src = "[p]\r\nsignature = \"48\"\r\ndata = \"90\"\r\nbogus = 1\r\n";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_located(&diagnostics[0], &fx.root, 4, &[1]);
}

#[test]
fn load_reports_every_config_error() {
    let src = "[a]\nsignature = \"01\"\ndata = \"02\"\nfirst = 1\n\n\
               [b]\nsignature = \"03\"\n\n\
               [c]\nsignature = \"05\"\ndata = \"06\"\nsecond = 2\n";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 3, "{diagnostics:?}");
    assert_located(&diagnostics[0], &fx.root, 4, &[1]);
    assert_eq!(diagnostics[0].message, "unknown key `first`");
    assert_located(&diagnostics[1], &fx.root, 6, &[2]);
    assert_eq!(diagnostics[1].message, "missing `data` or `asm`");
    assert_located(&diagnostics[2], &fx.root, 12, &[1]);
    assert_eq!(diagnostics[2].message, "unknown key `second`");
}

#[test]
fn load_reports_a_toml_syntax_error_at_its_line() {
    let src = "[p]\nsignature = \"48\"\ndata = = \"90\"\n";
    let (fx, diagnostics) = load_err(src);

    assert!(!diagnostics.is_empty());
    for diagnostic in &diagnostics {
        assert_eq!(
            diagnostic.location.as_ref().map(|l| &l.path),
            Some(&fx.root)
        );
        assert_eq!(diagnostic.location.as_ref().map(|l| l.line), Some(3));
        assert!(!diagnostic.message.is_empty());
    }
}

#[test]
fn load_does_not_compile_rules_while_config_errors_remain() {
    let src = "\
a = { signature = \"4\", data = \"90\" }
b = { signature = \"48\", data = \"90\", bogus = 1 }
";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_located(
        &diagnostics[0],
        &fx.root,
        2,
        &[column_of(src.lines().nth(1).unwrap(), "bogus")],
    );
    assert_eq!(diagnostics[0].message, "unknown key `bogus`");
}

#[test]
fn load_places_a_rule_error_on_the_signature_value() {
    let src = "[p]\ndescription = \"d\"\nsignature = \"4\"\ndata = \"90\"\n";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let column = column_of("signature = \"4\"", "\"4\"");
    assert_located(&diagnostics[0], &fx.root, 3, &[column, column + 1]);
    assert_eq!(
        diagnostics[0].message,
        "syntax error: expecting BYTE or `(`, found `4`"
    );
}

#[test]
fn load_places_a_rule_error_on_the_signature_of_an_inline_table() {
    let line = "p = { data = \"90\", signature = \"4\" }";
    let (fx, diagnostics) = load_err(&format!("{line}\n"));

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let column = column_of(line, "\"4\"");
    assert_located(&diagnostics[0], &fx.root, 1, &[column, column + 1]);
}

#[test]
fn load_reports_a_rule_error_for_each_pattern_kind() {
    let cases = [
        ("'\"abc'", "syntax error: unclosed literal string"),
        ("'/a(/'", "invalid regular expression: unclosed group"),
        ("'/ab'", "syntax error: unclosed regular expression"),
        (
            "\"{ 48 4 }\"",
            "syntax error: expecting `[`, BYTE, `(` or `}`, found `4`",
        ),
    ];
    for (literal, message) in cases {
        let line = format!("signature = {literal}");
        let src = format!("[p]\n{line}\ndata = \"90\"\n");
        let (fx, diagnostics) = load_err(&src);

        assert_eq!(diagnostics.len(), 1, "{literal}: {diagnostics:?}");
        let column = column_of(&line, literal);
        assert_located(&diagnostics[0], &fx.root, 2, &[column, column + 1]);
        assert_eq!(diagnostics[0].message, message, "{literal}");
    }
}

#[test]
fn load_places_a_rule_error_on_the_patch_that_owns_the_rule() {
    let src = "\
[a]
arch = \"arm64\"
signature = \"01\"
data = \"02\"

[b]
arch = \"x86_64\"
signature = \"03\"
data = \"04\"

[c]
arch = \"arm64\"
signature = \"5\"
data = \"06\"

[d]
arch = \"arm64\"
signature = \"07\"
data = \"08\"
";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_located(&diagnostics[0], &fx.root, 13, &[13, 14]);
}

#[test]
fn load_reports_every_failing_signature() {
    let src = "\
[a]
arch = \"arm64\"
signature = \"4\"
data = \"01\"

[b]
arch = \"x86_64\"
signature = \"01\"
data = \"02\"

[c]
arch = \"x86_64\"
signature = \"5\"
data = \"03\"

[d]
signature = \"/a(/\"
data = \"04\"
";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 3, "{diagnostics:?}");
    assert_located(&diagnostics[0], &fx.root, 3, &[13, 14]);
    assert_located(&diagnostics[1], &fx.root, 13, &[13, 14]);
    assert_located(&diagnostics[2], &fx.root, 17, &[13, 14]);
    assert_eq!(
        diagnostics[2].message,
        "invalid regular expression: unclosed group"
    );
}

const ARM64_MOV_RET: [u8; 8] = [0x20, 0x00, 0x80, 0x52, 0xC0, 0x03, 0x5F, 0xD6];
const X86_64_MOV_RET: [u8; 6] = [0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3];
const ARM64_RET: [u8; 4] = [0xC0, 0x03, 0x5F, 0xD6];

const FAKE_RUSTC: &str = r#"case "$*" in
  *sysroot*) echo /fake/sysroot ;;
  *vV*|*verbose*) printf 'rustc 1.0.0 (fake)\nbinary: rustc\nhost: fake-host\nrelease: 1.0.0\n' ;;
esac"#;

const OUTSIDE: &str =
    "`asm` calls or branches outside itself: only self-contained code is supported";
const NO_BYTES: &str = "`asm` assembles to no bytes";
const LEAVES: &str = "`asm` leaves its section: write only the code to patch in";

fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write the script");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("make it executable");
    path
}

/// Runs `body` in a fresh copy of this test binary with `env` applied (`None` removes the variable),
/// so tests can change the environment without racing the rest of the suite.
fn isolated(test: &str, env: &[(&str, Option<&str>)], body: impl FnOnce()) {
    if std::env::var_os(ISOLATED).is_some() {
        body();
        return;
    }
    let module = module_path!().split_once("::").expect("crate prefix").1;
    let mut command = Command::new(std::env::current_exe().expect("test binary"));
    command
        .args(["--exact", &format!("{module}::{test}"), "--test-threads=1"])
        .env(ISOLATED, "1");
    for (key, value) in env {
        match value {
            Some(value) => command.env(key, value),
            None => command.env_remove(key),
        };
    }
    let output = command.output().expect("spawn the test binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "isolated test failed\n--- stdout\n{stdout}\n--- stderr\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// 1-based line and character column of the first `fragment` in `src`.
fn at_fragment(src: &str, fragment: &str) -> (usize, usize) {
    let offset = src
        .find(fragment)
        .unwrap_or_else(|| panic!("{fragment:?} not in {src:?}"));
    position(src, offset)
}

fn position(src: &str, offset: usize) -> (usize, usize) {
    let head = &src[..offset];
    let column = head.rsplit('\n').next().unwrap().chars().count() + 1;
    (head.matches('\n').count() + 1, column)
}

/// Where the value of the first `asm = …` key starts (its opening delimiter).
fn asm_value_start(src: &str) -> (usize, usize) {
    let key = "asm = ";
    let offset = src
        .find(key)
        .unwrap_or_else(|| panic!("no asm key in {src:?}"))
        + key.len();
    position(src, offset)
}

fn asm_patch(arch: &str, asm_literal: &str) -> String {
    format!("[p]\narch = \"{arch}\"\nsignature = \"01\"\nasm = {asm_literal}\n")
}

fn assert_at(diagnostic: &Diagnostic, root: &Path, (line, column): (usize, usize)) {
    assert_located(diagnostic, root, line, &[column]);
}

fn data_of(set: &PatchSet) -> Vec<Vec<u8>> {
    set.patches()
        .iter()
        .map(|p| p.variants[0].data.clone())
        .collect()
}

#[test]
fn load_assembles_an_arm64_asm_patch_into_its_data() {
    let (_fx, set) = load_ok(&asm_patch("arm64", "\"mov w0, #1\\nret\""));

    assert_eq!(set.patches().len(), 1);
    assert_eq!(set.patches()[0].variants[0].data, ARM64_MOV_RET);
}

#[test]
fn load_assembles_an_x86_64_asm_patch_into_its_data() {
    let (_fx, set) = load_ok(&asm_patch("x86_64", "\"mov eax, 1\\nret\""));

    assert_eq!(set.patches()[0].variants[0].data, X86_64_MOV_RET);
}

#[test]
fn load_picks_the_isa_from_every_arch_value() {
    let cases: [(&str, &[u8]); 5] = [
        ("arm64", &ARM64_MOV_RET),
        ("arm64e", &ARM64_MOV_RET),
        ("arm64e.x1", &ARM64_MOV_RET),
        ("x86_64", &X86_64_MOV_RET),
        ("x86_64h", &X86_64_MOV_RET),
    ];
    for (arch, expected) in cases {
        let asm = if arch.starts_with("arm64") {
            "mov w0, #1\nret"
        } else {
            "mov eax, 1\nret"
        };
        let (_fx, set) = load_ok(&asm_patch(arch, &format!("\"\"\"\n{asm}\n\"\"\"")));

        assert_eq!(set.patches()[0].variants[0].data, expected, "{arch}");
    }
}

#[test]
fn load_assembles_subtypes_and_both_families_of_one_file_together() {
    let src = "\
a = { arch = \"arm64\", signature = \"01\", asm = \"ret\" }
b = { arch = \"arm64e\", signature = \"02\", asm = \"ret\" }
c = { arch = \"arm64e.x1\", signature = \"03\", asm = \"ret\" }
d = { arch = \"x86_64\", signature = \"04\", asm = \"ret\" }
e = { arch = \"x86_64h\", signature = \"05\", asm = \"ret\" }
";
    let (_fx, set) = load_ok(src);

    assert_eq!(
        data_of(&set),
        [
            ARM64_RET.to_vec(),
            ARM64_RET.to_vec(),
            ARM64_RET.to_vec(),
            vec![0xC3],
            vec![0xC3],
        ]
    );
    assert_eq!(set.scopes().len(), 5);
}

#[test]
fn load_puts_each_stubs_bytes_in_its_own_patch_when_isas_interleave() {
    let src = "\
a = { arch = \"x86_64\", signature = \"01\", asm = \"nop\" }
b = { arch = \"arm64\", signature = \"02\", asm = \"nop\" }
c = { arch = \"x86_64\", signature = \"03\", asm = \"ret\" }
d = { arch = \"arm64\", signature = \"04\", asm = \"ret\" }
e = { arch = \"x86_64\", signature = \"05\", asm = \"nop\\nnop\" }
";
    let (_fx, set) = load_ok(src);

    assert_eq!(
        data_of(&set),
        [
            vec![0x90],
            vec![0x1F, 0x20, 0x03, 0xD5],
            vec![0xC3],
            ARM64_RET.to_vec(),
            vec![0x90, 0x90],
        ]
    );
}

#[test]
fn load_leaves_data_patches_untouched_next_to_asm_ones() {
    let src = "\
a = { signature = \"01\", data = \"de ad\" }
b = { arch = \"arm64\", signature = \"02\", asm = \"ret\" }
c = { arch = \"arm64\", signature = \"03\", data = \"be ef\" }
";
    let (_fx, set) = load_ok(src);

    assert_eq!(
        data_of(&set),
        [vec![0xDE, 0xAD], ARM64_RET.to_vec(), vec![0xBE, 0xEF]]
    );
}

#[test]
fn load_gives_asm_patches_the_same_scopes_and_options_as_data_ones() {
    let src = "\
a = { arch = \"arm64\", segment = \"__TEXT,__text\", signature = \"01 02\", data = \"00\" }
[b]
description = \"patched in assembly\"
arch = \"arm64\"
segment = \"__TEXT,__text\"
signature = \"03 04\"
offset = -4
asm = \"ret\"
matches = 2
skip_unmatched = true
";
    let (fx, set) = load_ok(src);

    assert_eq!(set.scopes().len(), 1);
    let patch = &set.patches()[1];
    assert_eq!(patch.description.as_deref(), Some("patched in assembly"));
    assert_eq!(Some(patch.location.clone()), location(&fx.root, 2, 2));
    let variant = &patch.variants[0];
    assert_eq!(variant.scope(), 0);
    assert_eq!(variant.rule(), "p1");
    assert_eq!(variant.offset(), -4);
    assert_eq!(variant.matches(), Matches::Exactly(2));
    assert!(variant.skip_unmatched());
    assert_eq!(variant.data, ARM64_RET);
    let found = hits(&set.scopes()[0], &[0x03, 0x04]);
    assert_eq!(found["p1"], vec![0..2]);
}

#[test]
fn load_lists_only_the_root_file_for_an_asm_config() {
    let (fx, set) = load_ok(&asm_patch("arm64", "\"ret\""));

    assert_eq!(set.files(), std::slice::from_ref(&fx.root));
}

#[test]
fn load_assembles_every_string_form_of_asm() {
    let literals = [
        "\"mov w0, #1\\nret\"",
        "\"\"\"\nmov w0, #1\nret\"\"\"",
        "'''\nmov w0, #1\nret\n'''",
        "'''\n    mov w0, #1\n    ret\n'''",
        "'''mov w0, #1\nret'''",
    ];
    for literal in literals {
        let (_fx, set) = load_ok(&asm_patch("arm64", literal));

        assert_eq!(
            set.patches()[0].variants[0].data,
            ARM64_MOV_RET,
            "{literal}"
        );
    }
}

#[test]
fn load_assembles_a_single_line_literal_string() {
    let (_fx, set) = load_ok(&asm_patch("arm64", "'mov w0, #1 // one'"));

    assert_eq!(set.patches()[0].variants[0].data, [0x20, 0x00, 0x80, 0x52]);
}

#[test]
fn load_assembles_a_stub_that_starts_with_a_comment_line() {
    let literal = "'''\n// returns 30\nmov w0, #30\nret\n'''";
    let (_fx, set) = load_ok(&asm_patch("arm64", literal));

    assert_eq!(
        set.patches()[0].variants[0].data,
        [0xC0, 0x03, 0x80, 0x52, 0xC0, 0x03, 0x5F, 0xD6]
    );
}

#[test]
fn load_keeps_an_att_syntax_stub_from_leaking_into_the_next_patch() {
    let src = "\
a = { arch = \"x86_64\", signature = \"01\", asm = \".att_syntax\\nmovl $1, %eax\\nret\" }
b = { arch = \"x86_64\", signature = \"02\", asm = \"mov eax, 1\\nret\" }
";
    let (_fx, set) = load_ok(src);

    assert_eq!(data_of(&set), vec![X86_64_MOV_RET.to_vec(); 2]);
}

#[test]
fn load_lets_two_patches_use_the_same_named_label() {
    let src = "\
a = { arch = \"arm64\", signature = \"01\", asm = \"b .Lend\\n.Lend:\\nret\" }
b = { arch = \"arm64\", signature = \"02\", asm = \"b .Lend\\n.Lend:\\nret\" }
";
    let (_fx, set) = load_ok(src);

    let branch_and_ret = vec![0x01, 0x00, 0x00, 0x14, 0xC0, 0x03, 0x5F, 0xD6];
    assert_eq!(data_of(&set), [branch_and_ret.clone(), branch_and_ret]);
}

#[test]
fn load_accepts_instructions_gated_behind_arm64_cpu_features() {
    let (_fx, set) = load_ok(&asm_patch("arm64e.x1", "\"retab\""));

    assert_eq!(set.patches()[0].variants[0].data, [0xFF, 0x0F, 0x5F, 0xD6]);
}

#[test]
fn load_does_not_look_for_llc_without_an_asm_patch() {
    isolated(
        "load_does_not_look_for_llc_without_an_asm_patch",
        &[("RUSTC", Some("/nonexistent/rustc")), ("HOST", None)],
        || {
            let (_fx, set) = load_ok("[p]\nsignature = \"48 89\"\ndata = \"90\"\n");
            assert_eq!(set.patches()[0].variants[0].data, [0x90]);
            let (_fx, set) = load_ok("");
            assert!(set.patches().is_empty());
        },
    );
}

#[test]
fn load_reports_a_syntax_error_at_its_place_in_the_string() {
    let literals = [
        "\"bogus x0\"",
        "'bogus x0'",
        "\"  bogus x0\"",
        "'''\nnop\nbogus x0\n'''",
        "'''\nnop\n    bogus x0\n'''",
        "'''bogus x0\nnop'''",
        "'''nop\nbogus x0'''",
        "\"\"\"\nnop\nbogus x0\n\"\"\"",
        "\"\"\"\n\nnop\n\n  bogus x0\"\"\"",
    ];
    for literal in literals {
        let src = asm_patch("arm64", literal);
        let (fx, diagnostics) = load_err(&src);

        assert_eq!(diagnostics.len(), 1, "{literal}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, at_fragment(&src, "bogus"));
        assert_eq!(
            diagnostics[0].message, "unrecognized instruction mnemonic",
            "{literal}"
        );
    }
}

#[test]
fn load_reports_an_x86_64_syntax_error_at_its_place_in_the_string() {
    let literals = [
        "\"bogus eax\"",
        "'  bogus eax'",
        "'''\nnop\n  bogus eax\n'''",
        "\"\"\"\nnop\nnop\nbogus eax\"\"\"",
    ];
    for literal in literals {
        let src = asm_patch("x86_64", literal);
        let (fx, diagnostics) = load_err(&src);

        assert_eq!(diagnostics.len(), 1, "{literal}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, at_fragment(&src, "bogus"));
        assert_eq!(
            diagnostics[0].message, "invalid instruction mnemonic 'bogus'",
            "{literal}"
        );
    }
}

#[test]
fn load_reports_a_syntax_error_of_an_escaped_string_at_the_start_of_the_value() {
    let literals = [
        "\"nop\\nbogus x0\"",
        "\"\\tbogus x0\"",
        "\"\"\"\n  nop\n\\tbogus x0\n\"\"\"",
        "\"\"\"\nnop \\\n  // joined\nbogus x0\"\"\"",
    ];
    for literal in literals {
        let src = asm_patch("arm64", literal);
        let (fx, diagnostics) = load_err(&src);

        assert_eq!(diagnostics.len(), 1, "{literal}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, asm_value_start(&src));
        assert_eq!(
            diagnostics[0].message, "unrecognized instruction mnemonic",
            "{literal}"
        );
    }
}

#[test]
fn load_locates_a_literal_string_with_a_backslash_at_the_start_of_the_value() {
    let src = asm_patch("arm64", "'''\nnop // a\\b\nbogus x0\n'''");
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, asm_value_start(&src));
}

#[test]
fn load_counts_the_syntax_error_column_in_characters() {
    let line =
        "p = { description = \"àèì\", arch = \"arm64\", signature = \"01\", asm = \"  bogus x0\" }";
    let (fx, diagnostics) = load_err(&format!("{line}\n"));

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let expected = column_of(line, "bogus");
    assert!(line.find("bogus").unwrap() > expected - 1, "bytes differ");
    assert_at(&diagnostics[0], &fx.root, (1, expected));
}

#[test]
fn load_reports_every_syntax_error_of_one_stub_at_its_own_line() {
    let src = asm_patch("arm64", "'''\nfoo x0\nnop\n  bar x1\n'''");
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, at_fragment(&src, "foo"));
    assert_at(&diagnostics[1], &fx.root, at_fragment(&src, "bar"));
}

#[test]
fn load_reports_syntax_errors_of_several_patches_each_at_its_own_value() {
    let src = "\
[a]
arch = \"arm64\"
signature = \"01\"
asm = \"ret\"

[b]
arch = \"arm64\"
signature = \"02\"
asm = '''
nop
  bogus x0
'''

[c]
arch = \"arm64\"
signature = \"03\"
asm = \"bogus x1\"
";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, at_fragment(src, "bogus x0"));
    assert_at(&diagnostics[1], &fx.root, at_fragment(src, "bogus x1"));
}

#[test]
fn load_reports_a_stub_level_error_at_the_start_of_its_value() {
    let cases = [
        ("arm64", "\"bl external_fn\"", OUTSIDE),
        ("x86_64", "\"call external_fn\"", OUTSIDE),
        ("arm64", "\"   \"", NO_BYTES),
        ("x86_64", "'''\n  // nothing\n'''", NO_BYTES),
        ("arm64", "'''\nret\n.text\n'''", LEAVES),
        ("x86_64", "\"nop\\n.data\\n.byte 1\"", LEAVES),
    ];
    for (arch, literal, message) in cases {
        let src = asm_patch(arch, literal);
        let (fx, diagnostics) = load_err(&src);

        assert_eq!(diagnostics.len(), 1, "{literal}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, asm_value_start(&src));
        assert_eq!(diagnostics[0].message, message, "{literal}");
    }
}

#[test]
fn load_blames_the_patch_whose_stub_failed() {
    let src = "\
a = { arch = \"arm64\", signature = \"01\", asm = \"ret\" }
b = { arch = \"arm64\", signature = \"02\", asm = \"bl external_fn\" }
c = { arch = \"arm64\", signature = \"03\", asm = \"ret\" }
d = { arch = \"arm64\", signature = \"04\", data = \"00\" }
";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let line = src.lines().nth(1).unwrap();
    assert_at(
        &diagnostics[0],
        &fx.root,
        (2, column_of(line, "\"bl external_fn\"")),
    );
}

#[test]
fn load_sorts_asm_diagnostics_of_both_isas_by_position() {
    let src = "\
a = { arch = \"x86_64\", signature = \"01\", asm = \"bogus eax\" }
b = { arch = \"arm64\", signature = \"02\", asm = \"bogus x0\" }
c = { arch = \"x86_64\", signature = \"03\", asm = \"call external_fn\" }
d = { arch = \"arm64\", signature = \"04\", asm = \"  \" }
e = { arch = \"x86_64\", signature = \"05\", asm = \"ret\" }
";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 4, "{diagnostics:?}");
    let lines: Vec<_> = diagnostics
        .iter()
        .map(|d| d.location.as_ref().expect("located").line)
        .collect();
    assert_eq!(lines, [1, 2, 3, 4], "{diagnostics:?}");
    assert!(
        diagnostics
            .iter()
            .all(|d| d.location.as_ref().unwrap().path == fx.root)
    );
    assert_eq!(
        diagnostics[0].message,
        "invalid instruction mnemonic 'bogus'"
    );
    assert_eq!(diagnostics[1].message, "unrecognized instruction mnemonic");
    assert_eq!(diagnostics[2].message, OUTSIDE);
    assert_eq!(diagnostics[3].message, NO_BYTES);
}

#[test]
fn load_reports_rule_and_asm_errors_together_sorted_by_position() {
    let asm_first = "\
[a]
arch = \"arm64\"
signature = \"01\"
asm = \"bogus x0\"

[b]
arch = \"arm64\"
signature = \"4\"
data = \"02\"
";
    let rule_first = "\
[a]
arch = \"x86_64\"
signature = \"4\"
data = \"02\"

[b]
arch = \"arm64\"
signature = \"01\"
asm = \"bogus x0\"
";

    let (fx, diagnostics) = load_err(asm_first);
    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, (4, 8));
    assert_eq!(diagnostics[0].message, "unrecognized instruction mnemonic");
    assert_located(&diagnostics[1], &fx.root, 8, &[13, 14]);
    assert!(diagnostics[1].message.starts_with("syntax error"));

    let (fx, diagnostics) = load_err(rule_first);
    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    assert_located(&diagnostics[0], &fx.root, 3, &[13, 14]);
    assert!(diagnostics[0].message.starts_with("syntax error"));
    assert_at(&diagnostics[1], &fx.root, (9, 8));
    assert_eq!(diagnostics[1].message, "unrecognized instruction mnemonic");
}

#[test]
fn load_reports_a_rule_error_even_when_the_asm_is_fine() {
    let src = "[a]\narch = \"arm64\"\nsignature = \"4\"\nasm = \"ret\"\n";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_located(&diagnostics[0], &fx.root, 3, &[13, 14]);
}

#[test]
fn load_does_not_assemble_while_config_errors_remain() {
    let src = "\
a = { arch = \"arm64\", signature = \"01\", asm = \"bogus x0\" }
b = { arch = \"arm64\", signature = \"02\", asm = \"ret\", colour = 1 }
";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, at_fragment(src, "colour"));
    assert_eq!(diagnostics[0].message, "unknown key `colour`");
}

#[test]
fn load_reports_a_missing_llc_once_at_the_first_asm_value() {
    let dir = tempfile::tempdir().expect("temp dir");
    let rustc = script(dir.path(), "rustc", FAKE_RUSTC);
    isolated(
        "load_reports_a_missing_llc_once_at_the_first_asm_value",
        &[("RUSTC", rustc.to_str()), ("HOST", Some("my-host"))],
        || {
            let src = "\
[a]
signature = \"01\"
data = \"02\"

[b]
arch = \"x86_64\"
signature = \"03\"
asm = \"ret\"

[c]
arch = \"arm64\"
signature = \"04\"
asm = \"ret\"
";
            let (fx, diagnostics) = load_err(src);

            assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
            assert_at(&diagnostics[0], &fx.root, (8, 7));
            let expected = Path::new("/fake/sysroot/lib/rustlib/my-host/bin/llc");
            assert!(
                diagnostics[0]
                    .message
                    .starts_with(&format!("`llc` not found at `{}`", expected.display())),
                "{}",
                diagnostics[0].message
            );
            assert!(diagnostics[0].message.contains("llvm-tools"));
        },
    );
}

#[test]
fn load_reports_a_llc_that_cannot_be_located_once_at_the_first_asm_value() {
    isolated(
        "load_reports_a_llc_that_cannot_be_located_once_at_the_first_asm_value",
        &[("RUSTC", Some("/nonexistent/rustc")), ("HOST", None)],
        || {
            let src = "\
[a]
arch = \"arm64\"
signature = \"01\"
asm = \"ret\"

[b]
arch = \"x86_64\"
signature = \"02\"
asm = \"ret\"
";
            let (fx, diagnostics) = load_err(src);

            assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
            assert_at(&diagnostics[0], &fx.root, (4, 7));
            assert!(
                diagnostics[0].message.starts_with("cannot locate `llc`: "),
                "{}",
                diagnostics[0].message
            );
        },
    );
}

#[test]
fn load_reports_a_missing_llc_together_with_rule_errors_sorted() {
    let dir = tempfile::tempdir().expect("temp dir");
    let rustc = script(dir.path(), "rustc", FAKE_RUSTC);
    isolated(
        "load_reports_a_missing_llc_together_with_rule_errors_sorted",
        &[("RUSTC", rustc.to_str()), ("HOST", Some("my-host"))],
        || {
            let src = "\
[a]
signature = \"4\"
data = \"02\"

[b]
arch = \"arm64\"
signature = \"01\"
asm = \"ret\"

[c]
signature = \"5\"
data = \"02\"
";
            let (fx, diagnostics) = load_err(src);

            assert_eq!(diagnostics.len(), 3, "{diagnostics:?}");
            assert_located(&diagnostics[0], &fx.root, 2, &[13, 14]);
            assert_at(&diagnostics[1], &fx.root, (8, 7));
            assert!(diagnostics[1].message.starts_with("`llc` not found at"));
            assert_located(&diagnostics[2], &fx.root, 11, &[13, 14]);
        },
    );
}

const ONE: &str = "rule one { strings: $a = { 01 02 } condition: $a }\n";
const TWO: &str = "rule two { strings: $a = { 03 04 } condition: $a }\n";
const NO_TARGET: &str =
    "a rule needs a pattern that is not `private`: the patch writes at their matches";
const BLOB: [u8; 7] = [0x00, 0xff, 0x0a, 0x0d, 0x0a, 0xc3, 0x28];
const NOT_UTF8: [u8; 3] = [0xff, 0xfe, b'x'];

fn dir(fx: &Fixture) -> &Path {
    fx.root.parent().expect("the root file has a dir")
}

fn put(fx: &Fixture, rel: &str, contents: &[u8]) -> PathBuf {
    let path = dir(fx).join(rel);
    fs::create_dir_all(path.parent().expect("a parent")).expect("create the dir");
    fs::write(&path, contents).expect("write the file");
    path
}

fn load_with(
    root_rel: &str,
    src: &str,
    files: &[(&str, &[u8])],
) -> (Fixture, Result<PatchSet, Vec<Diagnostic>>) {
    let tmp = tempfile::tempdir().expect("temp dir");
    let root = tmp.path().join(root_rel);
    fs::create_dir_all(root.parent().expect("a parent")).expect("create the root dir");
    fs::write(&root, src).expect("write the root file");
    let fx = Fixture { _dir: tmp, root };
    for (rel, contents) in files {
        put(&fx, rel, contents);
    }
    let result = PatchSet::load(&fx.root);
    (fx, result)
}

fn ok_with(src: &str, files: &[(&str, &[u8])]) -> (Fixture, PatchSet) {
    match load_with(FILE_NAME, src, files) {
        (fx, Ok(set)) => (fx, set),
        (_, Err(diagnostics)) => panic!("expected Ok for {src:?}, got {diagnostics:?}"),
    }
}

fn err_with(src: &str, files: &[(&str, &[u8])]) -> (Fixture, Vec<Diagnostic>) {
    match load_with(FILE_NAME, src, files) {
        (fx, Err(diagnostics)) => (fx, diagnostics),
        (_, Ok(set)) => panic!(
            "expected diagnostics for {src:?}, loaded {} patches",
            set.patches().len()
        ),
    }
}

fn expected_files(fx: &Fixture, rels: &[&str]) -> Vec<PathBuf> {
    std::iter::once(fx.root.clone())
        .chain(rels.iter().map(|rel| dir(fx).join(rel)))
        .collect()
}

/// A one-patch config whose `key` (`signature`, `data` or `asm`) holds `literal`.
fn patch_using(key: &str, literal: &str) -> String {
    match key {
        "signature" => format!("[p]\nsignature = {literal}\ndata = \"01\"\n"),
        "data" => format!("[p]\nsignature = \"01\"\ndata = {literal}\n"),
        "asm" => format!("[p]\narch = \"arm64\"\nsignature = \"01\"\nasm = {literal}\n"),
        other => panic!("unknown key {other}"),
    }
}

#[test]
fn load_reads_a_data_file_byte_for_byte() {
    for literal in ["\"@blob.bin\"", "{ file = \"blob.bin\" }"] {
        let src = patch_using("data", literal);

        let (fx, set) = ok_with(&src, &[("blob.bin", &BLOB[..])]);

        assert_eq!(data_of(&set), [BLOB.to_vec()], "{literal}");
        assert_eq!(set.files(), expected_files(&fx, &["blob.bin"]), "{literal}");
    }
}

#[test]
fn load_keeps_a_data_file_of_one_newline_as_it_is() {
    let (_fx, set) = ok_with(&patch_using("data", "\"@nl.bin\""), &[("nl.bin", b"\n")]);

    assert_eq!(data_of(&set), [vec![0x0a]]);
}

#[test]
fn load_gives_the_same_data_file_to_every_patch_that_names_it() {
    let src = "\
[a]
signature = \"01\"
data = \"@blob.bin\"

[b]
signature = \"02\"
data = { file = \"blob.bin\" }
";

    let (fx, set) = ok_with(src, &[("blob.bin", &BLOB[..])]);

    assert_eq!(data_of(&set), [BLOB.to_vec(), BLOB.to_vec()]);
    assert_eq!(set.files(), expected_files(&fx, &["blob.bin"]));
}

#[test]
fn load_resolves_data_files_against_the_data_setting() {
    let cases = [
        ("", "blob.bin"),
        ("data = \"blobs\"\n", "blobs/blob.bin"),
        ("data = \"a/b\"\n", "a/b/blob.bin"),
        ("rules = \"elsewhere\"\n", "blob.bin"),
    ];
    for (settings, rel) in cases {
        let src = format!("{settings}{}", patch_using("data", "\"@blob.bin\""));

        let (fx, set) = ok_with(&src, &[(rel, &BLOB[..])]);

        assert_eq!(data_of(&set), [BLOB.to_vec()], "{settings:?}");
        assert_eq!(set.files(), expected_files(&fx, &[rel]), "{settings:?}");
    }
}

#[test]
fn load_resolves_a_data_path_with_directories_against_the_data_setting() {
    let src = format!(
        "data = \"blobs\"\n{}",
        patch_using("data", "\"@sub/x.bin\"")
    );

    let (fx, set) = ok_with(&src, &[("blobs/sub/x.bin", &BLOB[..])]);

    assert_eq!(data_of(&set), [BLOB.to_vec()]);
    assert_eq!(set.files(), expected_files(&fx, &["blobs/sub/x.bin"]));
}

#[test]
fn load_resolves_signature_files_against_the_rules_setting() {
    let cases = [
        ("", "one.yar"),
        ("rules = \"rules\"\n", "rules/one.yar"),
        ("rules = \"a/b\"\n", "a/b/one.yar"),
        ("data = \"elsewhere\"\n", "one.yar"),
    ];
    for (settings, rel) in cases {
        let src = format!("{settings}{}", patch_using("signature", "\"@one.yar\""));

        let (fx, set) = ok_with(&src, &[(rel, ONE.as_bytes())]);

        let found = hits(&set.scopes()[0], &[0x00, 0x01, 0x02]);
        assert_eq!(found["p0"], vec![1..3], "{settings:?}");
        assert_eq!(set.files(), expected_files(&fx, &[rel]), "{settings:?}");
    }
}

#[test]
fn load_takes_base_dirs_from_the_dir_of_the_root_file() {
    let src = "rules = \"r\"\ndata = \"d\"\n[p]\nsignature = \"@one.yar\"\ndata = \"@blob.bin\"\n";
    let (fx, result) = load_with(
        "config/patches.toml",
        src,
        &[("r/one.yar", ONE.as_bytes()), ("d/blob.bin", &BLOB[..])],
    );

    let set = result.unwrap_or_else(|d| panic!("{d:?}"));
    assert_eq!(data_of(&set), [BLOB.to_vec()]);
    let mut files = set.files().to_vec();
    assert_eq!(files.remove(0), fx.root);
    files.sort();
    assert_eq!(
        files,
        [dir(&fx).join("d/blob.bin"), dir(&fx).join("r/one.yar"),]
    );
}

#[test]
fn load_keeps_each_kind_of_file_in_its_own_base_dir() {
    let src = "\
rules = \"r\"
data = \"d\"

[a]
signature = \"@x.yar\"
data = \"01\"

[b]
arch = \"arm64\"
signature = \"02\"
asm = \"@y.s\"

[c]
signature = \"03\"
data = \"@z.bin\"
";
    let (fx, set) = ok_with(
        src,
        &[
            ("r/x.yar", ONE.as_bytes()),
            ("d/x.yar", b"not a rule at all"),
            ("d/y.s", b"mov w0, #1\nret\n"),
            ("r/y.s", b"bogus"),
            ("d/z.bin", &[0xaa]),
            ("r/z.bin", &[0xbb]),
        ],
    );

    assert_eq!(
        data_of(&set),
        [vec![0x01], ARM64_MOV_RET.to_vec(), vec![0xaa]]
    );
    assert_eq!(
        set.files(),
        expected_files(&fx, &["r/x.yar", "d/y.s", "d/z.bin"])
    );
}

#[test]
fn load_lists_files_in_first_reference_order_without_duplicates() {
    let src = "\
[a]
signature = \"@z.yar::one\"
data = \"01\"

[b]
signature = \"02\"
data = \"@m.bin\"

[c]
signature = \"@z.yar::two\"
data = \"03\"

[d]
signature = \"04\"
data = \"@m.bin\"

[e]
signature = \"05\"
data = \"@a.bin\"

[f]
arch = \"arm64\"
signature = \"06\"
asm = \"@s.s\"

[g]
arch = \"x86_64\"
signature = \"07\"
asm = \"@s.s\"
";
    let both = format!("{ONE}{TWO}");

    let (fx, set) = ok_with(
        src,
        &[
            ("z.yar", both.as_bytes()),
            ("m.bin", b"\x01"),
            ("a.bin", b"\x02"),
            ("s.s", b"nop\n"),
        ],
    );

    assert_eq!(
        set.files(),
        expected_files(&fx, &["z.yar", "m.bin", "a.bin", "s.s"])
    );
}

#[test]
fn load_lists_the_signature_and_data_files_of_one_patch() {
    let src = "[p]\nsignature = \"@one.yar\"\ndata = \"@blob.bin\"\n";

    let (fx, set) = ok_with(src, &[("one.yar", ONE.as_bytes()), ("blob.bin", &BLOB[..])]);

    assert_eq!(set.files(), expected_files(&fx, &["one.yar", "blob.bin"]));
}

#[test]
fn load_lists_only_the_root_file_for_inline_values() {
    let src = "[p]\nsignature = { rule = \"rule r { strings: $a = { 01 } condition: $a }\" }\ndata = { text = \"hi\" }\n";

    let (fx, set) = ok_with(src, &[]);

    assert_eq!(set.files(), expected_files(&fx, &[]));
}

#[test]
fn load_applies_typed_inline_values() {
    let src = "\
[a]
signature = { text = \"needle\" }
data = { u32 = 0x01020304 }

[b]
signature = { u32 = \"0x78563412\" }
data = { text = \"hi\" }

[c]
signature = { hex = \"aa bb\" }
data = { u64 = \"0x0102030405060708\" }

[d]
signature = { regex = \"ab+c\" }
data = { hex = \"ff\" }
";

    let (_fx, set) = ok_with(src, &[]);

    assert_eq!(
        data_of(&set),
        [
            vec![0x04, 0x03, 0x02, 0x01],
            b"hi".to_vec(),
            vec![0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01],
            vec![0xff],
        ]
    );
    let found = hits(&set.scopes()[0], b"needle \x12\x34\x56\x78 \xaa\xbb abbc");
    assert_eq!(found["p0"], vec![0..6]);
    assert_eq!(found["p1"], vec![7..11]);
    assert_eq!(found["p2"], vec![12..14]);
    assert_eq!(found["p3"], vec![15..19]);
}

#[test]
fn load_cuts_the_only_rule_of_a_rule_file() {
    for literal in ["\"@one.yar\"", "{ file = \"one.yar\" }"] {
        let src = patch_using("signature", literal);

        let (_fx, set) = ok_with(&src, &[("one.yar", ONE.as_bytes())]);

        assert_eq!(set.patches()[0].variants[0].rule(), "p0", "{literal}");
        let found = hits(&set.scopes()[0], &[0x00, 0x01, 0x02, 0x00]);
        assert_eq!(found.keys().collect::<Vec<_>>(), ["p0"], "{literal}");
        assert_eq!(found["p0"], vec![1..3], "{literal}");
    }
}

#[test]
fn load_cuts_the_named_rule_of_a_rule_file() {
    for literal in ["\"@rules.yar::two\"", "{ file = \"rules.yar::two\" }"] {
        let src = patch_using("signature", literal);
        let both = format!("{ONE}{TWO}");

        let (_fx, set) = ok_with(&src, &[("rules.yar", both.as_bytes())]);

        let found = hits(&set.scopes()[0], &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(found.keys().collect::<Vec<_>>(), ["p0"], "{literal}");
        assert_eq!(found["p0"], vec![2..4], "{literal}");
    }
}

#[test]
fn load_splits_the_rule_name_at_the_last_double_colon() {
    let src = patch_using("signature", "\"@sub/rules.yar::two\"");
    let both = format!("{ONE}{TWO}");

    let (_fx, set) = ok_with(&src, &[("sub/rules.yar", both.as_bytes())]);

    let found = hits(&set.scopes()[0], &[0x03, 0x04]);
    assert_eq!(found["p0"], vec![0..2]);
}

#[test]
fn load_keeps_the_condition_of_a_cut_rule() {
    let yar = "rule counted { strings: $a = { 07 } condition: #a == 2 }\n";
    let (_fx, set) = ok_with(
        &patch_using("signature", "\"@counted.yar\""),
        &[("counted.yar", yar.as_bytes())],
    );

    assert!(hits(&set.scopes()[0], &[0x07]).is_empty());
    assert_eq!(hits(&set.scopes()[0], &[0x07, 0x00, 0x07])["p0"].len(), 2);
}

#[test]
fn load_accepts_any_pattern_kind_in_a_rule_file() {
    let yar = "\
// header
rule hex { strings: $a = { 48 ?? 89 } condition: $a }
rule text { strings: $a = \"needle\" condition: $a }
rule regex { strings: $a = /ab+c/ condition: $a }
";
    let data = b"\x48\x00\x89 needle abbc";
    for (name, expected) in [("hex", 0..3), ("text", 4..10), ("regex", 11..15)] {
        let src = patch_using("signature", &format!("\"@all.yar::{name}\""));

        let (_fx, set) = ok_with(&src, &[("all.yar", yar.as_bytes())]);

        assert_eq!(hits(&set.scopes()[0], data)["p0"], vec![expected], "{name}");
    }
}

#[test]
fn load_gives_each_reference_to_a_rule_file_its_own_rule() {
    let src = "\
[a]
signature = \"@r.yar::one\"
data = \"aa\"

[b]
signature = \"@r.yar::two\"
data = \"bb\"

[c]
signature = \"@r.yar::one\"
data = \"cc\"

[d]
signature = \"05\"
data = \"dd\"
";
    let both = format!("{ONE}{TWO}");

    let (_fx, set) = ok_with(src, &[("r.yar", both.as_bytes())]);

    let idents: Vec<_> = set.patches().iter().map(|p| p.variants[0].rule()).collect();
    assert_eq!(idents, ["p0", "p1", "p2", "p3"]);
    assert_eq!(set.scopes().len(), 1);
    let found = hits(&set.scopes()[0], &[0x01, 0x02, 0x03, 0x04, 0x05]);
    assert_eq!(found["p0"], vec![0..2]);
    assert_eq!(found["p1"], vec![2..4]);
    assert_eq!(found["p2"], vec![0..2]);
    assert_eq!(found["p3"], vec![4..5]);
}

#[test]
fn load_compiles_a_rule_file_in_every_scope_that_uses_it() {
    let src = "\
[a]
arch = \"arm64\"
signature = \"@r.yar::one\"
data = \"aa\"

[b]
signature = \"@r.yar::two\"
data = \"bb\"

[c]
arch = \"arm64\"
signature = \"@r.yar::two\"
data = \"cc\"
";
    let both = format!("{ONE}{TWO}");

    let (fx, set) = ok_with(src, &[("r.yar", both.as_bytes())]);

    assert_eq!(set.scopes().len(), 2);
    let arm = hits(&set.scopes()[0], &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(arm["p0"], vec![0..2]);
    assert_eq!(arm["p1"], vec![2..4]);
    let any = hits(&set.scopes()[1], &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(any.keys().collect::<Vec<_>>(), ["p0"]);
    assert_eq!(any["p0"], vec![2..4]);
    assert_eq!(set.files(), expected_files(&fx, &["r.yar"]));
}

#[test]
fn load_mixes_pattern_file_and_inline_rule_signatures_in_one_scope() {
    let src = "\
[a]
signature = \"11 12\"
data = \"aa\"

[b]
signature = \"@one.yar\"
data = \"bb\"

[c]
signature = { rule = \"rule anything { strings: $a = \\\"hi\\\" condition: $a }\" }
data = \"cc\"

[d]
signature = { text = \"yo\" }
data = \"dd\"
";

    let (_fx, set) = ok_with(src, &[("one.yar", ONE.as_bytes())]);

    assert_eq!(set.scopes().len(), 1);
    let found = hits(&set.scopes()[0], b"\x11\x12\x01\x02 hi yo");
    assert_eq!(found["p0"], vec![0..2]);
    assert_eq!(found["p1"], vec![2..4]);
    assert_eq!(found["p2"], vec![5..7]);
    assert_eq!(found["p3"], vec![8..10]);
}

#[test]
fn load_cuts_an_inline_rule_whatever_its_name() {
    let cases = [
        "{ rule = \"rule x { strings: $a = { 0a 0b } condition: $a }\" }",
        "{ rule = '''\nrule other_name {\n  strings: $a = { 0a 0b }\n  condition: $a\n}\n''' }",
        "{ rule = \"// note\\nrule _x1 { strings: $a = { 0a 0b } condition: $a }\\n\" }",
    ];
    for literal in cases {
        let src = patch_using("signature", literal);

        let (_fx, set) = ok_with(&src, &[]);

        assert_eq!(set.patches()[0].variants[0].rule(), "p0", "{literal}");
        let found = hits(&set.scopes()[0], &[0x00, 0x0a, 0x0b]);
        assert_eq!(found["p0"], vec![1..3], "{literal}");
    }
}

#[test]
fn load_reports_a_rule_file_that_cannot_be_cut_at_the_signature_value() {
    let both = format!("{ONE}{TWO}");
    let cases: [(&str, &str, &str); 7] = [
        ("", "\"@f.yar\"", "no rule found"),
        ("// only a comment\n", "\"@f.yar\"", "no rule found"),
        ("  \n\t\n", "{ file = \"f.yar\" }", "no rule found"),
        (&both, "\"@f.yar\"", "found 2 rules, expected one"),
        (ONE, "\"@f.yar::nope\"", "no rule `nope`"),
        (ONE, "{ file = \"f.yar::nope\" }", "no rule `nope`"),
        ("// nothing\n", "\"@f.yar::one\"", "no rule `one`"),
    ];
    for (contents, literal, message) in cases {
        let src = patch_using("signature", literal);

        let (fx, diagnostics) = err_with(&src, &[("f.yar", contents.as_bytes())]);

        assert_eq!(diagnostics.len(), 1, "{literal}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, at_fragment(&src, literal));
        assert_eq!(diagnostics[0].message, message, "{contents:?} {literal}");
    }
}

#[test]
fn load_reports_a_rejected_rule_at_its_identifier_in_the_rule_file() {
    let cases = [
        (
            "global rule gate { strings: $a = { 01 } condition: $a }",
            "gate",
            "`global` rules are not supported",
        ),
        (
            "private rule hidden { strings: $a = { 01 } condition: $a }",
            "hidden",
            "`private` rules are not supported: they never report a match",
        ),
        ("rule empty { condition: true }", "empty", NO_TARGET),
        (
            "rule hidden { strings: $a = { 01 } private condition: $a }",
            "hidden",
            NO_TARGET,
        ),
        (
            "rule hidden { strings: $a = { 01 } private $b = { 02 } private condition: $a and $b }",
            "hidden",
            NO_TARGET,
        ),
    ];
    for (rule, ident, message) in cases {
        let yar = format!("// header\n\n{rule}\n");
        let src = patch_using("signature", "\"@f.yar\"");

        let (fx, diagnostics) = err_with(&src, &[("f.yar", yar.as_bytes())]);

        assert_eq!(diagnostics.len(), 1, "{rule}: {diagnostics:?}");
        let (line, column) = at_fragment(&yar, ident);
        assert_eq!(line, 3);
        assert_located(&diagnostics[0], &dir(&fx).join("f.yar"), line, &[column]);
        assert_eq!(diagnostics[0].message, message, "{rule}");
    }
}

#[test]
fn load_reports_a_syntax_error_at_its_place_in_the_rule_file() {
    let yar = "// one\nrule ok { strings: $a = { 01 } condition: $a }\n\nrule bad {\n  strings: $a = {4}\n  condition: $a\n}\n";
    let src = patch_using("signature", "\"@f.yar::ok\"");

    let (fx, diagnostics) = err_with(&src, &[("f.yar", yar.as_bytes())]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let (line, column) = at_fragment(yar, "{4}");
    assert_located(
        &diagnostics[0],
        &dir(&fx).join("f.yar"),
        line,
        &[column + 1],
    );
    assert_eq!(diagnostics[0].message, "expecting BYTE or `(`, found `4`");
}

#[test]
fn load_reports_the_errors_of_a_rule_file_once_however_often_it_is_named() {
    let yar = "rule ok { strings: $a = { 01 } condition: $a }\nrule bad { strings: $a = {4} condition: $a }\n";
    let src = "\
[a]
signature = \"@f.yar::ok\"
data = \"01\"

[b]
signature = \"@f.yar::bad\"
data = \"01\"

[c]
signature = { file = \"f.yar::ok\" }
data = \"01\"
";

    let (fx, diagnostics) = err_with(src, &[("f.yar", yar.as_bytes())]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let found = diagnostics[0].location.as_ref().expect("a location");
    assert_eq!(found.path, dir(&fx).join("f.yar"));
    assert_eq!(found.line, 2);
}

#[test]
fn load_reports_imports_includes_and_syntax_errors_of_a_rule_file_in_order() {
    let yar = "import \"pe\"\ninclude \"other.yar\"\nrule ok { strings: $a = { 01 } condition: $a }\nrule bad { strings: $a = {4} condition: $a }\n";
    let src = patch_using("signature", "\"@f.yar::ok\"");

    let (fx, diagnostics) = err_with(&src, &[("f.yar", yar.as_bytes())]);

    let yar_path = dir(&fx).join("f.yar");
    assert_eq!(diagnostics.len(), 3, "{diagnostics:?}");
    assert_located(&diagnostics[0], &yar_path, 1, &[1]);
    assert_eq!(
        diagnostics[0].message,
        "`import` is not supported: no YARA modules are available"
    );
    assert_located(&diagnostics[1], &yar_path, 2, &[1]);
    assert_eq!(
        diagnostics[1].message,
        "`include` is not supported in rule files"
    );
    assert_eq!(diagnostics[2].location.as_ref().unwrap().line, 4);
}

#[test]
fn load_counts_rule_file_lines_across_crlf_and_columns_in_characters() {
    let yar =
        "// caf\u{e9}\r\nrule a { strings: $a = \"\u{e9}\u{e9}\" $b = {4} condition: $a }\r\n";
    let src = patch_using("signature", "\"@f.yar\"");

    let (fx, diagnostics) = err_with(&src, &[("f.yar", yar.as_bytes())]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let (line, column) = at_fragment(yar, "{4}");
    assert_eq!(line, 2);
    assert_located(
        &diagnostics[0],
        &dir(&fx).join("f.yar"),
        line,
        &[column + 1],
    );
}

#[test]
fn load_places_an_unknown_identifier_of_a_cut_rule_in_the_rule_file() {
    let yar = "rule helper { strings: $a = { 02 } condition: $a }\n\nrule main { strings: $a = { 01 } condition: $a and helper }\n";
    let src = "\
[a]
signature = \"@f.yar::main\"
data = \"01\"

[b]
signature = \"@f.yar::main\"
data = \"02\"
";

    let (fx, diagnostics) = err_with(src, &[("f.yar", yar.as_bytes())]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let (line, column) = position(yar, yar.rfind("helper").unwrap());
    assert_located(&diagnostics[0], &dir(&fx).join("f.yar"), line, &[column]);
    assert_eq!(
        diagnostics[0].message,
        "unknown identifier `helper`: this identifier has not been declared"
    );
}

#[test]
fn load_sorts_the_errors_of_one_rule_file_by_line() {
    let yar = "rule early { strings: $a = { 01 } condition: $a and x2 }\n\n\nrule late { strings: $a = { 02 } condition: $a and x1 }\n";
    let src = "\
[a]
signature = \"@f.yar::late\"
data = \"01\"

[b]
signature = \"@f.yar::early\"
data = \"02\"
";

    let (fx, diagnostics) = err_with(src, &[("f.yar", yar.as_bytes())]);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    let yar_path = dir(&fx).join("f.yar");
    assert_located(
        &diagnostics[0],
        &yar_path,
        1,
        &[position(yar, yar.find("x2").unwrap()).1],
    );
    assert_located(
        &diagnostics[1],
        &yar_path,
        4,
        &[position(yar, yar.find("x1").unwrap()).1],
    );
}

#[test]
fn load_reports_a_rule_error_of_a_file_next_to_a_pattern_error() {
    let src = "\
[a]
signature = \"4\"
data = \"01\"

[b]
signature = \"@f.yar\"
data = \"02\"
";
    let yar = "rule r { strings: $a = { 01 } condition: $a and nope }\n";

    let (fx, diagnostics) = err_with(src, &[("f.yar", yar.as_bytes())]);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    assert_located(&diagnostics[0], &fx.root, 2, &[13, 14]);
    assert_located(
        &diagnostics[1],
        &dir(&fx).join("f.yar"),
        1,
        &[yar.find("nope").unwrap() + 1],
    );
}

#[test]
fn load_reports_a_syntax_error_of_an_inline_rule_inside_the_string() {
    let src = patch_using(
        "signature",
        "{ rule = \"rule r { strings: $a = {4} condition: $a }\" }",
    );

    let (fx, diagnostics) = err_with(&src, &[]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let (line, column) = at_fragment(&src, "{4}");
    assert_at(&diagnostics[0], &fx.root, (line, column + 1));
    assert_eq!(diagnostics[0].message, "expecting BYTE or `(`, found `4`");
}

#[test]
fn load_reports_an_unknown_identifier_of_a_multi_line_inline_rule_at_its_line() {
    let src = "[p]\nsignature = { rule = '''\nrule r {\n  strings: $a = { 01 }\n  condition: $a and nope\n}\n''' }\ndata = \"02\"\n";

    let (fx, diagnostics) = err_with(src, &[]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, at_fragment(src, "nope"));
    assert_eq!(
        diagnostics[0].message,
        "unknown identifier `nope`: this identifier has not been declared"
    );
}

#[test]
fn load_reports_a_rejected_inline_rule_at_its_identifier_in_the_string() {
    let src = patch_using(
        "signature",
        "{ rule = \"global rule gate { strings: $a = { 01 } condition: $a }\" }",
    );

    let (fx, diagnostics) = err_with(&src, &[]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, at_fragment(&src, "gate"));
    assert_eq!(diagnostics[0].message, "`global` rules are not supported");
}

#[test]
fn load_reports_an_inline_rule_without_a_target_pattern_at_its_identifier() {
    let cases = [
        ("rule bare { condition: true }", "bare"),
        (
            "rule hidden { strings: $a = { 01 } private condition: $a }",
            "hidden",
        ),
        (
            "rule hidden { strings: $a = { 01 } private $b = { 02 } private condition: any of them }",
            "hidden",
        ),
    ];
    for (rule, ident) in cases {
        let src = patch_using("signature", &format!("{{ rule = \"{rule}\" }}"));

        let (fx, diagnostics) = err_with(&src, &[]);

        assert_eq!(diagnostics.len(), 1, "{rule}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, at_fragment(&src, ident));
        assert_eq!(diagnostics[0].message, NO_TARGET, "{rule}");
    }
}

#[test]
fn load_reports_an_escaped_inline_rule_without_a_target_pattern_at_the_start_of_the_string() {
    let src = patch_using(
        "signature",
        "{ rule = \"rule hidden { strings: $b = \\\"x\\\" private condition: $b }\" }",
    );

    let (fx, diagnostics) = err_with(&src, &[]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, at_fragment(&src, "\"rule"));
    assert_eq!(diagnostics[0].message, NO_TARGET);
}

#[test]
fn load_accepts_an_inline_rule_with_several_patterns() {
    let src = patch_using(
        "signature",
        "{ rule = \"rule alt { strings: $a = { 0a 0b } $b = \\\"hi\\\" condition: any of them }\" }",
    );

    let (_fx, set) = ok_with(&src, &[]);

    assert_eq!(set.patches().len(), 1);
    let found = hits(&set.scopes()[0], b"\x0a\x0b hi");
    assert_eq!(found["p0"], vec![0..2, 3..5]);
}

#[test]
fn load_keeps_the_condition_of_an_inline_rule_with_a_private_pattern() {
    let src = patch_using(
        "signature",
        "{ rule = \"rule gated { strings: $ctx = \\\"ctx\\\" private $t = { 0a 0b } condition: $ctx and $t }\" }",
    );

    let (_fx, set) = ok_with(&src, &[]);

    let found = hits(&set.scopes()[0], b"ctx\x0a\x0b");
    assert_eq!(found["p0"], vec![3..5]);
    assert!(hits(&set.scopes()[0], b"\x0a\x0b").is_empty());
    assert!(hits(&set.scopes()[0], b"ctx").is_empty());
}

#[test]
fn load_accepts_a_rule_file_with_several_patterns() {
    let yar =
        "// header\nrule alt { strings: $a = { 01 02 } $b = { 03 04 } condition: $a or $b }\n";
    let src = patch_using("signature", "\"@f.yar\"");

    let (_fx, set) = ok_with(&src, &[("f.yar", yar.as_bytes())]);

    let found = hits(&set.scopes()[0], &[0x03, 0x04, 0x00, 0x01, 0x02]);
    assert_eq!(found["p0"], vec![0..2, 3..5]);
}

#[test]
fn load_accepts_a_named_rule_with_a_private_pattern_next_to_a_plain_one() {
    let yar = format!(
        "{ONE}rule gated {{ strings: $ctx = \"ctx\" private $t = {{ 03 04 }} condition: $ctx and $t }}\n"
    );
    let src = patch_using("signature", "\"@f.yar::gated\"");

    let (_fx, set) = ok_with(&src, &[("f.yar", yar.as_bytes())]);

    let found = hits(&set.scopes()[0], b"ctx\x03\x04");
    assert_eq!(found["p0"], vec![3..5]);
    assert!(hits(&set.scopes()[0], b"\x03\x04").is_empty());
}

#[test]
fn load_reports_an_inline_rule_with_escapes_at_the_start_of_the_string() {
    let src = patch_using(
        "signature",
        "{ rule = \"rule r {\\n strings: $a = {4}\\n condition: $a }\" }",
    );

    let (fx, diagnostics) = err_with(&src, &[]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, at_fragment(&src, "\"rule"));
}

#[test]
fn load_reports_an_inline_rule_that_cannot_be_cut_at_the_value() {
    let cases = [
        ("// nothing", "no rule found"),
        (
            "rule a { strings: $a = { 01 } condition: $a } rule b { strings: $a = { 02 } condition: $a }",
            "found 2 rules, expected one",
        ),
    ];
    for (text, message) in cases {
        let src = patch_using("signature", &format!("{{ rule = \"{text}\" }}"));

        let (fx, diagnostics) = err_with(&src, &[]);

        assert_eq!(diagnostics.len(), 1, "{text:?}: {diagnostics:?}");
        let string = at_fragment(&src, "\"").1;
        assert_located(&diagnostics[0], &fx.root, 2, &[string]);
        assert_eq!(diagnostics[0].message, message, "{text:?}");
    }
}

#[test]
fn load_reports_a_file_that_cannot_be_read_at_its_value() {
    let cases = [
        ("signature", "\"@missing.yar\"", "missing.yar"),
        (
            "signature",
            "{ file = \"missing.yar::one\" }",
            "missing.yar",
        ),
        ("data", "\"@missing.bin\"", "missing.bin"),
        ("data", "{ file = \"missing.bin\" }", "missing.bin"),
        ("asm", "\"@missing.s\"", "missing.s"),
        ("asm", "{ file = \"missing.s\" }", "missing.s"),
    ];
    for (key, literal, rel) in cases {
        let src = patch_using(key, literal);

        let (fx, diagnostics) = err_with(&src, &[]);

        assert_eq!(diagnostics.len(), 1, "{literal}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, at_fragment(&src, literal));
        let path = dir(&fx).join(rel);
        let io = fs::read(&path).unwrap_err();
        assert_eq!(
            diagnostics[0].message,
            format!("cannot read `{}`: {io}", path.display()),
            "{literal}"
        );
    }
}

#[test]
fn load_reports_a_directory_named_as_a_file() {
    for key in ["signature", "data", "asm"] {
        let src = patch_using(key, "\"@sub\"");
        let tmp = tempfile::tempdir().expect("temp dir");
        let root = tmp.path().join(FILE_NAME);
        fs::write(&root, &src).expect("write the root file");
        fs::create_dir(tmp.path().join("sub")).expect("create the dir");

        let Err(diagnostics) = PatchSet::load(&root) else {
            panic!("{key}: expected diagnostics");
        };

        assert_eq!(diagnostics.len(), 1, "{key}: {diagnostics:?}");
        assert_at(&diagnostics[0], &root, at_fragment(&src, "\"@sub\""));
        let path = tmp.path().join("sub");
        assert!(
            diagnostics[0]
                .message
                .starts_with(&format!("cannot read `{}`: ", path.display())),
            "{key}: {}",
            diagnostics[0].message
        );
    }
}

#[test]
fn load_reports_a_missing_base_dir_as_a_read_error() {
    let src = format!("data = \"nodir\"\n{}", patch_using("data", "\"@x.bin\""));

    let (fx, diagnostics) = err_with(&src, &[]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, at_fragment(&src, "\"@x.bin\""));
    let path = dir(&fx).join("nodir").join("x.bin");
    assert_eq!(
        diagnostics[0].message,
        format!(
            "cannot read `{}`: {}",
            path.display(),
            fs::read(&path).unwrap_err()
        )
    );
}

#[test]
fn load_reports_an_empty_data_file_at_its_value() {
    for literal in ["\"@empty.bin\"", "{ file = \"empty.bin\" }"] {
        let src = patch_using("data", literal);

        let (fx, diagnostics) = err_with(&src, &[("empty.bin", b"")]);

        assert_eq!(diagnostics.len(), 1, "{literal}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, at_fragment(&src, literal));
        assert_eq!(
            diagnostics[0].message,
            format!("`{}` is empty", dir(&fx).join("empty.bin").display())
        );
    }
}

#[test]
fn load_reports_a_text_file_that_is_not_utf8_at_its_value() {
    for (key, literal, rel) in [
        ("signature", "\"@bad.yar\"", "bad.yar"),
        ("signature", "{ file = \"bad.yar\" }", "bad.yar"),
        ("asm", "\"@bad.s\"", "bad.s"),
        ("asm", "{ file = \"bad.s\" }", "bad.s"),
    ] {
        let src = patch_using(key, literal);

        let (fx, diagnostics) = err_with(&src, &[(rel, &NOT_UTF8[..])]);

        assert_eq!(diagnostics.len(), 1, "{literal}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, at_fragment(&src, literal));
        assert_eq!(
            diagnostics[0].message,
            format!("`{}` is not UTF-8", dir(&fx).join(rel).display())
        );
    }
}

#[test]
fn load_reports_every_unreadable_file_in_source_order() {
    let src = "\
[a]
signature = \"@missing.yar\"
data = \"01\"

[b]
signature = \"4\"
data = \"@missing.bin\"

[c]
arch = \"arm64\"
signature = \"01\"
asm = \"@missing.s\"
";

    let (fx, diagnostics) = err_with(src, &[]);

    assert_eq!(diagnostics.len(), 4, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, (2, 13));
    assert_located(&diagnostics[1], &fx.root, 6, &[13, 14]);
    assert_at(&diagnostics[2], &fx.root, (7, 8));
    assert_at(&diagnostics[3], &fx.root, (12, 7));
    assert!(diagnostics[0].message.starts_with("cannot read `"));
    assert!(diagnostics[2].message.starts_with("cannot read `"));
    assert!(diagnostics[3].message.starts_with("cannot read `"));
}

#[test]
fn load_does_not_read_files_while_config_errors_remain() {
    let src = "[a]\nsignature = \"01\"\ndata = \"@missing.bin\"\n\n[b]\nsignature = \"01\"\n";

    let (fx, diagnostics) = err_with(src, &[]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, (5, 2));
    assert_eq!(diagnostics[0].message, "missing `data` or `asm`");
}

#[test]
fn load_assembles_an_asm_file() {
    let cases = [
        ("arm64", "mov w0, #1\nret\n", ARM64_MOV_RET.as_slice()),
        ("arm64e", "mov w0, #1\nret\n", ARM64_MOV_RET.as_slice()),
        ("x86_64", "mov eax, 1\nret\n", X86_64_MOV_RET.as_slice()),
        ("x86_64h", "mov eax, 1\nret", X86_64_MOV_RET.as_slice()),
    ];
    for (arch, code, expected) in cases {
        for literal in ["\"@code.s\"", "{ file = \"code.s\" }"] {
            let src = format!("[p]\narch = \"{arch}\"\nsignature = \"01\"\nasm = {literal}\n");

            let (fx, set) = ok_with(&src, &[("code.s", code.as_bytes())]);

            assert_eq!(data_of(&set), [expected.to_vec()], "{arch} {literal}");
            assert_eq!(set.files(), expected_files(&fx, &["code.s"]), "{arch}");
        }
    }
}

#[test]
fn load_assembles_an_att_syntax_file() {
    let src = "[p]\narch = \"x86_64\"\nsignature = \"01\"\nasm = \"@att.s\"\n";

    let (_fx, set) = ok_with(src, &[("att.s", b".att_syntax\nmovl $1, %eax\nret\n")]);

    assert_eq!(data_of(&set), [X86_64_MOV_RET.to_vec()]);
}

#[test]
fn load_resolves_asm_files_against_the_data_setting() {
    let cases = [
        ("", "code.s"),
        ("data = \"stubs\"\n", "stubs/code.s"),
        ("rules = \"elsewhere\"\n", "code.s"),
    ];
    for (settings, rel) in cases {
        let src = format!("{settings}{}", patch_using("asm", "\"@code.s\""));

        let (fx, set) = ok_with(&src, &[(rel, b"mov w0, #1\nret\n")]);

        assert_eq!(data_of(&set), [ARM64_MOV_RET.to_vec()], "{settings:?}");
        assert_eq!(set.files(), expected_files(&fx, &[rel]), "{settings:?}");
    }
}

#[test]
fn load_gives_each_patch_naming_one_asm_file_its_own_bytes_per_isa() {
    let src = "\
[a]
arch = \"arm64\"
signature = \"01\"
asm = \"@arm.s\"

[b]
arch = \"x86_64\"
signature = \"02\"
asm = \"@x86.s\"

[c]
arch = \"arm64\"
signature = \"03\"
asm = \"@arm.s\"

[d]
arch = \"arm64\"
signature = \"04\"
asm = \"mov w0, #1\\nret\"
";

    let (fx, set) = ok_with(
        src,
        &[
            ("arm.s", b"mov w0, #1\nret\n"),
            ("x86.s", b"mov eax, 1\nret\n"),
        ],
    );

    assert_eq!(
        data_of(&set),
        [
            ARM64_MOV_RET.to_vec(),
            X86_64_MOV_RET.to_vec(),
            ARM64_MOV_RET.to_vec(),
            ARM64_MOV_RET.to_vec(),
        ]
    );
    assert_eq!(set.files(), expected_files(&fx, &["arm.s", "x86.s"]));
}

#[test]
fn load_reports_an_asm_syntax_error_at_its_line_and_column_in_the_file() {
    let cases = [
        (
            "arm64",
            "nop\n  bogus x0\n",
            (2, 3),
            "unrecognized instruction mnemonic",
        ),
        (
            "arm64",
            "bogus x0",
            (1, 1),
            "unrecognized instruction mnemonic",
        ),
        (
            "arm64",
            "// c\r\nnop\r\n\r\nbogus x0\r\n",
            (4, 1),
            "unrecognized instruction mnemonic",
        ),
        (
            "x86_64",
            "  bogus eax\n",
            (1, 3),
            "invalid instruction mnemonic 'bogus'",
        ),
    ];
    for (arch, code, place, message) in cases {
        for literal in ["\"@code.s\"", "{ file = \"code.s\" }"] {
            let src = format!("[p]\narch = \"{arch}\"\nsignature = \"01\"\nasm = {literal}\n");

            let (fx, diagnostics) = err_with(&src, &[("code.s", code.as_bytes())]);

            assert_eq!(diagnostics.len(), 1, "{code:?}: {diagnostics:?}");
            assert_at(&diagnostics[0], &dir(&fx).join("code.s"), place);
            assert_eq!(diagnostics[0].message, message, "{code:?}");
        }
    }
}

#[test]
fn load_reports_every_syntax_error_of_an_asm_file() {
    let src = patch_using("asm", "\"@code.s\"");

    let (fx, diagnostics) = err_with(&src, &[("code.s", b"bogus x0\nnop\nbogus x1\n")]);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    assert_at(&diagnostics[0], &dir(&fx).join("code.s"), (1, 1));
    assert_at(&diagnostics[1], &dir(&fx).join("code.s"), (3, 1));
}

#[test]
fn load_reports_an_asm_file_error_once_however_often_it_is_named() {
    let src = "\
[a]
arch = \"arm64\"
signature = \"01\"
asm = \"@code.s\"

[b]
arch = \"arm64\"
signature = \"02\"
asm = { file = \"code.s\" }
";

    let (fx, diagnostics) = err_with(src, &[("code.s", b"nop\nbogus x0\n")]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &dir(&fx).join("code.s"), (2, 1));
}

#[test]
fn load_reports_other_asm_file_errors_at_the_toml_value() {
    let cases = [
        ("arm64", "bl external_fn\n", OUTSIDE),
        ("x86_64", "  \n\n", NO_BYTES),
        ("arm64", "ret\n.text\n", LEAVES),
    ];
    for (arch, code, message) in cases {
        let src = format!("[p]\narch = \"{arch}\"\nsignature = \"01\"\nasm = \"@code.s\"\n");

        let (fx, diagnostics) = err_with(&src, &[("code.s", code.as_bytes())]);

        assert_eq!(diagnostics.len(), 1, "{code:?}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, at_fragment(&src, "\"@code.s\""));
        assert_eq!(diagnostics[0].message, message, "{code:?}");
    }
}

#[test]
fn load_blames_the_patch_whose_asm_file_failed() {
    let src = "\
[a]
arch = \"arm64\"
signature = \"01\"
asm = \"@good.s\"

[b]
arch = \"arm64\"
signature = \"02\"
asm = \"@bad.s\"
";

    let (fx, diagnostics) = err_with(src, &[("good.s", b"ret\n"), ("bad.s", b"bl external_fn\n")]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, (9, 7));
}

#[test]
fn load_sorts_diagnostics_by_file_then_line_then_column() {
    let src = "\
rules = \"rules\"
data = \"stubs\"

[a]
signature = \"@a.yar\"
data = \"01\"

[b]
arch = \"arm64\"
signature = \"@b.yar\"
asm = \"@b.s\"

[c]
signature = \"4\"
data = \"@missing.bin\"
";
    let a_yar = "rule a {\n  strings: $a = {4}\n  condition: $a\n}\n";
    let b_yar = "rule b {\n  strings: $a = { 01 }\n  condition: $a and nope\n}\n";
    let b_s = "nop\n  bogus x0\n";

    let (fx, diagnostics) = err_with(
        src,
        &[
            ("rules/a.yar", a_yar.as_bytes()),
            ("rules/b.yar", b_yar.as_bytes()),
            ("stubs/b.s", b_s.as_bytes()),
        ],
    );

    assert_eq!(diagnostics.len(), 5, "{diagnostics:#?}");
    assert_located(&diagnostics[0], &fx.root, 14, &[13, 14]);
    assert_at(&diagnostics[1], &fx.root, (15, 8));
    assert!(diagnostics[1].message.starts_with("cannot read `"));
    assert_at(&diagnostics[2], &dir(&fx).join("rules/a.yar"), (2, 18));
    assert_at(&diagnostics[3], &dir(&fx).join("rules/b.yar"), (3, 21));
    assert_at(&diagnostics[4], &dir(&fx).join("stubs/b.s"), (2, 3));
}

#[test]
fn load_reports_a_file_rule_error_even_when_the_asm_is_fine() {
    let src = "\
[a]
arch = \"arm64\"
signature = \"@f.yar\"
asm = \"@code.s\"
";

    let (fx, diagnostics) = err_with(
        src,
        &[
            (
                "f.yar",
                b"rule r { strings: $a = { 01 } condition: $a and nope }\n",
            ),
            ("code.s", b"ret\n"),
        ],
    );

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_eq!(
        diagnostics[0].location.as_ref().unwrap().path,
        dir(&fx).join("f.yar")
    );
}

#[test]
fn load_reports_a_missing_file_once_at_its_first_reference() {
    let cases = [
        ("data", "\"@missing.bin\"", "missing.bin"),
        ("signature", "\"@missing.yar\"", "missing.yar"),
        ("asm", "\"@missing.s\"", "missing.s"),
    ];
    for (key, literal, rel) in cases {
        let one = patch_using(key, literal);
        let src = format!(
            "{one}\n{}\n{}",
            one.replace("[p]", "[q]"),
            one.replace("[p]", "[r]")
        );

        let (fx, diagnostics) = err_with(&src, &[]);

        assert_eq!(diagnostics.len(), 1, "{key}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, at_fragment(&src, literal));
        let path = dir(&fx).join(rel);
        assert_eq!(
            diagnostics[0].message,
            format!(
                "cannot read `{}`: {}",
                path.display(),
                fs::read(&path).unwrap_err()
            ),
            "{key}"
        );
    }
}

#[test]
fn load_reports_an_empty_or_blank_asm_file_as_no_bytes_at_the_value() {
    for code in ["", "  ", "\n\n", " \t\n"] {
        let src = patch_using("asm", "\"@code.s\"");

        let (fx, diagnostics) = err_with(&src, &[("code.s", code.as_bytes())]);

        assert_eq!(diagnostics.len(), 1, "{code:?}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, at_fragment(&src, "\"@code.s\""));
        assert_eq!(diagnostics[0].message, NO_BYTES, "{code:?}");
    }
}

#[test]
fn load_sorts_the_files_in_the_order_they_are_first_named_not_by_name() {
    let src = "\
[a]
signature = \"@z.yar\"
data = \"@z.bin\"

[b]
signature = \"@a.yar\"
data = \"@a.bin\"
";

    let (fx, diagnostics) = err_with(
        src,
        &[
            (
                "z.yar",
                b"rule z { strings: $a = { 01 } condition: $a and nope }\n",
            ),
            (
                "a.yar",
                b"\n\nrule a { strings: $a = { 02 } condition: $a and nope }\n",
            ),
            ("z.bin", b""),
            ("a.bin", b""),
        ],
    );

    let places: Vec<_> = diagnostics
        .iter()
        .map(|d| {
            let l = d.location.as_ref().expect("a location");
            (l.path.clone(), l.line)
        })
        .collect();
    assert_eq!(
        places,
        [
            (fx.root.clone(), 3),
            (fx.root.clone(), 7),
            (dir(&fx).join("z.yar"), 1),
            (dir(&fx).join("a.yar"), 3),
        ]
    );
}

fn address_of(variant: &Variant) -> u64 {
    match &variant.locator {
        Locator::Address(address) => *address,
        other => panic!("expected an address locator, got {}", describe(other)),
    }
}

fn expect_of(set: &PatchSet) -> Vec<Option<Vec<u8>>> {
    set.patches()
        .iter()
        .map(|p| p.variants[0].expect.clone())
        .collect()
}

fn address_src(line: &str) -> String {
    format!("[p]\narch = \"arm64\"\naddress = 4096\ndata = \"01 02 03 04\"\n{line}\n")
}

#[test]
fn load_reads_an_address_patch() {
    let (fx, set) =
        load_ok("[p]\narch = \"arm64\"\naddress = \"0x100100000\"\ndata = \"40 00 00 00\"\n");

    assert_eq!(set.patches().len(), 1);
    let patch = &set.patches()[0];
    assert_eq!(patch.name, "p");
    assert_eq!(Some(patch.location.clone()), location(&fx.root, 1, 2));
    assert_eq!(patch.variants.len(), 1);
    let variant = &patch.variants[0];
    assert_eq!(variant.arch, Some(Arch::Arm64));
    assert_eq!(address_of(variant), 0x1_0010_0000);
    assert_eq!(variant.data, vec![0x40, 0, 0, 0]);
    assert_eq!(variant.expect, None);
}

#[test]
fn load_carries_the_address_of_every_form() {
    let cases = [
        ("0", 0),
        ("4096", 4096),
        ("0x1000", 0x1000),
        ("\"0x1_0010_0000\"", 0x1_0010_0000),
        ("\"0xffff_ffff_ffff_ffff\"", u64::MAX),
    ];
    for (literal, expected) in cases {
        let src = format!("[p]\narch = \"x86_64\"\naddress = {literal}\ndata = \"90\"\n");
        let (_fx, set) = load_ok(&src);
        assert_eq!(
            address_of(&set.patches()[0].variants[0]),
            expected,
            "address = {literal}"
        );
    }
}

#[test]
fn load_carries_the_arch_of_an_address_patch() {
    let cases = [
        ("arm64", Arch::Arm64),
        ("arm64e", Arch::Arm64e),
        ("x86_64", Arch::X86_64),
        ("x86_64h", Arch::X86_64h),
    ];
    for (name, expected) in cases {
        let src = format!("[p]\narch = \"{name}\"\naddress = 16\ndata = \"90\"\n");
        let (_fx, set) = load_ok(&src);
        assert_eq!(
            set.patches()[0].variants[0].arch,
            Some(expected),
            "arch = {name}"
        );
    }
}

#[test]
fn load_carries_the_arch_of_a_signature_patch_in_its_variant() {
    let (_fx, set) = load_ok(
        "[a]\narch = \"x86_64\"\nsignature = \"01\"\ndata = \"02\"\n\
         [b]\nsignature = \"03\"\ndata = \"04\"\n",
    );

    assert_eq!(set.patches()[0].variants[0].arch, Some(Arch::X86_64));
    assert_eq!(set.patches()[1].variants[0].arch, None);
}

#[test]
fn load_gives_an_address_patch_no_scope_and_no_rule() {
    let (_fx, set) = load_ok(&address_src(""));

    assert!(set.scopes().is_empty());
}

#[test]
fn load_keeps_address_patches_out_of_the_scopes_of_signature_patches() {
    let src = "\
[a]
signature = \"01 02\"
data = \"00\"

[b]
arch = \"arm64\"
address = 4096
data = \"01\"

[c]
signature = \"03 04\"
data = \"00\"
";
    let (_fx, set) = load_ok(src);

    assert_eq!(set.scopes().len(), 1);
    assert_eq!(set.patches().len(), 3);
    let (a, b, c) = (
        &set.patches()[0].variants[0],
        &set.patches()[1].variants[0],
        &set.patches()[2].variants[0],
    );
    assert_eq!((a.scope(), a.rule()), (0, "p0"));
    assert_eq!(address_of(b), 4096);
    assert_eq!((c.scope(), c.rule()), (0, "p1"));
    let found = hits(&set.scopes()[0], &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(found["p0"], vec![0..2]);
    assert_eq!(found["p1"], vec![2..4]);
}

#[test]
fn load_lists_only_the_root_file_for_an_inline_address_patch() {
    let (fx, set) = load_ok(&address_src("expect = \"00\""));

    assert_eq!(set.files(), expected_files(&fx, &[]));
}

#[test]
fn load_assembles_an_address_patch_with_asm_content() {
    let src = "[p]\narch = \"arm64\"\naddress = 4096\nasm = \"ret\"\n";
    let (_fx, set) = load_ok(src);

    let variant = &set.patches()[0].variants[0];
    assert_eq!(address_of(variant), 4096);
    assert_eq!(variant.data, ARM64_RET);
}

#[test]
fn load_leaves_expect_unset_when_the_patch_has_none() {
    let (_fx, set) = load_ok(&address_src(""));

    assert_eq!(expect_of(&set), [None]);
}

#[test]
fn load_carries_an_inline_expect_into_the_variant() {
    let cases: [(&str, Vec<u8>); 5] = [
        ("\"3f 00 00 00\"", vec![0x3f, 0, 0, 0]),
        ("{ hex = \"de ad\" }", vec![0xde, 0xad]),
        ("{ text = \"hi\" }", vec![0x68, 0x69]),
        ("{ u32 = 63 }", vec![63, 0, 0, 0]),
        ("{ u64 = 1 }", vec![1, 0, 0, 0, 0, 0, 0, 0]),
    ];
    for (literal, expected) in cases {
        let (_fx, set) = load_ok(&address_src(&format!("expect = {literal}")));
        assert_eq!(expect_of(&set), [Some(expected)], "expect = {literal}");
    }
}

#[test]
fn load_carries_the_expect_of_a_signature_patch() {
    let src = "[p]\nsignature = \"01\"\ndata = \"02\"\nexpect = \"01\"\n";
    let (_fx, set) = load_ok(src);

    assert_eq!(expect_of(&set), [Some(vec![0x01])]);
    assert_eq!(set.patches()[0].variants[0].data, vec![0x02]);
}

#[test]
fn load_keeps_the_expect_of_each_patch_apart() {
    let src = "\
[a]\nsignature = \"01\"\ndata = \"02\"\nexpect = \"03\"\n
[b]\nsignature = \"04\"\ndata = \"05\"\n
[c]\narch = \"arm64\"\naddress = 1\ndata = \"06\"\nexpect = \"07\"\n";
    let (_fx, set) = load_ok(src);

    assert_eq!(expect_of(&set), [Some(vec![3]), None, Some(vec![7])]);
}

#[test]
fn load_carries_the_expect_of_an_asm_patch() {
    let src = "[p]\narch = \"arm64\"\naddress = 4096\nasm = \"ret\"\nexpect = \"1f 20 03 d5\"\n";
    let (_fx, set) = load_ok(src);

    let variant = &set.patches()[0].variants[0];
    assert_eq!(variant.data, ARM64_RET);
    assert_eq!(variant.expect, Some(vec![0x1f, 0x20, 0x03, 0xd5]));
}

#[test]
fn load_reads_an_expect_file_byte_for_byte() {
    for literal in ["\"@old.bin\"", "{ file = \"old.bin\" }"] {
        let src = address_src(&format!("expect = {literal}"));

        let (fx, set) = ok_with(&src, &[("old.bin", &BLOB[..])]);

        assert_eq!(expect_of(&set), [Some(BLOB.to_vec())], "{literal}");
        assert_eq!(set.files(), expected_files(&fx, &["old.bin"]), "{literal}");
    }
}

#[test]
fn load_resolves_expect_files_against_the_data_setting() {
    let cases = [
        ("", "old.bin"),
        ("data = \"blobs\"\n", "blobs/old.bin"),
        ("rules = \"elsewhere\"\n", "old.bin"),
    ];
    for (settings, rel) in cases {
        let src = format!("{settings}{}", address_src("expect = \"@old.bin\""));

        let (fx, set) = ok_with(&src, &[(rel, &BLOB[..])]);

        assert_eq!(expect_of(&set), [Some(BLOB.to_vec())], "{settings:?}");
        assert_eq!(set.files(), expected_files(&fx, &[rel]), "{settings:?}");
    }
}

#[test]
fn load_lists_the_data_and_expect_files_of_one_patch() {
    let src = "[p]\narch = \"arm64\"\naddress = 1\ndata = \"@new.bin\"\nexpect = \"@old.bin\"\n";

    let (fx, set) = ok_with(src, &[("new.bin", &[0x01][..]), ("old.bin", &[0x02][..])]);

    let mut listed = set.files().to_vec();
    listed.sort();
    let mut expected = expected_files(&fx, &["new.bin", "old.bin"]);
    expected.sort();
    assert_eq!(listed, expected);
    assert_eq!(set.files()[0], fx.root);
    assert_eq!(set.patches()[0].variants[0].data, vec![0x01]);
    assert_eq!(set.patches()[0].variants[0].expect, Some(vec![0x02]));
}

#[test]
fn load_lists_a_file_used_as_data_and_as_expect_once() {
    let src = "[p]\narch = \"arm64\"\naddress = 1\ndata = \"@same.bin\"\nexpect = \"@same.bin\"\n";

    let (fx, set) = ok_with(src, &[("same.bin", &[0x01, 0x02][..])]);

    assert_eq!(set.files(), expected_files(&fx, &["same.bin"]));
    assert_eq!(set.patches()[0].variants[0].expect, Some(vec![1, 2]));
}

#[test]
fn load_reports_an_unreadable_expect_file_at_its_value() {
    for literal in ["\"@missing.bin\"", "{ file = \"missing.bin\" }"] {
        let src = address_src(&format!("expect = {literal}"));

        let (fx, diagnostics) = err_with(&src, &[]);

        assert_eq!(diagnostics.len(), 1, "{literal}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, at_fragment(&src, literal));
        let path = dir(&fx).join("missing.bin");
        let io = fs::read(&path).unwrap_err();
        assert_eq!(
            diagnostics[0].message,
            format!("cannot read `{}`: {io}", path.display()),
            "{literal}"
        );
    }
}

#[test]
fn load_reports_an_empty_expect_file_at_its_value() {
    for literal in ["\"@empty.bin\"", "{ file = \"empty.bin\" }"] {
        let src = address_src(&format!("expect = {literal}"));

        let (fx, diagnostics) = err_with(&src, &[("empty.bin", b"")]);

        assert_eq!(diagnostics.len(), 1, "{literal}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, at_fragment(&src, literal));
        assert!(
            diagnostics[0].message.contains("empty"),
            "{}",
            diagnostics[0].message
        );
    }
}

#[test]
fn load_reports_the_unreadable_data_and_expect_files_in_source_order() {
    let src = "\
[a]
arch = \"arm64\"
address = 1
data = \"@missing-data.bin\"
expect = \"@missing-expect.bin\"
";

    let (fx, diagnostics) = err_with(src, &[]);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, (4, 8));
    assert_at(&diagnostics[1], &fx.root, (5, 10));
    assert!(diagnostics[0].message.contains("missing-data.bin"));
    assert!(diagnostics[1].message.contains("missing-expect.bin"));
}

#[test]
fn load_reports_a_bad_expect_at_its_value() {
    let src = address_src("expect = \"zz\"");

    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_located(&diagnostics[0], &fx.root, 5, &[10, 11]);
    assert!(diagnostics[0].message.contains("expect"));
}

#[test]
fn load_reports_an_address_without_arch_at_the_address_key() {
    let src = "[p]\naddress = 4096\ndata = \"90\"\n";

    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, (2, 1));
    assert_eq!(diagnostics[0].message, "`address` needs `arch`");
}

#[test]
fn load_reports_a_missing_locator_at_the_patch_key() {
    let (fx, diagnostics) = load_err("[p]\ndata = \"90\"\n");

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, (1, 2));
    assert_eq!(diagnostics[0].message, "missing `signature` or `address`");
}

#[test]
fn load_reports_a_signature_next_to_an_address_at_the_second_key() {
    let src = "[p]\narch = \"arm64\"\naddress = 4096\nsignature = \"01\"\ndata = \"90\"\n";

    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, (4, 1));
    assert_eq!(
        diagnostics[0].message,
        "`signature` and `address` exclude each other"
    );
}

#[test]
fn load_reports_every_key_an_address_excludes_at_its_line() {
    let src = address_src("offset = 4\nmatches = 2");

    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, (5, 1));
    assert_eq!(diagnostics[0].message, "`address` excludes `offset`");
    assert_at(&diagnostics[1], &fx.root, (6, 1));
    assert_eq!(diagnostics[1].message, "`address` excludes `matches`");
}

#[test]
fn load_reports_a_bad_address_at_its_value() {
    let src = "[p]\narch = \"arm64\"\naddress = \"0x1_0000_0000_0000_0000\"\ndata = \"90\"\n";

    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_located(&diagnostics[0], &fx.root, 3, &[11, 12]);
    assert!(diagnostics[0].message.contains("address"));
}

#[test]
fn load_warns_when_expect_is_shorter_than_the_data() {
    let src = address_src("expect = \"01 02\"");

    let (fx, set) = load_ok(&src);

    assert_eq!(set.warnings().len(), 1, "{:?}", set.warnings());
    let warning = &set.warnings()[0];
    assert_at(warning, &fx.root, at_fragment(&src, "\"01 02\""));
    assert_eq!(
        warning.message,
        "`expect` is 2 bytes, shorter than the 4 bytes written"
    );
    assert_eq!(
        warning.to_string(),
        format!(
            "{}:5:10: `expect` is 2 bytes, shorter than the 4 bytes written",
            fx.root.display()
        )
    );
}

#[test]
fn load_does_not_fail_on_a_short_expect() {
    let (_fx, set) = load_ok(&address_src("expect = \"01\""));

    assert_eq!(set.patches().len(), 1);
    assert_eq!(set.warnings().len(), 1);
}

#[test]
fn load_does_not_warn_when_expect_is_as_long_as_the_data() {
    let (_fx, set) = load_ok(&address_src("expect = \"05 06 07 08\""));

    assert!(set.warnings().is_empty(), "{:?}", set.warnings());
}

#[test]
fn load_does_not_warn_when_expect_is_longer_than_the_data() {
    let (_fx, set) = load_ok(&address_src("expect = \"05 06 07 08 09\""));

    assert!(set.warnings().is_empty(), "{:?}", set.warnings());
}

#[test]
fn load_does_not_warn_without_expect() {
    let (_fx, set) = load_ok(&address_src(""));

    assert!(set.warnings().is_empty(), "{:?}", set.warnings());
}

#[test]
fn load_warns_for_a_signature_patch_too() {
    let src = "[p]\nsignature = \"01 02\"\ndata = \"02 03 04\"\nexpect = \"01 01\"\n";

    let (fx, set) = load_ok(src);

    assert_eq!(set.warnings().len(), 1, "{:?}", set.warnings());
    assert_at(&set.warnings()[0], &fx.root, (4, 10));
    assert_eq!(
        set.warnings()[0].message,
        "`expect` is 2 bytes, shorter than the 3 bytes written"
    );
}

#[test]
fn load_warns_at_an_inline_table_expect_value() {
    let src = address_src("expect = { u32 = 1 }\n");
    let src = src.replace("01 02 03 04", "01 02 03 04 05 06");

    let (fx, set) = load_ok(&src);

    assert_eq!(set.warnings().len(), 1, "{:?}", set.warnings());
    assert_at(
        &set.warnings()[0],
        &fx.root,
        at_fragment(&src, "{ u32 = 1 }"),
    );
    assert_eq!(
        set.warnings()[0].message,
        "`expect` is 4 bytes, shorter than the 6 bytes written"
    );
}

#[test]
fn load_warns_at_the_whole_value_of_an_expect_file() {
    for literal in ["\"@old.bin\"", "{ file = \"old.bin\" }"] {
        let src = address_src(&format!("expect = {literal}"));

        let (fx, set) = ok_with(&src, &[("old.bin", &[0x01, 0x02][..])]);

        assert_eq!(set.warnings().len(), 1, "{literal}: {:?}", set.warnings());
        assert_at(&set.warnings()[0], &fx.root, at_fragment(&src, literal));
        assert_eq!(
            set.warnings()[0].message,
            "`expect` is 2 bytes, shorter than the 4 bytes written"
        );
    }
}

#[test]
fn load_warns_against_the_length_of_a_data_file() {
    let src = "[p]\narch = \"arm64\"\naddress = 1\ndata = \"@new.bin\"\nexpect = \"01 02\"\n";

    let (_fx, set) = ok_with(src, &[("new.bin", &BLOB[..])]);

    assert_eq!(set.warnings().len(), 1, "{:?}", set.warnings());
    assert_eq!(
        set.warnings()[0].message,
        "`expect` is 2 bytes, shorter than the 7 bytes written"
    );
}

#[test]
fn load_warns_against_the_assembled_length_of_an_asm_patch() {
    let src = "[p]\narch = \"arm64\"\naddress = 4096\nasm = \"ret\"\nexpect = \"1f 20\"\n";

    let (fx, set) = load_ok(src);

    assert_eq!(set.warnings().len(), 1, "{:?}", set.warnings());
    assert_at(&set.warnings()[0], &fx.root, (5, 10));
    assert_eq!(
        set.warnings()[0].message,
        "`expect` is 2 bytes, shorter than the 4 bytes written"
    );
}

#[test]
fn load_does_not_warn_when_an_asm_patch_expects_its_full_length() {
    let src = "[p]\narch = \"arm64\"\naddress = 4096\nasm = \"ret\"\nexpect = \"1f 20 03 d5\"\n";

    let (_fx, set) = load_ok(src);

    assert!(set.warnings().is_empty(), "{:?}", set.warnings());
}

#[test]
fn load_warns_once_per_short_patch_in_file_order() {
    let src = "\
[a]
arch = \"arm64\"
address = 1
data = \"01 02 03\"
expect = \"01 02\"

[b]
signature = \"05 06\"
data = \"01 02\"
expect = \"01 02\"

[c]
signature = \"07 08\"
data = \"01 02 03 04\"
expect = \"01 02\"
";

    let (fx, set) = load_ok(src);

    assert_eq!(set.warnings().len(), 2, "{:?}", set.warnings());
    assert_at(&set.warnings()[0], &fx.root, (5, 10));
    assert_eq!(
        set.warnings()[0].message,
        "`expect` is 2 bytes, shorter than the 3 bytes written"
    );
    assert_at(&set.warnings()[1], &fx.root, (15, 10));
    assert_eq!(
        set.warnings()[1].message,
        "`expect` is 2 bytes, shorter than the 4 bytes written"
    );
}

#[test]
fn load_returns_no_warning_with_the_errors_of_a_failed_load() {
    let src = "\
[a]
arch = \"arm64\"
address = 1
data = \"01 02 03\"
expect = \"01\"

[b]
data = \"01\"
";

    let (_fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert!(
        !diagnostics[0].message.contains("shorter"),
        "{:?}",
        diagnostics[0]
    );
}

#[test]
fn load_does_not_warn_when_an_asm_error_stops_the_load() {
    let src = "\
[a]
arch = \"arm64\"
address = 1
data = \"01 02 03\"
expect = \"01\"

[b]
arch = \"arm64\"
address = 2
asm = \"bogus_mnemonic x0\"
";

    let (_fx, diagnostics) = load_err(src);

    assert!(
        diagnostics.iter().all(|d| !d.message.contains("shorter")),
        "{diagnostics:?}"
    );
}

const TWO_VARIANTS: &str = "\
[p]
signature = \"01 02\"
data = \"aa\"

[p.arm64]
data = \"bb\"

[p.x86_64]
";

fn variant_data(set: &PatchSet, patch: usize) -> Vec<Vec<u8>> {
    set.patches()[patch]
        .variants
        .iter()
        .map(|v| v.data.clone())
        .collect()
}

fn variant_scope(set: &PatchSet, patch: usize, variant: usize) -> &Scope {
    &set.scopes()[set.patches()[patch].variants[variant].scope()]
}

#[test]
fn load_builds_one_variant_per_variant_table_in_order() {
    let (_fx, set) = load_ok(TWO_VARIANTS);

    assert_eq!(set.patches().len(), 1);
    let patch = &set.patches()[0];
    assert_eq!(patch.name, "p");
    let archs: Vec<_> = patch.variants.iter().map(|v| v.arch).collect();
    assert_eq!(archs, [Some(Arch::Arm64), Some(Arch::X86_64)]);
    assert_eq!(variant_data(&set, 0), [vec![0xbb], vec![0xaa]]);
}

#[test]
fn load_keeps_the_order_of_the_file_for_variants_written_x86_64_first() {
    let src =
        "[p]\nsignature = \"01\"\ndata = \"aa\"\nx86_64 = {}\narm64 = {}\n\"arm64e.x1\" = {}\n";

    let (_fx, set) = load_ok(src);

    let archs: Vec<_> = set.patches()[0].variants.iter().map(|v| v.arch).collect();
    assert_eq!(
        archs,
        [Some(Arch::X86_64), Some(Arch::Arm64), Some(Arch::Arm64eX1)]
    );
}

#[test]
fn load_gives_each_variant_its_own_signature_and_options() {
    let src = "\
[p]
signature = \"01 02\"
data = \"aa\"
offset = 1

[p.arm64]
offset = 2
matches = 3

[p.x86_64]
signature = \"03 04\"
skip_unmatched = true
";

    let (_fx, set) = load_ok(src);

    let variants = &set.patches()[0].variants;
    assert_eq!(variants[0].offset(), 2);
    assert_eq!(variants[0].matches(), Matches::Exactly(3));
    assert!(!variants[0].skip_unmatched());
    assert_eq!(variants[1].offset(), 1);
    assert_eq!(variants[1].matches(), Matches::All);
    assert!(variants[1].skip_unmatched());
    let arm = hits(variant_scope(&set, 0, 0), &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(arm[variants[0].rule()], vec![0..2]);
    let x86 = hits(variant_scope(&set, 0, 1), &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(x86[variants[1].rule()], vec![2..4]);
}

#[test]
fn load_points_each_variant_at_a_scope_of_its_own_arch_and_area() {
    let src = "\
[p]
signature = \"01 02\"
data = \"aa\"

[p.arm64]

[p.x86_64]
segment = \"__TEXT\"
";

    let (_fx, set) = load_ok(src);

    assert_eq!(set.scopes().len(), 2);
    assert_eq!(variant_scope(&set, 0, 0).arch, Some(Arch::Arm64));
    assert!(variant_scope(&set, 0, 0).area.is_empty());
    assert_eq!(variant_scope(&set, 0, 1).arch, Some(Arch::X86_64));
    assert_eq!(
        variant_scope(&set, 0, 1).area,
        vec![Place::Segment("__TEXT".into())]
    );
}

#[test]
fn load_shares_a_scope_across_patches_and_variants() {
    let src = "\
[a]
signature = \"01\"
data = \"aa\"

[a.arm64]

[a.x86_64]

[b]
arch = \"arm64\"
signature = \"02\"
data = \"bb\"

[c]
signature = \"03\"
data = \"cc\"

[c.arm64]
";

    let (_fx, set) = load_ok(src);

    assert_eq!(set.scopes().len(), 2);
    let arm = set.patches()[0].variants[0].scope();
    assert_eq!(set.patches()[1].variants[0].scope(), arm);
    assert_eq!(set.patches()[2].variants[0].scope(), arm);
    let rules = [
        set.patches()[0].variants[0].rule(),
        set.patches()[1].variants[0].rule(),
        set.patches()[2].variants[0].rule(),
    ];
    assert_eq!(rules, ["p0", "p1", "p2"]);
    assert_ne!(set.patches()[0].variants[1].scope(), arm);
}

#[test]
fn load_compiles_a_shared_signature_into_each_variants_scope() {
    let (_fx, set) = load_ok(TWO_VARIANTS);

    for variant in 0..2 {
        let found = hits(variant_scope(&set, 0, variant), &[0, 0x01, 0x02, 0]);
        let rule = set.patches()[0].variants[variant].rule();
        assert_eq!(found[rule], vec![1..3], "variant {variant}");
    }
}

#[test]
fn load_carries_the_address_of_each_address_variant() {
    let src = "\
[p]
data = \"01\"

[p.arm64]
address = 4096

[p.x86_64]
address = 8192
expect = \"02\"
";

    let (_fx, set) = load_ok(src);

    let variants = &set.patches()[0].variants;
    assert_eq!(address_of(&variants[0]), 4096);
    assert_eq!(address_of(&variants[1]), 8192);
    assert_eq!(variants[0].expect, None);
    assert_eq!(variants[1].expect, Some(vec![0x02]));
    assert!(set.scopes().is_empty());
}

#[test]
fn load_reads_a_data_file_shared_by_variants_once() {
    let src = "\
[p]
signature = \"01\"
data = \"@blob.bin\"

[p.arm64]

[p.x86_64]
";

    let (fx, set) = ok_with(src, &[("blob.bin", &BLOB[..])]);

    assert_eq!(variant_data(&set, 0), [BLOB.to_vec(), BLOB.to_vec()]);
    assert_eq!(set.files(), expected_files(&fx, &["blob.bin"]));
}

#[test]
fn load_reads_a_rule_file_shared_by_variants_once() {
    let src = "\
[p]
signature = \"@f.yar::one\"
data = \"aa\"

[p.arm64]

[p.x86_64]
";

    let (fx, set) = ok_with(src, &[("f.yar", format!("{ONE}{TWO}").as_bytes())]);

    assert_eq!(set.files(), expected_files(&fx, &["f.yar"]));
    for variant in 0..2 {
        let found = hits(variant_scope(&set, 0, variant), &[0x01, 0x02, 0x03, 0x04]);
        let rule = set.patches()[0].variants[variant].rule();
        assert_eq!(found[rule], vec![0..2], "variant {variant}");
    }
}

#[test]
fn load_reports_the_error_of_a_shared_rule_file_once_for_all_variants() {
    let yar = "rule bad { strings: $a = {4} condition: $a }\n";
    let src = "\
[p]
signature = \"@f.yar\"
data = \"aa\"

[p.arm64]

[p.x86_64]
";

    let (fx, diagnostics) = err_with(src, &[("f.yar", yar.as_bytes())]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let (line, column) = at_fragment(yar, "{4}");
    assert_at(&diagnostics[0], &dir(&fx).join("f.yar"), (line, column + 1));
}

#[test]
fn load_assembles_a_shared_asm_for_the_isa_of_each_variant() {
    let src = "\
[p]
signature = \"01\"
asm = \"ret\"

[p.arm64]

[p.x86_64]

[p.\"arm64e.x1\"]
";

    let (_fx, set) = load_ok(src);

    assert_eq!(
        variant_data(&set, 0),
        [ARM64_RET.to_vec(), vec![0xC3], ARM64_RET.to_vec()]
    );
}

#[test]
fn load_assembles_the_asm_each_variant_writes_itself() {
    let src = "\
[p]
signature = \"01\"

[p.arm64]
asm = \"mov w0, #1\\nret\"

[p.x86_64]
asm = \"mov eax, 1\\nret\"
";

    let (_fx, set) = load_ok(src);

    assert_eq!(
        variant_data(&set, 0),
        [ARM64_MOV_RET.to_vec(), X86_64_MOV_RET.to_vec()]
    );
}

#[test]
fn load_names_the_variant_in_an_asm_syntax_error() {
    let src = "\
[p]
signature = \"01\"

[p.arm64]
asm = \"nop\"

[p.x86_64]
asm = \"  bogus eax\"
";

    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, (8, 10));
    assert_eq!(
        diagnostics[0].message,
        "invalid instruction mnemonic 'bogus' (variant `x86_64`)"
    );
    assert_eq!(
        diagnostics[0].to_string(),
        format!(
            "{}:8:10: invalid instruction mnemonic 'bogus' (variant `x86_64`)",
            fx.root.display()
        )
    );
}

#[test]
fn load_names_each_variant_in_the_other_asm_failures() {
    let cases = [
        ("arm64", "\"bl external_fn\"", OUTSIDE),
        ("x86_64", "\"  \"", NO_BYTES),
        ("arm64e", "\"ret\\n.text\"", LEAVES),
    ];
    for (arch, literal, message) in cases {
        let src = format!(
            "[p]\nsignature = \"01\"\n\n[p.x86_64h]\nasm = \"ret\"\n\n[p.{arch}]\nasm = {literal}\n"
        );

        let (fx, diagnostics) = load_err(&src);

        assert_eq!(diagnostics.len(), 1, "{arch}: {diagnostics:?}");
        assert_at(&diagnostics[0], &fx.root, at_fragment(&src, literal));
        assert_eq!(
            diagnostics[0].message,
            format!("{message} (variant `{arch}`)"),
            "{arch}"
        );
    }
}

#[test]
fn load_names_the_variant_in_an_error_of_an_asm_file() {
    let src = "\
[p]
signature = \"01\"

[p.x86_64]
asm = \"ret\"

[p.arm64]
asm = \"@code.s\"
";

    let (fx, diagnostics) = err_with(src, &[("code.s", b"nop\nbogus x0\n")]);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &dir(&fx).join("code.s"), (2, 1));
    assert_eq!(
        diagnostics[0].message,
        "unrecognized instruction mnemonic (variant `arm64`)"
    );
}

#[test]
fn load_names_the_variant_in_each_error_of_a_shared_bad_asm() {
    let src = "\
[p]
signature = \"01\"
asm = \"bogus\"

[p.arm64]

[p.x86_64]
";

    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    for diagnostic in &diagnostics {
        assert_at(diagnostic, &fx.root, (3, 8));
    }
    let mut suffixes: Vec<_> = diagnostics
        .iter()
        .map(|d| d.message.rsplit_once(" (").expect("a suffix").1.to_owned())
        .collect();
    suffixes.sort();
    assert_eq!(suffixes, ["variant `arm64`)", "variant `x86_64`)"]);
}

#[test]
fn load_keeps_the_plain_text_of_an_asm_error_in_a_single_variant_patch() {
    let src = "[p]\nsignature = \"01\"\n\n[p.arm64]\nasm = \"nop\\n  bogus x0\"\n";

    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_at(&diagnostics[0], &fx.root, (5, 7));
    assert_eq!(diagnostics[0].message, "unrecognized instruction mnemonic");
}

#[test]
fn load_names_the_variant_in_a_short_expect_warning() {
    let src = "\
[p]
data = \"01 02 03 04\"

[p.arm64]
address = 4096
expect = \"01 02\"

[p.x86_64]
address = 8192
expect = \"01 02 03 04\"
";

    let (fx, set) = load_ok(src);

    assert_eq!(set.warnings().len(), 1, "{:?}", set.warnings());
    assert_at(&set.warnings()[0], &fx.root, (6, 10));
    assert_eq!(
        set.warnings()[0].message,
        "`expect` is 2 bytes, shorter than the 4 bytes written (variant `arm64`)"
    );
    assert_eq!(
        set.warnings()[0].to_string(),
        format!(
            "{}:6:10: `expect` is 2 bytes, shorter than the 4 bytes written (variant `arm64`)",
            fx.root.display()
        )
    );
}

#[test]
fn load_warns_for_each_short_variant_in_variant_order() {
    let src = "\
[p]
data = \"01 02 03 04\"

[p.x86_64]
address = 8192
expect = \"01 02\"

[p.arm64]
address = 4096
expect = \"01 02 03\"
";

    let (fx, set) = load_ok(src);

    assert_eq!(set.warnings().len(), 2, "{:?}", set.warnings());
    assert_at(&set.warnings()[0], &fx.root, (6, 10));
    assert_eq!(
        set.warnings()[0].message,
        "`expect` is 2 bytes, shorter than the 4 bytes written (variant `x86_64`)"
    );
    assert_at(&set.warnings()[1], &fx.root, (10, 10));
    assert_eq!(
        set.warnings()[1].message,
        "`expect` is 3 bytes, shorter than the 4 bytes written (variant `arm64`)"
    );
}

#[test]
fn load_warns_for_a_shared_short_expect_once_per_variant() {
    let src = "\
[p]
data = \"01 02 03 04\"
expect = \"01 02\"

[p.arm64]
address = 4096

[p.x86_64]
address = 8192
";

    let (fx, set) = load_ok(src);

    assert_eq!(set.warnings().len(), 2, "{:?}", set.warnings());
    for warning in set.warnings() {
        assert_at(warning, &fx.root, (3, 10));
    }
    let mut messages: Vec<_> = set.warnings().iter().map(|w| w.message.clone()).collect();
    messages.sort();
    assert_eq!(
        messages,
        [
            "`expect` is 2 bytes, shorter than the 4 bytes written (variant `arm64`)",
            "`expect` is 2 bytes, shorter than the 4 bytes written (variant `x86_64`)",
        ]
    );
}

#[test]
fn load_keeps_the_plain_text_of_a_short_expect_in_a_single_variant_patch() {
    let src = "\
[p]
data = \"01 02 03 04\"

[p.arm64]
address = 4096
expect = \"01 02\"
";

    let (_fx, set) = load_ok(src);

    assert_eq!(set.warnings().len(), 1, "{:?}", set.warnings());
    assert_eq!(
        set.warnings()[0].message,
        "`expect` is 2 bytes, shorter than the 4 bytes written"
    );
}

#[test]
fn load_warns_against_the_assembled_length_of_the_variant() {
    let src = "\
[p]
address = 4096

[p.arm64]
asm = \"ret\"
expect = \"1f 20\"

[p.x86_64]
asm = \"ret\"
expect = \"c3\"
";

    let (_fx, set) = load_ok(src);

    assert_eq!(set.warnings().len(), 1, "{:?}", set.warnings());
    assert_eq!(
        set.warnings()[0].message,
        "`expect` is 2 bytes, shorter than the 4 bytes written (variant `arm64`)"
    );
}

#[test]
fn load_names_the_first_variant_in_a_missing_llc_error() {
    let dir = tempfile::tempdir().expect("temp dir");
    let rustc = script(dir.path(), "rustc", FAKE_RUSTC);
    isolated(
        "load_names_the_first_variant_in_a_missing_llc_error",
        &[("RUSTC", rustc.to_str()), ("HOST", Some("my-host"))],
        || {
            let src = "\
[p]
signature = \"01\"
asm = \"ret\"

[p.x86_64]

[p.arm64]
";
            let (fx, diagnostics) = load_err(src);

            assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
            assert_at(&diagnostics[0], &fx.root, (3, 7));
            assert!(
                diagnostics[0].message.starts_with("`llc` not found at"),
                "{}",
                diagnostics[0].message
            );
            assert!(
                diagnostics[0].message.ends_with(" (variant `x86_64`)"),
                "{}",
                diagnostics[0].message
            );
        },
    );
}

fn leaf(name: &str) -> String {
    format!("[{name}]\nsignature = \"01 02\"\ndata = \"02\"\n")
}

fn composite(name: &str, children: &[&str]) -> String {
    let list: Vec<_> = children.iter().map(|c| format!("\"{c}\"")).collect();
    format!("[{name}]\npatches = [{}]\n", list.join(", "))
}

fn file(blocks: &[String]) -> String {
    blocks.join("\n")
}

fn leaves_of<'a>(set: &'a PatchSet, name: &str) -> Vec<&'a str> {
    let composite = set
        .composites()
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no composite {name}"));
    composite
        .leaves
        .iter()
        .map(|&index| set.patches()[index].name.as_str())
        .collect()
}

fn composite_names(set: &PatchSet) -> Vec<&str> {
    set.composites().iter().map(|c| c.name.as_str()).collect()
}

fn patch_names(set: &PatchSet) -> Vec<&str> {
    set.patches().iter().map(|p| p.name.as_str()).collect()
}

/// The line of `[section]` and the column of `"child"` on the first `patches` line after it.
fn entry_position(src: &str, section: &str, child: &str) -> (usize, usize) {
    let header = format!("[{section}]");
    let lines: Vec<_> = src.lines().collect();
    let start = lines
        .iter()
        .position(|line| *line == header)
        .unwrap_or_else(|| panic!("no {header} in {src:?}"));
    let (offset, line) = lines[start..]
        .iter()
        .enumerate()
        .find(|(_, line)| line.starts_with("patches"))
        .unwrap_or_else(|| panic!("no patches after {header}"));
    (start + offset + 1, column_of(line, &format!("\"{child}\"")))
}

fn assert_at_entry(diagnostic: &Diagnostic, root: &Path, src: &str, section: &str, child: &str) {
    let (line, column) = entry_position(src, section, child);
    assert_located(diagnostic, root, line, &[column, column + 1]);
}

/// The names of a cycle message `composites form a cycle: a → b → a`.
fn cycle_path(diagnostic: &Diagnostic) -> Vec<String> {
    let rest = diagnostic
        .message
        .strip_prefix("composites form a cycle: ")
        .unwrap_or_else(|| panic!("not a cycle message: {diagnostic:?}"));
    rest.split(" → ").map(str::to_owned).collect()
}

fn cycles(diagnostics: &[Diagnostic]) -> Vec<&Diagnostic> {
    diagnostics
        .iter()
        .filter(|d| d.message.starts_with("composites form a cycle"))
        .collect()
}

/// A cycle diagnostic closes the loop: its path starts and ends at the same name and sits at the
/// entry of the last-but-one composite that names the first one.
fn assert_cycle_closed_at_its_entry(diagnostic: &Diagnostic, root: &Path, src: &str) {
    let path = cycle_path(diagnostic);
    assert!(path.len() >= 2, "{path:?}");
    assert_eq!(path.first(), path.last(), "{path:?}");
    assert_at_entry(
        diagnostic,
        root,
        src,
        &path[path.len() - 2],
        &path[path.len() - 1],
    );
}

fn rotations_of(cycle: &[&str]) -> Vec<Vec<String>> {
    (0..cycle.len())
        .map(|start| {
            let mut path: Vec<String> = (0..cycle.len())
                .map(|i| cycle[(start + i) % cycle.len()].to_owned())
                .collect();
            path.push(path[0].clone());
            path
        })
        .collect()
}

#[test]
fn load_gives_a_document_without_composites_none() {
    let (_fx, set) = load_ok(&leaf("p"));

    assert!(set.composites().is_empty());
}

#[test]
fn load_flattens_a_composite_into_the_indices_of_its_leaves() {
    let src = file(&[
        leaf("client_limit"),
        leaf("retry_limit"),
        composite("both", &["client_limit", "retry_limit"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(set.composites().len(), 1);
    assert_eq!(set.composites()[0].name, "both");
    assert_eq!(set.composites()[0].leaves, [0, 1]);
}

#[test]
fn load_expands_a_nested_composite_in_place() {
    let src = file(&[
        leaf("client_limit"),
        leaf("retry_limit"),
        leaf("upstream_timeout"),
        composite("hotfix_2_3_1", &["client_limit", "retry_limit"]),
        composite("hotfix_2_3_2", &["hotfix_2_3_1", "upstream_timeout"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(
        leaves_of(&set, "hotfix_2_3_1"),
        ["client_limit", "retry_limit"]
    );
    assert_eq!(
        leaves_of(&set, "hotfix_2_3_2"),
        ["client_limit", "retry_limit", "upstream_timeout"]
    );
}

#[test]
fn load_expands_a_nested_composite_between_its_siblings() {
    let src = file(&[
        leaf("a"),
        leaf("b"),
        leaf("c"),
        leaf("d"),
        composite("inner", &["b", "c"]),
        composite("outer", &["a", "inner", "d"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(leaves_of(&set, "outer"), ["a", "b", "c", "d"]);
}

#[test]
fn load_resolves_a_composite_listed_before_the_composite_it_names() {
    let src = file(&[
        composite("outer", &["inner", "c"]),
        leaf("a"),
        leaf("b"),
        leaf("c"),
        composite("inner", &["a", "b"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(leaves_of(&set, "outer"), ["a", "b", "c"]);
    assert_eq!(leaves_of(&set, "inner"), ["a", "b"]);
}

#[test]
fn load_resolves_a_composite_listed_before_the_leaves_it_names() {
    let src = file(&[composite("c", &["z", "a"]), leaf("a"), leaf("z")]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(leaves_of(&set, "c"), ["z", "a"]);
}

#[test]
fn load_orders_the_leaves_by_the_composite_list_not_by_the_file() {
    let src = file(&[
        leaf("first"),
        leaf("second"),
        leaf("third"),
        composite("c", &["third", "first", "second"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(leaves_of(&set, "c"), ["third", "first", "second"]);
    assert_eq!(set.composites()[0].leaves, [2, 0, 1]);
}

#[test]
fn load_lists_a_leaf_reached_twice_once_at_its_first_place() {
    let src = file(&[
        leaf("a"),
        leaf("b"),
        leaf("c"),
        composite("left", &["a", "b"]),
        composite("right", &["b", "c"]),
        composite("diamond", &["left", "right"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(leaves_of(&set, "diamond"), ["a", "b", "c"]);
    assert_eq!(leaves_of(&set, "left"), ["a", "b"]);
    assert_eq!(leaves_of(&set, "right"), ["b", "c"]);
}

#[test]
fn load_lists_a_leaf_named_directly_and_through_a_composite_once() {
    let src = file(&[
        leaf("a"),
        leaf("b"),
        composite("inner", &["a", "b"]),
        composite("outer", &["b", "inner"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(leaves_of(&set, "outer"), ["b", "a"]);
}

#[test]
fn load_lists_a_leaf_of_a_composite_reached_through_two_paths_once() {
    let src = file(&[
        leaf("a"),
        leaf("b"),
        composite("shared", &["a"]),
        composite("x", &["shared", "b"]),
        composite("y", &["shared", "x"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(leaves_of(&set, "y"), ["a", "b"]);
}

#[test]
fn load_flattens_a_deep_chain_of_composites() {
    let src = file(&[
        leaf("a"),
        leaf("b"),
        leaf("c"),
        leaf("d"),
        composite("l1", &["a"]),
        composite("l2", &["l1", "b"]),
        composite("l3", &["l2", "c"]),
        composite("l4", &["l3", "d"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(leaves_of(&set, "l4"), ["a", "b", "c", "d"]);
    assert_eq!(leaves_of(&set, "l2"), ["a", "b"]);
}

#[test]
fn load_flattens_a_composite_that_names_only_composites() {
    let src = file(&[
        leaf("a"),
        leaf("b"),
        composite("x", &["a"]),
        composite("y", &["b"]),
        composite("all", &["x", "y"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(leaves_of(&set, "all"), ["a", "b"]);
}

#[test]
fn load_flattens_a_composite_of_one_leaf() {
    let (_fx, set) = load_ok(&file(&[leaf("a"), composite("c", &["a"])]));

    assert_eq!(leaves_of(&set, "c"), ["a"]);
}

#[test]
fn load_lists_every_composite_in_file_order_among_the_leaves() {
    let src = file(&[
        composite("zeta", &["a"]),
        leaf("a"),
        composite("alpha", &["b"]),
        leaf("b"),
        composite("mid", &["zeta", "alpha"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(composite_names(&set), ["zeta", "alpha", "mid"]);
    assert_eq!(patch_names(&set), ["a", "b"]);
}

#[test]
fn load_keeps_the_description_of_a_composite() {
    let src = file(&[
        leaf("a"),
        "[with]\ndescription = \"Both fixes\"\npatches = [\"a\"]\n".to_owned(),
        composite("without", &["a"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(
        set.composites()[0].description.as_deref(),
        Some("Both fixes")
    );
    assert_eq!(set.composites()[1].description, None);
}

#[test]
fn load_locates_a_composite_at_its_name() {
    let src = file(&[
        leaf("a"),
        composite("first", &["a"]),
        "# comment\n[second]\npatches = [\"a\"]\n".to_owned(),
    ]);
    let (fx, set) = load_ok(&src);

    let first_line = src.lines().position(|l| l == "[first]").unwrap() + 1;
    let second_line = src.lines().position(|l| l == "[second]").unwrap() + 1;
    assert_eq!(
        Some(set.composites()[0].location.clone()),
        location(&fx.root, first_line, 2)
    );
    assert_eq!(
        Some(set.composites()[1].location.clone()),
        location(&fx.root, second_line, 2)
    );
}

#[test]
fn load_indexes_a_leaf_with_variants_once() {
    let src = "\
[multi]
signature = \"01\"
data = \"02\"

[multi.arm64]

[multi.x86_64]

[plain]
signature = \"03\"
data = \"04\"

[c]
patches = [\"plain\", \"multi\"]
";
    let (_fx, set) = load_ok(src);

    assert_eq!(leaves_of(&set, "c"), ["plain", "multi"]);
    assert_eq!(set.composites()[0].leaves, [1, 0]);
}

#[test]
fn load_leaves_the_patches_and_scopes_as_without_composites() {
    let leaves = file(&[leaf("a"), leaf("b"), leaf("c")]);
    let with = file(&[
        leaves.clone(),
        composite("x", &["a", "b"]),
        composite("y", &["x", "c"]),
    ]);
    let (_plain_fx, plain) = load_ok(&leaves);
    let (_with_fx, composed) = load_ok(&with);

    assert_eq!(patch_names(&composed), patch_names(&plain));
    assert_eq!(composed.scopes().len(), plain.scopes().len());
    for (a, b) in composed.patches().iter().zip(plain.patches()) {
        assert_eq!(a.description, b.description);
        assert_eq!(a.variants.len(), b.variants.len());
        assert_eq!(a.variants[0].data, b.variants[0].data);
        assert_eq!(a.variants[0].rule(), b.variants[0].rule());
        assert_eq!(a.variants[0].scope(), b.variants[0].scope());
    }
    assert_eq!(composed.files().len(), plain.files().len());
    assert_eq!(composed.warnings().len(), plain.warnings().len());
}

#[test]
fn load_adds_no_scope_or_warning_for_a_composite() {
    let leaves = file(&[leaf("a"), leaf("b")]);
    let (_plain_fx, plain) = load_ok(&leaves);
    let (_fx, set) = load_ok(&file(&[leaves, composite("c", &["a", "b"])]));

    assert_eq!(set.scopes().len(), plain.scopes().len());
    assert!(set.warnings().is_empty(), "{:?}", set.warnings());
    for (scope, plain) in set.scopes().iter().zip(plain.scopes()) {
        assert_eq!(scope.rules, plain.rules);
    }
}

#[test]
fn load_reports_an_unknown_name_at_its_entry() {
    let src = file(&[leaf("a"), composite("c", &["a", "missing"])]);
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_eq!(diagnostics[0].message, "unknown patch `missing`");
    assert_at_entry(&diagnostics[0], &fx.root, &src, "c", "missing");
}

#[test]
fn load_reports_an_unknown_name_in_a_one_entry_composite() {
    let src = composite("c", &["nope"]);
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_eq!(diagnostics[0].message, "unknown patch `nope`");
    assert_at_entry(&diagnostics[0], &fx.root, &src, "c", "nope");
}

#[test]
fn load_reports_every_unknown_name_of_a_composite() {
    let src = file(&[leaf("a"), composite("c", &["x", "a", "y"])]);
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    assert_eq!(diagnostics[0].message, "unknown patch `x`");
    assert_at_entry(&diagnostics[0], &fx.root, &src, "c", "x");
    assert_eq!(diagnostics[1].message, "unknown patch `y`");
    assert_at_entry(&diagnostics[1], &fx.root, &src, "c", "y");
}

#[test]
fn load_reports_the_unknown_names_of_several_composites() {
    let src = file(&[
        leaf("a"),
        composite("first", &["a", "ghost"]),
        composite("second", &["phantom"]),
    ]);
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    assert_eq!(diagnostics[0].message, "unknown patch `ghost`");
    assert_at_entry(&diagnostics[0], &fx.root, &src, "first", "ghost");
    assert_eq!(diagnostics[1].message, "unknown patch `phantom`");
    assert_at_entry(&diagnostics[1], &fx.root, &src, "second", "phantom");
}

#[test]
fn load_reports_an_unknown_name_inside_a_nested_composite_at_its_own_entry() {
    let src = file(&[
        leaf("a"),
        composite("inner", &["a", "ghost"]),
        composite("outer", &["inner"]),
    ]);
    let (fx, diagnostics) = load_err(&src);

    assert!(!diagnostics.is_empty());
    assert_eq!(diagnostics[0].message, "unknown patch `ghost`");
    assert_at_entry(&diagnostics[0], &fx.root, &src, "inner", "ghost");
}

#[test]
fn load_matches_names_exactly() {
    let src = file(&[leaf("Alpha"), composite("c", &["alpha"])]);
    let (_fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_eq!(diagnostics[0].message, "unknown patch `alpha`");
}

#[test]
fn load_reports_a_two_composite_cycle_once_at_the_closing_entry() {
    let src = file(&[composite("a", &["b"]), composite("b", &["a"])]);
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let path = cycle_path(&diagnostics[0]);
    assert!(rotations_of(&["a", "b"]).contains(&path), "{path:?}");
    assert_cycle_closed_at_its_entry(&diagnostics[0], &fx.root, &src);
}

#[test]
fn load_reports_a_cycle_starting_at_the_first_composite_as_a_to_b_to_a() {
    let src = file(&[composite("a", &["b"]), composite("b", &["a"])]);
    let (fx, diagnostics) = load_err(&src);

    let message = &diagnostics[0].message;
    if message == "composites form a cycle: a → b → a" {
        assert_at_entry(&diagnostics[0], &fx.root, &src, "b", "a");
    } else {
        assert_eq!(message, "composites form a cycle: b → a → b");
        assert_at_entry(&diagnostics[0], &fx.root, &src, "a", "b");
    }
}

#[test]
fn load_reports_a_self_reference_as_a_to_a() {
    let src = file(&[leaf("x"), composite("a", &["x", "a"])]);
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_eq!(diagnostics[0].message, "composites form a cycle: a → a");
    assert_at_entry(&diagnostics[0], &fx.root, &src, "a", "a");
}

#[test]
fn load_reports_a_three_composite_cycle_once() {
    let src = file(&[
        composite("a", &["b"]),
        composite("b", &["c"]),
        composite("c", &["a"]),
    ]);
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let path = cycle_path(&diagnostics[0]);
    assert!(rotations_of(&["a", "b", "c"]).contains(&path), "{path:?}");
    assert_cycle_closed_at_its_entry(&diagnostics[0], &fx.root, &src);
}

#[test]
fn load_reports_a_cycle_that_runs_through_leaf_entries_too() {
    let src = file(&[
        leaf("x"),
        leaf("y"),
        composite("a", &["x", "b", "y"]),
        composite("b", &["y", "a"]),
    ]);
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert!(
        rotations_of(&["a", "b"]).contains(&cycle_path(&diagnostics[0])),
        "{diagnostics:?}"
    );
    assert_cycle_closed_at_its_entry(&diagnostics[0], &fx.root, &src);
}

#[test]
fn load_reports_a_composite_that_only_leads_into_a_cycle_without_a_second_cycle() {
    let src = file(&[
        composite("entry", &["a"]),
        composite("a", &["b"]),
        composite("b", &["a"]),
    ]);
    let (fx, diagnostics) = load_err(&src);

    let found = cycles(&diagnostics);
    assert_eq!(found.len(), 1, "{diagnostics:?}");
    let path = cycle_path(found[0]);
    assert!(rotations_of(&["a", "b"]).contains(&path), "{path:?}");
    assert!(!path.iter().any(|name| name == "entry"), "{path:?}");
    assert_cycle_closed_at_its_entry(found[0], &fx.root, &src);
}

#[test]
fn load_reports_each_of_two_separate_cycles_once() {
    let src = file(&[
        composite("a", &["b"]),
        composite("b", &["a"]),
        composite("x", &["y"]),
        composite("y", &["x"]),
    ]);
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    let mut sets: Vec<Vec<String>> = diagnostics
        .iter()
        .map(|d| {
            let mut path = cycle_path(d);
            path.pop();
            path.sort();
            path
        })
        .collect();
    sets.sort();
    assert_eq!(sets, [["a", "b"], ["x", "y"]]);
    for diagnostic in &diagnostics {
        assert_cycle_closed_at_its_entry(diagnostic, &fx.root, &src);
    }
}

#[test]
fn load_reports_two_cycles_that_share_a_composite() {
    let src = file(&[
        composite("a", &["b", "c"]),
        composite("b", &["a"]),
        composite("c", &["a"]),
    ]);
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    for diagnostic in &diagnostics {
        assert_cycle_closed_at_its_entry(diagnostic, &fx.root, &src);
    }
    let paths: Vec<_> = diagnostics.iter().map(cycle_path).collect();
    assert_ne!(paths[0], paths[1]);
}

#[test]
fn load_reports_an_unknown_name_and_a_cycle_of_the_same_file() {
    let src = file(&[composite("a", &["a"]), composite("b", &["ghost"])]);
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    let cycle = diagnostics
        .iter()
        .find(|d| d.message == "composites form a cycle: a → a")
        .unwrap_or_else(|| panic!("no cycle in {diagnostics:?}"));
    assert_at_entry(cycle, &fx.root, &src, "a", "a");
    let unknown = diagnostics
        .iter()
        .find(|d| d.message == "unknown patch `ghost`")
        .unwrap_or_else(|| panic!("no unknown name in {diagnostics:?}"));
    assert_at_entry(unknown, &fx.root, &src, "b", "ghost");
}

#[test]
fn load_does_not_report_a_diamond_as_a_cycle() {
    let src = file(&[
        leaf("a"),
        composite("l", &["a"]),
        composite("r", &["a"]),
        composite("top", &["l", "r"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(leaves_of(&set, "top"), ["a"]);
}

#[test]
fn load_does_not_report_a_composite_named_by_two_others_as_a_cycle() {
    let src = file(&[
        leaf("a"),
        composite("shared", &["a"]),
        composite("x", &["shared"]),
        composite("y", &["shared"]),
        composite("z", &["x", "y"]),
    ]);
    let (_fx, set) = load_ok(&src);

    assert_eq!(leaves_of(&set, "z"), ["a"]);
}

#[test]
fn load_reports_a_config_error_of_a_composite_at_its_place() {
    let src = file(&[leaf("a"), "[c]\npatches = []\n".to_owned()]);
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_eq!(diagnostics[0].message, "`patches` must not be empty");
    let line = src.lines().position(|l| l.starts_with("patches")).unwrap() + 1;
    assert_located(&diagnostics[0], &fx.root, line, &[11]);
}

#[test]
fn load_reports_a_repeated_entry_at_the_later_one() {
    let src = "[c]\npatches = [\"a\", \"a\"]\n";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_eq!(diagnostics[0].message, "`patches` lists `a` twice");
    assert_located(&diagnostics[0], &fx.root, 2, &[17, 18]);
}

#[test]
fn load_reports_a_foreign_key_of_a_composite_at_the_key() {
    let src = "[a]\nsignature = \"01\"\ndata = \"02\"\n\n[c]\npatches = [\"a\"]\nbogus = 1\n";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_eq!(
        diagnostics[0].message,
        "a composite holds only `description` and `patches`: remove `bogus`"
    );
    assert_at(&diagnostics[0], &fx.root, (7, 1));
}

#[test]
fn load_reports_an_empty_string_entry_as_an_unknown_patch() {
    let src = "[c]\npatches = [\"\"]\n";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_eq!(diagnostics[0].message, "unknown patch ``");
    assert_located(&diagnostics[0], &fx.root, 2, &[12, 13]);
}

#[test]
fn load_reports_an_unknown_name_once_however_many_composites_reach_it() {
    let src = file(&[
        leaf("a"),
        composite("inner", &["a", "ghost"]),
        composite("x", &["inner"]),
        composite("y", &["inner", "x"]),
    ]);
    let (fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_eq!(diagnostics[0].message, "unknown patch `ghost`");
    assert_at_entry(&diagnostics[0], &fx.root, &src, "inner", "ghost");
}

#[test]
fn load_reports_an_unknown_name_once_when_one_list_reaches_a_composite_twice_by_two_paths() {
    let src = file(&[
        composite("inner", &["ghost"]),
        composite("l", &["inner"]),
        composite("r", &["inner"]),
        composite("top", &["l", "r"]),
    ]);
    let (_fx, diagnostics) = load_err(&src);

    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
}

#[test]
fn load_still_flattens_when_a_leaf_failed_to_build() {
    let src = "\
[good]
signature = \"01\"
data = \"02\"

[bad]
signature = \"4\"
data = \"02\"

[c]
patches = [\"good\", \"ghost\"]
";
    let (fx, diagnostics) = load_err(src);

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    let unknown = diagnostics
        .iter()
        .find(|d| d.message == "unknown patch `ghost`")
        .unwrap_or_else(|| panic!("no unknown name in {diagnostics:?}"));
    assert_located(unknown, &fx.root, 10, &[20, 21]);
    assert!(
        diagnostics
            .iter()
            .any(|d| d.location.as_ref().is_some_and(|l| l.line == 6)),
        "{diagnostics:?}"
    );
}

#[test]
fn load_finds_a_leaf_that_failed_to_build_by_its_name() {
    let src = "\
[bad]
signature = \"4\"
data = \"02\"

[c]
patches = [\"bad\"]
";
    let (_fx, diagnostics) = load_err(src);

    assert!(
        diagnostics
            .iter()
            .all(|d| !d.message.starts_with("unknown patch")),
        "{diagnostics:?}"
    );
}

#[test]
fn load_still_reports_a_cycle_when_a_leaf_failed_to_build() {
    let src = "\
[bad]
signature = \"4\"
data = \"02\"

[a]
patches = [\"a\"]
";
    let (_fx, diagnostics) = load_err(src);

    assert_eq!(cycles(&diagnostics).len(), 1, "{diagnostics:?}");
}

/// Writes `root_src` at `root_rel` and every `(path, source)` relative to the root's dir.
fn tree_in(root_rel: &str, root_src: &str, others: &[(&str, &str)]) -> Fixture {
    let tmp = tempfile::tempdir().expect("temp dir");
    let root = tmp.path().join(root_rel);
    fs::create_dir_all(root.parent().expect("a parent")).expect("create the root dir");
    fs::write(&root, root_src).expect("write the root file");
    let fx = Fixture { _dir: tmp, root };
    for (rel, src) in others {
        put(&fx, rel, src.as_bytes());
    }
    fx
}

fn tree_ok(root_src: &str, others: &[(&str, &str)]) -> (Fixture, PatchSet) {
    let fx = tree_in(FILE_NAME, root_src, others);
    match PatchSet::load(&fx.root) {
        Ok(set) => (fx, set),
        Err(diagnostics) => panic!("expected Ok, got {diagnostics:?}"),
    }
}

fn tree_err(root_src: &str, others: &[(&str, &str)]) -> (Fixture, Vec<Diagnostic>) {
    let fx = tree_in(FILE_NAME, root_src, others);
    match PatchSet::load(&fx.root) {
        Err(diagnostics) => (fx, diagnostics),
        Ok(set) => panic!("expected diagnostics, loaded {:?}", patch_names(&set)),
    }
}

fn path_of(fx: &Fixture, rel: &str) -> PathBuf {
    dir(fx).join(rel)
}

fn only(diagnostics: &[Diagnostic]) -> &Diagnostic {
    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    &diagnostics[0]
}

/// Asserts `diagnostic` sits in file `rel` at the first `fragment` of its source `src` (on the
/// fragment's first character or the next one, for a quoted entry).
fn assert_in(diagnostic: &Diagnostic, fx: &Fixture, rel: &str, src: &str, fragment: &str) {
    let (line, column) = at_fragment(src, fragment);
    assert_located(diagnostic, &path_of(fx, rel), line, &[column, column + 1]);
}

fn public_names(set: &PatchSet) -> Vec<&str> {
    set.patches()
        .iter()
        .filter(|p| p.public)
        .map(|p| p.name.as_str())
        .collect()
}

fn private_names(set: &PatchSet) -> Vec<&str> {
    set.patches()
        .iter()
        .filter(|p| !p.public)
        .map(|p| p.name.as_str())
        .collect()
}

fn sorted<T: Ord>(mut items: Vec<T>) -> Vec<T> {
    items.sort();
    items
}

fn patch_named<'a>(set: &'a PatchSet, name: &str) -> &'a crate::patch::Patch {
    set.patches()
        .iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("no patch {name} in {:?}", patch_names(set)))
}

/// Whether the rule of `name`'s first variant matches somewhere in `bytes`.
fn rule_finds(set: &PatchSet, name: &str, bytes: &[u8]) -> bool {
    let variant = &patch_named(set, name).variants[0];
    hits(&set.scopes()[variant.scope()], bytes).contains_key(variant.rule())
}

/// `files()` after the root, sorted.
fn files_after_root(fx: &Fixture, set: &PatchSet) -> Vec<PathBuf> {
    let mut files = set.files().to_vec();
    assert_eq!(files.first(), Some(&fx.root), "{files:?}");
    files.remove(0);
    sorted(files)
}

fn clash(name: &str, first: &str, second: &str, hint: &str) -> String {
    format!(
        "patch `{name}` is in `{first}` and `{second}`; import one under another name: \
         {{ new_name = \"{hint}\" }}"
    )
}

/// Asserts `diagnostic` sits in file `rel` exactly at the first `fragment` of its source `src`.
fn assert_exactly_at(diagnostic: &Diagnostic, fx: &Fixture, rel: &str, src: &str, fragment: &str) {
    let (line, column) = at_fragment(src, fragment);
    assert_located(diagnostic, &path_of(fx, rel), line, &[column]);
}

fn base_conflict(file: &str, setting: &str, first: &str, second: &str) -> String {
    format!(
        "`{file}` inherits `{setting}` from `{first}` and from `{second}`, with different \
         directories; set `{setting}` in it"
    )
}

fn include(entries: &[&str]) -> String {
    let list: Vec<_> = entries.iter().map(|e| format!("\"{e}\"")).collect();
    format!("include = [{}]\n", list.join(", "))
}

const NET: &str = "\
[timeout]
arch      = \"x86_64\"
segment   = \"__TEXT,__text\"
signature = \"4c 89 f6 bf 00 10 00 00\"
offset    = 3
data      = \"bf 00 40 00 00\"

[keepalive]
arch      = \"x86_64\"
segment   = \"__TEXT,__text\"
signature = \"be 3c 00 00 00 4c 89 e7 e8\"
data      = \"be 78 00 00 00\"
";

const NET_V1: &str = "\
[timeout]
arch      = \"x86_64\"
segment   = \"__TEXT,__text\"
signature = \"48 89 df bf 00 10 00 00\"
offset    = 3
data      = \"bf 00 40 00 00\"

[v1_handshake]
segment   = \"__TEXT,__const\"
signature = { u32 = 0xac3e0001 }
data      = { u32 = 0xac3e0002 }
";

const LOG: &str = "\
include = [\"../net.toml\"]

[verbose]
arch      = \"arm64\"
segment   = \"__TEXT,__text\"
signature = \"08 ?? ?? ?? 08 ?? ?? 39 1f 05 00 71 e0 97 9f 1a c0 03 5f d6\"
asm       = \"mov w0, #1\\nret\"

[debug_bundle]
patches = [\"verbose\", \"timeout\"]
";

const BANNER: &str = "\
[startup_banner]
segment   = \"__TEXT,__cstring\"
signature = { text = \"acme-relay 2.3 (c) Acme\" }
data      = { text = \"acme-relay 2.3 hotfix 1\" }
";

const IMPORTS_ROOT: &str = "\
include = [
    \"net.toml\",
    \"patches\",
    \"net-v1.toml\",
    { legacy_timeout = \"net-v1.toml::timeout\" },
]

[all_timeouts]
patches = [\"timeout\", \"legacy_timeout\"]
";

fn imports_files() -> [(&'static str, &'static str); 4] {
    [
        ("net.toml", NET),
        ("net-v1.toml", NET_V1),
        ("patches/log.toml", LOG),
        ("patches/ui/banner.toml", BANNER),
    ]
}

#[test]
fn load_brings_in_the_patches_of_an_included_file_as_public_leaves() {
    let (_fx, set) = tree_ok(&include(&["net.toml"]), &[("net.toml", NET)]);

    assert_eq!(patch_names(&set), ["timeout", "keepalive"]);
    assert_eq!(public_names(&set), ["timeout", "keepalive"]);
}

#[test]
fn load_marks_the_leaves_of_a_single_file_public() {
    let (_fx, set) = load_ok(&file(&[leaf("a"), leaf("b")]));

    assert_eq!(public_names(&set), ["a", "b"]);
}

#[test]
fn load_locates_an_included_patch_in_its_own_file() {
    let net = format!("# net\n{}", leaf("timeout"));
    let (fx, set) = tree_ok(&include(&["net.toml"]), &[("net.toml", &net)]);

    assert_eq!(
        Some(set.patches()[0].location.clone()),
        location(&path_of(&fx, "net.toml"), 2, 2)
    );
}

#[test]
fn load_locates_an_included_composite_in_its_own_file() {
    let a = file(&[leaf("x"), "# group\n".to_owned(), composite("g", &["x"])]);
    let (fx, set) = tree_ok(&include(&["a.toml"]), &[("a.toml", &a)]);

    let line = a.lines().position(|l| l == "[g]").unwrap() + 1;
    assert_eq!(composite_names(&set), ["g"]);
    assert_eq!(
        Some(set.composites()[0].location.clone()),
        location(&path_of(&fx, "a.toml"), line, 2)
    );
}

#[test]
fn load_lists_own_patches_before_included_ones() {
    let root = format!("{}{}", include(&["a.toml"]), leaf("own"));
    let (_fx, set) = tree_ok(&root, &[("a.toml", &leaf("inc"))]);

    assert_eq!(patch_names(&set), ["own", "inc"]);
}

#[test]
fn load_lists_own_composites_before_included_ones() {
    let root = format!(
        "{}{}",
        include(&["a.toml"]),
        file(&[leaf("x"), composite("c_root", &["x"])])
    );
    let a = file(&[leaf("y"), composite("c_inc", &["y"])]);
    let (_fx, set) = tree_ok(&root, &[("a.toml", &a)]);

    assert_eq!(composite_names(&set), ["c_root", "c_inc"]);
    assert_eq!(leaves_of(&set, "c_inc"), ["y"]);
}

#[test]
fn load_follows_include_entries_in_order_depth_first() {
    let a = format!("{}{}", include(&["c.toml"]), leaf("a"));
    let (_fx, set) = tree_ok(
        &include(&["a.toml", "b.toml"]),
        &[
            ("a.toml", &a),
            ("b.toml", &leaf("b")),
            ("c.toml", &leaf("c")),
        ],
    );

    assert_eq!(patch_names(&set), ["a", "c", "b"]);
}

#[test]
fn load_resolves_an_entry_against_the_dir_of_the_declaring_file() {
    let a = format!("{}{}", include(&["b.toml"]), leaf("a"));
    let (_fx, set) = tree_ok(
        &include(&["sub/a.toml"]),
        &[
            ("sub/a.toml", &a),
            ("sub/b.toml", &leaf("b")),
            ("b.toml", &leaf("decoy")),
        ],
    );

    assert_eq!(patch_names(&set), ["a", "b"]);
}

#[test]
fn load_lists_a_file_included_twice_once() {
    let b = format!("{}{}", include(&["a.toml"]), leaf("b"));
    let (_fx, set) = tree_ok(
        &include(&["a.toml", "b.toml"]),
        &[("a.toml", &leaf("a")), ("b.toml", &b)],
    );

    assert_eq!(patch_names(&set), ["a", "b"]);
}

#[test]
fn load_loads_a_file_reached_by_several_spellings_once() {
    let (_fx, set) = tree_ok(
        &include(&["a.toml", "./a.toml", "./x/../a.toml"]),
        &[("a.toml", &leaf("a")), ("x/keep.txt", "")],
    );

    assert_eq!(patch_names(&set), ["a"]);
}

#[test]
fn load_loads_a_symlink_and_its_target_once() {
    let fx = tree_in(
        FILE_NAME,
        &include(&["link.toml", "a.toml"]),
        &[("a.toml", &leaf("a"))],
    );
    std::os::unix::fs::symlink("a.toml", path_of(&fx, "link.toml")).expect("symlink");

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(patch_names(&set), ["a"]);
}

#[test]
fn load_places_errors_of_a_file_at_its_first_reached_spelling() {
    let a = format!("{}bogus = 1\n", leaf("p"));
    let fx = tree_in(
        FILE_NAME,
        &include(&["link.toml", "a.toml"]),
        &[("a.toml", &a)],
    );
    std::os::unix::fs::symlink("a.toml", path_of(&fx, "link.toml")).expect("symlink");

    let Err(diagnostics) = PatchSet::load(&fx.root) else {
        panic!("expected an unknown key");
    };

    let found = only(&diagnostics);
    assert_located(found, &path_of(&fx, "link.toml"), 4, &[1]);
}

#[test]
fn load_normalises_the_path_of_an_included_file_in_its_diagnostics() {
    let a = format!("{}bogus = 1\n", leaf("p"));
    let (fx, diagnostics) = tree_err(
        &include(&["./x/../sub/a.toml"]),
        &[("sub/a.toml", &a), ("x/keep.txt", "")],
    );

    assert_located(only(&diagnostics), &path_of(&fx, "sub/a.toml"), 4, &[1]);
}

#[test]
fn load_includes_every_toml_file_below_a_dir_in_path_order() {
    let (_fx, set) = tree_ok(
        &include(&["patches"]),
        &[
            ("patches/z.toml", &leaf("z")),
            ("patches/a.toml", &leaf("a")),
            ("patches/m/x.toml", &leaf("x")),
            ("patches/m/n/deep.toml", &leaf("deep")),
        ],
    );

    assert_eq!(patch_names(&set), ["a", "deep", "x", "z"]);
}

#[test]
fn load_skips_files_and_dirs_of_an_included_dir_whose_names_start_with_a_dot() {
    let (_fx, set) = tree_ok(
        &include(&["patches"]),
        &[
            ("patches/.hidden.toml", &leaf("hidden")),
            ("patches/.git/c.toml", &leaf("git")),
            ("patches/a.toml", &leaf("a")),
        ],
    );

    assert_eq!(patch_names(&set), ["a"]);
}

#[test]
fn load_skips_files_of_an_included_dir_without_the_toml_extension() {
    let (_fx, set) = tree_ok(
        &include(&["patches"]),
        &[
            ("patches/notes.txt", "not toml ["),
            ("patches/a.toml.bak", "not toml ["),
            ("patches/a.toml", &leaf("a")),
        ],
    );

    assert_eq!(patch_names(&set), ["a"]);
}

#[test]
fn load_includes_the_own_dir_without_the_declaring_file() {
    let root = format!("{}{}", include(&[""]), leaf("own"));
    let (_fx, set) = tree_ok(&root, &[("a.toml", &leaf("a"))]);

    assert_eq!(patch_names(&set), ["own", "a"]);
}

#[test]
fn load_skips_the_declaring_file_when_an_included_file_includes_its_own_dir() {
    let a = format!("{}{}", include(&[""]), leaf("a"));
    let (_fx, set) = tree_ok(
        &include(&["sub/a.toml"]),
        &[("sub/a.toml", &a), ("sub/b.toml", &leaf("b"))],
    );

    assert_eq!(patch_names(&set), ["a", "b"]);
}

#[test]
fn load_reads_a_file_brought_by_a_dir_and_by_name_once() {
    let (_fx, set) = tree_ok(
        &include(&["sub/a.toml", "sub"]),
        &[("sub/a.toml", &leaf("a")), ("sub/b.toml", &leaf("b"))],
    );

    assert_eq!(patch_names(&set), ["a", "b"]);
}

#[test]
fn load_reports_a_dir_without_toml_files_at_its_entry() {
    let root = include(&["empty"]);
    let (fx, diagnostics) = tree_err(
        &root,
        &[("empty/notes.txt", "x"), ("empty/.hidden.toml", &leaf("h"))],
    );

    let found = only(&diagnostics);
    assert_eq!(found.message, "`empty` holds no `.toml` file");
    assert_in(found, &fx, FILE_NAME, &root, "\"empty\"");
}

#[test]
fn load_reports_its_own_dir_holding_only_itself_as_empty() {
    let root = include(&[""]);
    let (fx, diagnostics) = tree_err(&root, &[]);

    let found = only(&diagnostics);
    assert!(
        found.message.ends_with("holds no `.toml` file"),
        "{}",
        found.message
    );
    assert_in(found, &fx, FILE_NAME, &root, "\"\"");
}

#[test]
fn load_reports_a_missing_dir_as_unreadable() {
    let root = include(&["nowhere"]);
    let (fx, diagnostics) = tree_err(&root, &[]);

    let found = only(&diagnostics);
    assert!(
        found.message.starts_with("cannot read `nowhere`: "),
        "{}",
        found.message
    );
    assert_in(found, &fx, FILE_NAME, &root, "\"nowhere\"");
}

#[test]
fn load_reports_a_missing_included_file_at_its_entry() {
    let root = include(&["a.toml", "missing.toml"]);
    let (fx, diagnostics) = tree_err(&root, &[("a.toml", &leaf("a"))]);

    let found = only(&diagnostics);
    assert!(
        found.message.starts_with("cannot read `missing.toml`: "),
        "{}",
        found.message
    );
    assert_in(found, &fx, FILE_NAME, &root, "\"missing.toml\"");
}

#[test]
fn load_names_a_missing_file_relative_to_the_root_dir() {
    let a = format!("{}{}", include(&["gone.toml"]), leaf("a"));
    let (fx, diagnostics) = tree_err(&include(&["sub/a.toml"]), &[("sub/a.toml", &a)]);

    let found = only(&diagnostics);
    assert!(
        found.message.starts_with("cannot read `sub/gone.toml`: "),
        "{}",
        found.message
    );
    assert_in(found, &fx, "sub/a.toml", &a, "\"gone.toml\"");
}

#[test]
fn load_reports_a_missing_rename_target_file_at_its_value() {
    let root = "include = [\n    { x = \"gone.toml::p\" },\n]\n";
    let (fx, diagnostics) = tree_err(root, &[]);

    let found = only(&diagnostics);
    assert!(
        found.message.starts_with("cannot read `gone.toml`: "),
        "{}",
        found.message
    );
    assert_in(found, &fx, FILE_NAME, root, "\"gone.toml::p\"");
}

#[test]
fn load_reports_a_missing_file_of_a_qualified_child_at_its_entry() {
    let root = composite("c", &["gone.toml::p"]);
    let (fx, diagnostics) = tree_err(&root, &[]);

    let found = only(&diagnostics);
    assert!(
        found.message.starts_with("cannot read `gone.toml`: "),
        "{}",
        found.message
    );
    assert_at_entry(found, &fx.root, &root, "c", "gone.toml::p");
}

#[test]
fn load_reports_a_link_error_without_building_any_patch() {
    let root = format!(
        "{}[bad]\nsignature = \"4\"\ndata = \"02\"\n",
        include(&["gone.toml"])
    );
    let (_fx, diagnostics) = tree_err(&root, &[]);

    let found = only(&diagnostics);
    assert!(found.message.starts_with("cannot read `gone.toml`: "));
}

#[test]
fn load_places_a_config_error_of_an_included_file_in_that_file() {
    let a = format!("{}bogus = 1\n", leaf("p"));
    let (fx, diagnostics) = tree_err(&include(&["a.toml"]), &[("a.toml", &a)]);

    assert_located(only(&diagnostics), &path_of(&fx, "a.toml"), 4, &[1]);
}

#[test]
fn load_places_a_toml_syntax_error_of_an_included_file_in_that_file() {
    let (fx, diagnostics) = tree_err(&include(&["a.toml"]), &[("a.toml", "\n[p\n")]);

    let found = only(&diagnostics);
    let place = found
        .location
        .as_ref()
        .unwrap_or_else(|| panic!("no location: {found:?}"));
    assert_eq!(place.path, path_of(&fx, "a.toml"));
    assert_eq!(place.line, 2, "{found:?}");
}

#[test]
fn load_reports_the_config_errors_of_every_included_file() {
    let broken = format!("{}bogus = 1\n", leaf("p"));
    let (fx, diagnostics) = tree_err(
        &include(&["a.toml", "b.toml"]),
        &[("a.toml", &broken), ("b.toml", &broken)],
    );

    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    let mut paths: Vec<_> = diagnostics
        .iter()
        .map(|d| d.location.as_ref().expect("a location").path.clone())
        .collect();
    paths.sort();
    assert_eq!(paths, [path_of(&fx, "a.toml"), path_of(&fx, "b.toml")]);
}

#[test]
fn load_reports_a_config_error_of_a_file_reached_only_by_a_qualified_child() {
    let x = format!("{}bogus = 1\n", leaf("p"));
    let (fx, diagnostics) = tree_err(&composite("c", &["x.toml::p"]), &[("x.toml", &x)]);

    assert_located(only(&diagnostics), &path_of(&fx, "x.toml"), 4, &[1]);
}

#[test]
fn load_reports_a_link_error_of_a_file_reached_only_by_a_qualified_child() {
    let x = format!("{}{}", include(&["gone.toml"]), leaf("p"));
    let (fx, diagnostics) = tree_err(&composite("c", &["x.toml::p"]), &[("x.toml", &x)]);

    let found = only(&diagnostics);
    assert!(
        found.message.starts_with("cannot read `gone.toml`: "),
        "{}",
        found.message
    );
    assert_in(found, &fx, "x.toml", &x, "\"gone.toml\"");
}

#[test]
fn load_reports_a_two_file_include_cycle_once_at_the_closing_entry() {
    let b = include(&["a.toml"]);
    let (fx, diagnostics) = tree_err(
        &include(&["a.toml"]),
        &[("a.toml", &include(&["b.toml"])), ("b.toml", &b)],
    );

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        "includes form a cycle: a.toml → b.toml → a.toml"
    );
    assert_in(found, &fx, "b.toml", &b, "\"a.toml\"");
}

#[test]
fn load_reports_an_include_cycle_through_the_root() {
    let a = include(&["patches.toml"]);
    let (fx, diagnostics) = tree_err(&include(&["a.toml"]), &[("a.toml", &a)]);

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        "includes form a cycle: patches.toml → a.toml → patches.toml"
    );
    assert_in(found, &fx, "a.toml", &a, "\"patches.toml\"");
}

#[test]
fn load_reports_a_file_that_includes_itself() {
    let a = include(&["a.toml"]);
    let (fx, diagnostics) = tree_err(&include(&["a.toml"]), &[("a.toml", &a)]);

    let found = only(&diagnostics);
    assert_eq!(found.message, "includes form a cycle: a.toml → a.toml");
    assert_in(found, &fx, "a.toml", &a, "\"a.toml\"");
}

#[test]
fn load_reports_a_three_file_include_cycle_once() {
    let c = include(&["a.toml"]);
    let (fx, diagnostics) = tree_err(
        &include(&["a.toml"]),
        &[
            ("a.toml", &include(&["b.toml"])),
            ("b.toml", &include(&["c.toml"])),
            ("c.toml", &c),
        ],
    );

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        "includes form a cycle: a.toml → b.toml → c.toml → a.toml"
    );
    assert_in(found, &fx, "c.toml", &c, "\"a.toml\"");
}

#[test]
fn load_reports_each_of_two_include_cycles_once() {
    let (_fx, diagnostics) = tree_err(
        &include(&["a.toml", "c.toml"]),
        &[
            ("a.toml", &include(&["b.toml"])),
            ("b.toml", &include(&["a.toml"])),
            ("c.toml", &include(&["d.toml"])),
            ("d.toml", &include(&["c.toml"])),
        ],
    );

    let messages = sorted(diagnostics.iter().map(|d| d.message.as_str()).collect());
    assert_eq!(
        messages,
        [
            "includes form a cycle: a.toml → b.toml → a.toml",
            "includes form a cycle: c.toml → d.toml → c.toml",
        ]
    );
}

#[test]
fn load_reports_a_rename_that_closes_an_include_cycle() {
    let a = "include = [\n    { r = \"patches.toml::p\" },\n]\n";
    let root = format!("{}{}", include(&["a.toml"]), leaf("p"));
    let (fx, diagnostics) = tree_err(&root, &[("a.toml", a)]);

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        "includes form a cycle: patches.toml → a.toml → patches.toml"
    );
    assert_in(found, &fx, "a.toml", a, "\"patches.toml::p\"");
}

#[test]
fn load_reports_an_include_cycle_through_an_included_dir() {
    let a = include(&["../patches.toml"]);
    let (fx, diagnostics) = tree_err(&include(&["sub"]), &[("sub/a.toml", &a)]);

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        "includes form a cycle: patches.toml → sub/a.toml → patches.toml"
    );
    assert_in(found, &fx, "sub/a.toml", &a, "\"../patches.toml\"");
}

#[test]
fn load_does_not_count_qualified_children_as_include_edges() {
    let root = format!("{}{}", include(&["a.toml"]), leaf("p"));
    let a = file(&[leaf("q"), composite("g", &["patches.toml::p"])]);
    let (_fx, set) = tree_ok(&root, &[("a.toml", &a)]);

    assert_eq!(patch_names(&set), ["p", "q"]);
    assert_eq!(leaves_of(&set, "g"), ["p"]);
}

#[test]
fn load_resolves_an_included_files_paths_against_the_bases_it_inherits() {
    let root = format!("rules = \"r\"\ndata = \"d\"\n{}", include(&["sub/a.toml"]));
    let a = "[p]\nsignature = \"@one.yar\"\ndata = \"@blob.bin\"\n";
    let fx = tree_in(FILE_NAME, &root, &[("sub/a.toml", a)]);
    put(&fx, "r/one.yar", ONE.as_bytes());
    put(&fx, "d/blob.bin", &BLOB);

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(data_of(&set), [BLOB.to_vec()]);
    assert!(rule_finds(&set, "p", &[0x00, 0x01, 0x02]));
    assert_eq!(
        files_after_root(&fx, &set),
        sorted(vec![
            path_of(&fx, "d/blob.bin"),
            path_of(&fx, "r/one.yar"),
            path_of(&fx, "sub/a.toml"),
        ])
    );
}

#[test]
fn load_resolves_paths_against_the_files_own_dir_when_no_file_sets_a_base() {
    let fx = tree_in(
        FILE_NAME,
        &include(&["sub/a.toml"]),
        &[("sub/a.toml", &patch_using("data", "\"@blob.bin\""))],
    );
    put(&fx, "sub/blob.bin", &BLOB);
    put(&fx, "blob.bin", &[0xbb]);

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(data_of(&set), [BLOB.to_vec()]);
}

#[test]
fn load_resolves_paths_against_the_own_dir_of_a_file_included_through_a_file_without_settings() {
    let a = format!("{}{}", include(&["deep/b.toml"]), leaf("a"));
    let fx = tree_in(
        FILE_NAME,
        &include(&["sub/a.toml"]),
        &[
            ("sub/a.toml", &a),
            ("sub/deep/b.toml", &patch_using("data", "\"@blob.bin\"")),
        ],
    );
    put(&fx, "sub/deep/blob.bin", &BLOB);
    put(&fx, "sub/blob.bin", &[0xaa]);
    put(&fx, "blob.bin", &[0xbb]);

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(data_of(&set)[1], BLOB.to_vec());
}

#[test]
fn load_reports_a_file_reached_with_and_without_an_inherited_base() {
    let y = format!("data = \"two\"\n{}", include(&["../x.toml"]));
    let (fx, diagnostics) = tree_err(
        &include(&["x.toml", "sub/y.toml"]),
        &[
            ("x.toml", &patch_using("data", "\"@blob.bin\"")),
            ("sub/y.toml", &y),
        ],
    );

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        base_conflict("x.toml", "data", "patches.toml", "sub/y.toml")
    );
    assert_in(found, &fx, "sub/y.toml", &y, "\"../x.toml\"");
}

#[test]
fn load_follows_no_link_of_a_file_with_config_errors() {
    let a = format!("{}{}bogus = 1\n", include(&["gone.toml"]), leaf("p"));
    let (fx, diagnostics) = tree_err(&include(&["a.toml"]), &[("a.toml", &a)]);

    let found = only(&diagnostics);
    assert_exactly_at(found, &fx, "a.toml", &a, "bogus");
}

#[test]
fn load_locates_a_renamed_patch_at_its_rename_key() {
    let root = "include = [\n    { n = \"a.toml::p\" },\n]\n";
    let (fx, set) = tree_ok(root, &[("a.toml", &leaf("p"))]);

    let (line, column) = at_fragment(root, "n =");
    assert_eq!(
        Some(set.patches()[0].location.clone()),
        location(&fx.root, line, column)
    );
}

#[test]
fn load_locates_a_renamed_composite_at_its_rename_key() {
    let root = "include = [\n    { both = \"x.toml::g\" },\n]\n";
    let x = file(&[leaf("p"), composite("g", &["p"])]);
    let (fx, set) = tree_ok(root, &[("x.toml", &x)]);

    let (line, column) = at_fragment(root, "both =");
    assert_eq!(
        Some(set.composites()[0].location.clone()),
        location(&fx.root, line, column)
    );
}

#[test]
fn load_resolves_paths_against_a_files_own_setting_relative_to_it() {
    let a = format!("data = \"own\"\n{}", patch_using("data", "\"@blob.bin\""));
    let fx = tree_in(
        FILE_NAME,
        &format!("data = \"d\"\n{}", include(&["sub/a.toml"])),
        &[("sub/a.toml", &a)],
    );
    put(&fx, "sub/own/blob.bin", &BLOB);
    put(&fx, "d/blob.bin", &[0xaa]);
    put(&fx, "own/blob.bin", &[0xbb]);

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(data_of(&set), [BLOB.to_vec()]);
}

#[test]
fn load_passes_a_files_own_setting_down_to_its_includes() {
    let a = format!("data = \"own\"\n{}", include(&["b.toml"]));
    let fx = tree_in(
        FILE_NAME,
        &include(&["sub/a.toml"]),
        &[
            ("sub/a.toml", &a),
            ("sub/b.toml", &patch_using("data", "\"@blob.bin\"")),
        ],
    );
    put(&fx, "sub/own/blob.bin", &BLOB);
    put(&fx, "blob.bin", &[0xaa]);
    put(&fx, "sub/blob.bin", &[0xbb]);

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(data_of(&set), [BLOB.to_vec()]);
}

#[test]
fn load_passes_bases_to_a_file_reached_by_a_qualified_child() {
    let root = format!("data = \"d\"\n{}", composite("c", &["x.toml::p"]));
    let fx = tree_in(
        FILE_NAME,
        &root,
        &[("x.toml", &patch_using("data", "\"@blob.bin\""))],
    );
    put(&fx, "d/blob.bin", &BLOB);
    put(&fx, "blob.bin", &[0xaa]);

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(data_of(&set), [BLOB.to_vec()]);
}

#[test]
fn load_passes_bases_to_a_rename_target() {
    let root = "data = \"d\"\ninclude = [{ q = \"x.toml::p\" }]\n";
    let fx = tree_in(
        FILE_NAME,
        root,
        &[("x.toml", &patch_using("data", "\"@blob.bin\""))],
    );
    put(&fx, "d/blob.bin", &BLOB);
    put(&fx, "blob.bin", &[0xaa]);

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(patch_names(&set), ["q"]);
    assert_eq!(data_of(&set), [BLOB.to_vec()]);
}

/// A root setting `setting = "one"` and `sub/y.toml` setting `setting = "two"` both include
/// `x.toml`, which leaves it unset; returns the fixture and the source of `sub/y.toml`.
fn two_bases(setting: &str, x: &str) -> (Fixture, String) {
    let y = format!("{setting} = \"two\"\n{}", include(&["../x.toml"]));
    let root = format!(
        "{setting} = \"one\"\n{}",
        include(&["x.toml", "sub/y.toml"])
    );
    let fx = tree_in(FILE_NAME, &root, &[("x.toml", x), ("sub/y.toml", &y)]);
    (fx, y)
}

#[test]
fn load_reports_a_file_inheriting_two_bases_it_resolves_a_path_through() {
    let cases = [
        ("signature", "rules", patch_using("signature", "\"@f\"")),
        ("data", "data", patch_using("data", "\"@f\"")),
        ("asm", "data", patch_using("asm", "\"@f\"")),
        (
            "expect",
            "data",
            "[p]\nsignature = \"01\"\nexpect = \"@f\"\ndata = \"01\"\n".to_owned(),
        ),
    ];
    for (key, setting, x) in cases {
        let (fx, y) = two_bases(setting, &x);

        let diagnostics = PatchSet::load(&fx.root)
            .err()
            .unwrap_or_else(|| panic!("{key}: loaded"));
        let found = only(&diagnostics);
        assert_eq!(
            found.message,
            base_conflict("x.toml", setting, "patches.toml", "sub/y.toml"),
            "{key}"
        );
        assert_in(found, &fx, "sub/y.toml", &y, "\"../x.toml\"");
    }
}

#[test]
fn load_accepts_two_bases_for_a_file_that_resolves_nothing_through_them() {
    let (fx, _) = two_bases("data", &leaf("p"));

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));
    assert_eq!(patch_names(&set), ["p"]);
}

#[test]
fn load_accepts_two_bases_for_a_file_that_sets_the_setting_itself() {
    let x = format!("data = \"mine\"\n{}", patch_using("data", "\"@blob.bin\""));
    let y = format!("data = \"two\"\n{}", include(&["../x.toml"]));
    let fx = tree_in(
        FILE_NAME,
        &format!("data = \"one\"\n{}", include(&["x.toml", "sub/y.toml"])),
        &[("x.toml", &x), ("sub/y.toml", &y)],
    );
    put(&fx, "mine/blob.bin", &BLOB);

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(data_of(&set), [BLOB.to_vec()]);
}

#[test]
fn load_accepts_two_bases_for_a_setting_the_file_does_not_use() {
    let (fx, _) = two_bases("rules", &patch_using("data", "\"@blob.bin\""));
    put(&fx, "blob.bin", &BLOB);

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(data_of(&set), [BLOB.to_vec()]);
}

#[test]
fn load_compares_inherited_bases_by_the_dir_they_name() {
    let y = format!("data = \"../d\"\n{}", include(&["../x.toml"]));
    let fx = tree_in(
        FILE_NAME,
        &format!("data = \"d\"\n{}", include(&["x.toml", "sub/y.toml"])),
        &[
            ("x.toml", &patch_using("data", "\"@blob.bin\"")),
            ("sub/y.toml", &y),
        ],
    );
    put(&fx, "d/blob.bin", &BLOB);

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(data_of(&set), [BLOB.to_vec()]);
}

#[test]
fn load_reports_a_base_conflict_brought_by_a_qualified_child() {
    let root = format!(
        "{}{}",
        include(&["sub/y.toml"]),
        composite("c", &["x.toml::p"])
    );
    let y = format!("data = \"two\"\n{}", include(&["../x.toml"]));
    let (fx, diagnostics) = tree_err(
        &root,
        &[
            ("sub/y.toml", &y),
            ("x.toml", &patch_using("data", "\"@f\"")),
        ],
    );

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        base_conflict("x.toml", "data", "sub/y.toml", "patches.toml")
    );
    assert_at_entry(found, &fx.root, &root, "c", "x.toml::p");
}

#[test]
fn load_gives_the_rust_set_of_files_dirs_and_renames() {
    let (_fx, set) = tree_ok(IMPORTS_ROOT, &imports_files());

    assert_eq!(
        sorted(public_names(&set)),
        [
            "keepalive",
            "legacy_timeout",
            "startup_banner",
            "timeout",
            "v1_handshake",
            "verbose"
        ]
    );
    assert!(private_names(&set).is_empty(), "{:?}", private_names(&set));
    assert_eq!(
        sorted(composite_names(&set)),
        ["all_timeouts", "debug_bundle"]
    );
    assert_eq!(
        leaves_of(&set, "all_timeouts"),
        ["timeout", "legacy_timeout"]
    );
    assert_eq!(leaves_of(&set, "debug_bundle"), ["verbose", "timeout"]);
    let v1 = [0x48, 0x89, 0xdf, 0xbf, 0x00, 0x10, 0x00, 0x00];
    let net = [0x4c, 0x89, 0xf6, 0xbf, 0x00, 0x10, 0x00, 0x00];
    assert!(rule_finds(&set, "legacy_timeout", &v1));
    assert!(!rule_finds(&set, "legacy_timeout", &net));
    assert!(rule_finds(&set, "timeout", &net));
    assert!(!rule_finds(&set, "timeout", &v1));
}

#[test]
fn load_lists_the_tomls_and_included_dirs_it_read() {
    let (fx, set) = tree_ok(IMPORTS_ROOT, &imports_files());

    assert_eq!(
        files_after_root(&fx, &set),
        sorted(vec![
            path_of(&fx, "net.toml"),
            path_of(&fx, "net-v1.toml"),
            path_of(&fx, "patches"),
            path_of(&fx, "patches/log.toml"),
            path_of(&fx, "patches/ui/banner.toml"),
        ])
    );
}

#[test]
fn load_reports_a_clash_of_two_included_files_without_a_rename() {
    let root = IMPORTS_ROOT.replace("    { legacy_timeout = \"net-v1.toml::timeout\" },\n", "");
    let (fx, diagnostics) = tree_err(&root, &imports_files());

    let clashes: Vec<_> = diagnostics
        .iter()
        .filter(|d| d.message.starts_with("patch `timeout` is in"))
        .collect();
    assert_eq!(clashes.len(), 1, "{diagnostics:?}");
    assert_eq!(
        clashes[0].message,
        clash("timeout", "net.toml", "net-v1.toml", "net-v1.toml::timeout")
    );
    assert_in(clashes[0], &fx, FILE_NAME, &root, "\"net-v1.toml\"");
}

const DUP_A: &str = "[timeout]\nsignature = \"bf 00 10 00 00\"\ndata = \"bf 00 40 00 00\"\n";
const DUP_B: &str = "[timeout]\nsignature = \"bf 00 20 00 00\"\ndata = \"bf 00 40 00 00\"\n";

#[test]
fn load_reports_a_clash_at_the_entry_bringing_the_second_patch() {
    let root = include(&["dup-a.toml", "dup-b.toml"]);
    let (fx, diagnostics) = tree_err(&root, &[("dup-a.toml", DUP_A), ("dup-b.toml", DUP_B)]);

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        clash("timeout", "dup-a.toml", "dup-b.toml", "dup-b.toml::timeout")
    );
    assert_in(found, &fx, FILE_NAME, &root, "\"dup-b.toml\"");
}

#[test]
fn load_reports_a_clash_with_an_own_patch_at_the_include_entry() {
    let root = format!("{}{}", include(&["a.toml"]), leaf("timeout"));
    let (fx, diagnostics) = tree_err(&root, &[("a.toml", &leaf("timeout"))]);

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        clash("timeout", "patches.toml", "a.toml", "a.toml::timeout")
    );
    assert_in(found, &fx, FILE_NAME, &root, "\"a.toml\"");
}

#[test]
fn load_names_the_directly_included_file_in_the_rename_hint_of_a_clash() {
    let root = include(&["a.toml", "b.toml"]);
    let (fx, diagnostics) = tree_err(
        &root,
        &[
            ("a.toml", &leaf("x")),
            ("b.toml", &include(&["deep/c.toml"])),
            ("deep/c.toml", &leaf("x")),
        ],
    );

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        clash("x", "a.toml", "deep/c.toml", "b.toml::x")
    );
    assert_in(found, &fx, FILE_NAME, &root, "\"b.toml\"");
}

#[test]
fn load_reports_a_clash_of_two_files_of_one_dir_at_the_dir_entry() {
    let root = include(&["dir"]);
    let (fx, diagnostics) = tree_err(
        &root,
        &[("dir/a.toml", &leaf("x")), ("dir/b.toml", &leaf("x"))],
    );

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        clash("x", "dir/a.toml", "dir/b.toml", "dir/b.toml::x")
    );
    assert_in(found, &fx, FILE_NAME, &root, "\"dir\"");
}

#[test]
fn load_reports_a_clash_inside_an_included_file_in_that_file() {
    let s = include(&["a.toml", "b.toml"]);
    let (fx, diagnostics) = tree_err(
        &include(&["sub/s.toml"]),
        &[
            ("sub/s.toml", &s),
            ("sub/a.toml", &leaf("x")),
            ("sub/b.toml", &leaf("x")),
        ],
    );

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        clash("x", "sub/a.toml", "sub/b.toml", "b.toml::x")
    );
    assert_in(found, &fx, "sub/s.toml", &s, "\"b.toml\"");
}

#[test]
fn load_reports_a_name_clashing_three_ways_once() {
    let root = include(&["a.toml", "b.toml", "c.toml"]);
    let (fx, diagnostics) = tree_err(
        &root,
        &[
            ("a.toml", &leaf("x")),
            ("b.toml", &leaf("x")),
            ("c.toml", &leaf("x")),
        ],
    );

    let found = only(&diagnostics);
    assert_eq!(found.message, clash("x", "a.toml", "b.toml", "b.toml::x"));
    assert_in(found, &fx, FILE_NAME, &root, "\"b.toml\"");
}

#[test]
fn load_lets_a_rename_resolve_a_clash() {
    let root = "include = [\n    \"dup-a.toml\",\n    \"dup-b.toml\",\n    { b_timeout = \"dup-b.toml::timeout\" },\n]\n";
    let (_fx, set) = tree_ok(root, &[("dup-a.toml", DUP_A), ("dup-b.toml", DUP_B)]);

    assert_eq!(sorted(public_names(&set)), ["b_timeout", "timeout"]);
    assert!(rule_finds(&set, "timeout", &[0xbf, 0x00, 0x10, 0x00, 0x00]));
    assert!(rule_finds(
        &set,
        "b_timeout",
        &[0xbf, 0x00, 0x20, 0x00, 0x00]
    ));
}

#[test]
fn load_imports_only_the_renamed_patch_of_a_rename_target() {
    let root = "include = [{ n = \"a.toml::p\" }]\n";
    let (_fx, set) = tree_ok(root, &[("a.toml", &file(&[leaf("p"), leaf("q")]))]);

    assert_eq!(patch_names(&set), ["n"]);
    assert!(set.patches()[0].public);
}

#[test]
fn load_hides_the_original_name_of_a_renamed_patch() {
    let root = "include = [\"a.toml\", { n = \"a.toml::p\" }]\n";
    let (_fx, set) = tree_ok(root, &[("a.toml", &file(&[leaf("p"), leaf("q")]))]);

    assert_eq!(sorted(public_names(&set)), ["n", "q"]);
}

#[test]
fn load_reports_a_composite_naming_a_renamed_patch_by_its_original_name() {
    let root = format!(
        "include = [\"a.toml\", {{ n = \"a.toml::p\" }}]\n{}",
        composite("c", &["p"])
    );
    let (fx, diagnostics) = tree_err(&root, &[("a.toml", &leaf("p"))]);

    let found = only(&diagnostics);
    assert_eq!(found.message, "unknown patch `p`");
    assert_at_entry(found, &fx.root, &root, "c", "p");
}

#[test]
fn load_lets_a_composite_name_a_renamed_patch_by_its_new_name() {
    let root = format!(
        "include = [{{ n = \"a.toml::p\" }}]\n{}",
        composite("c", &["n"])
    );
    let (_fx, set) = tree_ok(&root, &[("a.toml", &leaf("p"))]);

    assert_eq!(leaves_of(&set, "c"), ["n"]);
}

#[test]
fn load_renames_a_patch_the_target_file_includes() {
    let root = "include = [{ n = \"a.toml::p\" }]\n";
    let (_fx, set) = tree_ok(
        root,
        &[("a.toml", &include(&["b.toml"])), ("b.toml", &leaf("p"))],
    );

    assert_eq!(patch_names(&set), ["n"]);
}

#[test]
fn load_reports_a_patch_renamed_twice_in_one_file() {
    let root = "include = [\n    { x = \"a.toml::p\" },\n    { y = \"a.toml::p\" },\n]\n";
    let (fx, diagnostics) = tree_err(root, &[("a.toml", &leaf("p"))]);

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        "patch `p` of `a.toml` is renamed twice: `x` and `y`"
    );
    assert_exactly_at(found, &fx, FILE_NAME, root, "y =");
}

#[test]
fn load_reports_a_rename_clashing_with_an_own_patch() {
    let root = format!(
        "include = [\n    {{ p = \"a.toml::q\" }},\n]\n{}",
        leaf("p")
    );
    let (fx, diagnostics) = tree_err(&root, &[("a.toml", &leaf("q"))]);

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        clash("p", "patches.toml", "a.toml", "a.toml::q")
    );
    assert_exactly_at(found, &fx, FILE_NAME, &root, "p =");
}

#[test]
fn load_reports_a_rename_of_an_unknown_patch_at_its_value() {
    let root = "include = [{ n = \"a.toml::nope\" }]\n";
    let (fx, diagnostics) = tree_err(root, &[("a.toml", &leaf("p"))]);

    let found = only(&diagnostics);
    assert_eq!(found.message, "no patch `nope` in `a.toml`");
    assert_in(found, &fx, FILE_NAME, root, "\"a.toml::nope\"");
}

#[test]
fn load_reports_a_qualified_child_naming_no_patch_at_its_entry() {
    let root = composite("c", &["a.toml::nope"]);
    let (fx, diagnostics) = tree_err(&root, &[("a.toml", &leaf("p"))]);

    let found = only(&diagnostics);
    assert_eq!(found.message, "no patch `nope` in `a.toml`");
    assert_at_entry(found, &fx.root, &root, "c", "a.toml::nope");
}

#[test]
fn load_names_the_file_of_an_unknown_qualified_child_relative_to_the_root_dir() {
    let s = composite("g", &["x.toml::nope"]);
    let (fx, diagnostics) = tree_err(
        &include(&["sub/s.toml"]),
        &[("sub/s.toml", &s), ("sub/x.toml", &leaf("p"))],
    );

    let found = only(&diagnostics);
    assert_eq!(found.message, "no patch `nope` in `sub/x.toml`");
    assert_in(found, &fx, "sub/s.toml", &s, "\"x.toml::nope\"");
}

#[test]
fn load_resolves_bare_children_in_their_own_files_set() {
    let root = format!("{}{}", include(&["a.toml"]), leaf("r"));
    let a = file(&[leaf("x"), composite("g", &["x", "r"])]);
    let (fx, diagnostics) = tree_err(&root, &[("a.toml", &a)]);

    let found = only(&diagnostics);
    assert_eq!(found.message, "unknown patch `r`");
    assert_in(found, &fx, "a.toml", &a, "\"r\"");
}

#[test]
fn load_resolves_bare_children_through_the_files_own_includes() {
    let log = format!(
        "{}{}",
        include(&["../net.toml"]),
        file(&[leaf("verbose"), composite("debug", &["verbose", "timeout"])])
    );
    let (_fx, set) = tree_ok(
        &include(&["sub/log.toml"]),
        &[("sub/log.toml", &log), ("net.toml", &leaf("timeout"))],
    );

    assert_eq!(leaves_of(&set, "debug"), ["verbose", "timeout"]);
    assert_eq!(public_names(&set), ["verbose", "timeout"]);
}

#[test]
fn load_reports_a_composite_cycle_across_files() {
    let root = composite("y", &["a.toml::x"]);
    let a = composite("x", &["patches.toml::y"]);
    let (fx, diagnostics) = tree_err(&root, &[("a.toml", &a)]);

    let found = only(&diagnostics);
    let path = cycle_path(found);
    if path == ["y", "x", "y"] {
        assert_in(found, &fx, "a.toml", &a, "\"patches.toml::y\"");
    } else {
        assert_eq!(path, ["x", "y", "x"]);
        assert_in(found, &fx, FILE_NAME, &root, "\"a.toml::x\"");
    }
}

#[test]
fn load_builds_composites_over_included_and_referenced_patches() {
    let fixes = "\
[client_limit]
[client_limit.arm64]
address = 0x100004a3c
expect  = \"1f fd 00 71\"
data    = \"1f 01 01 71\"
[client_limit.x86_64]
address = 0x100003f10
expect  = \"83 f8 3f\"
data    = \"83 f8 40\"

[retry_limit]
arch      = \"arm64\"
segment   = \"__TEXT,__text\"
signature = \"61 00 80 52 ?? ?? ?? 9?\"
data      = \"41 01 80 52\"

[upstream_timeout]
arch      = \"x86_64\"
segment   = \"__TEXT,__text\"
signature = \"4c 89 f6 bf 00 10 00 00\"
offset    = 3
data      = \"bf 00 40 00 00\"
";
    let logging = "\
[verbose_logs]
segment = \"__TEXT,__text\"

[verbose_logs.arm64]
signature = \"08 ?? ?? ?? 08 ?? ?? 39 1f 05 00 71 e0 97 9f 1a c0 03 5f d6\"
asm       = \"mov w0, #1\\nret\"

[verbose_logs.x86_64]
signature = \"55 48 89 e5 0f b6 47 ?? 3c 01 0f 97 c0 5d c3\"
asm       = \"mov eax, 1\\nret\"
";
    let experimental = "\
[pool_limit]
arch      = \"x86_64\"
segment   = \"__TEXT,__text\"
signature = \"83 f8 10 0f 8d ?? ?? ?? ??\"
data      = \"83 f8 40\"
";
    let root = "\
include = [\"fixes.toml\", \"logging.toml\"]

[hotfix_2_3_1]
description = \"Everything shipped in hotfix 2.3.1\"
patches     = [\"client_limit\", \"retry_limit\", \"verbose_logs\"]

[hotfix_2_3_2]
description = \"2.3.1 plus the upstream timeout and the new pool limit\"
patches     = [\"hotfix_2_3_1\", \"upstream_timeout\", \"experimental.toml::pool_limit\"]
";
    let (fx, set) = tree_ok(
        root,
        &[
            ("fixes.toml", fixes),
            ("logging.toml", logging),
            ("experimental.toml", experimental),
        ],
    );

    assert_eq!(
        public_names(&set),
        [
            "client_limit",
            "retry_limit",
            "upstream_timeout",
            "verbose_logs"
        ]
    );
    assert_eq!(private_names(&set), ["experimental.toml::pool_limit"]);
    assert_eq!(composite_names(&set), ["hotfix_2_3_1", "hotfix_2_3_2"]);
    assert_eq!(
        leaves_of(&set, "hotfix_2_3_1"),
        ["client_limit", "retry_limit", "verbose_logs"]
    );
    assert_eq!(
        leaves_of(&set, "hotfix_2_3_2"),
        [
            "client_limit",
            "retry_limit",
            "verbose_logs",
            "upstream_timeout",
            "experimental.toml::pool_limit"
        ]
    );
    assert_eq!(
        patch_named(&set, "verbose_logs").variants[0].data,
        ARM64_MOV_RET
    );
    assert_eq!(
        files_after_root(&fx, &set),
        sorted(vec![
            path_of(&fx, "experimental.toml"),
            path_of(&fx, "fixes.toml"),
            path_of(&fx, "logging.toml"),
        ])
    );
}

#[test]
fn load_resolves_settings_dirs_and_rule_picks_across_included_files() {
    let root = "rules   = \"rules\"\ndata    = \"data\"\ninclude = [\"net.toml\", \"patches\"]\n";
    let net = "\
[upstream_timeout]
arch      = \"x86_64\"
segment   = \"__TEXT,__text\"
signature = \"@net/upstream.yar\"
offset    = 0x10
expect    = \"bf 00 10 00 00\"
data      = \"bf 00 40 00 00\"
";
    let log = "\
[verbose_logs_arm64]
arch      = \"arm64\"
segment   = \"__TEXT,__text\"
signature = \"@log/verbosity.yar::log_is_verbose_arm64\"
asm       = \"@asm/verbose_arm64.s\"
";
    let banner = "\
[startup_banner]
segment   = \"__TEXT,__cstring\"
signature = { text = \"acme-relay 2.3 (c) Acme\" }
data      = \"@banner.txt\"
";
    let verbosity = "\
rule log_is_verbose_arm64 { strings: $fn = { 08 ?? ?? ?? 08 ?? ?? 39 1f 05 00 71 e0 97 9f 1a c0 03 5f d6 } condition: $fn }
rule log_is_verbose_x86_64 { strings: $fn = { 55 48 89 e5 0f b6 47 ?? 3c 01 0f 97 c0 5d c3 } condition: $fn }
";
    let upstream = "rule upstream_timeout_x86_64 { strings: $a = { 48 8b 7b 10 e8 ?? ?? ?? ?? 85 c0 75 ?? 4c 89 f6 bf 00 10 00 00 } condition: $a }\n";
    let (fx, set) = tree_ok(
        root,
        &[
            ("net.toml", net),
            ("patches/log.toml", log),
            ("patches/ui/banner.toml", banner),
            ("rules/log/verbosity.yar", verbosity),
            ("rules/net/upstream.yar", upstream),
            ("data/asm/verbose_arm64.s", "    mov w0, #1\n    ret\n"),
            ("data/banner.txt", "acme-relay 2.3 hotfix 1"),
        ],
    );

    assert_eq!(
        patch_names(&set),
        ["upstream_timeout", "verbose_logs_arm64", "startup_banner"]
    );
    assert_eq!(
        data_of(&set),
        [
            vec![0xbf, 0x00, 0x40, 0x00, 0x00],
            ARM64_MOV_RET.to_vec(),
            b"acme-relay 2.3 hotfix 1".to_vec(),
        ]
    );
    let verbose = [
        0x08, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x39, 0x1f, 0x05, 0x00, 0x71, 0xe0, 0x97, 0x9f,
        0x1a, 0xc0, 0x03, 0x5f, 0xd6,
    ];
    assert!(rule_finds(&set, "verbose_logs_arm64", &verbose));
    assert_eq!(
        files_after_root(&fx, &set),
        sorted(vec![
            path_of(&fx, "net.toml"),
            path_of(&fx, "patches"),
            path_of(&fx, "patches/log.toml"),
            path_of(&fx, "patches/ui/banner.toml"),
            path_of(&fx, "rules/net/upstream.yar"),
            path_of(&fx, "rules/log/verbosity.yar"),
            path_of(&fx, "data/asm/verbose_arm64.s"),
            path_of(&fx, "data/banner.txt"),
        ])
    );
}

#[test]
fn load_builds_a_patch_named_only_by_a_qualified_child_as_a_private_leaf() {
    let x = file(&[
        leaf("p"),
        "[broken]\nsignature = \"4\"\ndata = \"02\"\n".to_owned(),
    ]);
    let (_fx, set) = tree_ok(&composite("c", &["x.toml::p"]), &[("x.toml", &x)]);

    assert_eq!(patch_names(&set), ["x.toml::p"]);
    assert!(!set.patches()[0].public);
    assert_eq!(composite_names(&set), ["c"]);
    assert_eq!(leaves_of(&set, "c"), ["x.toml::p"]);
}

#[test]
fn load_locates_a_private_leaf_at_its_definition() {
    let x = format!("# x\n{}", leaf("p"));
    let (fx, set) = tree_ok(&composite("c", &["x.toml::p"]), &[("x.toml", &x)]);

    assert_eq!(
        Some(set.patches()[0].location.clone()),
        location(&path_of(&fx, "x.toml"), 2, 2)
    );
}

#[test]
fn load_names_private_leaves_by_their_path_relative_to_the_root_dir() {
    let s = composite("g", &["y.toml::q", "../x.toml::p"]);
    let (_fx, set) = tree_ok(
        &include(&["sub/s.toml"]),
        &[
            ("sub/s.toml", &s),
            ("sub/y.toml", &leaf("q")),
            ("x.toml", &leaf("p")),
        ],
    );

    assert_eq!(leaves_of(&set, "g"), ["sub/y.toml::q", "x.toml::p"]);
    assert_eq!(sorted(private_names(&set)), ["sub/y.toml::q", "x.toml::p"]);
}

#[test]
fn load_names_a_private_leaf_outside_the_root_dir_with_dot_dot() {
    let fx = tree_in(
        "cfg/patches.toml",
        &composite("c", &["../x.toml::p"]),
        &[("../x.toml", &leaf("p"))],
    );

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(patch_names(&set), ["../x.toml::p"]);
}

#[test]
fn load_names_a_private_leaf_by_its_own_file_and_name() {
    let x = include(&["y.toml"]);
    let (_fx, set) = tree_ok(
        &composite("c", &["x.toml::q"]),
        &[("x.toml", &x), ("y.toml", &leaf("q"))],
    );

    assert_eq!(patch_names(&set), ["y.toml::q"]);
}

#[test]
fn load_lists_public_leaves_before_private_ones() {
    let root = file(&[leaf("a"), composite("c", &["x.toml::p", "a"])]);
    let (_fx, set) = tree_ok(&root, &[("x.toml", &leaf("p"))]);

    assert_eq!(patch_names(&set), ["a", "x.toml::p"]);
    assert_eq!(leaves_of(&set, "c"), ["x.toml::p", "a"]);
}

#[test]
fn load_keeps_a_rust_set_leaf_public_when_a_qualified_child_names_it() {
    let root = format!("{}{}", include(&["x.toml"]), composite("c", &["x.toml::p"]));
    let (_fx, set) = tree_ok(&root, &[("x.toml", &leaf("p"))]);

    assert_eq!(patch_names(&set), ["p"]);
    assert!(set.patches()[0].public);
    assert_eq!(leaves_of(&set, "c"), ["p"]);
}

#[test]
fn load_lists_a_private_leaf_reached_by_two_composites_once() {
    let root = file(&[
        composite("c1", &["x.toml::p"]),
        composite("c2", &["x.toml::p"]),
    ]);
    let (_fx, set) = tree_ok(&root, &[("x.toml", &leaf("p"))]);

    assert_eq!(patch_names(&set), ["x.toml::p"]);
    assert_eq!(leaves_of(&set, "c1"), ["x.toml::p"]);
    assert_eq!(leaves_of(&set, "c2"), ["x.toml::p"]);
}

#[test]
fn load_keeps_a_private_leaf_apart_from_a_public_one_of_the_same_name() {
    let root = file(&[leaf("p"), composite("c", &["x.toml::p"])]);
    let (_fx, set) = tree_ok(&root, &[("x.toml", &leaf("p"))]);

    assert_eq!(patch_names(&set), ["p", "x.toml::p"]);
    assert_eq!(public_names(&set), ["p"]);
    assert_eq!(leaves_of(&set, "c"), ["x.toml::p"]);
}

#[test]
fn load_gives_no_group_to_a_composite_outside_the_rust_set() {
    let x = file(&[leaf("p"), leaf("q"), composite("g", &["p", "q"])]);
    let (_fx, set) = tree_ok(&composite("c", &["x.toml::g"]), &[("x.toml", &x)]);

    assert_eq!(composite_names(&set), ["c"]);
    assert_eq!(leaves_of(&set, "c"), ["x.toml::p", "x.toml::q"]);
    assert!(public_names(&set).is_empty(), "{:?}", public_names(&set));
}

#[test]
fn load_groups_a_renamed_composite_over_private_leaves() {
    let x = file(&[leaf("p"), leaf("q"), composite("g", &["p", "q"])]);
    let (_fx, set) = tree_ok("include = [{ both = \"x.toml::g\" }]\n", &[("x.toml", &x)]);

    assert_eq!(composite_names(&set), ["both"]);
    assert_eq!(leaves_of(&set, "both"), ["x.toml::p", "x.toml::q"]);
    assert!(public_names(&set).is_empty(), "{:?}", public_names(&set));
}

#[test]
fn load_reads_no_file_of_an_unresolved_patch() {
    let x = file(&[
        patch_using("data", "\"@used.bin\""),
        "[q]\nsignature = \"@gone.yar\"\ndata = \"@gone.bin\"\n".to_owned(),
    ]);
    let fx = tree_in(
        FILE_NAME,
        &composite("c", &["x.toml::p"]),
        &[("x.toml", &x)],
    );
    put(&fx, "used.bin", &BLOB);

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(data_of(&set), [BLOB.to_vec()]);
    assert_eq!(
        files_after_root(&fx, &set),
        [path_of(&fx, "used.bin"), path_of(&fx, "x.toml")]
    );
}

#[test]
fn load_assembles_no_unresolved_patch() {
    let x = file(&[
        leaf("p"),
        "[q]\narch = \"arm64\"\nsignature = \"01\"\nasm = \"not an instruction\"\n".to_owned(),
    ]);
    let (_fx, set) = tree_ok(&composite("c", &["x.toml::p"]), &[("x.toml", &x)]);

    assert_eq!(patch_names(&set), ["x.toml::p"]);
}

#[test]
fn load_adds_no_scope_for_an_unresolved_patch() {
    let x = file(&[
        leaf("p"),
        "[q]\narch = \"x86_64\"\nsegment = \"__DATA\"\nsignature = \"03\"\ndata = \"04\"\n"
            .to_owned(),
    ]);
    let (_fx, set) = tree_ok(&composite("c", &["x.toml::p"]), &[("x.toml", &x)]);

    assert_eq!(set.scopes().len(), 1);
    assert_eq!(set.scopes()[0].arch, None);
}

#[test]
fn load_warns_about_no_unresolved_patch() {
    let x = file(&[
        leaf("p"),
        "[q]\nsignature = \"03\"\nexpect = \"03\"\ndata = \"04 05\"\n".to_owned(),
    ]);
    let (_fx, set) = tree_ok(&composite("c", &["x.toml::p"]), &[("x.toml", &x)]);

    assert!(set.warnings().is_empty(), "{:?}", set.warnings());
}

#[test]
fn load_builds_only_the_renamed_patch_of_a_rename_target() {
    let x = file(&[
        leaf("p"),
        "[q]\nsignature = \"4\"\ndata = \"02\"\n".to_owned(),
        "[r]\nsignature = \"05\"\ndata = \"@gone.bin\"\n".to_owned(),
    ]);
    let (fx, set) = tree_ok("include = [{ n = \"x.toml::p\" }]\n", &[("x.toml", &x)]);

    assert_eq!(patch_names(&set), ["n"]);
    assert_eq!(files_after_root(&fx, &set), [path_of(&fx, "x.toml")]);
}

#[test]
fn load_places_a_rule_error_of_an_included_patch_in_its_file() {
    let a = "[p]\nsignature = \"4\"\ndata = \"02\"\n";
    let (fx, diagnostics) = tree_err(&include(&["a.toml"]), &[("a.toml", a)]);

    assert_located(only(&diagnostics), &path_of(&fx, "a.toml"), 2, &[13, 14]);
}

#[test]
fn load_places_a_rule_error_of_a_private_leaf_in_its_file() {
    let x = "[p]\nsignature = \"4\"\ndata = \"02\"\n";
    let (fx, diagnostics) = tree_err(&composite("c", &["x.toml::p"]), &[("x.toml", x)]);

    assert_located(only(&diagnostics), &path_of(&fx, "x.toml"), 2, &[13, 14]);
}

#[test]
fn load_places_a_missing_data_file_of_an_included_patch_in_its_file() {
    let a = patch_using("data", "\"@gone.bin\"");
    let (fx, diagnostics) = tree_err(&include(&["sub/a.toml"]), &[("sub/a.toml", &a)]);

    let found = only(&diagnostics);
    assert!(
        found.message.starts_with("cannot read `"),
        "{}",
        found.message
    );
    let (line, column) = at_fragment(&a, "\"@gone.bin\"");
    assert_located(found, &path_of(&fx, "sub/a.toml"), line, &[column]);
}

#[test]
fn load_places_an_expect_warning_of_an_included_patch_in_its_file() {
    let a = "[p]\nsignature = \"01 02\"\nexpect = \"01\"\ndata = \"01 02\"\n";
    let (fx, set) = tree_ok(&include(&["a.toml"]), &[("a.toml", a)]);

    assert_eq!(set.warnings().len(), 1, "{:?}", set.warnings());
    assert_located(&set.warnings()[0], &path_of(&fx, "a.toml"), 3, &[10]);
}

#[test]
fn load_lists_every_toml_it_read_after_the_root() {
    let root = format!(
        "include = [\"a.toml\", {{ n = \"b.toml::p\" }}]\n{}",
        composite("c", &["x.toml::q"])
    );
    let (fx, set) = tree_ok(
        &root,
        &[
            ("a.toml", &leaf("a")),
            ("b.toml", &leaf("p")),
            ("x.toml", &leaf("q")),
        ],
    );

    assert_eq!(
        files_after_root(&fx, &set),
        [
            path_of(&fx, "a.toml"),
            path_of(&fx, "b.toml"),
            path_of(&fx, "x.toml")
        ]
    );
}

#[test]
fn load_lists_an_included_dir_with_its_files() {
    let (fx, set) = tree_ok(
        &include(&["sub"]),
        &[
            ("sub/a.toml", &leaf("a")),
            ("sub/deeper/b.toml", &leaf("b")),
        ],
    );

    let files = set.files();
    for expected in [
        path_of(&fx, "sub"),
        path_of(&fx, "sub/a.toml"),
        path_of(&fx, "sub/deeper/b.toml"),
    ] {
        assert!(files.contains(&expected), "{expected:?} not in {files:?}");
    }
}

#[test]
fn load_lists_an_alias_reached_under_two_names_once_under_the_first() {
    let root = format!(
        "{}{}",
        include(&["a.toml", "x.toml"]),
        composite("c", &["p"])
    );
    let (_fx, set) = tree_ok(
        &root,
        &[
            ("a.toml", "include = [{ n = \"x.toml::p\" }]\n"),
            ("x.toml", &leaf("p")),
        ],
    );

    assert_eq!(patch_names(&set), ["n"]);
    assert_eq!(leaves_of(&set, "c"), ["n"]);
}

#[test]
fn load_reports_a_composite_renamed_twice_in_one_file() {
    let root = "include = [\n    { a = \"x.toml::g\" },\n    { b = \"x.toml::g\" },\n]\n";
    let x = file(&[leaf("p"), composite("g", &["p"])]);
    let (fx, diagnostics) = tree_err(root, &[("x.toml", &x)]);

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        "patch `g` of `x.toml` is renamed twice: `a` and `b`"
    );
    assert_exactly_at(found, &fx, FILE_NAME, root, "b =");
}

#[test]
fn load_reports_a_base_conflict_once_however_many_files_bring_other_bases() {
    let y1 = format!("data = \"two\"\n{}", include(&["../x.toml"]));
    let y2 = format!("data = \"three\"\n{}", include(&["../x.toml"]));
    let (fx, diagnostics) = tree_err(
        &format!(
            "data = \"one\"\n{}",
            include(&["x.toml", "y1/y.toml", "y2/y.toml"])
        ),
        &[
            ("x.toml", &patch_using("data", "\"@f\"")),
            ("y1/y.toml", &y1),
            ("y2/y.toml", &y2),
        ],
    );

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        base_conflict("x.toml", "data", "patches.toml", "y1/y.toml")
    );
    assert_in(found, &fx, "y1/y.toml", &y1, "\"../x.toml\"");
}

#[test]
fn load_reports_a_base_conflict_for_each_setting() {
    let y = format!("rules = \"r2\"\ndata = \"d2\"\n{}", include(&["../x.toml"]));
    let (_fx, diagnostics) = tree_err(
        &format!(
            "rules = \"r1\"\ndata = \"d1\"\n{}",
            include(&["x.toml", "sub/y.toml"])
        ),
        &[
            ("x.toml", "[p]\nsignature = \"@f.yar\"\ndata = \"@f.bin\"\n"),
            ("sub/y.toml", &y),
        ],
    );

    assert_eq!(
        sorted(diagnostics.iter().map(|d| d.message.clone()).collect()),
        sorted(vec![
            base_conflict("x.toml", "data", "patches.toml", "sub/y.toml"),
            base_conflict("x.toml", "rules", "patches.toml", "sub/y.toml"),
        ])
    );
}

#[test]
fn load_scans_a_dir_holding_a_symlink_to_itself_once() {
    let fx = tree_in(
        FILE_NAME,
        &include(&["patches"]),
        &[("patches/a.toml", &leaf("a"))],
    );
    std::os::unix::fs::symlink(".", path_of(&fx, "patches/loop")).expect("symlink");

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(patch_names(&set), ["a"]);
}

#[test]
fn load_scans_a_dir_linked_twice_inside_an_included_dir_once() {
    let fx = tree_in(
        FILE_NAME,
        &include(&["patches"]),
        &[
            ("patches/a.toml", &leaf("a")),
            ("shared/s.toml", &leaf("s")),
        ],
    );
    for link in ["patches/l1", "patches/l2"] {
        std::os::unix::fs::symlink("../shared", path_of(&fx, link)).expect("symlink");
    }

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(patch_names(&set), ["a", "s"]);
}

#[test]
fn load_lists_a_dir_included_by_two_files_once() {
    let (fx, set) = tree_ok(
        &include(&["sub", "a.toml"]),
        &[
            ("a.toml", &include(&["./sub/"])),
            ("sub/b.toml", &leaf("b")),
        ],
    );

    let sub = path_of(&fx, "sub");
    assert_eq!(
        set.files().iter().filter(|path| **path == sub).count(),
        1,
        "{:?}",
        set.files()
    );
}

#[test]
fn load_reports_an_included_file_that_is_not_utf8_as_unreadable() {
    let root = include(&["a.toml"]);
    let fx = tree_in(FILE_NAME, &root, &[]);
    put(&fx, "a.toml", &NOT_UTF8);

    let Err(diagnostics) = PatchSet::load(&fx.root) else {
        panic!("expected a read error");
    };

    let found = only(&diagnostics);
    assert!(
        found.message.starts_with("cannot read `a.toml`: "),
        "{}",
        found.message
    );
    assert_in(found, &fx, FILE_NAME, &root, "\"a.toml\"");
}

#[test]
fn load_reports_an_unreadable_dir_below_an_included_dir() {
    let root = include(&["patches"]);
    let fx = tree_in(FILE_NAME, &root, &[("patches/a.toml", &leaf("a"))]);
    let locked = path_of(&fx, "patches/locked");
    fs::create_dir(&locked).expect("create the dir");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("lock the dir");
    if fs::read_dir(&locked).is_ok() {
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).expect("unlock");
        println!("skipped: this user reads a dir without permissions (root?)");
        return;
    }

    let result = PatchSet::load(&fx.root);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).expect("unlock the dir");

    let Err(diagnostics) = result else {
        panic!("expected a read error");
    };
    let found = only(&diagnostics);
    assert!(
        found.message.starts_with("cannot read `patches/locked`: "),
        "{}",
        found.message
    );
    assert_in(found, &fx, FILE_NAME, &root, "\"patches\"");
}

/// Runs `body` in a fresh copy of this test binary whose working dir is a temp dir `setup`
/// filled, so the root can be given as a relative path, as a build script gives it.
fn in_temp_cwd(test: &str, setup: impl FnOnce(&Path), body: impl FnOnce()) {
    if std::env::var_os(ISOLATED).is_some() {
        body();
        return;
    }
    let tmp = tempfile::tempdir().expect("temp dir");
    setup(tmp.path());
    let module = module_path!().split_once("::").expect("crate prefix").1;
    let output = Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", &format!("{module}::{test}"), "--test-threads=1"])
        .env(ISOLATED, "1")
        .current_dir(tmp.path())
        .output()
        .expect("spawn the test binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "test in a temp dir failed\n--- stdout\n{stdout}\n--- stderr\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn write_in(dir: &Path, files: &[(&str, &str)]) {
    for (rel, src) in files {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().expect("a parent")).expect("create the dir");
        fs::write(path, src).expect("write the file");
    }
}

#[test]
fn load_reads_a_tree_from_a_relative_root() {
    in_temp_cwd(
        "load_reads_a_tree_from_a_relative_root",
        |dir| {
            write_in(
                dir,
                &[
                    (FILE_NAME, &include(&["", "sub"])),
                    ("a.toml", &leaf("a")),
                    ("sub/b.toml", &leaf("b")),
                ],
            );
        },
        || {
            let set = PatchSet::load(Path::new(FILE_NAME)).unwrap_or_else(|d| panic!("{d:?}"));

            assert_eq!(patch_names(&set), ["a", "b"]);
            let mut files = set.files().to_vec();
            assert_eq!(files.remove(0), Path::new(FILE_NAME));
            assert_eq!(
                sorted(files),
                sorted(
                    [".", "a.toml", "sub", "sub/b.toml"]
                        .map(PathBuf::from)
                        .to_vec()
                )
            );
        },
    );
}

#[test]
fn load_places_diagnostics_of_a_relative_root_tree_at_relative_paths() {
    in_temp_cwd(
        "load_places_diagnostics_of_a_relative_root_tree_at_relative_paths",
        |dir| {
            write_in(
                dir,
                &[
                    (FILE_NAME, &include(&["a.toml"])),
                    ("a.toml", &include(&["patches.toml"])),
                ],
            );
        },
        || {
            let Err(diagnostics) = PatchSet::load(Path::new("./patches.toml")) else {
                panic!("expected a cycle");
            };

            let found = only(&diagnostics);
            assert_eq!(
                found.message,
                "includes form a cycle: patches.toml → a.toml → patches.toml"
            );
            let place = found.location.as_ref().expect("a location");
            assert_eq!(place.path, Path::new("a.toml"));
        },
    );
}

#[test]
fn load_names_private_leaves_of_a_relative_root_relative_to_its_dir() {
    in_temp_cwd(
        "load_names_private_leaves_of_a_relative_root_relative_to_its_dir",
        |dir| {
            write_in(
                dir,
                &[
                    (FILE_NAME, &composite("c", &["sub/x.toml::p"])),
                    ("sub/x.toml", &leaf("p")),
                ],
            );
        },
        || {
            let set = PatchSet::load(Path::new(FILE_NAME)).unwrap_or_else(|d| panic!("{d:?}"));

            assert_eq!(patch_names(&set), ["sub/x.toml::p"]);
        },
    );
}

/// The root (`setting = "one"`) and `z.toml` (`setting = "two"`) both reach `y.toml`, which sets
/// nothing, defines `p` and includes `x.toml` (its `[p]` renamed `[x]`); `z.toml` reaches `y.toml`
/// through `z_entry`, `z_rest` follows.
fn chain(setting: &str, z_entry: &str, z_rest: &str, x: &str) -> (Fixture, String) {
    let z = format!("{setting} = \"two\"\ninclude = [\n    {z_entry},\n]\n{z_rest}");
    let fx = tree_in(
        FILE_NAME,
        &format!("{setting} = \"one\"\n{}", include(&["y.toml", "z.toml"])),
        &[
            ("z.toml", &z),
            ("y.toml", &format!("{}{}", include(&["x.toml"]), leaf("p"))),
            ("x.toml", &x.replace("[p]", "[x]")),
        ],
    );
    (fx, z)
}

#[test]
fn load_reports_a_base_conflict_carried_through_a_file_without_the_setting() {
    let cases = [
        ("rules", patch_using("signature", "\"@f\"")),
        ("data", patch_using("data", "\"@f\"")),
    ];
    for (setting, x) in cases {
        let (fx, z) = chain(setting, "\"y.toml\"", "", &x);

        let Err(diagnostics) = PatchSet::load(&fx.root) else {
            panic!("{setting}: loaded");
        };

        let found = only(&diagnostics);
        assert_eq!(
            found.message,
            base_conflict("x.toml", setting, "patches.toml", "z.toml"),
            "{setting}"
        );
        assert_in(found, &fx, "z.toml", &z, "\"y.toml\"");
    }
}

#[test]
fn load_accepts_two_carried_bases_for_a_file_that_resolves_nothing_through_them() {
    let (fx, _) = chain("data", "\"y.toml\"", "", &leaf("q"));

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(sorted(patch_names(&set)), ["p", "q"]);
}

#[test]
fn load_accepts_two_carried_bases_of_a_setting_the_file_does_not_use() {
    let cases = [
        ("rules", patch_using("data", "\"@blob.bin\"")),
        ("data", patch_using("signature", "\"@one.yar\"")),
    ];
    for (setting, x) in cases {
        let (fx, _) = chain(setting, "\"y.toml\"", "", &x);
        put(&fx, "blob.bin", &BLOB);
        put(&fx, "one.yar", ONE.as_bytes());

        let result = PatchSet::load(&fx.root);

        assert!(result.is_ok(), "{setting}: {:?}", result.err());
    }
}

#[test]
fn load_accepts_the_same_base_carried_twice() {
    let fx = tree_in(
        FILE_NAME,
        &format!("data = \"one\"\n{}", include(&["y.toml", "z.toml"])),
        &[
            (
                "z.toml",
                &format!("data = \"one\"\n{}", include(&["y.toml"])),
            ),
            ("y.toml", &include(&["x.toml"])),
            ("x.toml", &patch_using("data", "\"@blob.bin\"")),
        ],
    );
    put(&fx, "one/blob.bin", &BLOB);

    let set = PatchSet::load(&fx.root).unwrap_or_else(|d| panic!("{d:?}"));

    assert_eq!(data_of(&set), [BLOB.to_vec()]);
}

#[test]
fn load_reports_a_base_conflict_carried_in_by_a_rename() {
    let (fx, z) = chain(
        "data",
        "{ q = \"y.toml::p\" }",
        "",
        &patch_using("data", "\"@f\""),
    );

    let Err(diagnostics) = PatchSet::load(&fx.root) else {
        panic!("loaded");
    };

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        base_conflict("x.toml", "data", "patches.toml", "z.toml")
    );
    let place = found.location.as_ref().expect("a location");
    assert_eq!(place.path, path_of(&fx, "z.toml"));
    assert_eq!(place.line, at_fragment(&z, "{ q =").0, "{found:?}");
}

#[test]
fn load_reports_a_base_conflict_carried_in_by_a_qualified_child() {
    let z = format!("data = \"two\"\n{}", composite("c", &["y.toml::p"]));
    let fx = tree_in(
        FILE_NAME,
        &format!("data = \"one\"\n{}", include(&["y.toml", "z.toml"])),
        &[
            ("z.toml", &z),
            ("y.toml", &format!("{}{}", include(&["x.toml"]), leaf("p"))),
            (
                "x.toml",
                &patch_using("data", "\"@f\"").replace("[p]", "[x]"),
            ),
        ],
    );

    let Err(diagnostics) = PatchSet::load(&fx.root) else {
        panic!("loaded");
    };

    let found = only(&diagnostics);
    assert_eq!(
        found.message,
        base_conflict("x.toml", "data", "patches.toml", "z.toml")
    );
    assert_in(found, &fx, "z.toml", &z, "\"y.toml::p\"");
}
