use std::collections::BTreeMap;
use std::fs;
use std::ops::Range;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

use crate::config::{Arch, Area, Matches};
use crate::diagnostic::{Diagnostic, Location};
use crate::patch::{PatchSet, Scope};

const FILE_NAME: &str = "patches.toml";
const ISOLATED: &str = "BYTRA_PATCH_LAYER_TEST_ISOLATED";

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
    assert_eq!(variant.scope, 0);
    assert_eq!(variant.rule, "p0");
    assert_eq!(variant.offset, 0);
    assert_eq!(variant.data, vec![0x90]);
    assert_eq!(variant.matches, Matches::All);
    assert!(!variant.skip_unmatched);

    assert_eq!(set.scopes().len(), 1);
    assert_eq!(set.scopes()[0].arch, None);
    assert_eq!(set.scopes()[0].area, None);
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
section = "__TEXT,__text"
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
    assert_eq!(variant.offset, -4);
    assert_eq!(variant.data, vec![0xc0, 0x03, 0x5f, 0xd6]);
    assert_eq!(variant.matches, Matches::Exactly(2));
    assert!(variant.skip_unmatched);

    let scope = &set.scopes()[0];
    assert_eq!(scope.arch, Some(Arch::Arm64e));
    assert_eq!(
        scope.area,
        Some(Area::Sections(vec![("__TEXT".into(), "__text".into())]))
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
        assert_eq!(set.patches()[0].variants[0].matches, expected, "{line}");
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
        assert_eq!(set.patches()[0].variants[0].offset, expected, "{line}");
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
    assert_eq!(set.patches()[0].variants[0].scope, 0);
    assert_eq!(set.patches()[1].variants[0].scope, 0);
}

#[test]
fn load_separates_scopes_by_arch_and_area() {
    let cases: [(&str, &str, bool); 11] = [
        ("", "", true),
        ("arch = \"arm64\"", "arch = \"arm64\"", true),
        ("arch = \"arm64\"", "arch = \"x86_64\"", false),
        ("arch = \"arm64\"", "arch = \"arm64e\"", false),
        ("", "arch = \"arm64\"", false),
        ("segment = \"__TEXT\"", "segment = \"__TEXT\"", true),
        ("segment = \"__TEXT\"", "segment = \"__DATA\"", false),
        ("segment = \"__TEXT\"", "", false),
        ("segment = \"__TEXT\"", "section = \"__TEXT,__text\"", false),
        (
            "section = \"__TEXT,__text\"",
            "section = \"__TEXT,__text\"",
            true,
        ),
        (
            "section = \"__TEXT,__text\"",
            "section = \"__TEXT,__const\"",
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
        let scopes: Vec<_> = set.patches().iter().map(|p| p.variants[0].scope).collect();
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
    let indexes: Vec<_> = set.patches().iter().map(|p| p.variants[0].scope).collect();
    assert_eq!(indexes, [0, 1, 0]);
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
    let indexes: Vec<_> = set.patches().iter().map(|p| p.variants[0].scope).collect();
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

    let scope_of = |i: usize| &set.scopes()[set.patches()[i].variants[0].scope];
    assert_eq!(scope_of(0).arch, Some(Arch::Arm64));
    assert_eq!(scope_of(0).area, None);
    assert_eq!(scope_of(2).arch, Some(Arch::Arm64));
    assert_eq!(scope_of(1).arch, Some(Arch::X86_64));
    assert_eq!(
        scope_of(1).area,
        Some(Area::Segments(vec!["__TEXT".into(), "__DATA".into()]))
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

    let rules: Vec<_> = set
        .patches()
        .iter()
        .map(|p| p.variants[0].rule.as_str())
        .collect();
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
a = { arch = \"arm64\", section = \"__TEXT,__text\", signature = \"01 02\", data = \"00\" }
[b]
description = \"patched in assembly\"
arch = \"arm64\"
section = \"__TEXT,__text\"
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
    assert_eq!(variant.scope, 0);
    assert_eq!(variant.rule, "p1");
    assert_eq!(variant.offset, -4);
    assert_eq!(variant.matches, Matches::Exactly(2));
    assert!(variant.skip_unmatched);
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
    assert_at(&diagnostics[0], &fx.root, (4, 9));
    assert_eq!(diagnostics[0].message, "unrecognized instruction mnemonic");
    assert_located(&diagnostics[1], &fx.root, 8, &[13, 14]);
    assert!(diagnostics[1].message.starts_with("syntax error"));

    let (fx, diagnostics) = load_err(rule_first);
    assert_eq!(diagnostics.len(), 2, "{diagnostics:?}");
    assert_located(&diagnostics[0], &fx.root, 3, &[13, 14]);
    assert!(diagnostics[0].message.starts_with("syntax error"));
    assert_at(&diagnostics[1], &fx.root, (9, 9));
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
