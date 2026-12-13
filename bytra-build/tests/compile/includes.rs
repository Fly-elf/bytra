//! `compile` over configs split into several TOML files: the module they generate, the
//! `cargo::rerun-if-changed` lines and the diagnostics as printed, each located in the file that
//! holds the mistake.

use std::{collections::BTreeSet, fs};

use crate::harness::*;

const NET: &str = r#"
[timeout]
arch      = "x86_64"
segment   = "__TEXT,__text"
signature = "4c 89 f6 bf 00 10 00 00"
offset    = 3
data      = "bf 00 40 00 00"

[keepalive]
arch      = "x86_64"
segment   = "__TEXT,__text"
signature = "be 3c 00 00 00 4c 89 e7 e8"
data      = "be 78 00 00 00"
"#;

const NET_V1: &str = r#"
[timeout]
arch      = "x86_64"
segment   = "__TEXT,__text"
signature = "48 89 df bf 00 10 00 00"
offset    = 3
data      = "bf 00 40 00 00"

[v1_handshake]
segment   = "__TEXT,__const"
signature = { u32 = 0xac3e0001 }
data      = { u32 = 0xac3e0002 }
"#;

const LOG: &str = r#"
include = ["../net.toml"]

[verbose]
arch      = "arm64"
segment   = "__TEXT,__text"
signature = "08 ?? ?? ?? 08 ?? ?? 39 1f 05 00 71 e0 97 9f 1a c0 03 5f d6"
data      = "20 00 80 52 c0 03 5f d6"

[debug_bundle]
patches = ["verbose", "timeout"]
"#;

const BANNER: &str = r#"
[startup_banner]
segment   = "__TEXT,__cstring"
signature = { text = "acme-relay 2.3 (c) Acme" }
data      = { text = "acme-relay 2.3 hotfix 1" }
"#;

const IMPORTS_ROOT: &str = r#"
include = [
    "net.toml",
    "patches",
    "net-v1.toml",
    { legacy_timeout = "net-v1.toml::timeout" },
]

[all_timeouts]
patches = ["timeout", "legacy_timeout"]
"#;

/// The imports layout as one file, in the order the root's set lists it.
const IMPORTS_FLAT: &str = r#"
[timeout]
arch      = "x86_64"
segment   = "__TEXT,__text"
signature = "4c 89 f6 bf 00 10 00 00"
offset    = 3
data      = "bf 00 40 00 00"

[keepalive]
arch      = "x86_64"
segment   = "__TEXT,__text"
signature = "be 3c 00 00 00 4c 89 e7 e8"
data      = "be 78 00 00 00"

[verbose]
arch      = "arm64"
segment   = "__TEXT,__text"
signature = "08 ?? ?? ?? 08 ?? ?? 39 1f 05 00 71 e0 97 9f 1a c0 03 5f d6"
data      = "20 00 80 52 c0 03 5f d6"

[startup_banner]
segment   = "__TEXT,__cstring"
signature = { text = "acme-relay 2.3 (c) Acme" }
data      = { text = "acme-relay 2.3 hotfix 1" }

[legacy_timeout]
arch      = "x86_64"
segment   = "__TEXT,__text"
signature = "48 89 df bf 00 10 00 00"
offset    = 3
data      = "bf 00 40 00 00"

[v1_handshake]
segment   = "__TEXT,__const"
signature = { u32 = 0xac3e0001 }
data      = { u32 = 0xac3e0002 }

[all_timeouts]
patches = ["timeout", "legacy_timeout"]

[debug_bundle]
patches = ["verbose", "timeout"]
"#;

const IMPORTS: [(&str, &str); 6] = [
    ("patches.toml", IMPORTS_ROOT),
    ("net.toml", NET),
    ("net-v1.toml", NET_V1),
    ("patches/log.toml", LOG),
    ("patches/ui/banner.toml", BANNER),
    // Not a `.toml`: a directory include skips it.
    ("patches/notes.txt", "not a patch"),
];

fn patch(name: &str) -> String {
    format!("[{name}]\nsignature = \"90 90\"\ndata = \"90\"\n")
}

fn layout(files: &[(&str, &str)]) -> Crate {
    let krate = Crate::new();
    for (rel, contents) in files {
        krate.write(rel, contents);
    }
    krate
}

fn compiled(files: &[(&str, &str)]) -> Crate {
    let krate = layout(files);
    krate.compile(CONFIG).unwrap_ok();
    krate
}

fn failure_of(root: &str, files: &[(&str, &str)]) -> String {
    layout(files).compile(root).unwrap_err().display.clone()
}

fn failure(files: &[(&str, &str)]) -> String {
    failure_of(CONFIG, files)
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|&item| item.to_owned()).collect()
}

fn pub_consts(src: &str) -> BTreeSet<String> {
    let squeezed = squeeze(src);
    squeezed
        .match_indices("pubconst")
        .map(|(at, _)| {
            let rest = &squeezed[at + "pubconst".len()..];
            rest[..rest.find(':').expect("a type after the name")].to_owned()
        })
        .collect()
}

fn private_consts(src: &str) -> Vec<String> {
    let squeezed = squeeze(src);
    squeezed
        .match_indices("]const__LEAF_")
        .map(|(at, _)| {
            let rest = &squeezed[at + "]const".len()..];
            rest[..rest.find(':').expect("a type after the name")].to_owned()
        })
        .collect()
}

fn leaf_names(src: &str) -> Vec<String> {
    let squeezed = squeeze(src);
    quoted_after(&squeezed, "__private::leaf(\"")
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_imports_layout_generates_the_module_of_its_single_file_equivalent() {
    let krate = compiled(&IMPORTS);

    let flat = compiled(&[(CONFIG, IMPORTS_FLAT)]);

    assert_eq!(krate.generated(), flat.generated());
}

#[test]
fn the_imports_layout_exposes_exactly_its_root_set() {
    let krate = compiled(&IMPORTS);

    assert_eq!(
        pub_consts(&krate.generated()),
        set(&[
            "TIMEOUT",
            "KEEPALIVE",
            "V1_HANDSHAKE",
            "LEGACY_TIMEOUT",
            "VERBOSE",
            "DEBUG_BUNDLE",
            "STARTUP_BANNER",
            "ALL_TIMEOUTS",
        ])
    );
    assert!(private_consts(&krate.generated()).is_empty());
}

#[test]
fn a_renamed_patch_is_generated_under_its_new_name_only() {
    let krate = compiled(&[
        (
            CONFIG,
            "include = [\"a.toml\", { renamed = \"a.toml::p\" }]\n",
        ),
        ("a.toml", &format!("{}{}", patch("p"), patch("q"))),
    ]);

    let src = krate.generated();

    assert_eq!(pub_consts(&src), set(&["RENAMED", "Q"]));
    assert_eq!(leaf_names(&src), ["renamed", "q"]);
}

#[test]
fn a_rename_makes_a_patch_whose_own_name_is_not_a_valid_constant_public() {
    let krate = compiled(&[
        (CONFIG, "include = [{ ok = \"a.toml::1p\" }]\n"),
        ("a.toml", &patch("1p")),
    ]);

    let src = krate.generated();

    assert_eq!(pub_consts(&src), set(&["OK"]));
    assert_eq!(leaf_names(&src), ["ok"]);
}

#[test]
fn a_patch_reached_through_several_includes_is_generated_once() {
    let krate = compiled(&[
        (
            CONFIG,
            "include = [\"a.toml\", \"./a.toml\", \"d/../a.toml\", \"d\"]\n",
        ),
        ("a.toml", &patch("p")),
        (
            "d/e.toml",
            &format!("include = [\"../a.toml\"]\n{}", patch("q")),
        ),
    ]);

    assert_eq!(pub_consts(&krate.generated()), set(&["P", "Q"]));
    assert_eq!(leaf_names(&krate.generated()), ["p", "q"]);
}

#[test]
fn leaves_reached_only_through_a_group_are_private_constants_named_by_their_file() {
    let krate = compiled(&[
        (
            CONFIG,
            "[g]\npatches = [\"a.toml::p\", \"d/b.toml::p\", \"a.toml::1q\"]\n",
        ),
        ("a.toml", &format!("{}{}", patch("p"), patch("1q"))),
        ("d/b.toml", &patch("p")),
    ]);

    let src = krate.generated();

    assert_eq!(pub_consts(&src), set(&["G"]));
    assert_eq!(private_consts(&src), ["__LEAF_0", "__LEAF_1", "__LEAF_2"]);
    assert_eq!(leaf_names(&src), ["a.toml::p", "d/b.toml::p", "a.toml::1q"]);
    assert!(
        squeeze(&src).contains("group(\"g\",const{&[__LEAF_0,__LEAF_1,__LEAF_2]})"),
        "{src}"
    );
}

#[test]
fn a_qualified_child_naming_a_patch_of_the_rust_set_adds_no_private_constant() {
    let krate = compiled(&[
        (
            CONFIG,
            "include = [\"a.toml\"]\n[g]\npatches = [\"a.toml::p\", \"b.toml::r\"]\n",
        ),
        ("a.toml", &patch("p")),
        ("b.toml", &patch("r")),
    ]);

    let src = krate.generated();

    assert_eq!(pub_consts(&src), set(&["P", "G"]));
    assert_eq!(private_consts(&src), ["__LEAF_1"]);
    assert_eq!(leaf_names(&src), ["p", "b.toml::r"]);
}

#[test]
fn qualified_names_are_relative_to_the_directory_of_the_root_file() {
    let krate = layout(&[
        (
            "config/patches.toml",
            "[g]\npatches = [\"sub/a.toml::p\", \"../outside.toml::p\"]\n",
        ),
        ("config/sub/a.toml", &patch("p")),
        ("outside.toml", &patch("p")),
    ]);

    krate.compile("config/patches.toml").unwrap_ok();

    assert_eq!(
        leaf_names(&krate.generated()),
        ["sub/a.toml::p", "../outside.toml::p"]
    );
}

#[test]
fn a_file_reached_only_through_a_qualified_child_reads_nothing_for_its_other_patches() {
    let krate = layout(&[
        (CONFIG, "[g]\npatches = [\"a.toml::p\"]\n"),
        (
            "a.toml",
            &format!(
                "{}[unused]\nsignature = \"@gone.yar\"\ndata = \"@gone.bin\"\n",
                patch("p")
            ),
        ),
    ]);

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(outcome.rerun(), [CONFIG, "a.toml"]);
}

#[test]
fn an_included_file_without_a_base_reads_its_data_files_beside_itself() {
    let krate = compiled(&[
        (CONFIG, "include = [\"d/a.toml\"]\n"),
        (
            "d/a.toml",
            "[p]\nsignature = \"01\"\ndata = \"@blob.bin\"\n",
        ),
        ("d/blob.bin", "own"),
        ("blob.bin", "root"),
    ]);

    assert!(squeeze(&krate.generated()).contains("data:b\"own\""));
}

#[test]
fn an_included_file_inherits_the_data_base_of_the_root() {
    let krate = compiled(&[
        (CONFIG, "data = \"assets\"\ninclude = [\"d/a.toml\"]\n"),
        (
            "d/a.toml",
            "[p]\nsignature = \"01\"\ndata = \"@blob.bin\"\n",
        ),
        ("assets/blob.bin", "inherited"),
        ("d/blob.bin", "own"),
    ]);

    assert!(squeeze(&krate.generated()).contains("data:b\"inherited\""));
}

#[test]
fn an_included_file_resolves_rule_files_against_its_own_rules_setting() {
    let krate = compiled(&[
        (CONFIG, "rules = \"top\"\ninclude = [\"d/a.toml\"]\n"),
        (
            "d/a.toml",
            "rules = \"yar\"\n[p]\nsignature = \"@one.yar\"\ndata = \"90\"\n",
        ),
        (
            "d/yar/one.yar",
            "rule one { strings: $a = { 01 02 } condition: $a }",
        ),
    ]);

    let squeezed = squeeze(&krate.generated());
    let rules = quoted_after(&squeezed, "rule:\"");
    assert_eq!(
        krate.matching_rules("scope_0.yarac", &[0, 1, 2]),
        set(&[rules[0]])
    );
}

#[test]
fn the_rerun_lines_list_every_toml_and_included_dir_of_the_imports_layout_once() {
    let krate = layout(&IMPORTS);

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    let rerun = outcome.rerun();
    assert_eq!(rerun[0], CONFIG);
    assert_eq!(rerun.len(), 6, "{rerun:?}");
    assert_eq!(
        rerun
            .iter()
            .map(|&path| path.to_owned())
            .collect::<BTreeSet<_>>(),
        set(&[
            "patches.toml",
            "net.toml",
            "net-v1.toml",
            "patches",
            "patches/log.toml",
            "patches/ui/banner.toml",
        ])
    );
}

#[test]
fn the_rerun_lines_list_the_data_and_rule_files_of_included_patches() {
    let krate = layout(&[
        (CONFIG, "include = [\"d/a.toml\", \"b.toml\"]\n"),
        (
            "d/a.toml",
            "data = \"bin\"\nrules = \"yar\"\n[p]\nsignature = \"@r.yar\"\ndata = \"@x.bin\"\n",
        ),
        ("d/bin/x.bin", "x"),
        (
            "d/yar/r.yar",
            "rule r { strings: $a = { 01 } condition: $a }",
        ),
        ("b.toml", "[q]\nsignature = \"02\"\ndata = \"@y.bin\"\n"),
        ("y.bin", "y"),
    ]);

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    let rerun = outcome.rerun();
    assert_eq!(rerun[0], CONFIG);
    assert_eq!(
        rerun
            .iter()
            .map(|&path| path.to_owned())
            .collect::<BTreeSet<_>>(),
        set(&[
            "patches.toml",
            "d/a.toml",
            "b.toml",
            "d/bin/x.bin",
            "d/yar/r.yar",
            "y.bin",
        ])
    );
    assert_eq!(rerun.len(), 6, "{rerun:?}");
}

#[test]
fn rerun_paths_follow_the_path_the_root_was_given() {
    let krate = layout(&[
        (
            "config/patches.toml",
            "include = [\"a.toml\", \"../b.toml\"]\n",
        ),
        ("config/a.toml", &patch("p")),
        ("b.toml", &patch("q")),
    ]);

    let outcome = krate.compile("config/patches.toml");

    outcome.unwrap_ok();
    assert_eq!(
        outcome.rerun(),
        ["config/patches.toml", "config/a.toml", "b.toml"]
    );
}

#[test]
fn a_syntax_error_of_an_included_file_is_reported_at_its_own_path() {
    let lines = failure(&[
        (CONFIG, "include = [\"patches\"]\n"),
        ("patches/a.toml", "[p\nx\n"),
    ])
    .lines()
    .map(str::to_owned)
    .collect::<Vec<_>>();

    assert_eq!(
        lines,
        [
            "patches/a.toml:1:3: unclosed table, expected `]`",
            "patches/a.toml:2:2: key with no value, expected `=`",
        ]
    );
}

#[test]
fn a_config_error_of_an_included_file_is_reported_at_its_own_path() {
    let shown = failure(&[
        (CONFIG, "include = [\"sub/a.toml\"]\n"),
        ("sub/a.toml", &format!("{}colour = 1\n", patch("p"))),
    ]);

    assert_eq!(shown, "sub/a.toml:4:1: unknown key `colour`");
}

#[test]
fn the_errors_of_every_included_file_are_reported_together() {
    let shown = failure(&[
        (CONFIG, "include = [\"a.toml\", \"b.toml\"]\n"),
        ("a.toml", "[p]\nsignature = \"90\"\n"),
        ("b.toml", "[q]\ndata = \"90\"\n"),
    ]);

    assert_eq!(
        shown,
        "a.toml:1:2: missing `data` or `asm`\nb.toml:1:2: missing `signature` or `address`"
    );
}

#[test]
fn nothing_is_written_when_an_included_file_has_an_error() {
    let krate = layout(&[(CONFIG, "include = [\"a.toml\"]\n"), ("a.toml", "[p\n")]);

    krate.compile(CONFIG).unwrap_err();

    assert!(!krate.bytra_dir().exists());
}

#[test]
fn a_missing_included_file_or_dir_is_reported_at_its_entry() {
    let krate = layout(&[(CONFIG, "include = [\"a.toml\", \"nodir\"]\n")]);
    let io = fs::read(krate.root().join("a.toml"))
        .unwrap_err()
        .to_string();

    let outcome = krate.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        format!(
            "patches.toml:1:12: cannot read `a.toml`: {io}\n\
             patches.toml:1:22: cannot read `nodir`: {io}"
        )
    );
}

#[test]
fn a_dir_without_a_toml_file_is_reported_at_its_entry() {
    let shown = failure(&[
        (CONFIG, "include = [\"d\"]\n"),
        ("d/readme.txt", ""),
        ("d/.hidden.toml", &patch("p")),
    ]);

    assert_eq!(shown, "patches.toml:1:12: `d` holds no `.toml` file");
}

#[test]
fn an_include_cycle_is_reported_once_at_the_entry_closing_it() {
    let shown = failure(&[
        (CONFIG, "include = [\"a.toml\"]\n"),
        ("a.toml", "include = [\"b.toml\"]\n"),
        ("b.toml", "include = [\"a.toml\"]\n"),
    ]);

    assert_eq!(
        shown,
        "b.toml:1:12: includes form a cycle: a.toml → b.toml → a.toml"
    );
}

#[test]
fn a_file_including_itself_is_a_cycle() {
    let shown = failure(&[
        (CONFIG, "include = [\"a.toml\"]\n"),
        ("a.toml", "include = [\"a.toml\"]\n"),
    ]);

    assert_eq!(shown, "a.toml:1:12: includes form a cycle: a.toml → a.toml");
}

#[test]
fn two_patches_of_one_name_clash_at_the_entry_bringing_the_second() {
    let shown = failure(&[
        (CONFIG, "include = [\"a.toml\", \"d/b.toml\"]\n"),
        ("a.toml", &patch("p")),
        ("d/b.toml", &patch("p")),
    ]);

    assert_eq!(
        shown,
        "patches.toml:1:22: patch `p` is in `a.toml` and `d/b.toml`; import one under another \
         name: { new_name = \"d/b.toml::p\" }"
    );
}

#[test]
fn a_clash_with_a_patch_of_the_root_is_reported_at_the_include_entry() {
    let shown = failure(&[
        (CONFIG, &format!("include = [\"a.toml\"]\n{}", patch("p"))),
        ("a.toml", &patch("p")),
    ]);

    assert_eq!(
        shown,
        "patches.toml:1:12: patch `p` is in `patches.toml` and `a.toml`; import one under \
         another name: { new_name = \"a.toml::p\" }"
    );
}

#[test]
fn the_files_of_a_clash_are_named_from_the_directory_of_the_root_file() {
    let shown = failure_of(
        "config/patches.toml",
        &[
            (
                "config/patches.toml",
                "include = [\"a.toml\", \"../b.toml\"]\n",
            ),
            ("config/a.toml", &patch("p")),
            ("b.toml", &patch("p")),
        ],
    );

    assert_eq!(
        shown,
        "config/patches.toml:1:22: patch `p` is in `a.toml` and `../b.toml`; import one under \
         another name: { new_name = \"../b.toml::p\" }"
    );
}

#[test]
fn the_import_hint_of_a_clash_resolves_it() {
    let files = [
        (
            "dup-a.toml",
            "[timeout]\nsignature = \"bf 00 10 00 00\"\ndata = \"bf 00 40 00 00\"\n",
        ),
        (
            "dup-b.toml",
            "[timeout]\nsignature = \"bf 00 20 00 00\"\ndata = \"bf 00 40 00 00\"\n",
        ),
    ];
    let clash = layout(&[
        (CONFIG, "include = [\"dup-a.toml\", \"dup-b.toml\"]\n"),
        files[0],
        files[1],
    ]);

    let outcome = clash.compile(CONFIG);

    assert_eq!(
        outcome.unwrap_err().display,
        "patches.toml:1:26: patch `timeout` is in `dup-a.toml` and `dup-b.toml`; import one \
         under another name: { new_name = \"dup-b.toml::timeout\" }"
    );
    let fixed = compiled(&[
        (
            CONFIG,
            "include = [\"dup-a.toml\", \"dup-b.toml\", { b_timeout = \"dup-b.toml::timeout\" }]\n",
        ),
        files[0],
        files[1],
    ]);
    assert_eq!(
        pub_consts(&fixed.generated()),
        set(&["TIMEOUT", "B_TIMEOUT"])
    );
}

#[test]
fn a_clash_inside_an_included_file_is_reported_in_that_file_once() {
    let shown = failure(&[
        (CONFIG, "include = [\"mid.toml\", \"other.toml\"]\n"),
        ("mid.toml", "include = [\"a.toml\", \"b.toml\"]\n"),
        ("other.toml", "include = [\"mid.toml\"]\n"),
        ("a.toml", &patch("p")),
        ("b.toml", &patch("p")),
    ]);

    assert_eq!(
        shown,
        "mid.toml:1:22: patch `p` is in `a.toml` and `b.toml`; import one under another name: \
         { new_name = \"b.toml::p\" }"
    );
}

#[test]
fn a_file_reached_with_two_different_data_bases_cannot_read_a_data_file() {
    let files = [
        ("a.toml", "data = \"da\"\ninclude = [\"c.toml\"]\n"),
        ("b.toml", "data = \"db\"\ninclude = [\"c.toml\"]\n"),
    ];
    let shown = failure(&[
        (CONFIG, "include = [\"a.toml\", \"b.toml\"]\n"),
        files[0],
        files[1],
        ("c.toml", "[p]\nsignature = \"90\"\ndata = \"@x.bin\"\n"),
    ]);

    assert_eq!(
        shown,
        "b.toml:2:12: `c.toml` inherits `data` from `a.toml` and from `b.toml`, with different \
         directories; set `data` in it"
    );
}

#[test]
fn setting_the_base_in_the_file_resolves_a_base_conflict() {
    let krate = compiled(&[
        (CONFIG, "include = [\"a.toml\", \"b.toml\"]\n"),
        ("a.toml", "data = \"da\"\ninclude = [\"c.toml\"]\n"),
        ("b.toml", "data = \"db\"\ninclude = [\"c.toml\"]\n"),
        (
            "c.toml",
            "data = \"own\"\n[p]\nsignature = \"90\"\ndata = \"@x.bin\"\n",
        ),
        ("own/x.bin", "own"),
    ]);

    assert!(squeeze(&krate.generated()).contains("data:b\"own\""));
}

#[test]
fn a_base_conflict_passes_through_a_file_that_sets_no_base() {
    let shown = failure(&[
        (CONFIG, "include = [\"a.toml\", \"b.toml\"]\n"),
        ("a.toml", "data = \"da\"\ninclude = [\"mid.toml\"]\n"),
        ("b.toml", "data = \"db\"\ninclude = [\"mid.toml\"]\n"),
        ("mid.toml", "include = [\"c.toml\"]\n"),
        ("c.toml", "[p]\nsignature = \"90\"\ndata = \"@x.bin\"\n"),
    ]);

    assert_eq!(
        shown,
        "b.toml:2:12: `c.toml` inherits `data` from `a.toml` and from `b.toml`, with different \
         directories; set `data` in it"
    );
}

#[test]
fn different_bases_are_harmless_for_a_file_without_file_values() {
    compiled(&[
        (CONFIG, "include = [\"a.toml\", \"b.toml\"]\n"),
        ("a.toml", "data = \"da\"\ninclude = [\"c.toml\"]\n"),
        ("b.toml", "data = \"db\"\ninclude = [\"c.toml\"]\n"),
        ("c.toml", &patch("p")),
    ]);
}

#[test]
fn a_rename_target_without_a_patch_is_reported_at_the_rename_value() {
    let shown = failure(&[
        (CONFIG, "include = [{ x = \"a.toml::zz\" }]\n"),
        ("a.toml", &patch("p")),
    ]);

    assert_eq!(shown, "patches.toml:1:18: no patch `zz` in `a.toml`");
}

#[test]
fn a_rename_naming_a_file_is_reported_at_the_rename_value() {
    let shown = failure(&[
        (CONFIG, "include = [{ x = \"a.toml\" }]\n"),
        ("a.toml", &patch("p")),
    ]);

    assert_eq!(
        shown,
        "patches.toml:1:18: a rename takes `file.toml::patch`, got `a.toml`"
    );
}

#[test]
fn a_patch_renamed_twice_in_one_file_is_reported_at_the_second_rename_key() {
    let shown = failure(&[
        (
            CONFIG,
            "include = [{ x = \"a.toml::p\" }, { y = \"a.toml::p\" }]\n",
        ),
        ("a.toml", &patch("p")),
    ]);

    assert_eq!(
        shown,
        "patches.toml:1:35: patch `p` of `a.toml` is renamed twice: `x` and `y`"
    );
}

#[test]
fn an_unknown_name_in_an_included_composite_is_reported_in_its_file() {
    let shown = failure(&[
        (CONFIG, "include = [\"a.toml\"]\n"),
        (
            "a.toml",
            &format!("{}[c]\npatches = [\"p\", \"nope\"]\n", patch("p")),
        ),
    ]);

    assert_eq!(shown, "a.toml:5:17: unknown patch `nope`");
}

#[test]
fn a_qualified_child_naming_no_patch_is_reported_at_the_child() {
    let shown = failure(&[
        (CONFIG, "include = [\"a.toml\"]\n"),
        (
            "a.toml",
            &format!("{}\n[c]\npatches = [\"b.toml::q\"]\n", patch("p")),
        ),
        ("b.toml", &patch("r")),
    ]);

    assert_eq!(shown, "a.toml:6:12: no patch `q` in `b.toml`");
}

#[test]
fn a_composite_cycle_across_included_files_names_the_composites_as_written() {
    let shown = failure(&[
        (CONFIG, "include = [\"a.toml\"]\n"),
        (
            "a.toml",
            "[c]\npatches = [\"d\"]\n\n[d]\npatches = [\"c\"]\n",
        ),
    ]);

    assert_eq!(shown, "a.toml:5:12: composites form a cycle: c → d → c");
}

#[test]
fn a_composite_naming_a_renamed_patch_by_its_original_name_is_unknown() {
    let shown = failure(&[
        (
            CONFIG,
            "include = [{ q = \"a.toml::p\" }]\n[c]\npatches = [\"p\"]\n",
        ),
        ("a.toml", &patch("p")),
    ]);

    assert_eq!(shown, "patches.toml:3:12: unknown patch `p`");
}

#[test]
fn an_invalid_name_of_a_rename_is_reported_at_the_rename_key() {
    let shown = failure(&[
        (CONFIG, "include = [{ \"1bad\" = \"a.toml::p\" }]\n"),
        ("a.toml", &patch("p")),
    ]);

    assert_eq!(
        shown,
        "patches.toml:1:14: patch name `1bad` must start with a letter or `_` and use only \
         `A-Z a-z 0-9 _ -`"
    );
}

#[test]
fn constants_clashing_after_a_rename_are_reported_at_the_later_rename_key() {
    let shown = failure(&[
        (
            CONFIG,
            "include = [{ x-y = \"a.toml::p\" }, { x_y = \"a.toml::q\" }]\n",
        ),
        ("a.toml", &format!("{}{}", patch("p"), patch("q"))),
    ]);

    assert_eq!(
        shown,
        "patches.toml:1:37: patch names `x_y` and `x-y` give the same constant"
    );
}

#[test]
fn an_invalid_name_of_an_included_public_patch_is_reported_at_its_definition() {
    let shown = failure(&[
        (CONFIG, "include = [\"d/a.toml\"]\n"),
        ("d/a.toml", &patch("1p")),
    ]);

    assert_eq!(
        shown,
        "d/a.toml:1:2: patch name `1p` must start with a letter or `_` and use only \
         `A-Z a-z 0-9 _ -`"
    );
}

#[test]
fn constants_clashing_between_a_file_and_an_included_one_are_reported_at_the_included_patch() {
    let shown = failure(&[
        (CONFIG, &format!("include = [\"a.toml\"]\n{}", patch("a-b"))),
        ("a.toml", &patch("a_b")),
    ]);

    assert_eq!(
        shown,
        "a.toml:1:2: patch names `a_b` and `a-b` give the same constant"
    );
}

#[test]
fn an_invalid_name_of_an_included_group_is_reported_at_its_definition() {
    let shown = failure(&[
        (CONFIG, "include = [\"a.toml\"]\n"),
        (
            "a.toml",
            &format!("{}\n[1g]\npatches = [\"p\"]\n", patch("p")),
        ),
    ]);

    assert_eq!(
        shown,
        "a.toml:5:2: patch name `1g` must start with a letter or `_` and use only \
         `A-Z a-z 0-9 _ -`"
    );
}

#[test]
fn a_composite_reached_only_through_a_qualified_child_is_not_name_checked() {
    let krate = compiled(&[
        (CONFIG, "[g]\npatches = [\"a.toml::1h\"]\n"),
        (
            "a.toml",
            &format!("{}\n[1h]\npatches = [\"p\"]\n", patch("p")),
        ),
    ]);

    let src = krate.generated();

    assert_eq!(pub_consts(&src), set(&["G"]));
    assert_eq!(leaf_names(&src), ["a.toml::p"]);
}
