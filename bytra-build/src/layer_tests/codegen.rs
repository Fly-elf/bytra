use proc_macro2::{Literal, TokenStream, TokenTree};
use quote::ToTokens;

use crate::codegen::{
    Area, Composite, Family, Locator, Matches, Module, Patch, Place, Scope, Select, Subtype,
    Variant, generate,
};
use crate::error::{NameError, NameErrorKind};

const VERSION: &str = "0.1.0";

fn scope(select: Select, area: Area, rules_file: &str) -> Scope {
    Scope {
        select,
        area,
        rules_file: rules_file.to_owned(),
    }
}

fn section_area(segment: &str, section: &str) -> Area {
    Area::Places(vec![Place::Section(segment.to_owned(), section.to_owned())])
}

fn squeezed(src: &str) -> String {
    src.split_whitespace()
        .collect::<String>()
        .replace(",]", "]")
        .replace(",)", ")")
}

/// `src` with the `Option` path spelled out or not: `None` and `Some(…)` read the same.
fn bare(src: &str) -> String {
    src.replace("::core::option::Option::", "")
}

fn area_tokens(area: Area) -> String {
    let module = one(
        patch("p", None, vec![variant(0, &[0x90])]),
        vec![scope(Select::Any, area, "scope_0.yarac")],
    );
    squeezed(&source(&module))
}

fn any_scope() -> Scope {
    scope(Select::Any, Area::Whole, "scope_0.yarac")
}

fn signature(scope: usize, rule: &str, offset: i64, matches: Matches, skip: bool) -> Locator {
    Locator::Signature {
        scope,
        rule: rule.to_owned(),
        offset,
        matches,
        skip_unmatched: skip,
    }
}

fn variant(scope: usize, data: &[u8]) -> Variant {
    Variant {
        select: Select::Any,
        locator: signature(scope, "p0", 0, Matches::All, false),
        data: data.to_vec(),
        expect: None,
    }
}

fn address_variant(select: Select, address: u64, data: &[u8]) -> Variant {
    Variant {
        select,
        locator: Locator::Address(address),
        data: data.to_vec(),
        expect: None,
    }
}

fn address_module(variants: Vec<Variant>) -> Module {
    Module {
        scopes: vec![],
        patches: vec![patch("at_address", None, variants)],
        composites: vec![],
    }
}

fn int_literals(src: &str) -> Vec<u64> {
    literals(src)
        .iter()
        .filter_map(|literal| syn::parse_str::<syn::LitInt>(&literal.to_string()).ok())
        .filter_map(|literal| literal.base10_parse::<u64>().ok())
        .collect()
}

fn patch(name: &str, description: Option<&str>, variants: Vec<Variant>) -> Patch {
    Patch {
        name: name.to_owned(),
        description: description.map(str::to_owned),
        variants,
        public: true,
    }
}

fn simple(name: &str) -> Patch {
    patch(name, None, vec![variant(0, &[0x90])])
}

fn named(names: &[&str]) -> Module {
    Module {
        scopes: vec![any_scope()],
        patches: names.iter().map(|name| simple(name)).collect(),
        composites: vec![],
    }
}

fn one(patch: Patch, scopes: Vec<Scope>) -> Module {
    Module {
        scopes,
        patches: vec![patch],
        composites: vec![],
    }
}

fn source(module: &Module) -> String {
    let src = match generate(module, VERSION) {
        Ok(src) => src,
        Err(errors) => panic!("expected source, got {errors:?}"),
    };
    assert!(
        syn::parse_str::<syn::File>(&src).is_ok(),
        "the output is not valid Rust:\n{src}"
    );
    src
}

fn name_errors(module: &Module) -> Vec<NameError> {
    match generate(module, VERSION) {
        Err(errors) => errors,
        Ok(src) => panic!("expected name errors, got source:\n{src}"),
    }
}

fn invalid(patch: usize, name: &str) -> NameError {
    NameError {
        patch,
        kind: NameErrorKind::Invalid(name.to_owned()),
    }
}

fn collision(patch: usize, name: &str, other: &str) -> NameError {
    NameError {
        patch,
        kind: NameErrorKind::Collision {
            name: name.to_owned(),
            other: other.to_owned(),
        },
    }
}

fn literals(src: &str) -> Vec<Literal> {
    fn walk(stream: TokenStream, out: &mut Vec<Literal>) {
        for tree in stream {
            match tree {
                TokenTree::Literal(literal) => out.push(literal),
                TokenTree::Group(group) => walk(group.stream(), out),
                _ => {}
            }
        }
    }
    let file: syn::File = syn::parse_str(src).expect("valid Rust");
    let mut out = Vec::new();
    walk(file.into_token_stream(), &mut out);
    out
}

fn byte_literals(src: &str) -> Vec<Vec<u8>> {
    literals(src)
        .iter()
        .filter_map(|literal| syn::parse_str::<syn::LitByteStr>(&literal.to_string()).ok())
        .map(|literal| literal.value())
        .collect()
}

#[test]
fn an_empty_module_is_only_the_version_check() {
    let src = source(&Module {
        scopes: vec![],
        patches: vec![],
        composites: vec![],
    });
    assert!(src.contains(r#"check_version("0.1.0")"#), "{src}");
    assert!(!src.contains("static"), "{src}");
    assert!(!src.contains("pub const"), "{src}");
}

#[test]
fn the_version_check_carries_the_given_version() {
    let module = named(&["a"]);
    let src = generate(&module, "9.9.9-test").expect("source");
    assert!(src.contains(r#"check_version("9.9.9-test")"#), "{src}");
    assert!(!src.contains("0.1.0"), "{src}");
}

#[test]
fn a_minimal_patch_matches_its_snapshot() {
    let src = source(&one(simple("minimal"), vec![any_scope()]));
    insta::assert_snapshot!(src);
}

#[test]
fn a_module_shaped_like_the_usage_prototype_matches_its_snapshot() {
    let module = Module {
        scopes: vec![
            scope(
                Select::Family(Family::Arm64),
                section_area("__TEXT", "__text"),
                "scope_0.yarac",
            ),
            scope(Select::Any, Area::Whole, "scope_1.yarac"),
        ],
        patches: vec![
            Patch {
                name: "retry_limit".to_owned(),
                description: Some("Raise the retry limit from 3 to 10.".to_owned()),
                variants: vec![Variant {
                    select: Select::Family(Family::Arm64),
                    locator: signature(0, "p0", 0, Matches::Exactly(1), false),
                    data: vec![0x40, 0x01, 0x80, 0x52],
                    expect: None,
                }],
                public: true,
            },
            Patch {
                name: "banner".to_owned(),
                description: None,
                variants: vec![Variant {
                    select: Select::Any,
                    locator: signature(1, "p0", 0, Matches::All, true),
                    data: b"Registered\0".to_vec(),
                    expect: None,
                }],
                public: true,
            },
        ],
        composites: vec![],
    };
    insta::assert_snapshot!(source(&module));
}

#[test]
fn every_select_maps_to_its_runtime_form() {
    fn selects() -> [Select; 6] {
        [
            Select::Any,
            Select::Family(Family::Arm64),
            Select::Family(Family::X86_64),
            Select::Subtype(Subtype::Arm64e),
            Select::Subtype(Subtype::Arm64eX1),
            Select::Subtype(Subtype::X86_64h),
        ]
    }
    let scopes: Vec<Scope> = selects()
        .into_iter()
        .enumerate()
        .map(|(n, select)| scope(select, Area::Whole, &format!("scope_{n}.yarac")))
        .collect();
    let variants = selects()
        .into_iter()
        .enumerate()
        .map(|(n, select)| Variant {
            select,
            ..variant(n, &[0x90])
        })
        .collect();
    let src = source(&one(patch("all_selects", None, variants), scopes));
    insta::assert_snapshot!(src);
}

#[test]
fn every_area_maps_to_its_runtime_form() {
    let areas = [
        Area::Whole,
        Area::Places(vec![Place::Segment("__TEXT".to_owned())]),
        Area::Places(vec![
            Place::Segment("__TEXT".to_owned()),
            Place::Segment("__DATA".to_owned()),
        ]),
        section_area("__TEXT", "__text"),
        Area::Places(vec![
            Place::Section("__TEXT".to_owned(), "__text".to_owned()),
            Place::Section("__TEXT".to_owned(), "__const".to_owned()),
        ]),
        Area::Places(vec![
            Place::Segment("__DATA".to_owned()),
            Place::Section("__TEXT".to_owned(), "__text".to_owned()),
            Place::Segment("__AUTH".to_owned()),
        ]),
    ];
    let scopes: Vec<Scope> = areas
        .into_iter()
        .enumerate()
        .map(|(n, area)| scope(Select::Any, area, &format!("scope_{n}.yarac")))
        .collect();
    let variants = (0..scopes.len()).map(|n| variant(n, &[0x90])).collect();
    let src = source(&one(patch("all_areas", None, variants), scopes));
    insta::assert_snapshot!(src);
}

#[test]
fn the_whole_slice_becomes_area_whole() {
    let src = area_tokens(Area::Whole);
    assert!(
        src.contains("area:::bytra::__private::Area::Whole"),
        "{src}"
    );
    assert!(!src.contains("Place"), "{src}");
}

#[test]
fn a_segment_becomes_a_place_segment() {
    let src = area_tokens(Area::Places(vec![Place::Segment("__TEXT".to_owned())]));
    let expected =
        r#"::bytra::__private::Area::Places(&[::bytra::__private::Place::Segment("__TEXT")])"#;
    assert!(src.contains(expected), "{src}");
}

#[test]
fn a_section_becomes_a_place_section_with_both_names() {
    let src = area_tokens(section_area("__TEXT", "__text"));
    let expected = r#"::bytra::__private::Area::Places(&[::bytra::__private::Place::Section("__TEXT","__text")])"#;
    assert!(src.contains(expected), "{src}");
}

#[test]
fn a_mixed_list_keeps_its_places_in_order() {
    let src = area_tokens(Area::Places(vec![
        Place::Segment("__DATA".to_owned()),
        Place::Section("__TEXT".to_owned(), "__text".to_owned()),
        Place::Section("__TEXT".to_owned(), "__const".to_owned()),
        Place::Segment("__AUTH".to_owned()),
    ]));
    let expected = concat!(
        r#"::bytra::__private::Area::Places(&["#,
        r#"::bytra::__private::Place::Segment("__DATA"),"#,
        r#"::bytra::__private::Place::Section("__TEXT","__text"),"#,
        r#"::bytra::__private::Place::Section("__TEXT","__const"),"#,
        r#"::bytra::__private::Place::Segment("__AUTH")"#,
        "])"
    );
    assert!(src.contains(expected), "{src}");
}

#[test]
fn place_names_are_emitted_as_string_literals_whatever_their_characters() {
    let module = one(
        patch("p", None, vec![variant(0, &[0x90])]),
        vec![scope(
            Select::Any,
            section_area("__WEIRD\"seg", "se\\ct"),
            "scope_0.yarac",
        )],
    );
    let src = source(&module);
    let strings: Vec<String> = literals(&src)
        .iter()
        .filter_map(|literal| syn::parse_str::<syn::LitStr>(&literal.to_string()).ok())
        .map(|literal| literal.value())
        .collect();
    assert!(strings.contains(&"__WEIRD\"seg".to_owned()), "{src}");
    assert!(strings.contains(&"se\\ct".to_owned()), "{src}");
}

#[test]
fn every_matches_and_skip_combination_matches_its_snapshot() {
    let mut variants = Vec::new();
    for kind in 0..3 {
        for skip_unmatched in [false, true] {
            let matches = match kind {
                0 => Matches::All,
                1 => Matches::First,
                _ => Matches::Exactly(3),
            };
            variants.push(Variant {
                locator: signature(0, "p0", 0, matches, skip_unmatched),
                ..variant(0, &[0x90])
            });
        }
    }
    let src = source(&one(patch("counts", None, variants), vec![any_scope()]));
    insta::assert_snapshot!(src);
}

#[test]
fn offsets_are_unsuffixed_literals_negative_ones_included() {
    let variants = [-16, 0, 7]
        .into_iter()
        .map(|offset| Variant {
            locator: signature(0, "p0", offset, Matches::All, false),
            ..variant(0, &[0x90])
        })
        .collect();
    let src = source(&one(patch("offsets", None, variants), vec![any_scope()]));
    assert!(src.contains("offset: -16,"), "{src}");
    assert!(src.contains("offset: 0,"), "{src}");
    assert!(src.contains("offset: 7,"), "{src}");
    assert!(!src.contains("i64"), "{src}");
    insta::assert_snapshot!(src);
}

#[test]
fn an_exact_match_count_is_an_unsuffixed_literal() {
    let variant = Variant {
        locator: signature(0, "p0", 0, Matches::Exactly(12), false),
        ..variant(0, &[0x90])
    };
    let src = source(&one(patch("exact", None, vec![variant]), vec![any_scope()]));
    assert!(src.contains("Exactly(12)"), "{src}");
    assert!(!src.contains("usize"), "{src}");
}

#[test]
fn data_survives_as_a_byte_string_whatever_its_bytes() {
    let data: Vec<u8> = vec![0x00, 0x0a, 0x0d, 0x22, 0x27, 0x5c, 0x7f, 0x80, 0xff, b'A'];
    let src = source(&one(
        patch("tricky", None, vec![variant(0, &data)]),
        vec![any_scope()],
    ));
    assert!(byte_literals(&src).contains(&data), "{src}");
    insta::assert_snapshot!(src);
}

#[test]
fn a_long_data_blob_survives_whole() {
    let data: Vec<u8> = (0..=255).collect();
    let src = source(&one(
        patch("blob", None, vec![variant(0, &data)]),
        vec![any_scope()],
    ));
    assert!(byte_literals(&src).contains(&data), "{src}");
}

#[test]
fn a_description_becomes_a_doc_comment() {
    let patch = patch(
        "documented",
        Some("Raise the retry limit."),
        vec![variant(0, &[0x90])],
    );
    let src = source(&one(patch, vec![any_scope()]));
    assert!(src.contains("Raise the retry limit."), "{src}");
    insta::assert_snapshot!(src);
}

#[test]
fn a_patch_without_a_description_has_no_doc_comment() {
    let src = source(&one(simple("bare"), vec![any_scope()]));
    assert!(!src.contains("///"), "{src}");
    assert!(!src.contains("doc"), "{src}");
}

#[test]
fn a_hostile_description_still_gives_valid_source() {
    let descriptions = [
        "says \"hello\" and \\ goodbye",
        "first line\nsecond line\n\nfourth line",
        "closes a block */ and opens /* another",
        "ends with a backslash \\",
        "*/ fn injected() {} /*",
        "\n*/ pub fn injected() {}\n/*",
        "tab\tand unicode: caffè ☕",
        "",
    ];
    for description in descriptions {
        let patch = patch("hostile", Some(description), vec![variant(0, &[0x90])]);
        let src = source(&one(patch, vec![any_scope()]));
        let file: syn::File = syn::parse_str(&src).expect("valid Rust");
        let fns = file
            .items
            .iter()
            .filter(|item| matches!(item, syn::Item::Fn(_)))
            .count();
        assert_eq!(fns, 0, "{description:?}\n{src}");
        assert_eq!(file.items.len(), 3, "{description:?}\n{src}");
    }
}

#[test]
fn a_multi_line_description_matches_its_snapshot() {
    let patch = patch(
        "multiline",
        Some("First line.\nSecond line with \"quotes\" and */ a stray terminator."),
        vec![variant(0, &[0x90])],
    );
    insta::assert_snapshot!(source(&one(patch, vec![any_scope()])));
}

#[test]
fn the_rules_file_name_comes_from_the_scope() {
    let scopes = vec![
        scope(Select::Any, Area::Whole, "first-rules.yarac"),
        scope(Select::Any, Area::Whole, "second-rules.yarac"),
    ];
    let module = one(
        patch("two", None, vec![variant(0, &[1]), variant(1, &[2])]),
        scopes,
    );
    let src = source(&module);
    assert!(src.contains("include_bytes!"), "{src}");
    assert!(src.contains("OUT_DIR"), "{src}");
    assert!(src.contains("first-rules.yarac"), "{src}");
    assert!(src.contains("second-rules.yarac"), "{src}");
}

#[test]
fn scopes_are_numbered_in_order_inside_a_private_module() {
    let scopes = (0..3)
        .map(|n| scope(Select::Any, Area::Whole, &format!("scope_{n}.yarac")))
        .collect();
    let module = one(patch("last", None, vec![variant(2, &[0x90])]), scopes);
    let src = source(&module);
    let file: syn::File = syn::parse_str(&src).expect("valid Rust");

    assert!(
        !file.items.iter().any(|i| matches!(i, syn::Item::Static(_))),
        "no static outside the module\n{src}"
    );
    let module = file
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Mod(module) => Some(module),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no module\n{src}"));
    assert_eq!(module.ident, "__scopes", "{src}");
    assert!(matches!(module.vis, syn::Visibility::Inherited), "{src}");
    let (_, items) = module.content.as_ref().expect("inline module");
    let names: Vec<String> = items
        .iter()
        .map(|item| match item {
            syn::Item::Static(item) => item.ident.to_string(),
            _ => panic!("not a static\n{src}"),
        })
        .collect();
    assert_eq!(names, ["SCOPE_0", "SCOPE_1", "SCOPE_2"], "{src}");
    assert!(src.contains("pub(super) static SCOPE_0"), "{src}");

    assert!(src.contains("&__scopes::SCOPE_2"), "{src}");
    assert!(!src.contains("&__scopes::SCOPE_0"), "{src}");
    assert!(!src.contains("&__scopes::SCOPE_1"), "{src}");
}

#[test]
fn a_patch_named_like_a_scope_static_does_not_clash() {
    let module = one(
        patch("scope_0", None, vec![variant(0, &[0x90])]),
        vec![any_scope()],
    );
    let src = source(&module);
    assert!(src.contains("pub const SCOPE_0:"), "{src}");
    assert!(src.contains("&__scopes::SCOPE_0"), "{src}");
}

#[test]
fn a_patch_with_several_variants_matches_its_snapshot() {
    let scopes = vec![
        scope(
            Select::Subtype(Subtype::Arm64e),
            Area::Places(vec![Place::Segment("__TEXT".to_owned())]),
            "scope_0.yarac",
        ),
        scope(Select::Family(Family::X86_64), Area::Whole, "scope_1.yarac"),
    ];
    let variants = vec![
        Variant {
            select: Select::Subtype(Subtype::Arm64e),
            locator: signature(0, "p0", 4, Matches::First, false),
            ..variant(0, &[0x1f, 0x20, 0x03, 0xd5])
        },
        Variant {
            select: Select::Family(Family::X86_64),
            locator: signature(1, "p0", -2, Matches::All, true),
            ..variant(1, &[0x90, 0x90])
        },
    ];
    let src = source(&one(patch("both", Some("Nop on both."), variants), scopes));
    insta::assert_snapshot!(src);
}

#[test]
fn the_variant_rule_is_passed_through() {
    let variant = Variant {
        locator: signature(0, "p41", 0, Matches::All, false),
        ..variant(0, &[0x90])
    };
    let src = source(&one(patch("ruled", None, vec![variant]), vec![any_scope()]));
    assert!(src.contains(r#"rule: "p41""#), "{src}");
}

#[test]
fn patches_come_out_in_input_order_with_their_names_as_written() {
    let module = named(&["zeta", "alpha", "my-patch"]);
    let src = source(&module);
    let positions: Vec<usize> = ["ZETA", "ALPHA", "MY_PATCH"]
        .iter()
        .map(|ident| {
            src.find(&format!("pub const {ident}:"))
                .unwrap_or_else(|| panic!("no constant {ident}:\n{src}"))
        })
        .collect();
    assert!(positions.is_sorted(), "{src}");
    for name in ["zeta", "alpha", "my-patch"] {
        assert!(src.contains(&format!("\"{name}\"")), "{src}");
    }
}

#[test]
fn identifiers_are_uppercase_with_hyphens_turned_into_underscores() {
    let cases = [
        ("retry_limit", "RETRY_LIMIT"),
        ("my-patch", "MY_PATCH"),
        ("camelCase", "CAMELCASE"),
        ("MixedCase-2", "MIXEDCASE_2"),
        ("_hidden", "_HIDDEN"),
        ("p1", "P1"),
        ("a-b-c", "A_B_C"),
    ];
    for (name, ident) in cases {
        let src = source(&named(&[name]));
        assert!(
            src.contains(&format!("pub const {ident}:")),
            "{name} -> {ident}\n{src}"
        );
    }
}

#[test]
fn generated_code_uses_only_fully_qualified_paths() {
    let module = Module {
        scopes: vec![
            scope(
                Select::Subtype(Subtype::Arm64eX1),
                section_area("__TEXT", "__text"),
                "scope_0.yarac",
            ),
            scope(Select::Family(Family::X86_64), Area::Whole, "scope_1.yarac"),
        ],
        patches: vec![patch(
            "paths",
            Some("Paths."),
            vec![variant(0, &[1]), variant(1, &[2])],
        )],
        composites: vec![],
    };
    let src = source(&module);
    assert!(
        !src.lines()
            .any(|line| line.trim_start().starts_with("use ")),
        "{src}"
    );
    for (at, _) in src.match_indices("bytra::") {
        assert!(
            src[..at].ends_with("::"),
            "unqualified path at {at}:\n{src}"
        );
    }
    assert!(src.contains("::bytra::"), "{src}");
}

#[test]
fn byte_strings_are_the_only_byte_literals_in_the_output() {
    let src = source(&one(
        patch("one", None, vec![variant(0, &[1, 2, 3])]),
        vec![any_scope()],
    ));
    assert_eq!(byte_literals(&src), vec![vec![1, 2, 3]], "{src}");
}

#[test]
fn invalid_names_are_rejected() {
    let names = [
        "", "1abc", "9", "-a", "a b", "a.b", "a/b", "a,b", "a\"b", "a\nb", "é", "aé", "_", "ünder",
        "a::b",
    ];
    for name in names {
        assert_eq!(
            name_errors(&named(&[name])),
            vec![invalid(0, name)],
            "{name:?}"
        );
    }
}

#[test]
fn valid_names_are_accepted() {
    let names = [
        "a",
        "A",
        "_a",
        "__",
        "a-",
        "a1",
        "retry-limit_2",
        "UPPER",
        "a--b",
        "z9-_",
    ];
    for name in names {
        let src = source(&named(&[name]));
        assert!(src.contains("pub const"), "{name}\n{src}");
    }
}

#[test]
fn an_invalid_name_reports_its_patch_index() {
    let errors = name_errors(&named(&["fine", "also_fine", "1bad", "fine_too"]));
    assert_eq!(errors, vec![invalid(2, "1bad")]);
}

#[test]
fn two_names_with_one_identifier_collide_at_the_later_patch() {
    assert_eq!(
        name_errors(&named(&["a-b", "a_b"])),
        vec![collision(1, "a_b", "a-b")]
    );
    assert_eq!(
        name_errors(&named(&["a_b", "a-b"])),
        vec![collision(1, "a-b", "a_b")]
    );
}

#[test]
fn names_differing_only_in_case_collide() {
    assert_eq!(
        name_errors(&named(&["limit", "other", "LIMIT"])),
        vec![collision(2, "LIMIT", "limit")]
    );
}

#[test]
fn a_repeated_name_collides_with_itself() {
    assert_eq!(
        name_errors(&named(&["same", "same"])),
        vec![collision(1, "same", "same")]
    );
}

#[test]
fn a_collision_is_found_between_patches_far_apart() {
    let errors = name_errors(&named(&["x-y", "a", "b", "c", "X_Y"]));
    assert_eq!(errors, vec![collision(4, "X_Y", "x-y")]);
}

#[test]
fn every_name_error_is_collected_in_one_call() {
    let errors = name_errors(&named(&["1bad", "a-b", "ok", "a_b", "has space", "ok"]));
    assert_eq!(
        errors,
        vec![
            invalid(0, "1bad"),
            collision(3, "a_b", "a-b"),
            invalid(4, "has space"),
            collision(5, "ok", "ok"),
        ]
    );
}

#[test]
fn a_group_of_three_colliding_names_reports_both_later_ones() {
    let errors = name_errors(&named(&["a-b", "a_b", "A_B"]));
    let patches: Vec<usize> = errors.iter().map(|error| error.patch).collect();
    assert_eq!(patches, vec![1, 2], "{errors:?}");
    assert_eq!(errors[0], collision(1, "a_b", "a-b"));
    assert_eq!(errors[1], collision(2, "A_B", "a-b"));
}

#[test]
fn an_invalid_name_never_collides() {
    let errors = name_errors(&named(&["a b", "a b"]));
    assert_eq!(errors, vec![invalid(0, "a b"), invalid(1, "a b")]);
}

#[test]
fn names_are_checked_before_any_code_is_built() {
    let module = Module {
        scopes: vec![],
        patches: vec![patch("1bad", None, vec![variant(5, &[0x90])])],
        composites: vec![],
    };
    assert_eq!(name_errors(&module), vec![invalid(0, "1bad")]);
}

#[test]
fn name_errors_leave_no_partial_source() {
    let result = generate(&named(&["good", "1bad"]), VERSION);
    assert_eq!(result, Err(vec![invalid(1, "1bad")]));
}

#[test]
fn name_error_texts_name_the_offending_patch_names() {
    let errors = name_errors(&named(&["has space", "a-b", "a_b"]));
    let texts: Vec<String> = errors.iter().map(ToString::to_string).collect();
    assert!(texts[0].contains("has space"), "{texts:?}");
    assert!(
        texts[1].contains("a_b") && texts[1].contains("a-b"),
        "{texts:?}"
    );
}

#[test]
fn every_variant_select_maps_to_its_runtime_form() {
    let cases = [
        (Select::Any, "Select::Any"),
        (
            Select::Family(Family::Arm64),
            "Select::Family(::bytra::__private::Family::Arm64)",
        ),
        (
            Select::Family(Family::X86_64),
            "Select::Family(::bytra::__private::Family::X86_64)",
        ),
        (
            Select::Subtype(Subtype::Arm64e),
            "Select::Exact(::bytra::Arch::Arm64e)",
        ),
        (
            Select::Subtype(Subtype::Arm64eX1),
            "Select::Exact(::bytra::Arch::Arm64eX1)",
        ),
        (
            Select::Subtype(Subtype::X86_64h),
            "Select::Exact(::bytra::Arch::X86_64h)",
        ),
    ];
    for (select, runtime) in cases {
        let src = source(&address_module(vec![address_variant(select, 0x4000, &[1])]));
        let expected = format!("select:::bytra::__private::{runtime}");
        assert!(squeezed(&src).contains(&expected), "{runtime}\n{src}");
    }
}

#[test]
fn an_address_variant_becomes_a_locator_address_with_a_hex_literal() {
    let src = source(&address_module(vec![address_variant(
        Select::Family(Family::Arm64),
        0x1_0010_0000,
        &[0x40, 0, 0, 0],
    )]));

    assert!(
        squeezed(&src).contains("locator:::bytra::__private::Locator::Address(0x"),
        "{src}"
    );
    assert!(int_literals(&src).contains(&0x1_0010_0000), "{src}");
}

#[test]
fn an_address_survives_whatever_its_value() {
    for address in [0, 1, 0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000, u64::MAX] {
        let src = source(&address_module(vec![address_variant(
            Select::Any,
            address,
            &[0x90],
        )]));
        assert!(int_literals(&src).contains(&address), "{address:#x}\n{src}");
        assert!(src.contains("Locator::Address(0x"), "{address:#x}\n{src}");
    }
}

#[test]
fn an_address_variant_carries_no_scope_rule_or_signature_options() {
    let src = source(&address_module(vec![address_variant(
        Select::Any,
        0x4000,
        &[0x90],
    )]));

    for forbidden in [
        "scope:",
        "rule:",
        "offset:",
        "matches:",
        "skip_unmatched",
        "__scopes::",
        "Locator::Signature",
    ] {
        assert!(!src.contains(forbidden), "{forbidden}\n{src}");
    }
}

#[test]
fn an_address_only_module_has_no_scope_statics() {
    let src = source(&address_module(vec![address_variant(
        Select::Any,
        0x4000,
        &[0x90],
    )]));

    assert!(!src.contains("static"), "{src}");
    assert!(!src.contains("include_bytes!"), "{src}");
}

#[test]
fn signature_and_address_variants_of_one_patch_each_keep_their_locator() {
    let variants = vec![
        Variant {
            select: Select::Family(Family::Arm64),
            ..variant(0, &[1])
        },
        address_variant(Select::Family(Family::X86_64), 0x2000, &[2]),
    ];
    let module = one(patch("mixed", None, variants), vec![any_scope()]);
    let src = source(&module);

    let signature = src.find("Locator::Signature").expect("a signature");
    let address = src.find("Locator::Address").expect("an address");
    assert!(signature < address, "{src}");
    assert_eq!(src.matches("Locator::").count(), 2, "{src}");
}

#[test]
fn a_variant_without_expect_emits_none() {
    let src = bare(&source(&one(simple("plain"), vec![any_scope()])));

    assert!(src.contains("expect: None,"), "{src}");
    assert!(!src.contains("Some("), "{src}");
}

#[test]
fn a_variant_with_expect_emits_a_some_byte_string() {
    let variant = Variant {
        expect: Some(vec![0x3f, 0, 0, 0]),
        ..variant(0, &[0x40, 0, 0, 0])
    };
    let src = source(&one(
        patch("guarded", None, vec![variant]),
        vec![any_scope()],
    ));

    assert!(squeezed(&bare(&src)).contains("expect:Some(b"), "{src}");
    assert_eq!(
        byte_literals(&src),
        vec![vec![0x40, 0, 0, 0], vec![0x3f, 0, 0, 0]],
        "{src}"
    );
}

#[test]
fn expect_survives_as_a_byte_string_whatever_its_bytes() {
    let expect: Vec<u8> = vec![0x00, 0x0a, 0x0d, 0x22, 0x27, 0x5c, 0x7f, 0x80, 0xff, b'A'];
    let variant = Variant {
        expect: Some(expect.clone()),
        ..variant(0, &[0x90])
    };
    let src = source(&one(
        patch("tricky", None, vec![variant]),
        vec![any_scope()],
    ));

    assert!(byte_literals(&src).contains(&expect), "{src}");
}

#[test]
fn a_long_expect_blob_survives_whole() {
    let expect: Vec<u8> = (0..=255).collect();
    let variant = Variant {
        expect: Some(expect.clone()),
        ..variant(0, &[0x90])
    };
    let src = source(&one(patch("blob", None, vec![variant]), vec![any_scope()]));

    assert!(byte_literals(&src).contains(&expect), "{src}");
}

#[test]
fn expect_can_be_longer_or_shorter_than_the_data() {
    for expect in [vec![1], vec![1, 2, 3, 4, 5, 6]] {
        let variant = Variant {
            expect: Some(expect.clone()),
            ..variant(0, &[1, 2, 3, 4])
        };
        let src = source(&one(patch("sized", None, vec![variant]), vec![any_scope()]));
        assert!(byte_literals(&src).contains(&expect), "{src}");
    }
}

#[test]
fn an_address_variant_with_expect_emits_both_byte_strings() {
    let variant = Variant {
        expect: Some(vec![0x3f, 0, 0, 0]),
        ..address_variant(Select::Any, 0x4000, &[0x40, 0, 0, 0])
    };
    let src = source(&address_module(vec![variant]));

    assert_eq!(
        byte_literals(&src),
        vec![vec![0x40, 0, 0, 0], vec![0x3f, 0, 0, 0]],
        "{src}"
    );
}

#[test]
fn variants_of_a_patch_come_out_in_input_order_with_their_locators() {
    let variants = vec![
        address_variant(Select::Any, 0x1000, &[1]),
        address_variant(Select::Any, 0x2000, &[2]),
        address_variant(Select::Any, 0x3000, &[3]),
    ];
    let src = source(&address_module(variants));

    let addresses: Vec<u64> = int_literals(&src)
        .into_iter()
        .filter(|n| [0x1000, 0x2000, 0x3000].contains(n))
        .collect();
    assert_eq!(addresses, [0x1000, 0x2000, 0x3000], "{src}");
}

#[test]
fn address_variants_use_only_fully_qualified_paths() {
    let variant = Variant {
        expect: Some(vec![1]),
        ..address_variant(Select::Subtype(Subtype::Arm64e), 0x4000, &[2])
    };
    let src = source(&address_module(vec![variant]));

    assert!(
        !src.lines()
            .any(|line| line.trim_start().starts_with("use ")),
        "{src}"
    );
    for (at, _) in src.match_indices("bytra::") {
        assert!(
            src[..at].ends_with("::"),
            "unqualified path at {at}:\n{src}"
        );
    }
}

#[test]
fn an_address_patch_matches_its_snapshot() {
    let variants = vec![
        Variant {
            expect: Some(vec![0x3f, 0x01, 0x80, 0x52]),
            ..address_variant(
                Select::Family(Family::Arm64),
                0x4000,
                &[0x40, 0x01, 0x80, 0x52],
            )
        },
        address_variant(
            Select::Family(Family::X86_64),
            0x4000,
            &[0x40, 0x01, 0x80, 0x52],
        ),
    ];
    let module = Module {
        scopes: vec![],
        patches: vec![patch("client_limit", Some("Raise the limit."), variants)],
        composites: vec![],
    };
    insta::assert_snapshot!(source(&module));
}

#[test]
fn a_signature_variant_with_expect_matches_its_snapshot() {
    let variant = Variant {
        select: Select::Family(Family::Arm64),
        locator: signature(0, "p0", 8, Matches::First, false),
        data: b"AB".to_vec(),
        expect: Some(b"AC".to_vec()),
    };
    let src = source(&one(
        patch("guarded", None, vec![variant]),
        vec![any_scope()],
    ));
    insta::assert_snapshot!(src);
}

fn composite(name: &str, description: Option<&str>, leaves: &[usize]) -> Composite {
    Composite {
        name: name.to_owned(),
        description: description.map(str::to_owned),
        leaves: leaves.to_vec(),
    }
}

fn grouped(leaves: &[&str], composites: Vec<Composite>) -> Module {
    Module {
        composites,
        ..named(leaves)
    }
}

fn limits_module() -> Module {
    grouped(
        &["client_limit", "retry_limit"],
        vec![composite("hotfix", Some("Both limit fixes."), &[0, 1])],
    )
}

fn composite_const(src: &str, ident: &str) -> String {
    let file: syn::File = syn::parse_str(src).expect("valid Rust");
    let item = file
        .items
        .into_iter()
        .find_map(|item| match item {
            syn::Item::Const(item) if item.ident == ident => Some(item),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no constant {ident}:\n{src}"));
    squeezed(&item.expr.into_token_stream().to_string())
}

#[test]
fn a_composite_becomes_a_group_constant_naming_its_leaves() {
    let src = source(&limits_module());
    assert!(
        squeezed(&src).contains(concat!(
            "pubconstHOTFIX:&::bytra::Patch=",
            "&::bytra::__private::group(\"hotfix\",const{&[CLIENT_LIMIT,RETRY_LIMIT]});"
        )),
        "{src}"
    );
}

#[test]
fn a_composite_matches_its_snapshot() {
    let module = Module {
        composites: vec![
            composite("hotfix", Some("Both limit fixes."), &[0, 1]),
            composite("retry_only", None, &[1]),
        ],
        ..grouped(&["client_limit", "retry_limit"], vec![])
    };
    insta::assert_snapshot!(source(&module));
}

#[test]
fn a_composite_description_becomes_a_doc_comment_above_the_allow() {
    let src = source(&limits_module());
    let doc = src.find("/// Both limit fixes.").expect("doc comment");
    let allow = src[doc..]
        .find("#[allow(dead_code)]")
        .expect("allow after the doc");
    let constant = src.find("pub const HOTFIX:").expect("constant");
    assert!(doc + allow < constant, "{src}");
    assert!(!src[doc..doc + allow].contains("pub const"), "{src}");
}

#[test]
fn a_composite_without_a_description_has_no_doc_comment() {
    let src = source(&grouped(&["a"], vec![composite("g", None, &[0])]));
    assert!(!src.contains("///"), "{src}");
    assert!(!src.contains("doc"), "{src}");
    assert!(src.contains("#[allow(dead_code)]\npub const G:"), "{src}");
}

#[test]
fn a_composite_is_marked_allow_dead_code() {
    let src = source(&grouped(&["a"], vec![composite("g", None, &[0])]));
    let constant = src.find("pub const G:").expect("constant");
    assert!(src[..constant].ends_with("#[allow(dead_code)]\n"), "{src}");
}

#[test]
fn composites_come_after_every_leaf() {
    let module = grouped(
        &["one", "two", "three"],
        vec![
            composite("early", None, &[0]),
            composite("all", None, &[0, 1, 2]),
        ],
    );
    let src = source(&module);
    let last_leaf = ["ONE", "TWO", "THREE"]
        .iter()
        .map(|ident| src.find(&format!("pub const {ident}:")).expect("leaf"))
        .max()
        .expect("leaves");
    for ident in ["EARLY", "ALL"] {
        let at = src.find(&format!("pub const {ident}:")).expect("composite");
        assert!(at > last_leaf, "{ident}\n{src}");
    }
}

#[test]
fn composites_come_out_in_input_order() {
    let module = grouped(
        &["a"],
        vec![
            composite("zeta", None, &[0]),
            composite("alpha", None, &[0]),
            composite("my-group", None, &[0]),
        ],
    );
    let src = source(&module);
    let positions: Vec<usize> = ["ZETA", "ALPHA", "MY_GROUP"]
        .iter()
        .map(|ident| src.find(&format!("pub const {ident}:")).expect("composite"))
        .collect();
    assert!(positions.is_sorted(), "{src}");
}

#[test]
fn the_composite_name_is_passed_as_written() {
    let src = source(&grouped(&["a"], vec![composite("My-Fix", None, &[0])]));
    assert!(squeezed(&src).contains("group(\"My-Fix\","), "{src}");
    assert!(src.contains("pub const MY_FIX:"), "{src}");
}

#[test]
fn composite_identifiers_follow_the_leaf_rules() {
    let cases = [
        ("hotfix", "HOTFIX"),
        ("my-fix", "MY_FIX"),
        ("camelCase", "CAMELCASE"),
        ("_hidden", "_HIDDEN"),
        ("g2", "G2"),
    ];
    for (name, ident) in cases {
        let src = source(&grouped(&["a"], vec![composite(name, None, &[0])]));
        assert!(
            src.contains(&format!("pub const {ident}: &::bytra::Patch")),
            "{name} -> {ident}\n{src}"
        );
    }
}

#[test]
fn leaves_come_out_in_the_order_of_the_composite() {
    let module = grouped(
        &["first", "second", "third"],
        vec![composite("rev", None, &[2, 0, 1])],
    );
    let expr = composite_const(&source(&module), "REV");
    assert!(expr.ends_with("const{&[THIRD,FIRST,SECOND]})"), "{expr}");
}

#[test]
fn a_composite_may_name_a_subset_of_the_leaves() {
    let module = grouped(
        &["first", "second", "third"],
        vec![composite("pair", None, &[0, 2])],
    );
    let expr = composite_const(&source(&module), "PAIR");
    assert!(expr.ends_with("const{&[FIRST,THIRD]})"), "{expr}");
}

#[test]
fn a_composite_may_name_a_single_leaf() {
    let expr = composite_const(
        &source(&grouped(&["only"], vec![composite("solo", None, &[0])])),
        "SOLO",
    );
    assert!(expr.ends_with("const{&[ONLY]})"), "{expr}");
}

#[test]
fn leaf_indices_resolve_to_hyphen_free_identifiers() {
    let module = grouped(
        &["my-patch", "other-one"],
        vec![composite("g", None, &[1, 0])],
    );
    let expr = composite_const(&source(&module), "G");
    assert!(expr.ends_with("const{&[OTHER_ONE,MY_PATCH]})"), "{expr}");
}

#[test]
fn composites_over_overlapping_leaves_each_list_their_own() {
    let module = grouped(
        &["a", "b", "c"],
        vec![
            composite("g1", None, &[0, 1]),
            composite("g2", None, &[1, 2]),
        ],
    );
    let src = source(&module);
    assert!(
        composite_const(&src, "G1").ends_with("const{&[A,B]})"),
        "{src}"
    );
    assert!(
        composite_const(&src, "G2").ends_with("const{&[B,C]})"),
        "{src}"
    );
}

#[test]
fn the_leaf_list_sits_in_a_const_block_of_plain_identifiers() {
    let src = source(&limits_module());
    let file: syn::File = syn::parse_str(&src).expect("valid Rust");
    let item = file
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Const(item) if item.ident == "HOTFIX" => Some(item),
            _ => None,
        })
        .expect("HOTFIX");
    let syn::Expr::Reference(reference) = &*item.expr else {
        panic!("not a reference:\n{src}");
    };
    let syn::Expr::Call(call) = &*reference.expr else {
        panic!("not a call:\n{src}");
    };
    assert_eq!(call.args.len(), 2, "{src}");
    let syn::Expr::Const(block) = &call.args[1] else {
        panic!("second argument is not a const block:\n{src}");
    };
    let stmt = block.block.stmts.first().expect("one expression");
    let syn::Stmt::Expr(syn::Expr::Reference(slice), None) = stmt else {
        panic!("not a reference to an array:\n{src}");
    };
    let syn::Expr::Array(array) = &*slice.expr else {
        panic!("not an array:\n{src}");
    };
    let names: Vec<String> = array
        .elems
        .iter()
        .map(|elem| match elem {
            syn::Expr::Path(path) if path.path.segments.len() == 1 => {
                path.path.segments[0].ident.to_string()
            }
            other => panic!("not a plain identifier: {}", other.to_token_stream()),
        })
        .collect();
    assert_eq!(names, ["CLIENT_LIMIT", "RETRY_LIMIT"]);
}

#[test]
fn a_composite_adds_a_group_call_and_no_leaf_call() {
    let src = source(&limits_module());
    assert_eq!(src.matches("__private::leaf(").count(), 2, "{src}");
    assert_eq!(src.matches("__private::group(").count(), 1, "{src}");
}

#[test]
fn a_module_without_composites_has_no_group() {
    let src = source(&named(&["a", "b"]));
    assert!(!src.contains("group"), "{src}");
}

#[test]
fn composites_leave_the_leaf_output_unchanged() {
    let without = source(&named(&["client_limit", "retry_limit"]));
    let with = source(&grouped(
        &["client_limit", "retry_limit"],
        vec![composite("hotfix", None, &[0, 1])],
    ));
    assert!(with.starts_with(&without), "{with}");
}

#[test]
fn a_composite_works_in_a_module_without_scopes() {
    let module = Module {
        scopes: vec![],
        patches: vec![patch(
            "at_address",
            None,
            vec![address_variant(Select::Any, 0x4000, &[0x90])],
        )],
        composites: vec![composite("g", None, &[0])],
    };
    let src = source(&module);
    assert!(!src.contains("__scopes {"), "{src}");
    assert!(
        composite_const(&src, "G").ends_with("const{&[AT_ADDRESS]})"),
        "{src}"
    );
}

#[test]
fn a_composite_named_like_a_scope_static_does_not_clash() {
    let src = source(&grouped(&["a"], vec![composite("scope_0", None, &[0])]));
    assert!(src.contains("pub const SCOPE_0: &::bytra::Patch"), "{src}");
    assert!(src.contains("&__scopes::SCOPE_0"), "{src}");
}

#[test]
fn a_hostile_composite_description_still_gives_valid_source() {
    let descriptions = [
        "says \"hello\" and \\ goodbye",
        "first line\nsecond line\n\nfourth line",
        "closes a block */ and opens /* another",
        "ends with a backslash \\",
        "*/ fn injected() {} /*",
        "\n*/ pub fn injected() {}\n/*",
        "tab\tand unicode: caffè ☕",
        "",
    ];
    for description in descriptions {
        let module = grouped(&["a"], vec![composite("hostile", Some(description), &[0])]);
        let src = source(&module);
        let file: syn::File = syn::parse_str(&src).expect("valid Rust");
        let fns = file
            .items
            .iter()
            .filter(|item| matches!(item, syn::Item::Fn(_)))
            .count();
        assert_eq!(fns, 0, "{description:?}\n{src}");
        assert_eq!(file.items.len(), 4, "{description:?}\n{src}");
    }
}

#[test]
fn composite_output_uses_only_fully_qualified_paths() {
    let src = source(&limits_module());
    assert!(
        !src.lines()
            .any(|line| line.trim_start().starts_with("use ")),
        "{src}"
    );
    for (at, _) in src.match_indices("bytra::") {
        assert!(
            src[..at].ends_with("::"),
            "unqualified path at {at}:\n{src}"
        );
    }
}

#[test]
fn a_composite_and_a_leaf_with_one_identifier_collide_at_the_composite() {
    let module = grouped(&["hotfix"], vec![composite("HotFix", None, &[0])]);
    assert_eq!(name_errors(&module), vec![collision(1, "HotFix", "hotfix")]);
}

#[test]
fn a_composite_named_like_a_leaf_through_a_hyphen_collides() {
    let module = grouped(&["a_b"], vec![composite("a-b", None, &[0])]);
    assert_eq!(name_errors(&module), vec![collision(1, "a-b", "a_b")]);
}

#[test]
fn a_composite_with_the_exact_name_of_a_leaf_collides() {
    let module = grouped(&["x", "same"], vec![composite("same", None, &[0])]);
    assert_eq!(name_errors(&module), vec![collision(2, "same", "same")]);
}

#[test]
fn two_composites_with_one_identifier_collide_at_the_later() {
    let module = grouped(
        &["a"],
        vec![composite("g-1", None, &[0]), composite("g_1", None, &[0])],
    );
    assert_eq!(name_errors(&module), vec![collision(2, "g_1", "g-1")]);
}

#[test]
fn a_composite_name_error_index_counts_leaves_then_composites() {
    let module = grouped(
        &["a", "b", "c"],
        vec![composite("fine", None, &[0]), composite("1bad", None, &[1])],
    );
    assert_eq!(name_errors(&module), vec![invalid(4, "1bad")]);
}

#[test]
fn an_invalid_composite_name_is_rejected_whatever_the_leaves() {
    let names = ["", "1abc", "-a", "a b", "a.b", "a::b", "é", "_"];
    for name in names {
        let module = grouped(&["a"], vec![composite(name, None, &[0])]);
        assert_eq!(name_errors(&module), vec![invalid(1, name)], "{name:?}");
    }
}

#[test]
fn an_invalid_composite_name_never_collides() {
    let module = grouped(
        &["a b"],
        vec![composite("a b", None, &[0]), composite("a b", None, &[0])],
    );
    assert_eq!(
        name_errors(&module),
        vec![invalid(0, "a b"), invalid(1, "a b"), invalid(2, "a b")]
    );
}

#[test]
fn name_errors_across_leaves_and_composites_are_collected_together() {
    let module = grouped(
        &["1bad", "a-b", "ok"],
        vec![
            composite("a_b", None, &[1]),
            composite("has space", None, &[2]),
            composite("OK", None, &[2]),
        ],
    );
    assert_eq!(
        name_errors(&module),
        vec![
            invalid(0, "1bad"),
            collision(3, "a_b", "a-b"),
            invalid(4, "has space"),
            collision(5, "OK", "ok"),
        ]
    );
}

#[test]
fn a_composite_collision_points_at_the_earliest_holder_of_the_identifier() {
    let module = grouped(
        &["a-b"],
        vec![composite("a_b", None, &[0]), composite("A_B", None, &[0])],
    );
    assert_eq!(
        name_errors(&module),
        vec![collision(1, "a_b", "a-b"), collision(2, "A_B", "a-b")]
    );
}

#[test]
fn composite_names_are_checked_before_any_code_is_built() {
    let module = Module {
        scopes: vec![],
        patches: vec![patch("a", None, vec![variant(5, &[0x90])])],
        composites: vec![composite("1bad", None, &[0])],
    };
    assert_eq!(name_errors(&module), vec![invalid(1, "1bad")]);
}

#[test]
fn composite_name_errors_leave_no_partial_source() {
    let module = grouped(&["good"], vec![composite("1bad", None, &[0])]);
    assert_eq!(generate(&module, VERSION), Err(vec![invalid(1, "1bad")]));
}

#[test]
fn a_composite_collision_text_names_both_names() {
    let module = grouped(&["a_b"], vec![composite("a-b", None, &[0])]);
    let text = name_errors(&module)[0].to_string();
    assert!(text.contains("a-b") && text.contains("a_b"), "{text}");
}

fn private(name: &str) -> Patch {
    Patch {
        public: false,
        ..simple(name)
    }
}

fn mixed(patches: Vec<Patch>, composites: Vec<Composite>) -> Module {
    Module {
        scopes: vec![any_scope()],
        patches,
        composites,
    }
}

fn consts(src: &str) -> Vec<(String, bool)> {
    let file: syn::File = syn::parse_str(src).expect("valid Rust");
    file.items
        .into_iter()
        .filter_map(|item| match item {
            syn::Item::Const(item) if item.ident != "_" => Some((
                item.ident.to_string(),
                matches!(item.vis, syn::Visibility::Public(_)),
            )),
            _ => None,
        })
        .collect()
}

fn leaf_name(src: &str, ident: &str) -> String {
    let file: syn::File = syn::parse_str(src).expect("valid Rust");
    let item = file
        .items
        .into_iter()
        .find_map(|item| match item {
            syn::Item::Const(item) if item.ident == ident => Some(item),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no constant {ident}:\n{src}"));
    let syn::Expr::Reference(reference) = *item.expr else {
        panic!("not a reference:\n{src}");
    };
    let syn::Expr::Call(call) = *reference.expr else {
        panic!("not a call:\n{src}");
    };
    let Some(syn::Expr::Lit(syn::ExprLit {
        lit: syn::Lit::Str(name),
        ..
    })) = call.args.first()
    else {
        panic!("first argument is not a string:\n{src}");
    };
    name.value()
}

#[test]
fn a_private_leaf_is_a_private_const_with_a_generated_identifier() {
    let src = source(&mixed(vec![private("x.toml::p")], vec![]));
    assert_eq!(consts(&src), [("__LEAF_0".to_owned(), false)], "{src}");
    assert!(!src.contains("pub const"), "{src}");
}

#[test]
fn a_private_leaf_keeps_its_name_string_as_written() {
    let src = source(&mixed(vec![private("x.toml::p")], vec![]));
    assert_eq!(leaf_name(&src, "__LEAF_0"), "x.toml::p", "{src}");
    assert!(
        squeezed(&src)
            .contains("__LEAF_0:&::bytra::Patch=&::bytra::__private::leaf(\"x.toml::p\","),
        "{src}"
    );
}

#[test]
fn a_private_leaf_is_marked_allow_dead_code() {
    let src = source(&mixed(vec![private("x.toml::p")], vec![]));
    let constant = src.find("const __LEAF_0:").expect("constant");
    assert!(src[..constant].ends_with("#[allow(dead_code)]\n"), "{src}");
}

#[test]
fn a_private_leaf_has_no_doc_comment() {
    let leaf = Patch {
        description: Some("Hidden detail.".to_owned()),
        ..private("x.toml::p")
    };
    let src = source(&mixed(vec![leaf], vec![]));
    assert!(!src.contains("///"), "{src}");
    assert!(!src.contains("Hidden detail"), "{src}");
    assert!(!src.contains("doc"), "{src}");
}

#[test]
fn a_private_leaf_body_equals_the_public_one() {
    let variants = || {
        vec![
            Variant {
                select: Select::Family(Family::Arm64),
                locator: signature(0, "p0", -4, Matches::Exactly(2), true),
                data: vec![0x40, 0x01, 0x80, 0x52],
                expect: Some(vec![0x3f]),
            },
            address_variant(Select::Any, 0x4000, &[0x90]),
        ]
    };
    let public = source(&mixed(vec![patch("p", None, variants())], vec![]));
    let hidden = source(&mixed(
        vec![Patch {
            public: false,
            ..patch("p", None, variants())
        }],
        vec![],
    ));
    assert_eq!(
        public.replace("pub const P:", "const __LEAF_0:"),
        hidden,
        "{hidden}"
    );
}

#[test]
fn public_leaves_are_unchanged_by_private_neighbours() {
    let alone = source(&mixed(vec![simple("a")], vec![]));
    let with = source(&mixed(vec![simple("a"), private("f.toml::b")], vec![]));
    assert!(with.starts_with(&alone), "{with}");
}

#[test]
fn a_public_leaf_keeps_its_pub_const_and_doc_comment_next_to_a_private_one() {
    let documented = Patch {
        description: Some("Public docs.".to_owned()),
        ..simple("shown")
    };
    let src = source(&mixed(vec![private("f.toml::h"), documented], vec![]));
    assert_eq!(
        consts(&src),
        [("__LEAF_0".to_owned(), false), ("SHOWN".to_owned(), true)],
        "{src}"
    );
    assert!(
        src.contains("/// Public docs.\n#[allow(dead_code)]\npub const SHOWN:"),
        "{src}"
    );
}

#[test]
fn private_identifiers_use_the_leaf_index() {
    let module = mixed(
        vec![
            simple("a"),
            private("f.toml::b"),
            simple("c"),
            private("g.toml::d"),
        ],
        vec![],
    );
    let src = source(&module);
    assert_eq!(
        consts(&src),
        [
            ("A".to_owned(), true),
            ("__LEAF_1".to_owned(), false),
            ("C".to_owned(), true),
            ("__LEAF_3".to_owned(), false),
        ],
        "{src}"
    );
    assert_eq!(leaf_name(&src, "__LEAF_1"), "f.toml::b");
    assert_eq!(leaf_name(&src, "__LEAF_3"), "g.toml::d");
}

#[test]
fn leaves_come_out_in_input_order_whether_public_or_private() {
    let module = mixed(
        vec![
            private("f.toml::z"),
            simple("m"),
            private("f.toml::a"),
            simple("b"),
        ],
        vec![],
    );
    let names: Vec<String> = consts(&source(&module)).into_iter().map(|c| c.0).collect();
    assert_eq!(names, ["__LEAF_0", "M", "__LEAF_2", "B"]);
}

#[test]
fn a_module_of_private_leaves_has_no_pub_const() {
    let module = mixed(vec![private("f.toml::a"), private("f.toml::b")], vec![]);
    let src = source(&module);
    assert!(!src.contains("pub const"), "{src}");
    assert_eq!(src.matches("__private::leaf(").count(), 2, "{src}");
}

#[test]
fn private_leaf_names_are_not_checked_for_validity() {
    let names = [
        "x.toml::p",
        "sub/dir/x.toml::p",
        "../up/x.toml::p",
        "x.toml::has-hyphen",
        "x.toml::1starts_with_digit",
        "has space::p",
        "é::ü",
        "::",
        "",
        "_",
    ];
    for name in names {
        let src = source(&mixed(vec![private(name)], vec![]));
        assert_eq!(leaf_name(&src, "__LEAF_0"), name, "{name:?}\n{src}");
    }
}

#[test]
fn a_hostile_private_name_still_gives_valid_source() {
    let names = [
        "say \"hi\"::p",
        "back\\slash::p",
        "line\nbreak::p",
        "*/ fn injected() {} /*::p",
        "ends with a backslash \\",
    ];
    for name in names {
        let src = source(&mixed(vec![private(name)], vec![]));
        let file: syn::File = syn::parse_str(&src).expect("valid Rust");
        let fns = file
            .items
            .iter()
            .filter(|item| matches!(item, syn::Item::Fn(_)))
            .count();
        assert_eq!(fns, 0, "{name:?}\n{src}");
        assert_eq!(leaf_name(&src, "__LEAF_0"), name, "{src}");
    }
}

#[test]
fn private_leaves_with_the_same_name_do_not_collide() {
    let module = mixed(
        vec![
            private("a.toml::p"),
            private("a.toml::p"),
            private("b.toml::p"),
        ],
        vec![],
    );
    let src = source(&module);
    let names: Vec<String> = consts(&src).into_iter().map(|c| c.0).collect();
    assert_eq!(names, ["__LEAF_0", "__LEAF_1", "__LEAF_2"], "{src}");
}

#[test]
fn a_private_leaf_never_collides_with_a_public_one_of_the_same_name() {
    let module = mixed(vec![simple("p"), private("p"), private("P")], vec![]);
    let src = source(&module);
    assert_eq!(
        consts(&src),
        [
            ("P".to_owned(), true),
            ("__LEAF_1".to_owned(), false),
            ("__LEAF_2".to_owned(), false),
        ],
        "{src}"
    );
}

#[test]
fn a_public_name_shaped_like_a_private_identifier_does_not_clash() {
    let module = mixed(
        vec![private("f.toml::p"), simple("__leaf_0"), simple("__LEAF_1")],
        vec![],
    );
    let src = source(&module);
    let names: Vec<String> = consts(&src).into_iter().map(|c| c.0).collect();
    let unique: std::collections::HashSet<_> = names.iter().collect();
    assert_eq!(names.len(), 3, "{src}");
    assert_eq!(unique.len(), 3, "{src}");
}

#[test]
fn a_private_leaf_in_a_module_without_scopes_is_generated() {
    let module = Module {
        scopes: vec![],
        patches: vec![Patch {
            public: false,
            ..patch(
                "x.toml::at",
                None,
                vec![address_variant(Select::Any, 0x4000, &[0x90])],
            )
        }],
        composites: vec![],
    };
    let src = source(&module);
    assert_eq!(leaf_name(&src, "__LEAF_0"), "x.toml::at", "{src}");
    assert!(!src.contains("__scopes {"), "{src}");
}

#[test]
fn private_output_uses_only_fully_qualified_paths() {
    let src = source(&mixed(
        vec![private("x.toml::p")],
        vec![composite("g", None, &[0])],
    ));
    assert!(
        !src.lines()
            .any(|line| line.trim_start().starts_with("use ")),
        "{src}"
    );
    for (at, _) in src.match_indices("bytra::") {
        assert!(
            src[..at].ends_with("::"),
            "unqualified path at {at}:\n{src}"
        );
    }
}

#[test]
fn a_group_references_a_private_leaf_by_its_generated_identifier() {
    let module = mixed(vec![private("x.toml::p")], vec![composite("g", None, &[0])]);
    let src = source(&module);
    assert!(
        squeezed(&src).contains(concat!(
            "pubconstG:&::bytra::Patch=",
            "&::bytra::__private::group(\"g\",const{&[__LEAF_0]});"
        )),
        "{src}"
    );
}

#[test]
fn a_group_lists_public_and_private_leaves_in_its_own_order() {
    let module = mixed(
        vec![
            simple("first"),
            private("f.toml::hidden"),
            simple("last"),
            private("g.toml::other"),
        ],
        vec![
            composite("all", None, &[0, 1, 2, 3]),
            composite("rev", None, &[3, 2, 1, 0]),
            composite("hidden_only", None, &[3, 1]),
        ],
    );
    let src = source(&module);
    assert!(
        composite_const(&src, "ALL").ends_with("const{&[FIRST,__LEAF_1,LAST,__LEAF_3]})"),
        "{src}"
    );
    assert!(
        composite_const(&src, "REV").ends_with("const{&[__LEAF_3,LAST,__LEAF_1,FIRST]})"),
        "{src}"
    );
    assert!(
        composite_const(&src, "HIDDEN_ONLY").ends_with("const{&[__LEAF_3,__LEAF_1]})"),
        "{src}"
    );
}

#[test]
fn composites_stay_public_and_come_after_private_leaves() {
    let module = mixed(
        vec![private("f.toml::a"), simple("b"), private("f.toml::c")],
        vec![composite("g", Some("Group docs."), &[0, 2])],
    );
    let src = source(&module);
    assert_eq!(
        consts(&src),
        [
            ("__LEAF_0".to_owned(), false),
            ("B".to_owned(), true),
            ("__LEAF_2".to_owned(), false),
            ("G".to_owned(), true),
        ],
        "{src}"
    );
    assert!(
        src.contains("/// Group docs.\n#[allow(dead_code)]\npub const G:"),
        "{src}"
    );
}

#[test]
fn a_composite_of_private_leaves_does_not_add_leaf_calls() {
    let module = mixed(
        vec![private("f.toml::a"), private("f.toml::b")],
        vec![composite("g", None, &[0, 1])],
    );
    let src = source(&module);
    assert_eq!(src.matches("__private::leaf(").count(), 2, "{src}");
    assert_eq!(src.matches("__private::group(").count(), 1, "{src}");
}

#[test]
fn a_composite_may_share_a_name_with_a_private_leaf() {
    let module = mixed(
        vec![private("hotfix")],
        vec![composite("hotfix", None, &[0])],
    );
    let src = source(&module);
    assert_eq!(
        consts(&src),
        [("__LEAF_0".to_owned(), false), ("HOTFIX".to_owned(), true)],
        "{src}"
    );
}

#[test]
fn a_private_leaf_does_not_take_part_in_collisions_between_publics() {
    let module = mixed(vec![simple("a-b"), private("a_b"), simple("A_B")], vec![]);
    assert_eq!(name_errors(&module), vec![collision(2, "A_B", "a-b")]);
}

#[test]
fn an_invalid_public_name_after_a_private_leaf_reports_its_patch_index() {
    let module = mixed(vec![private("f.toml::a"), simple("1bad")], vec![]);
    assert_eq!(name_errors(&module), vec![invalid(1, "1bad")]);
}

#[test]
fn composite_name_errors_count_private_leaves_in_their_index() {
    let module = mixed(
        vec![private("f.toml::a"), simple("b"), private("f.toml::c")],
        vec![composite("fine", None, &[1]), composite("1bad", None, &[0])],
    );
    assert_eq!(name_errors(&module), vec![invalid(4, "1bad")]);
}

#[test]
fn a_composite_collides_with_a_public_leaf_past_private_ones() {
    let module = mixed(
        vec![private("f.toml::a"), simple("hotfix")],
        vec![composite("HotFix", None, &[0, 1])],
    );
    assert_eq!(name_errors(&module), vec![collision(2, "HotFix", "hotfix")]);
}

#[test]
fn name_errors_leave_no_source_even_with_private_leaves() {
    let module = mixed(
        vec![private("f.toml::a"), simple("1bad")],
        vec![composite("g", None, &[0, 1])],
    );
    assert_eq!(generate(&module, VERSION), Err(vec![invalid(1, "1bad")]));
}

#[test]
fn a_private_leaf_invalid_as_a_name_adds_no_error_next_to_valid_publics() {
    let module = mixed(
        vec![simple("ok"), private("1 not an ident"), simple("fine")],
        vec![composite("g", None, &[0, 1, 2])],
    );
    let src = source(&module);
    assert_eq!(
        consts(&src),
        [
            ("OK".to_owned(), true),
            ("__LEAF_1".to_owned(), false),
            ("FINE".to_owned(), true),
            ("G".to_owned(), true),
        ],
        "{src}"
    );
}

fn idents(module: &Module) -> Vec<String> {
    consts(&source(module)).into_iter().map(|c| c.0).collect()
}

#[test]
fn a_private_identifier_taken_by_a_public_one_gets_a_trailing_underscore() {
    let module = mixed(vec![private("f.toml::p"), simple("__leaf_0")], vec![]);
    assert_eq!(idents(&module), ["__LEAF_0_", "__LEAF_0"]);
}

#[test]
fn a_private_identifier_keeps_adding_underscores_until_free() {
    let module = mixed(
        vec![
            private("f.toml::p"),
            simple("__leaf_0"),
            simple("__LEAF_0_"),
            simple("__leaf_0__"),
        ],
        vec![],
    );
    assert_eq!(
        idents(&module),
        ["__LEAF_0___", "__LEAF_0", "__LEAF_0_", "__LEAF_0__"]
    );
}

#[test]
fn a_composite_may_take_a_private_identifier_name() {
    let module = mixed(
        vec![simple("a"), private("f.toml::p")],
        vec![composite("__leaf_1", None, &[0, 1])],
    );
    let src = source(&module);
    assert_eq!(
        consts(&src),
        [
            ("A".to_owned(), true),
            ("__LEAF_1_".to_owned(), false),
            ("__LEAF_1".to_owned(), true),
        ],
        "{src}"
    );
    assert!(
        composite_const(&src, "__LEAF_1").ends_with("const{&[A,__LEAF_1_]})"),
        "{src}"
    );
}

#[test]
fn several_displaced_private_identifiers_stay_distinct() {
    let module = mixed(
        vec![
            private("f.toml::a"),
            private("f.toml::b"),
            simple("__leaf_0"),
            simple("__leaf_1"),
        ],
        vec![composite("g", None, &[0, 1])],
    );
    let src = source(&module);
    assert_eq!(
        idents(&module),
        ["__LEAF_0_", "__LEAF_1_", "__LEAF_0", "__LEAF_1", "G"],
        "{src}"
    );
    assert!(
        composite_const(&src, "G").ends_with("const{&[__LEAF_0_,__LEAF_1_]})"),
        "{src}"
    );
}

#[test]
fn a_displaced_private_leaf_keeps_its_name_string() {
    let module = mixed(vec![private("f.toml::p"), simple("__leaf_0")], vec![]);
    assert_eq!(leaf_name(&source(&module), "__LEAF_0_"), "f.toml::p");
}

#[test]
fn a_name_error_hides_the_private_identifier_choice() {
    let module = mixed(vec![private("f.toml::p"), simple("1bad")], vec![]);
    assert_eq!(name_errors(&module), vec![invalid(1, "1bad")]);
}
