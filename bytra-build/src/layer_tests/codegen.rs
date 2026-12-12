use proc_macro2::{Literal, TokenStream, TokenTree};
use quote::ToTokens;

use crate::codegen::{
    Area, Family, Matches, Module, Patch, Place, Scope, Select, Subtype, Variant, generate,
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

fn variant(scope: usize, data: &[u8]) -> Variant {
    Variant {
        scope,
        rule: "p0".to_owned(),
        offset: 0,
        data: data.to_vec(),
        matches: Matches::All,
        skip_unmatched: false,
    }
}

fn patch(name: &str, description: Option<&str>, variants: Vec<Variant>) -> Patch {
    Patch {
        name: name.to_owned(),
        description: description.map(str::to_owned),
        variants,
    }
}

fn simple(name: &str) -> Patch {
    patch(name, None, vec![variant(0, &[0x90])])
}

fn named(names: &[&str]) -> Module {
    Module {
        scopes: vec![any_scope()],
        patches: names.iter().map(|name| simple(name)).collect(),
    }
}

fn one(patch: Patch, scopes: Vec<Scope>) -> Module {
    Module {
        scopes,
        patches: vec![patch],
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
                    scope: 0,
                    rule: "p0".to_owned(),
                    offset: 0,
                    data: vec![0x40, 0x01, 0x80, 0x52],
                    matches: Matches::Exactly(1),
                    skip_unmatched: false,
                }],
            },
            Patch {
                name: "banner".to_owned(),
                description: None,
                variants: vec![Variant {
                    scope: 1,
                    rule: "p0".to_owned(),
                    offset: 0,
                    data: b"Registered\0".to_vec(),
                    matches: Matches::All,
                    skip_unmatched: true,
                }],
            },
        ],
    };
    insta::assert_snapshot!(source(&module));
}

#[test]
fn every_select_maps_to_its_runtime_form() {
    let selects = [
        Select::Any,
        Select::Family(Family::Arm64),
        Select::Family(Family::X86_64),
        Select::Subtype(Subtype::Arm64e),
        Select::Subtype(Subtype::Arm64eX1),
        Select::Subtype(Subtype::X86_64h),
    ];
    let scopes: Vec<Scope> = selects
        .into_iter()
        .enumerate()
        .map(|(n, select)| scope(select, Area::Whole, &format!("scope_{n}.yarac")))
        .collect();
    let variants = (0..scopes.len()).map(|n| variant(n, &[0x90])).collect();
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
    for matches in [Matches::All, Matches::First, Matches::Exactly(3)] {
        for skip_unmatched in [false, true] {
            variants.push(Variant {
                matches: match matches {
                    Matches::All => Matches::All,
                    Matches::First => Matches::First,
                    Matches::Exactly(n) => Matches::Exactly(n),
                },
                skip_unmatched,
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
            offset,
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
        matches: Matches::Exactly(12),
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
            rule: "p0".to_owned(),
            offset: 4,
            matches: Matches::First,
            ..variant(0, &[0x1f, 0x20, 0x03, 0xd5])
        },
        Variant {
            rule: "p0".to_owned(),
            offset: -2,
            skip_unmatched: true,
            ..variant(1, &[0x90, 0x90])
        },
    ];
    let src = source(&one(patch("both", Some("Nop on both."), variants), scopes));
    insta::assert_snapshot!(src);
}

#[test]
fn the_variant_rule_is_passed_through() {
    let variant = Variant {
        rule: "p41".to_owned(),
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
