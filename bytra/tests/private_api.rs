//! The `bytra::__private` surface generated code relies on, and `Patch` equality.

#[path = "support/mod.rs"]
mod support;

use std::panic::{self, AssertUnwindSafe};

use bytra::__private::{Area, Family, Place, Scope, Select, check_version};
use bytra::{Arch, Matches};

use support::patches::*;

const VERSION: &str = env!("CARGO_PKG_VERSION");

// Evaluated at compile time: the call must be `const` and accept bytra's own version.
const _: () = check_version(VERSION);

fn panic_message(call: impl FnOnce()) -> Option<String> {
    let payload = panic::catch_unwind(AssertUnwindSafe(call)).err()?;
    let message = payload.downcast_ref::<String>().cloned().or_else(|| {
        payload
            .downcast_ref::<&str>()
            .map(|text| (*text).to_owned())
    });
    Some(message.expect("a text panic payload"))
}

#[test]
fn check_version_accepts_the_version_of_bytra() {
    assert_eq!(panic_message(|| check_version(VERSION)), None);
}

#[test]
fn check_version_rejects_any_other_version_naming_bytras_own() {
    let mut last_char_changed = VERSION.to_owned();
    last_char_changed.pop();
    last_char_changed.push('9');
    let longer = format!("{VERSION}.1");
    let shorter = &VERSION[..VERSION.len() - 1];
    let expected =
        format!("this is bytra {VERSION}: use the same version of bytra and bytra-build");

    for other in [
        "",
        "0.0.0",
        "99.99.99",
        &longer,
        shorter,
        &last_char_changed,
    ] {
        if other == VERSION {
            continue;
        }
        let message = panic_message(|| check_version(other));
        assert_eq!(message.as_deref(), Some(expected.as_str()), "{other:?}");
    }
}

#[test]
fn scope_debug_prints_the_rules_as_a_byte_count() {
    let scope = Scope {
        select: Select::Any,
        area: Area::Whole,
        rules: &[1, 2, 3, 4, 5],
    };
    assert_eq!(
        format!("{scope:?}"),
        "Scope { select: Any, area: Whole, rules: <5 bytes> }"
    );
    assert_eq!(
        format!("{scope:#?}"),
        "Scope {\n    select: Any,\n    area: Whole,\n    rules: <5 bytes>,\n}"
    );
}

#[test]
fn scope_debug_shows_select_and_area_as_derived() {
    let cases = [
        (
            Select::Family(Family::Arm64),
            Area::Places(&[Place::Segment("__TEXT"), Place::Segment("__DATA")]),
            r#"Scope { select: Family(Arm64), area: Places([Segment("__TEXT"), Segment("__DATA")]), rules: <0 bytes> }"#,
        ),
        (
            Select::Exact(Arch::Arm64e),
            Area::Places(&[Place::Section("__TEXT", "__text")]),
            r#"Scope { select: Exact(Arm64e), area: Places([Section("__TEXT", "__text")]), rules: <0 bytes> }"#,
        ),
        (
            Select::Family(Family::X86_64),
            Area::Places(&[
                Place::Section("__DATA", "__const"),
                Place::Segment("__TEXT"),
            ]),
            r#"Scope { select: Family(X86_64), area: Places([Section("__DATA", "__const"), Segment("__TEXT")]), rules: <0 bytes> }"#,
        ),
        (
            Select::Family(Family::X86_64),
            Area::Whole,
            "Scope { select: Family(X86_64), area: Whole, rules: <0 bytes> }",
        ),
    ];
    for (select, area, expected) in cases {
        let scope = Scope {
            select,
            area,
            rules: &[],
        };
        assert_eq!(format!("{scope:?}"), expected);
    }
}

#[test]
fn scope_debug_stays_short_for_a_real_rules_blob() {
    let blob = blob(&[("r0", "{ de ad be ef }")]);
    assert!(
        blob.len() > 1000,
        "a compiled blob is large: {}",
        blob.len()
    );
    let scope = Scope {
        select: Select::Any,
        area: Area::Whole,
        rules: blob,
    };
    let text = format!("{scope:?}");
    assert!(text.contains(&format!("<{} bytes>", blob.len())), "{text}");
    assert!(text.len() < 200, "{text}");
}

#[test]
fn patch_debug_names_the_patch_without_dumping_the_rules() {
    let patch = single("disable-check", spec("{ de ad be ef }", &[0x90]));
    let text = format!("{patch:?}");
    assert!(text.contains("disable-check"), "{text}");
    assert!(text.contains(" bytes>"), "{text}");
    assert!(text.len() < 1000, "{} bytes of Debug", text.len());
}

fn base_scope() -> &'static Scope {
    scope(Select::Any, Area::Whole, &[("r0", "{ de ad be ef }")])
}

#[test]
fn patches_are_equal_when_name_and_variants_are_equal_whatever_their_address() {
    let scope = base_scope();
    let a = patch("p", vec![variant(scope, "r0")]);
    let b = patch("p", vec![variant(scope, "r0")]);
    assert_eq!(a, b);

    let again = patch("p", vec![variant(base_scope(), "r0")]);
    assert_eq!(a, again, "equal scopes at different addresses");
}

#[test]
fn patches_differ_when_anything_in_them_differs() {
    let scope = base_scope();
    let base = || variant(scope, "r0");
    let reference = patch("p", vec![base()]);
    let others: Vec<(&str, &bytra::Patch)> = vec![
        ("name", patch("q", vec![base()])),
        ("rule", patch("p", vec![variant(scope, "r1")])),
        (
            "offset",
            patch(
                "p",
                vec![spec("", &[0x90]).offset(4).variant_in(scope, "r0")],
            ),
        ),
        (
            "data",
            patch("p", vec![spec("", &[0x91]).variant_in(scope, "r0")]),
        ),
        (
            "matches",
            patch(
                "p",
                vec![
                    spec("", &[0x90])
                        .matches(Matches::First)
                        .variant_in(scope, "r0"),
                ],
            ),
        ),
        (
            "exact count",
            patch(
                "p",
                vec![
                    spec("", &[0x90])
                        .matches(Matches::Exactly(2))
                        .variant_in(scope, "r0"),
                ],
            ),
        ),
        (
            "skip_unmatched",
            patch(
                "p",
                vec![spec("", &[0x90]).skip_unmatched().variant_in(scope, "r0")],
            ),
        ),
        (
            "expect",
            patch(
                "p",
                vec![spec("", &[0x90]).expect(&[0x00]).variant_in(scope, "r0")],
            ),
        ),
        (
            "select",
            patch(
                "p",
                vec![variant(
                    self::scope(
                        Select::Family(Family::Arm64),
                        Area::Whole,
                        &[("r0", "{ de ad be ef }")],
                    ),
                    "r0",
                )],
            ),
        ),
        (
            "area",
            patch(
                "p",
                vec![variant(
                    self::scope(
                        Select::Any,
                        Area::Places(&[Place::Segment("__TEXT")]),
                        &[("r0", "{ de ad be ef }")],
                    ),
                    "r0",
                )],
            ),
        ),
        (
            "section instead of segment",
            patch(
                "p",
                vec![variant(
                    self::scope(
                        Select::Any,
                        Area::Places(&[Place::Section("__TEXT", "__text")]),
                        &[("r0", "{ de ad be ef }")],
                    ),
                    "r0",
                )],
            ),
        ),
        (
            "mixed places",
            patch(
                "p",
                vec![variant(
                    self::scope(
                        Select::Any,
                        Area::Places(&[
                            Place::Segment("__TEXT"),
                            Place::Section("__DATA", "__const"),
                        ]),
                        &[("r0", "{ de ad be ef }")],
                    ),
                    "r0",
                )],
            ),
        ),
        (
            "rules",
            patch(
                "p",
                vec![variant(
                    self::scope(Select::Any, Area::Whole, &[("r0", "{ de ad be ee }")]),
                    "r0",
                )],
            ),
        ),
        ("variant count", patch("p", vec![base(), base()])),
        ("no variants", patch("p", vec![])),
    ];
    for (what, other) in others {
        assert_ne!(reference, other, "{what}");
    }
}

#[test]
fn address_patches_are_equal_when_every_field_is_equal() {
    let make = || single_address("p", address(0x1_0010_0000, &[1, 2]).expect(&[0, 0]));
    assert_eq!(make(), make());
}

#[test]
fn address_patches_differ_when_anything_in_them_differs() {
    let reference = single_address("p", address(0x1_0010_0000, &[1, 2]).expect(&[0, 0]));
    let others = [
        (
            "name",
            single_address("q", address(0x1_0010_0000, &[1, 2]).expect(&[0, 0])),
        ),
        (
            "address",
            single_address("p", address(0x1_0010_0004, &[1, 2]).expect(&[0, 0])),
        ),
        (
            "data",
            single_address("p", address(0x1_0010_0000, &[1, 3]).expect(&[0, 0])),
        ),
        (
            "expect",
            single_address("p", address(0x1_0010_0000, &[1, 2]).expect(&[0, 1])),
        ),
        (
            "no expect",
            single_address("p", address(0x1_0010_0000, &[1, 2])),
        ),
        (
            "select",
            single_address(
                "p",
                address(0x1_0010_0000, &[1, 2])
                    .select(Select::Exact(Arch::Arm64))
                    .expect(&[0, 0]),
            ),
        ),
    ];
    for (what, other) in others {
        assert_ne!(reference, other, "{what}");
    }
}

#[test]
fn an_address_variant_never_equals_a_signature_variant() {
    let signature = single("p", spec("{ de ad be ef }", &[1, 2]));
    let address = single_address("p", address(0, &[1, 2]));
    assert_ne!(signature, address);
}
