//! `[p.<arch>]` variants through `compile`: the module they generate, the files and warnings they
//! share, and the diagnostics of the invalid combinations. Needs `llvm-tools` for the `asm` cases.

use std::collections::BTreeSet;

use crate::harness::*;

/// Two variants over shared `signature` and `data`; `arm64` overrides `data`.
const TWO_VARIANTS: &str =
    "[p]\nsignature = \"01 02\"\ndata = \"aa\"\n\n[p.arm64]\ndata = \"bb\"\n\n[p.x86_64]\n";

/// The three patches of the arch-variants layout: asm variants, address variants and shared keys
/// with one override.
const THREE_PATCHES: &str = r#"
[verbose_logs]
description = "log_is_verbose() always returns true"
segment     = "__TEXT,__text"

[verbose_logs.arm64]
signature = "08 ?? ?? ?? 08 ?? ?? 39 1f 05 00 71 e0 97 9f 1a c0 03 5f d6"
asm       = '''
    mov w0, #1
    ret
'''

[verbose_logs.x86_64]
signature = "55 48 89 e5 0f b6 47 ?? 3c 01 0f 97 c0 5d c3"
asm       = '''
    mov eax, 1
    ret
'''

[client_limit]
description = "accept_loop off-by-one: the 64th client was refused"

[client_limit.arm64]
address = 0x100004a3c
expect  = "1f fd 00 71"
data    = "1f 01 01 71"

[client_limit.x86_64]
address = 0x100003f10
expect  = "83 f8 3f"
data    = "83 f8 40"

[protocol_magic]
description = "Speak handshake v3 to the upgraded upstream"
segment     = "__TEXT,__const"
signature   = { u32 = 0xac3e0002 }
data        = { u32 = 0xac3e0003 }
matches     = 2

[protocol_magic.arm64]

[protocol_magic.x86_64]
matches = 1
"#;

fn generated_for(config: &str) -> String {
    let krate = Crate::with_config(config);
    krate.compile(CONFIG).unwrap_ok();
    krate.generated()
}

fn error_of(config: &str) -> String {
    Crate::with_config(config)
        .compile(CONFIG)
        .unwrap_err()
        .display
        .clone()
}

fn warnings(cargo_lines: &[String]) -> Vec<&str> {
    cargo_lines
        .iter()
        .filter_map(|line| line.strip_prefix("cargo::warning="))
        .collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|&name| name.to_owned()).collect()
}

/// The `select:` expression of every `Variant { … }` of the module, in order.
fn selects(src: &str) -> Vec<String> {
    let squeezed = squeeze(src);
    let constants = &squeezed[squeezed.find("pubconst").expect("a constant")..];
    constants
        .split("Variant{select:")
        .skip(1)
        .map(|rest| rest[..rest.find(",locator:").expect("a locator")].to_owned())
        .collect()
}

#[test]
fn a_patch_with_variants_generates_one_constant() {
    let squeezed = squeeze(&generated_for(TWO_VARIANTS));

    assert_eq!(squeezed.matches("pubconst").count(), 1, "{squeezed}");
    assert!(squeezed.contains("pubconstP:&::bytra::Patch"), "{squeezed}");
}

#[test]
fn the_variants_come_out_in_file_order_with_their_selectors() {
    let family = |name: &str| format!("Family(::bytra::__private::Family::{name})");
    let config = "[p]\nsignature = \"01\"\ndata = \"aa\"\n\n\
                  [p.x86_64]\n\n[p.\"arm64e.x1\"]\n\n[p.arm64]\n\n[p.arm64e]\n\n[p.x86_64h]\n";

    let found = selects(&generated_for(config));

    assert_eq!(
        found,
        [
            format!("::bytra::__private::Select::{}", family("X86_64")),
            "::bytra::__private::Select::Exact(::bytra::Arch::Arm64eX1)".to_owned(),
            format!("::bytra::__private::Select::{}", family("Arm64")),
            "::bytra::__private::Select::Exact(::bytra::Arch::Arm64e)".to_owned(),
            "::bytra::__private::Select::Exact(::bytra::Arch::X86_64h)".to_owned(),
        ]
    );
}

#[test]
fn each_variant_writes_its_own_data_or_the_shared_one() {
    let squeezed = squeeze(&generated_for(TWO_VARIANTS));

    assert_eq!(
        quoted_after(&squeezed, "data:b\""),
        ["\\xBB", "\\xAA"],
        "{squeezed}"
    );
}

#[test]
fn a_variant_inherits_and_overrides_the_shared_matches() {
    let squeezed = squeeze(&generated_for(THREE_PATCHES));

    let counts: Vec<_> = squeezed
        .match_indices("matches:::bytra::Matches::")
        .map(|(at, found)| {
            let rest = &squeezed[at + found.len()..];
            rest[..rest.find(',').expect("a comma")].to_owned()
        })
        .collect();
    assert_eq!(counts, ["All", "All", "Exactly(2)", "Exactly(1)"]);
}

#[test]
fn variants_of_other_archs_get_rules_files_of_their_own() {
    let krate = Crate::with_config(TWO_VARIANTS);

    krate.compile(CONFIG).unwrap_ok();

    assert_eq!(
        Crate::entries(&krate.bytra_dir()),
        set(&["patches.rs", "scope_0.yarac", "scope_1.yarac"])
    );
    let data = [0x00, 0x01, 0x02, 0x00];
    assert_eq!(krate.matching_rules("scope_0.yarac", &data).len(), 1);
    assert_eq!(krate.matching_rules("scope_1.yarac", &data).len(), 1);
}

#[test]
fn a_variant_shares_its_scope_with_a_plain_patch_of_its_arch() {
    let config = "\
[a]
signature = \"01\"
data = \"aa\"

[a.arm64]

[b]
arch = \"arm64\"
signature = \"02\"
data = \"bb\"
";
    let krate = Crate::with_config(config);

    krate.compile(CONFIG).unwrap_ok();

    assert_eq!(
        Crate::entries(&krate.bytra_dir()),
        set(&["patches.rs", "scope_0.yarac"])
    );
    assert_eq!(krate.matching_rules("scope_0.yarac", &[1, 2]).len(), 2);
}

#[test]
fn the_three_patch_layout_compiles_into_three_constants() {
    let krate = Crate::with_config(THREE_PATCHES);

    krate.compile(CONFIG).unwrap_ok();

    let src = krate.generated();
    let squeezed = squeeze(&src);
    for name in ["VERBOSE_LOGS", "CLIENT_LIMIT", "PROTOCOL_MAGIC"] {
        assert_eq!(
            squeezed.matches(&format!("pubconst{name}:")).count(),
            1,
            "{name}"
        );
    }
    assert!(src.contains("log_is_verbose() always returns true"));
    assert!(src.contains("Speak handshake v3 to the upgraded upstream"));
    assert_eq!(
        Crate::entries(&krate.bytra_dir()),
        set(&[
            "patches.rs",
            "scope_0.yarac",
            "scope_1.yarac",
            "scope_2.yarac",
            "scope_3.yarac"
        ])
    );
}

#[test]
fn address_variants_generate_one_locator_address_each() {
    let src = generated_for(THREE_PATCHES);

    let squeezed = squeeze(&src);
    let found: Vec<_> = squeezed
        .match_indices("Locator::Address(0x")
        .map(|(at, found)| {
            let rest = &squeezed[at + found.len()..];
            rest[..rest.find(')').expect("a parenthesis")].to_owned()
        })
        .collect();
    assert_eq!(found, ["100004a3c", "100003f10"]);
}

#[test]
fn a_shared_asm_assembles_for_the_isa_of_each_variant() {
    let shared = "[p]\nsignature = \"01\"\nasm = \"ret\"\n\n[p.arm64]\n\n[p.x86_64]\n";
    let written = "[p]\nsignature = \"01\"\n\n[p.arm64]\ndata = \"c0 03 5f d6\"\n\n[p.x86_64]\ndata = \"c3\"\n";

    assert_eq!(generated_for(shared), generated_for(written));
}

#[test]
fn shared_keys_generate_the_module_of_keys_written_in_every_variant() {
    let written = "\
[p]
description = \"d\"

[p.arm64]
segment = \"__TEXT\"
signature = \"01 02\"
offset = 4
data = \"aa\"
matches = 2

[p.x86_64]
segment = \"__TEXT\"
signature = \"01 02\"
offset = 4
data = \"aa\"
matches = 2
";
    let shared = "\
[p]
description = \"d\"
segment = \"__TEXT\"
signature = \"01 02\"
offset = 4
data = \"aa\"
matches = 2

[p.arm64]

[p.x86_64]
";

    assert_eq!(generated_for(shared), generated_for(written));
}

#[test]
fn inline_variants_generate_the_module_of_variant_tables() {
    let inline =
        "[p]\nsignature = \"01 02\"\ndata = \"aa\"\narm64 = { data = \"bb\" }\nx86_64 = {}\n";
    let one_inline =
        "p = { signature = \"01 02\", data = \"aa\", arm64 = { data = \"bb\" }, x86_64 = {} }\n";

    assert_eq!(generated_for(inline), generated_for(TWO_VARIANTS));
    assert_eq!(generated_for(one_inline), generated_for(TWO_VARIANTS));
}

#[test]
fn a_single_variant_generates_the_module_of_the_patch_with_that_arch() {
    let variant = "[p]\nsignature = \"01 02\"\ndata = \"aa\"\n\n[p.arm64]\n";
    let arch = "[p]\narch = \"arm64\"\nsignature = \"01 02\"\ndata = \"aa\"\n";

    assert_eq!(generated_for(variant), generated_for(arch));
}

#[test]
fn files_shared_by_variants_rerun_once() {
    let config = "\
[p]
signature = \"@both.yar::one\"
data = \"@blob.bin\"

[p.arm64]

[p.x86_64]
";
    let krate = Crate::with_config(config);
    krate.write(
        "rules/both.yar",
        "rule one { strings: $a = { 01 } condition: $a }\n",
    );
    krate.write("data/blob.bin", "\u{1}");
    krate.write(
        "patches.toml",
        &format!("rules = \"rules\"\ndata = \"data\"\n{config}"),
    );

    let outcome = krate.compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(outcome.rerun(), [CONFIG, "rules/both.yar", "data/blob.bin"]);
}

#[test]
fn a_short_expect_warns_with_the_variant_it_belongs_to() {
    let config = "[p]\ndata = \"01 02 03 04\"\n\n[p.arm64]\naddress = 4096\nexpect = \"01 02\"\n\n[p.x86_64]\naddress = 8192\n";

    let outcome = Crate::with_config(config).compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        warnings(&outcome.cargo_lines),
        [
            "patches.toml:6:10: `expect` is 2 bytes, shorter than the 4 bytes written (variant `arm64`)"
        ]
    );
}

#[test]
fn a_short_expect_of_a_single_variant_patch_warns_without_a_variant() {
    let config = "[p]\ndata = \"01 02 03 04\"\n\n[p.arm64]\naddress = 4096\nexpect = \"01 02\"\n";

    let outcome = Crate::with_config(config).compile(CONFIG);

    outcome.unwrap_ok();
    assert_eq!(
        warnings(&outcome.cargo_lines),
        ["patches.toml:6:10: `expect` is 2 bytes, shorter than the 4 bytes written"]
    );
}

#[test]
fn an_asm_error_names_its_variant_at_its_place_in_the_file() {
    let config = "[p]\nsignature = \"01\"\n\n[p.arm64]\nasm = \"nop\"\n\n[p.x86_64]\nasm = \"  bogus eax\"\n";

    assert_eq!(
        error_of(config),
        "patches.toml:8:10: invalid instruction mnemonic 'bogus' (variant `x86_64`)"
    );
}

#[test]
fn an_asm_error_of_a_single_variant_patch_names_no_variant() {
    let config = "[p]\nsignature = \"01\"\n\n[p.x86_64]\nasm = \"  bogus eax\"\n";

    assert_eq!(
        error_of(config),
        "patches.toml:5:10: invalid instruction mnemonic 'bogus'"
    );
}

#[test]
fn a_table_that_is_no_arch_is_reported_at_its_key() {
    let config = "[p]\nsignature = \"01\"\ndata = \"aa\"\n\n[p.arm32]\n";

    assert_eq!(
        error_of(config),
        "patches.toml:5:5: `arm32` is not an arch variant: use `arm64`, `x86_64`, `arm64e`, `\"arm64e.x1\"` or `x86_64h`"
    );
}

#[test]
fn an_arch_named_key_that_is_no_table_is_reported() {
    let config = "[p]\nsignature = \"01\"\ndata = \"aa\"\narm64 = 5\n";

    let display = error_of(config);

    assert!(display.starts_with("patches.toml:4:"), "{display}");
    assert!(display.ends_with(": `arm64` must be a table"), "{display}");
}

#[test]
fn an_unquoted_subtype_is_reported_at_its_nested_table() {
    let config = "[p]\nsignature = \"01\"\ndata = \"aa\"\n\n[p.arm64e.x1]\n";

    assert_eq!(
        error_of(config),
        "patches.toml:5:11: quote the subtype as in `[name.\"arm64e.x1\"]`: unquoted, `arm64e.x1` is two nested tables"
    );
}

#[test]
fn a_top_arch_beside_variants_is_reported_at_the_arch_key() {
    let config = "[p]\narch = \"arm64\"\nsignature = \"01\"\ndata = \"aa\"\n\n[p.arm64]\n";

    assert_eq!(
        error_of(config),
        "patches.toml:2:1: `arch` and arch variants exclude each other"
    );
}

#[test]
fn an_arch_inside_a_variant_is_reported_at_the_arch_key() {
    let config = "[p]\nsignature = \"01\"\ndata = \"aa\"\n\n[p.arm64]\narch = \"arm64\"\n";

    assert_eq!(
        error_of(config),
        "patches.toml:6:1: a variant takes its arch from its name: remove `arch`"
    );
}

#[test]
fn a_description_inside_a_variant_is_reported_at_the_key() {
    let config = "[p]\nsignature = \"01\"\ndata = \"aa\"\n\n[p.arm64]\ndescription = \"x\"\n";

    assert_eq!(
        error_of(config),
        "patches.toml:6:1: `description` belongs to the patch, not to a variant"
    );
}

#[test]
fn a_variant_missing_a_key_is_reported_at_its_table_with_its_arch() {
    let config = "[p]\ndata = \"aa\"\n\n[p.arm64]\nsignature = \"01\"\n\n[p.x86_64]\n";

    assert_eq!(
        error_of(config),
        "patches.toml:7:5: missing `signature` or `address` (variant `x86_64`)"
    );
}

#[test]
fn every_incomplete_variant_is_reported_in_file_order() {
    let config = "[p]\n\n[p.arm64]\ndata = \"aa\"\n\n[p.x86_64]\nsignature = \"01\"\n";

    assert_eq!(
        error_of(config),
        "patches.toml:3:5: missing `signature` or `address` (variant `arm64`)\n\
         patches.toml:6:5: missing `data` or `asm` (variant `x86_64`)"
    );
}

#[test]
fn a_shared_signature_and_a_variant_address_conflict_at_the_address() {
    let config = "[p]\nsignature = \"01\"\ndata = \"aa\"\n\n[p.arm64]\naddress = 4096\n";

    assert_eq!(
        error_of(config),
        "patches.toml:6:1: `signature` and `address` exclude each other (variant `arm64`)"
    );
}

#[test]
fn a_shared_data_and_a_variant_asm_conflict_at_the_asm() {
    let config = "[p]\nsignature = \"01\"\ndata = \"aa\"\n\n[p.arm64]\nasm = \"nop\"\n";

    assert_eq!(
        error_of(config),
        "patches.toml:6:1: `data` and `asm` exclude each other (variant `arm64`)"
    );
}

#[test]
fn a_shared_segment_with_an_address_variant_is_reported_at_the_segment() {
    let config = "[p]\ndata = \"aa\"\nsegment = \"__TEXT\"\n\n[p.arm64]\naddress = 4096\n";

    assert_eq!(
        error_of(config),
        "patches.toml:3:1: `address` excludes `segment` (variant `arm64`)"
    );
}

#[test]
fn a_bad_shared_value_is_reported_once_without_a_variant() {
    let config = "[p]\nsignature = \"01\"\ndata = \"zz\"\n\n[p.arm64]\n\n[p.x86_64]\n";

    let display = error_of(config);

    assert_eq!(display.lines().count(), 1, "{display}");
    assert!(display.starts_with("patches.toml:3:"), "{display}");
    assert!(!display.contains("variant"), "{display}");
}

#[test]
fn a_variant_table_written_twice_is_a_syntax_error() {
    let config = "[p]\nsignature = \"01\"\ndata = \"aa\"\n\n[p.arm64]\n\n[p.arm64]\n";

    let display = error_of(config);

    assert!(display.starts_with("patches.toml:7:"), "{display}");
}

#[test]
fn nothing_is_written_when_a_variant_is_rejected() {
    let krate = Crate::with_config("[p]\ndata = \"aa\"\n\n[p.arm64]\n");

    krate.compile(CONFIG).unwrap_err();

    assert!(Crate::entries(&krate.out_dir()).is_empty());
}
