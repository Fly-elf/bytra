use std::ops::Range;

use toml::de::{DeTable, DeValue};

use super::{
    error_at, in_file_order,
    scalar::{parse_arch, parse_matches, parse_offset, parse_segment},
    string,
    value::{parse_address, parse_asm_value, parse_data_value, parse_signature_value},
    wrong_type,
};
use crate::{
    config::{
        Arch, Content, Locator, Matches, PatchDef, Place, Signature, Spanned as Located, Value,
        VariantDef,
    },
    error::{ConfigError, ConfigErrorKind},
};

struct Fields {
    description: Option<String>,
    arch: Option<Arch>,
    area: Vec<Place>,
    signature: Option<Signature>,
    address: Option<Located<u64>>,
    offset: i64,
    data: Option<Value<Vec<u8>>>,
    asm: Option<Value<Located<String>>>,
    content_keys: Vec<(&'static str, Range<usize>)>,
    expect: Option<Located<Value<Vec<u8>>>>,
    matches: Matches,
    skip_unmatched: bool,
}

pub(super) fn patch_def(
    name: Located<String>,
    table: &DeTable<'_>,
    errors: &mut Vec<ConfigError>,
) -> Option<PatchDef> {
    let before = errors.len();
    let fields = read_fields(table, errors);
    check_fields(&fields, &name, table, errors);
    if errors.len() > before {
        return None;
    }
    build(name, fields)
}

fn read_fields(table: &DeTable<'_>, errors: &mut Vec<ConfigError>) -> Fields {
    let mut fields = Fields {
        description: None,
        arch: None,
        area: Vec::new(),
        signature: None,
        address: None,
        offset: 0,
        data: None,
        asm: None,
        content_keys: Vec::new(),
        expect: None,
        matches: Matches::All,
        skip_unmatched: false,
    };

    for (key, value) in in_file_order(table) {
        let span = value.span();
        let value = value.get_ref();
        let mut push = |result: Result<(), ConfigError>| {
            if let Err(error) = result {
                errors.push(error);
            }
        };
        match key.get_ref().as_ref() {
            "description" => push(string(value, span, "description").map(|s| {
                fields.description = Some(s.to_owned());
            })),
            "arch" => push(
                string(value, span.clone(), "arch")
                    .and_then(|s| parse_arch(s, span))
                    .map(|a| fields.arch = Some(a)),
            ),
            "segment" => push(parse_segment(value, span).map(|a| fields.area = a)),
            "signature" => {
                push(parse_signature_value(value, span).map(|s| fields.signature = Some(s)));
            }
            "address" => push(parse_address(value, span.clone()).map(|address| {
                fields.address = Some(Located {
                    value: address,
                    span,
                });
            })),
            "offset" => push(parse_offset(value, span).map(|o| fields.offset = o)),
            "data" => {
                fields.content_keys.push(("data", key.span()));
                push(parse_data_value(value, span, "data").map(|d| fields.data = Some(d)));
            }
            "expect" => push(
                parse_data_value(value, span.clone(), "expect").map(|expect| {
                    fields.expect = Some(Located {
                        value: expect,
                        span,
                    });
                }),
            ),
            "asm" => {
                fields.content_keys.push(("asm", key.span()));
                push(parse_asm_value(value, span).map(|a| fields.asm = Some(a)));
            }
            "matches" => push(parse_matches(value, span).map(|m| fields.matches = m)),
            "skip_unmatched" => match value {
                DeValue::Boolean(flag) => fields.skip_unmatched = *flag,
                _ => push(Err(wrong_type(span, "skip_unmatched", "a boolean"))),
            },
            other => push(Err(error_at(
                key.span(),
                ConfigErrorKind::UnknownKey(other.to_owned()),
            ))),
        }
    }
    fields
}

fn check_fields(
    fields: &Fields,
    name: &Located<String>,
    table: &DeTable<'_>,
    errors: &mut Vec<ConfigError>,
) {
    let keys = in_file_order(table);
    let locators: Vec<_> = keys
        .iter()
        .filter(|(key, _)| matches!(key.get_ref().as_ref(), "signature" | "address"))
        .collect();
    match locators.as_slice() {
        [] => errors.push(error_at(name.span.clone(), ConfigErrorKind::MissingLocator)),
        [_, (second, _), ..] => {
            errors.push(error_at(second.span(), ConfigErrorKind::LocatorConflict))
        }
        _ => {}
    }
    if let Some((address, _)) = keys.iter().find(|(key, _)| key.get_ref() == "address") {
        if fields.arch.is_none() && !table.contains_key("arch") {
            errors.push(error_at(address.span(), ConfigErrorKind::AddressNeedsArch));
        }
        for (key, _) in &keys {
            let excluded = match key.get_ref().as_ref() {
                "offset" => "offset",
                "segment" => "segment",
                "matches" => "matches",
                "skip_unmatched" => "skip_unmatched",
                _ => continue,
            };
            errors.push(error_at(
                key.span(),
                ConfigErrorKind::AddressExcludes(excluded),
            ));
        }
    }
    match fields.content_keys.as_slice() {
        [] => errors.push(error_at(name.span.clone(), ConfigErrorKind::MissingContent)),
        [_, (_, second), ..] => {
            errors.push(error_at(second.clone(), ConfigErrorKind::ContentConflict))
        }
        _ => {}
    }
    if let Some((_, span)) = fields.content_keys.iter().find(|(key, _)| *key == "asm")
        && fields.arch.is_none()
        && !table.contains_key("arch")
    {
        errors.push(error_at(span.clone(), ConfigErrorKind::AsmNeedsArch));
    }
}

fn build(name: Located<String>, fields: Fields) -> Option<PatchDef> {
    Some(PatchDef {
        name,
        description: fields.description,
        variants: vec![VariantDef {
            arch: fields.arch,
            locator: match fields.address {
                Some(address) => Locator::Address(address),
                None => Locator::Signature {
                    signature: fields.signature?,
                    area: fields.area,
                    offset: fields.offset,
                    matches: fields.matches,
                    skip_unmatched: fields.skip_unmatched,
                },
            },
            content: match (fields.data, fields.asm) {
                (Some(value), _) => Content::Data(value),
                (None, Some(value)) => Content::Asm(value),
                (None, None) => return None,
            },
            expect: fields.expect,
        }],
    })
}
