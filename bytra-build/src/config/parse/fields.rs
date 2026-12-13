use std::ops::Range;

use toml::de::DeValue;

use super::{
    Entry, error_at,
    scalar::{parse_arch, parse_matches, parse_offset, parse_segment},
    string,
    value::{parse_address, parse_asm_value, parse_data_value, parse_signature_value},
    wrong_type,
};
use crate::{
    config::{Arch, Matches, Place, Signature, Spanned as Located, Value},
    error::{ConfigError, ConfigErrorKind},
};

pub(super) const KEYS: [&str; 11] = [
    "description",
    "arch",
    "segment",
    "signature",
    "address",
    "offset",
    "data",
    "expect",
    "asm",
    "matches",
    "skip_unmatched",
];

// A key as written: its span, and its value unless the value was rejected (already reported).
#[derive(Clone)]
pub(super) struct Keyed<T> {
    pub(super) key: Range<usize>,
    pub(super) value: Option<T>,
}

#[derive(Default)]
pub(super) struct Fields {
    pub(super) description: Option<String>,
    pub(super) arch: Option<Keyed<Arch>>,
    pub(super) area: Option<Keyed<Vec<Place>>>,
    pub(super) signature: Option<Keyed<Signature>>,
    pub(super) address: Option<Keyed<Located<u64>>>,
    pub(super) offset: Option<Keyed<i64>>,
    pub(super) data: Option<Keyed<Value<Vec<u8>>>>,
    pub(super) asm: Option<Keyed<Value<Located<String>>>>,
    pub(super) expect: Option<Keyed<Located<Value<Vec<u8>>>>>,
    pub(super) matches: Option<Keyed<Matches>>,
    pub(super) skip_unmatched: Option<Keyed<bool>>,
}

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Patch { has_variants: bool },
    Variant(Arch),
}

impl Fields {
    // The variant's own keys win over the shared ones, key by key.
    pub(super) fn merged(shared: &Fields, own: &Fields) -> Fields {
        fn pick<T: Clone>(own: &Option<T>, shared: &Option<T>) -> Option<T> {
            own.clone().or_else(|| shared.clone())
        }
        Fields {
            description: None,
            arch: None,
            area: pick(&own.area, &shared.area),
            signature: pick(&own.signature, &shared.signature),
            address: pick(&own.address, &shared.address),
            offset: pick(&own.offset, &shared.offset),
            data: pick(&own.data, &shared.data),
            asm: pick(&own.asm, &shared.asm),
            expect: pick(&own.expect, &shared.expect),
            matches: pick(&own.matches, &shared.matches),
            skip_unmatched: pick(&own.skip_unmatched, &shared.skip_unmatched),
        }
    }
}

pub(super) fn read_fields(
    entries: &[Entry<'_, '_>],
    mode: Mode,
    errors: &mut Vec<ConfigError>,
) -> Fields {
    let mut fields = Fields::default();
    for (key, value) in entries {
        let name = key.get_ref().as_ref();
        let key = key.span();
        let span = value.span();
        let value = value.get_ref();
        match name {
            "description" if matches!(mode, Mode::Variant(_)) => {
                errors.push(error_at(key, ConfigErrorKind::DescriptionInVariant));
            }
            "description" => match string(value, span, "description") {
                Ok(text) => fields.description = Some(text.to_owned()),
                Err(error) => errors.push(error),
            },
            "arch" => match mode {
                Mode::Variant(_) => errors.push(error_at(key, ConfigErrorKind::ArchInVariant)),
                Mode::Patch { has_variants: true } => {
                    errors.push(error_at(key, ConfigErrorKind::ArchWithVariants));
                }
                Mode::Patch { .. } => {
                    fields.arch = Some(keyed(
                        &key,
                        errors,
                        string(value, span.clone(), "arch").and_then(|s| parse_arch(s, span)),
                    ));
                }
            },
            "segment" => fields.area = Some(keyed(&key, errors, parse_segment(value, span))),
            "signature" => {
                fields.signature = Some(keyed(&key, errors, parse_signature_value(value, span)))
            }
            "address" => {
                fields.address = Some(keyed(
                    &key,
                    errors,
                    parse_address(value, span.clone()).map(|value| Located { value, span }),
                ));
            }
            "offset" => fields.offset = Some(keyed(&key, errors, parse_offset(value, span))),
            "data" => {
                fields.data = Some(keyed(&key, errors, parse_data_value(value, span, "data")))
            }
            "expect" => {
                fields.expect = Some(keyed(
                    &key,
                    errors,
                    parse_data_value(value, span.clone(), "expect")
                        .map(|value| Located { value, span }),
                ));
            }
            "asm" => fields.asm = Some(keyed(&key, errors, parse_asm_value(value, span))),
            "matches" => fields.matches = Some(keyed(&key, errors, parse_matches(value, span))),
            "skip_unmatched" => {
                fields.skip_unmatched = Some(keyed(
                    &key,
                    errors,
                    match value {
                        DeValue::Boolean(flag) => Ok(*flag),
                        _ => Err(wrong_type(span, "skip_unmatched", "a boolean")),
                    },
                ));
            }
            "x1" if matches!(mode, Mode::Variant(Arch::Arm64e))
                && matches!(value, DeValue::Table(_)) =>
            {
                errors.push(error_at(key, ConfigErrorKind::SubtypeNeedsQuotes));
            }
            other => errors.push(error_at(key, ConfigErrorKind::UnknownKey(other.to_owned()))),
        }
    }
    fields
}

fn keyed<T>(
    key: &Range<usize>,
    errors: &mut Vec<ConfigError>,
    result: Result<T, ConfigError>,
) -> Keyed<T> {
    Keyed {
        key: key.clone(),
        value: result.map_err(|error| errors.push(error)).ok(),
    }
}
