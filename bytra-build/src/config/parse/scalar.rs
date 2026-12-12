use std::ops::Range;

use toml::de::DeValue;

use super::{error_at, wrong_type};
use crate::{
    config::{Arch, Area, Matches},
    error::{ConfigError, ConfigErrorKind},
};

pub(super) fn parse_arch(text: &str, span: Range<usize>) -> Result<Arch, ConfigError> {
    Ok(match text {
        "arm64" => Arch::Arm64,
        "x86_64" => Arch::X86_64,
        "arm64e" => Arch::Arm64e,
        "arm64e.x1" => Arch::Arm64eX1,
        "x86_64h" => Arch::X86_64h,
        other => {
            return Err(error_at(
                span,
                ConfigErrorKind::UnknownArch(other.to_owned()),
            ));
        }
    })
}

/// A string or a non-empty array of strings, each checked by `item`.
fn one_or_many<T>(
    value: &DeValue<'_>,
    span: Range<usize>,
    key: &'static str,
    expected: &'static str,
    item: impl Fn(&str) -> Option<T>,
) -> Result<Vec<T>, ConfigError> {
    let parse = |value: &DeValue<'_>, span: Range<usize>| {
        value
            .as_str()
            .and_then(&item)
            .ok_or_else(|| wrong_type(span, key, expected))
    };
    match value {
        DeValue::Array(items) if items.is_empty() => Err(wrong_type(span, key, expected)),
        DeValue::Array(items) => items
            .iter()
            .map(|entry| parse(entry.get_ref(), entry.span()))
            .collect(),
        single => parse(single, span).map(|one| vec![one]),
    }
}

pub(super) fn segments(value: &DeValue<'_>, span: Range<usize>) -> Result<Area, ConfigError> {
    one_or_many(
        value,
        span,
        "segment",
        "a string or an array of strings",
        |s| Some(s.to_owned()),
    )
    .map(Area::Segments)
}

pub(super) fn sections(value: &DeValue<'_>, span: Range<usize>) -> Result<Area, ConfigError> {
    one_or_many(
        value,
        span,
        "section",
        "a \"SEGMENT,section\" string or an array of them",
        |s| {
            let (segment, section) = s.split_once(',')?;
            let valid = !segment.is_empty() && !section.is_empty() && !section.contains(',');
            valid.then(|| (segment.to_owned(), section.to_owned()))
        },
    )
    .map(Area::Sections)
}

pub(super) fn parse_offset(value: &DeValue<'_>, span: Range<usize>) -> Result<i64, ConfigError> {
    let invalid = || wrong_type(span.clone(), "offset", "an integer or a numeric string");
    match value {
        DeValue::Integer(integer) => {
            i64::from_str_radix(integer.as_str(), integer.radix()).map_err(|_| invalid())
        }
        DeValue::String(text) => {
            let (negative, digits) = match text.strip_prefix('-') {
                Some(rest) => (true, rest),
                None => (false, text.as_ref()),
            };
            let (radix, digits) = match digits.strip_prefix("0x") {
                Some(hex) => (16, hex),
                None => (10, digits),
            };
            if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                return Err(invalid());
            }
            let magnitude = i128::from_str_radix(digits, radix).map_err(|_| invalid())?;
            let signed = if negative { -magnitude } else { magnitude };
            i64::try_from(signed).map_err(|_| invalid())
        }
        _ => Err(invalid()),
    }
}

pub(super) fn parse_matches(
    value: &DeValue<'_>,
    span: Range<usize>,
) -> Result<Matches, ConfigError> {
    let invalid = |span| {
        wrong_type(
            span,
            "matches",
            "\"all\", \"first\" or an integer of at least 1",
        )
    };
    match value {
        DeValue::String(text) if text == "all" => Ok(Matches::All),
        DeValue::String(text) if text == "first" => Ok(Matches::First),
        DeValue::Integer(integer) => match i64::from_str_radix(integer.as_str(), integer.radix()) {
            Ok(0) => Err(error_at(span, ConfigErrorKind::ZeroMatches)),
            Ok(count) => usize::try_from(count)
                .map(Matches::Exactly)
                .map_err(|_| invalid(span)),
            Err(_) => Err(invalid(span)),
        },
        _ => Err(invalid(span)),
    }
}
