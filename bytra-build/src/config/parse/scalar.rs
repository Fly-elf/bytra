use std::ops::Range;

use toml::de::DeValue;

use super::{error_at, wrong_type};
use crate::{
    config::{Arch, Matches, Place},
    error::{ConfigError, ConfigErrorKind},
};

pub(super) fn arch_named(text: &str) -> Option<Arch> {
    Some(match text {
        "arm64" => Arch::Arm64,
        "x86_64" => Arch::X86_64,
        "arm64e" => Arch::Arm64e,
        "arm64e.x1" => Arch::Arm64eX1,
        "x86_64h" => Arch::X86_64h,
        _ => return None,
    })
}

pub(super) fn parse_arch(text: &str, span: Range<usize>) -> Result<Arch, ConfigError> {
    arch_named(text).ok_or_else(|| error_at(span, ConfigErrorKind::UnknownArch(text.to_owned())))
}

/// A string or a non-empty array of strings, each checked in order by `item` against the entries before it.
/// `item` fails with `None` for a malformed entry, or with the error kind of a clash.
fn one_or_many<T>(
    value: &DeValue<'_>,
    span: Range<usize>,
    key: &'static str,
    expected: &'static str,
    mut item: impl FnMut(&str, &[T]) -> Result<T, Option<ConfigErrorKind>>,
) -> Result<Vec<T>, ConfigError> {
    let mut parsed = Vec::new();
    let mut push = |value: &DeValue<'_>, span: Range<usize>| {
        let text = value
            .as_str()
            .ok_or_else(|| wrong_type(span.clone(), key, expected))?;
        let entry = item(text, &parsed).map_err(|kind| match kind {
            Some(kind) => error_at(span.clone(), kind),
            None => wrong_type(span, key, expected),
        })?;
        parsed.push(entry);
        Ok(())
    };
    match value {
        DeValue::Array(items) if items.is_empty() => return Err(wrong_type(span, key, expected)),
        DeValue::Array(items) => {
            for entry in items.iter() {
                push(entry.get_ref(), entry.span())?;
            }
        }
        single => push(single, span)?,
    }
    Ok(parsed)
}

pub(super) fn parse_segment(
    value: &DeValue<'_>,
    span: Range<usize>,
) -> Result<Vec<Place>, ConfigError> {
    one_or_many(
        value,
        span,
        "segment",
        "a \"SEGMENT\" or \"SEGMENT,section\" string, or an array of them",
        |text, earlier| {
            let place = match text.split_once(',') {
                None if !text.is_empty() => Place::Segment(text.to_owned()),
                Some((segment, section))
                    if !segment.is_empty() && !section.is_empty() && !section.contains(',') =>
                {
                    Place::Section(segment.to_owned(), section.to_owned())
                }
                _ => return Err(None),
            };
            match earlier.iter().find_map(|before| clash(before, &place)) {
                Some(kind) => Err(Some(kind)),
                None => Ok(place),
            }
        },
    )
}

fn clash(earlier: &Place, later: &Place) -> Option<ConfigErrorKind> {
    match (earlier, later) {
        (a, b) if a == b => Some(ConfigErrorKind::AreaDuplicate(match b {
            Place::Segment(name) => name.clone(),
            Place::Section(segment, section) => format!("{segment},{section}"),
        })),
        (Place::Segment(segment), Place::Section(owner, section))
        | (Place::Section(owner, section), Place::Segment(segment))
            if segment == owner =>
        {
            Some(ConfigErrorKind::AreaOverlap {
                segment: segment.clone(),
                section: section.clone(),
            })
        }
        _ => None,
    }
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
