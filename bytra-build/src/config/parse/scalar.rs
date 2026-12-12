use std::ops::Range;

use toml::de::DeValue;

use super::{error_at, wrong_type};
use crate::{
    config::{Arch, Matches, Place},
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

/// A string or a non-empty array of strings, each checked by `item` and paired with its span.
fn one_or_many<T>(
    value: &DeValue<'_>,
    span: Range<usize>,
    key: &'static str,
    expected: &'static str,
    item: impl Fn(&str) -> Option<T>,
) -> Result<Vec<(Range<usize>, T)>, ConfigError> {
    let parse = |value: &DeValue<'_>, span: Range<usize>| {
        value
            .as_str()
            .and_then(&item)
            .map(|parsed| (span.clone(), parsed))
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

pub(super) fn parse_segment(
    value: &DeValue<'_>,
    span: Range<usize>,
) -> Result<Vec<Place>, ConfigError> {
    let entries = one_or_many(
        value,
        span,
        "segment",
        "a \"SEGMENT\" or \"SEGMENT,section\" string, or an array of them",
        |text| match text.split_once(',') {
            None => Some(Place::Segment(text.to_owned())),
            Some((segment, section)) => {
                let valid = !segment.is_empty() && !section.is_empty() && !section.contains(',');
                valid.then(|| Place::Section(segment.to_owned(), section.to_owned()))
            }
        },
    )?;
    let mut places: Vec<Place> = Vec::with_capacity(entries.len());
    for (span, place) in entries {
        if let Some(kind) = places.iter().find_map(|earlier| clash(earlier, &place)) {
            return Err(error_at(span, kind));
        }
        places.push(place);
    }
    Ok(places)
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
