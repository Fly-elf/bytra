use std::{ops::Range, path::PathBuf};

use toml::{
    Spanned,
    de::{DeTable, DeValue},
};

use super::{
    Arch, Area, Config, Content, Matches, PatchDef, Settings, Signature, Spanned as Located, Value,
};
use crate::error::{ConfigError, ConfigErrorKind};

pub(crate) fn parse(source: &str) -> Result<Config, Vec<ConfigError>> {
    let (root, syntax) = DeTable::parse_recoverable(source);
    if !syntax.is_empty() {
        return Err(syntax
            .iter()
            .map(|error| {
                error_at(
                    error.span().unwrap_or(0..0),
                    ConfigErrorKind::Syntax(error.message().to_owned()),
                )
            })
            .collect());
    }

    let mut errors = Vec::new();
    let mut patches = Vec::new();
    for (key, value) in in_file_order(root.get_ref()) {
        match value.get_ref() {
            DeValue::Table(table) => {
                let name = Located {
                    value: key.get_ref().to_string(),
                    span: key.span(),
                };
                if let Some(patch) = patch_def(name, table, &mut errors) {
                    patches.push(patch);
                }
            }
            _ => errors.push(error_at(
                key.span(),
                ConfigErrorKind::NotATable(key.get_ref().to_string()),
            )),
        }
    }

    if errors.is_empty() {
        Ok(Config {
            settings: Settings::default(),
            patches,
        })
    } else {
        Err(errors)
    }
}

type Entry<'a, 'i> = (
    &'a Spanned<std::borrow::Cow<'i, str>>,
    &'a Spanned<DeValue<'i>>,
);

fn in_file_order<'a, 'i>(table: &'a DeTable<'i>) -> Vec<Entry<'a, 'i>> {
    let mut entries: Vec<_> = table.iter().collect();
    entries.sort_by_key(|(key, _)| key.span().start);
    entries
}

fn error_at(span: Range<usize>, kind: ConfigErrorKind) -> ConfigError {
    ConfigError { span, kind }
}

fn wrong_type(span: Range<usize>, key: &'static str, expected: &'static str) -> ConfigError {
    error_at(span, ConfigErrorKind::WrongType { key, expected })
}

fn patch_def(
    name: Located<String>,
    table: &DeTable<'_>,
    errors: &mut Vec<ConfigError>,
) -> Option<PatchDef> {
    let before = errors.len();
    let mut description = None;
    let mut arch = None;
    let mut area = None;
    let mut segment_key = None;
    let mut section_key = None;
    let mut signature = None;
    let mut offset = 0;
    let mut data = None;
    let mut asm = None;
    let mut content_keys: Vec<(&str, Range<usize>)> = Vec::new();
    let mut matches = Matches::All;
    let mut skip_unmatched = false;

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
                description = Some(s.to_owned());
            })),
            "arch" => push(
                string(value, span.clone(), "arch")
                    .and_then(|s| parse_arch(s, span))
                    .map(|a| arch = Some(a)),
            ),
            "segment" => {
                segment_key = Some(key.span());
                push(segments(value, span).map(|a| area = Some(a)));
            }
            "section" => {
                section_key = Some(key.span());
                push(sections(value, span).map(|a| area = Some(a)));
            }
            "signature" => push(parse_signature(value, span).map(|s| signature = Some(s))),
            "offset" => push(parse_offset(value, span).map(|o| offset = o)),
            "data" => {
                content_keys.push(("data", key.span()));
                push(parse_data(value, span).map(|d| data = Some(d)));
            }
            "asm" => {
                content_keys.push(("asm", key.span()));
                push(parse_asm(value, span).map(|a| asm = Some(a)));
            }
            "matches" => push(parse_matches(value, span).map(|m| matches = m)),
            "skip_unmatched" => match value {
                DeValue::Boolean(flag) => skip_unmatched = *flag,
                _ => push(Err(wrong_type(span, "skip_unmatched", "a boolean"))),
            },
            other => push(Err(error_at(
                key.span(),
                ConfigErrorKind::UnknownKey(other.to_owned()),
            ))),
        }
    }

    if let (Some(_), Some(span)) = (&segment_key, section_key) {
        errors.push(error_at(span, ConfigErrorKind::AreaConflict));
    }
    let present = |found: bool, key: &'static str, errors: &mut Vec<ConfigError>| {
        if !found {
            errors.push(error_at(
                name.span.clone(),
                ConfigErrorKind::MissingKey(key),
            ));
        }
    };
    present(table.contains_key("signature"), "signature", errors);
    match content_keys.as_slice() {
        [] => errors.push(error_at(name.span.clone(), ConfigErrorKind::MissingContent)),
        [_, (_, second), ..] => {
            errors.push(error_at(second.clone(), ConfigErrorKind::ContentConflict))
        }
        _ => {}
    }
    if let Some((_, span)) = content_keys.iter().find(|(key, _)| *key == "asm")
        && arch.is_none()
        && !table.contains_key("arch")
    {
        errors.push(error_at(span.clone(), ConfigErrorKind::AsmNeedsArch));
    }

    if errors.len() > before {
        return None;
    }
    Some(PatchDef {
        name,
        description,
        arch,
        area,
        signature: Signature::Pattern(signature?),
        offset,
        content: match (data, asm) {
            (Some(bytes), _) => Content::Data(Value::Inline(bytes)),
            (None, Some(source)) => Content::Asm(Value::Inline(source)),
            (None, None) => return None,
        },
        matches,
        skip_unmatched,
    })
}

fn string<'v>(
    value: &'v DeValue<'_>,
    span: Range<usize>,
    key: &'static str,
) -> Result<&'v str, ConfigError> {
    value
        .as_str()
        .ok_or_else(|| wrong_type(span, key, "a string"))
}

fn parse_arch(text: &str, span: Range<usize>) -> Result<Arch, ConfigError> {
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

fn segments(value: &DeValue<'_>, span: Range<usize>) -> Result<Area, ConfigError> {
    one_or_many(
        value,
        span,
        "segment",
        "a string or an array of strings",
        |s| Some(s.to_owned()),
    )
    .map(Area::Segments)
}

fn sections(value: &DeValue<'_>, span: Range<usize>) -> Result<Area, ConfigError> {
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

fn parse_signature(
    value: &DeValue<'_>,
    span: Range<usize>,
) -> Result<Located<String>, ConfigError> {
    if matches!(value, DeValue::Table(_)) {
        return Err(error_at(span, ConfigErrorKind::TableValueUnsupported));
    }
    let text = string(value, span.clone(), "signature")?;
    let pattern = match text.chars().next() {
        Some('@') => return Err(error_at(span, ConfigErrorKind::FileValueUnsupported)),
        Some('"' | '/' | '{') => text.to_owned(),
        _ => format!("{{{text}}}"),
    };
    Ok(Located {
        value: pattern,
        span,
    })
}

fn parse_offset(value: &DeValue<'_>, span: Range<usize>) -> Result<i64, ConfigError> {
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

fn parse_data(value: &DeValue<'_>, span: Range<usize>) -> Result<Vec<u8>, ConfigError> {
    if matches!(value, DeValue::Table(_)) {
        return Err(error_at(span, ConfigErrorKind::TableValueUnsupported));
    }
    let text = string(value, span.clone(), "data")?;
    if text.starts_with('@') {
        return Err(error_at(span, ConfigErrorKind::FileValueUnsupported));
    }
    let bad_hex = |reason: String| {
        error_at(
            span.clone(),
            ConfigErrorKind::BadHex {
                key: "data",
                reason,
            },
        )
    };
    let mut bytes = Vec::with_capacity(text.len() / 2);
    for token in text.split_whitespace() {
        if let Some(c) = token.chars().find(|c| !c.is_ascii_hexdigit()) {
            return Err(bad_hex(format!("`{c}` is not a hex digit")));
        }
        if token.len() % 2 != 0 {
            return Err(bad_hex(format!(
                "`{token}` has an odd number of hex digits"
            )));
        }
        bytes.extend(
            token
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&[high, low]| hex_value(high) << 4 | hex_value(low)),
        );
    }
    if bytes.is_empty() {
        return Err(error_at(span, ConfigErrorKind::Empty("data")));
    }
    Ok(bytes)
}

fn parse_asm(value: &DeValue<'_>, span: Range<usize>) -> Result<Located<String>, ConfigError> {
    if matches!(value, DeValue::Table(_)) {
        return Err(error_at(span, ConfigErrorKind::TableValueUnsupported));
    }
    let text = string(value, span.clone(), "asm")?;
    if text.starts_with('@') {
        return Err(error_at(span, ConfigErrorKind::FileValueUnsupported));
    }
    Ok(Located {
        value: text.to_owned(),
        span,
    })
}

#[expect(dead_code, unused_variables, reason = "skeleton")]
fn parse_setting_path(
    value: &DeValue<'_>,
    span: Range<usize>,
    key: &'static str,
) -> Result<Located<PathBuf>, ConfigError> {
    todo!()
}

#[expect(dead_code, unused_variables, reason = "skeleton")]
fn parse_signature_value(
    value: &DeValue<'_>,
    span: Range<usize>,
) -> Result<Signature, ConfigError> {
    todo!()
}

#[expect(dead_code, unused_variables, reason = "skeleton")]
fn parse_data_value(
    value: &DeValue<'_>,
    span: Range<usize>,
) -> Result<Value<Vec<u8>>, ConfigError> {
    todo!()
}

#[expect(dead_code, unused_variables, reason = "skeleton")]
fn parse_asm_value(
    value: &DeValue<'_>,
    span: Range<usize>,
) -> Result<Value<Located<String>>, ConfigError> {
    todo!()
}

fn parse_matches(value: &DeValue<'_>, span: Range<usize>) -> Result<Matches, ConfigError> {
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

fn hex_value(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        _ => digit - b'A' + 10,
    }
}
