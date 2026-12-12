use std::{borrow::Cow, ops::Range, path::PathBuf};

use toml::{
    Spanned,
    de::{DeTable, DeValue},
};

use super::{Entry, error_at, string, wrong_type};
use crate::{
    config::{Signature, Spanned as Located, Value},
    error::{ConfigError, ConfigErrorKind},
};

pub(super) fn parse_setting_path(
    value: &DeValue<'_>,
    span: Range<usize>,
    key: &'static str,
) -> Result<Located<PathBuf>, ConfigError> {
    match value.as_str() {
        None => Err(wrong_type(span, key, "a path string")),
        Some("") => Err(error_at(span, ConfigErrorKind::EmptyPath(key))),
        Some(path) => Ok(Located {
            value: PathBuf::from(path),
            span,
        }),
    }
}

fn one_key<'a, 'i>(
    table: &'a DeTable<'i>,
    span: Range<usize>,
    key: &'static str,
) -> Result<Entry<'a, 'i>, ConfigError> {
    match (table.len(), table.iter().next()) {
        (1, Some(entry)) => Ok(entry),
        _ => Err(error_at(span, ConfigErrorKind::OneKeyTable(key))),
    }
}

fn unknown_kind(
    key: &Spanned<Cow<'_, str>>,
    owner: &'static str,
    expected: &'static str,
) -> ConfigError {
    error_at(
        key.span(),
        ConfigErrorKind::UnknownValueKind {
            key: owner,
            kind: key.get_ref().to_string(),
            expected,
        },
    )
}

fn path_value(
    text: &str,
    span: Range<usize>,
    at: Range<usize>,
    key: &'static str,
) -> Result<Located<PathBuf>, ConfigError> {
    if text.is_empty() {
        return Err(error_at(at, ConfigErrorKind::EmptyPath(key)));
    }
    Ok(Located {
        value: PathBuf::from(text),
        span,
    })
}

fn parse_hex(text: &str, span: Range<usize>, key: &'static str) -> Result<Vec<u8>, ConfigError> {
    let bad_hex = |reason: String| error_at(span.clone(), ConfigErrorKind::BadHex { key, reason });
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
        return Err(error_at(span, ConfigErrorKind::Empty(key)));
    }
    Ok(bytes)
}

fn uint_number(
    value: &DeValue<'_>,
    span: Range<usize>,
    kind: &'static str,
) -> Result<u64, ConfigError> {
    let max = if kind == "u32" {
        u64::from(u32::MAX)
    } else {
        u64::MAX
    };
    let invalid = || error_at(span.clone(), ConfigErrorKind::Uint { kind, max });
    let number = match value {
        DeValue::Integer(integer) => i128::from_str_radix(integer.as_str(), integer.radix())
            .ok()
            .and_then(|number| u64::try_from(number).ok()),
        DeValue::String(text) => text
            .strip_prefix("0x")
            .filter(|digits| {
                digits.starts_with(|c: char| c.is_ascii_hexdigit())
                    && digits.ends_with(|c: char| c.is_ascii_hexdigit())
                    && !digits.contains("__")
                    && digits.chars().all(|c| c.is_ascii_hexdigit() || c == '_')
            })
            .and_then(|digits| u64::from_str_radix(&digits.replace('_', ""), 16).ok()),
        _ => None,
    };
    number.filter(|&number| number <= max).ok_or_else(invalid)
}

fn parse_uint(
    value: &DeValue<'_>,
    span: Range<usize>,
    kind: &'static str,
) -> Result<Vec<u8>, ConfigError> {
    let number = uint_number(value, span.clone(), kind)?;
    Ok(if kind == "u32" {
        u32::try_from(number)
            .map_err(|_| {
                error_at(
                    span,
                    ConfigErrorKind::Uint {
                        kind,
                        max: u64::from(u32::MAX),
                    },
                )
            })?
            .to_le_bytes()
            .to_vec()
    } else {
        number.to_le_bytes().to_vec()
    })
}

pub(super) fn parse_address(value: &DeValue<'_>, span: Range<usize>) -> Result<u64, ConfigError> {
    uint_number(value, span, "address")
}

fn hex_pattern(bytes: &[u8]) -> String {
    let mut pattern = String::from("{");
    for byte in bytes {
        pattern.push_str(&format!(" {byte:02x}"));
    }
    pattern.push_str(" }");
    pattern
}

const DATA_KINDS: &str = "`hex`, `text`, `u32`, `u64` or `file`";
const SIGNATURE_KINDS: &str = "`hex`, `text`, `regex`, `u32`, `u64`, `rule` or `file`";

pub(super) fn parse_data_value(
    value: &DeValue<'_>,
    span: Range<usize>,
    key: &'static str,
) -> Result<Value<Vec<u8>>, ConfigError> {
    match value {
        DeValue::String(text) => match text.strip_prefix('@') {
            Some(path) => path_value(path, span.clone(), span, key).map(Value::File),
            None => parse_hex(text, span, key).map(Value::Inline),
        },
        DeValue::Table(table) => {
            let (kind, inner) = one_key(table, span.clone(), key)?;
            let at = inner.span();
            let inner = inner.get_ref();
            match kind.get_ref().as_ref() {
                "hex" => parse_hex(string(inner, at.clone(), key)?, at, key).map(Value::Inline),
                "text" => match string(inner, at.clone(), key)? {
                    "" => Err(error_at(at, ConfigErrorKind::Empty(key))),
                    text => Ok(Value::Inline(text.as_bytes().to_vec())),
                },
                "u32" => parse_uint(inner, at, "u32").map(Value::Inline),
                "u64" => parse_uint(inner, at, "u64").map(Value::Inline),
                "file" => {
                    path_value(string(inner, at.clone(), key)?, span, at, key).map(Value::File)
                }
                _ => Err(unknown_kind(kind, key, DATA_KINDS)),
            }
        }
        _ => Err(wrong_type(span, key, "a string or a one-key table")),
    }
}

pub(super) fn parse_asm_value(
    value: &DeValue<'_>,
    span: Range<usize>,
) -> Result<Value<Located<String>>, ConfigError> {
    match value {
        DeValue::String(text) => match text.strip_prefix('@') {
            Some(path) => path_value(path, span.clone(), span, "asm").map(Value::File),
            None => Ok(Value::Inline(Located {
                value: text.to_string(),
                span,
            })),
        },
        DeValue::Table(table) => {
            let (key, inner) = one_key(table, span.clone(), "asm")?;
            let at = inner.span();
            match key.get_ref().as_ref() {
                "file" => path_value(string(inner.get_ref(), at.clone(), "asm")?, span, at, "asm")
                    .map(Value::File),
                _ => Err(unknown_kind(key, "asm", "`file`")),
            }
        }
        _ => Err(wrong_type(span, "asm", "a string or a one-key table")),
    }
}

fn signature_file(
    text: &str,
    span: Range<usize>,
    at: Range<usize>,
) -> Result<Signature, ConfigError> {
    let (path, rule) = match text.rsplit_once("::") {
        Some(("", _)) => {
            return Err(error_at(at, ConfigErrorKind::EmptyPath("signature")));
        }
        Some((_, "")) => {
            return Err(wrong_type(
                at,
                "signature",
                "\"@file.yar::rule\" with a rule name",
            ));
        }
        Some((path, rule)) => (path, Some(rule.to_owned())),
        None => (text, None),
    };
    Ok(Signature::File {
        path: path_value(path, span, at, "signature")?,
        rule,
    })
}

pub(super) fn parse_signature_value(
    value: &DeValue<'_>,
    span: Range<usize>,
) -> Result<Signature, ConfigError> {
    let pattern = |value: String| {
        Signature::Pattern(Located {
            value,
            span: span.clone(),
        })
    };
    let bare = |text: &str| {
        pattern(match text.chars().next() {
            Some('"' | '/' | '{') => text.to_owned(),
            _ => format!("{{{text}}}"),
        })
    };
    match value {
        DeValue::String(text) => match text.strip_prefix('@') {
            Some(file) => signature_file(file, span.clone(), span),
            None => Ok(bare(text)),
        },
        DeValue::Table(table) => {
            let (key, inner) = one_key(table, span.clone(), "signature")?;
            let at = inner.span();
            let inner = inner.get_ref();
            let empty = || error_at(at.clone(), ConfigErrorKind::Empty("signature"));
            match key.get_ref().as_ref() {
                "hex" => match string(inner, at.clone(), "signature")? {
                    text if text.trim().is_empty() => Err(empty()),
                    text => Ok(bare(text)),
                },
                "text" => match string(inner, at.clone(), "signature")? {
                    "" => Err(empty()),
                    text => Ok(pattern(hex_pattern(text.as_bytes()))),
                },
                "regex" => match string(inner, at.clone(), "signature")? {
                    "" => Err(empty()),
                    text => Ok(pattern(regex_pattern(text))),
                },
                "u32" => parse_uint(inner, at, "u32").map(|bytes| pattern(hex_pattern(&bytes))),
                "u64" => parse_uint(inner, at, "u64").map(|bytes| pattern(hex_pattern(&bytes))),
                "rule" => match string(inner, at.clone(), "signature")? {
                    text if text.trim().is_empty() => Err(empty()),
                    text => Ok(Signature::Rule(Located {
                        value: text.to_owned(),
                        span: at,
                    })),
                },
                "file" => signature_file(string(inner, at.clone(), "signature")?, span, at),
                _ => Err(unknown_kind(key, "signature", SIGNATURE_KINDS)),
            }
        }
        _ => Err(wrong_type(span, "signature", "a string or a one-key table")),
    }
}

fn regex_pattern(body: &str) -> String {
    let mut pattern = String::with_capacity(body.len() + 2);
    pattern.push('/');
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                pattern.push(c);
                pattern.extend(chars.next());
            }
            '/' => pattern.push_str("\\/"),
            _ => pattern.push(c),
        }
    }
    pattern.push('/');
    pattern
}

fn hex_value(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        _ => digit - b'A' + 10,
    }
}
