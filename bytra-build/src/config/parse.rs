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
    let mut settings = Settings::default();
    for (key, value) in in_file_order(root.get_ref()) {
        let name = key.get_ref().as_ref();
        match value.get_ref() {
            DeValue::Table(_) if matches!(name, "rules" | "data" | "include") => errors.push(
                error_at(key.span(), ConfigErrorKind::ReservedName(name.to_owned())),
            ),
            DeValue::Table(table) => {
                let name = Located {
                    value: name.to_owned(),
                    span: key.span(),
                };
                if let Some(patch) = patch_def(name, table, &mut errors) {
                    patches.push(patch);
                }
            }
            setting => match name {
                "rules" => match parse_setting_path(setting, value.span(), "rules") {
                    Ok(path) => settings.rules = Some(path),
                    Err(error) => errors.push(error),
                },
                "data" => match parse_setting_path(setting, value.span(), "data") {
                    Ok(path) => settings.data = Some(path),
                    Err(error) => errors.push(error),
                },
                "include" => errors.push(error_at(key.span(), ConfigErrorKind::IncludeUnsupported)),
                _ => errors.push(error_at(
                    key.span(),
                    ConfigErrorKind::NotATable(name.to_owned()),
                )),
            },
        }
    }

    if errors.is_empty() {
        Ok(Config { settings, patches })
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
            "signature" => push(parse_signature_value(value, span).map(|s| signature = Some(s))),
            "offset" => push(parse_offset(value, span).map(|o| offset = o)),
            "data" => {
                content_keys.push(("data", key.span()));
                push(parse_data_value(value, span).map(|d| data = Some(d)));
            }
            "asm" => {
                content_keys.push(("asm", key.span()));
                push(parse_asm_value(value, span).map(|a| asm = Some(a)));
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
        signature: signature?,
        offset,
        content: match (data, asm) {
            (Some(value), _) => Content::Data(value),
            (None, Some(value)) => Content::Asm(value),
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

fn parse_setting_path(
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
    key: &Spanned<std::borrow::Cow<'_, str>>,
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

fn parse_hex(text: &str, span: Range<usize>) -> Result<Vec<u8>, ConfigError> {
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

fn parse_uint(
    value: &DeValue<'_>,
    span: Range<usize>,
    kind: &'static str,
) -> Result<Vec<u8>, ConfigError> {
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
    let number = number.filter(|&number| number <= max).ok_or_else(invalid)?;
    Ok(if kind == "u32" {
        u32::try_from(number)
            .map_err(|_| invalid())?
            .to_le_bytes()
            .to_vec()
    } else {
        number.to_le_bytes().to_vec()
    })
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

fn parse_data_value(
    value: &DeValue<'_>,
    span: Range<usize>,
) -> Result<Value<Vec<u8>>, ConfigError> {
    match value {
        DeValue::String(text) => match text.strip_prefix('@') {
            Some(path) => path_value(path, span.clone(), span, "data").map(Value::File),
            None => parse_hex(text, span).map(Value::Inline),
        },
        DeValue::Table(table) => {
            let (key, inner) = one_key(table, span.clone(), "data")?;
            let at = inner.span();
            let inner = inner.get_ref();
            match key.get_ref().as_ref() {
                "hex" => parse_hex(string(inner, at.clone(), "data")?, at).map(Value::Inline),
                "text" => match string(inner, at.clone(), "data")? {
                    "" => Err(error_at(at, ConfigErrorKind::Empty("data"))),
                    text => Ok(Value::Inline(text.as_bytes().to_vec())),
                },
                "u32" => parse_uint(inner, at, "u32").map(Value::Inline),
                "u64" => parse_uint(inner, at, "u64").map(Value::Inline),
                "file" => path_value(string(inner, at.clone(), "data")?, span, at, "data")
                    .map(Value::File),
                _ => Err(unknown_kind(key, "data", DATA_KINDS)),
            }
        }
        _ => Err(wrong_type(span, "data", "a string or a one-key table")),
    }
}

fn parse_asm_value(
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

fn parse_signature_value(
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
