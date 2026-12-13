use std::{ops::Range, path::PathBuf};

use toml::de::DeValue;

use super::{error_at, wrong_type};
use crate::{
    config::{Include, Qualified, Spanned as Located},
    error::{ConfigError, ConfigErrorKind},
};

const EXPECTED: &str = "an array of files, directories and renames";

pub(super) fn includes(
    value: &DeValue<'_>,
    span: Range<usize>,
    errors: &mut Vec<ConfigError>,
) -> Vec<Include> {
    let DeValue::Array(entries) = value else {
        errors.push(wrong_type(span, "include", EXPECTED));
        return Vec::new();
    };
    if entries.is_empty() {
        errors.push(error_at(span, ConfigErrorKind::Empty("include")));
        return Vec::new();
    }
    let mut includes = Vec::with_capacity(entries.len());
    for entry in entries {
        let span = entry.span();
        match entry.get_ref() {
            DeValue::String(path) => includes.push(Include::Path(Located {
                value: PathBuf::from(path.as_ref()),
                span,
            })),
            DeValue::Table(table) => {
                let (1, Some((key, value))) = (table.len(), table.iter().next()) else {
                    errors.push(error_at(span, ConfigErrorKind::OneKeyTable("rename")));
                    continue;
                };
                if let Some(include) = rename(key, value, errors) {
                    includes.push(include);
                }
            }
            _ => errors.push(wrong_type(span, "include", EXPECTED)),
        }
    }
    includes
}

fn rename(
    key: &toml::Spanned<std::borrow::Cow<'_, str>>,
    value: &toml::Spanned<DeValue<'_>>,
    errors: &mut Vec<ConfigError>,
) -> Option<Include> {
    let before = errors.len();
    let name = key.get_ref().as_ref();
    if matches!(name, "rules" | "data" | "include") {
        errors.push(error_at(
            key.span(),
            ConfigErrorKind::ReservedName(name.to_owned()),
        ));
    }
    let span = value.span();
    let target = match value.get_ref().as_str() {
        None => {
            errors.push(wrong_type(span, "include", "a \"file.toml::patch\" string"));
            None
        }
        Some(text) if !text.contains("::") => {
            errors.push(error_at(
                span,
                ConfigErrorKind::RenameTarget(text.to_owned()),
            ));
            None
        }
        Some(text) => match qualified(text, span.clone()) {
            Ok(qualified) => Some(Located {
                value: qualified,
                span,
            }),
            Err(error) => {
                errors.push(error);
                None
            }
        },
    };
    if errors.len() > before {
        return None;
    }
    Some(Include::Rename {
        name: Located {
            value: name.to_owned(),
            span: key.span(),
        },
        target: target?,
    })
}

pub(super) fn qualified(text: &str, span: Range<usize>) -> Result<Qualified, ConfigError> {
    match text.rsplit_once("::") {
        Some((file, name)) if !file.is_empty() && !name.is_empty() => Ok(Qualified {
            file: PathBuf::from(file),
            name: name.to_owned(),
        }),
        _ => Err(error_at(
            span,
            ConfigErrorKind::BadReference(text.to_owned()),
        )),
    }
}
