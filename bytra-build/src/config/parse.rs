use std::ops::Range;

use toml::{
    Spanned,
    de::{DeTable, DeValue},
};

use super::{Config, Settings, Spanned as Located};
use crate::error::{ConfigError, ConfigErrorKind};

mod composite;
mod fields;
mod include;
mod patch;
mod scalar;
mod value;

use composite::composite_def;
use patch::patch_def;
use value::parse_setting_path;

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
    let mut composites = Vec::new();
    let mut includes = Vec::new();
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
                if table.contains_key("patches") {
                    if let Some(composite) = composite_def(name, table, &mut errors) {
                        composites.push(composite);
                    }
                } else if let Some(patch) = patch_def(name, table, &mut errors) {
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
                "include" => includes = include::includes(setting, value.span(), &mut errors),
                _ => errors.push(error_at(
                    key.span(),
                    ConfigErrorKind::NotATable(name.to_owned()),
                )),
            },
        }
    }

    if errors.is_empty() {
        Ok(Config {
            settings,
            patches,
            composites,
            includes,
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
    ConfigError {
        span,
        kind,
        variant: None,
    }
}

fn wrong_type(span: Range<usize>, key: &'static str, expected: &'static str) -> ConfigError {
    error_at(span, ConfigErrorKind::WrongType { key, expected })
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
