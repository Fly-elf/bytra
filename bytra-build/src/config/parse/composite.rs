use toml::de::{DeTable, DeValue};

use super::{error_at, in_file_order, include::qualified, string, wrong_type};
use crate::{
    config::{CompositeDef, Reference, Spanned as Located},
    error::{ConfigError, ConfigErrorKind},
};

pub(super) fn composite_def(
    name: Located<String>,
    table: &DeTable<'_>,
    errors: &mut Vec<ConfigError>,
) -> Option<CompositeDef> {
    let before = errors.len();
    let mut description = None;
    let mut children = Vec::new();
    for (key, value) in in_file_order(table) {
        let span = value.span();
        match key.get_ref().as_ref() {
            "description" => match string(value.get_ref(), span, "description") {
                Ok(text) => description = Some(text.to_owned()),
                Err(error) => errors.push(error),
            },
            "patches" => children = children_of(value.get_ref(), span, errors),
            other => errors.push(error_at(
                key.span(),
                ConfigErrorKind::CompositeKey(other.to_owned()),
            )),
        }
    }

    if errors.len() > before {
        return None;
    }
    Some(CompositeDef {
        name,
        description,
        children,
    })
}

fn children_of(
    value: &DeValue<'_>,
    span: std::ops::Range<usize>,
    errors: &mut Vec<ConfigError>,
) -> Vec<Located<Reference>> {
    const EXPECTED: &str = "an array of patch names";
    let DeValue::Array(entries) = value else {
        errors.push(wrong_type(span, "patches", EXPECTED));
        return Vec::new();
    };
    if entries.is_empty() {
        errors.push(error_at(span, ConfigErrorKind::Empty("patches")));
        return Vec::new();
    }
    let mut children: Vec<Located<Reference>> = Vec::with_capacity(entries.len());
    for entry in entries {
        let span = entry.span();
        let Some(text) = entry.get_ref().as_str() else {
            errors.push(wrong_type(span, "patches", EXPECTED));
            continue;
        };
        let reference = if text.contains("::") {
            match qualified(text, span.clone()) {
                Ok(qualified) => Reference::Qualified(qualified),
                Err(error) => {
                    errors.push(error);
                    continue;
                }
            }
        } else {
            Reference::Local(text.to_owned())
        };
        if children.iter().any(|child| child.value == reference) {
            errors.push(error_at(span, ConfigErrorKind::ChildTwice(text.to_owned())));
        } else {
            children.push(Located {
                value: reference,
                span,
            });
        }
    }
    children
}
