use std::ops::Range;

use toml::de::{DeTable, DeValue};

use super::{
    error_at,
    fields::{Fields, KEYS, Keyed, Mode, read_fields},
    in_file_order,
    scalar::arch_named,
    wrong_type,
};
use crate::{
    config::{
        Arch, Content, Locator, Matches, PatchDef, Signature, Spanned as Located, VariantDef,
    },
    error::{ConfigError, ConfigErrorKind},
};

pub(super) fn patch_def(
    name: Located<String>,
    table: &DeTable<'_>,
    errors: &mut Vec<ConfigError>,
) -> Option<PatchDef> {
    let before = errors.len();
    let mut shared = Vec::new();
    let mut variants = Vec::new();
    for entry in in_file_order(table) {
        let (key, value) = entry;
        let text = key.get_ref().as_ref();
        if KEYS.contains(&text) {
            shared.push(entry);
            continue;
        }
        match (arch_named(text), value.get_ref()) {
            (Some(arch), DeValue::Table(own)) => variants.push((key.span(), arch, own)),
            (Some(arch), _) => errors.push(wrong_type(value.span(), arch.as_str(), "a table")),
            (None, DeValue::Table(_)) => errors.push(error_at(
                key.span(),
                ConfigErrorKind::UnknownVariant(text.to_owned()),
            )),
            (None, _) => shared.push(entry),
        }
    }

    let mode = Mode::Patch {
        has_variants: !variants.is_empty(),
    };
    let mut shared = read_fields(&shared, mode, errors);
    let description = shared.description.take();

    let mut defs = Vec::new();
    if variants.is_empty() {
        check(&shared, &name.span, None, errors);
        defs.push(build(None, shared));
    } else {
        for (key, arch, own) in variants {
            let own = read_fields(&in_file_order(own), Mode::Variant(arch), errors);
            let merged = Fields::merged(&shared, &own);
            check(&merged, &key, Some(arch), errors);
            defs.push(build(Some(arch), merged));
        }
    }

    if errors.len() > before {
        return None;
    }
    Some(PatchDef {
        name,
        description,
        variants: defs.into_iter().collect::<Option<_>>()?,
    })
}

// `missing` is where an absent key is reported; `variant` is `None` for a patch without variants.
fn check(
    fields: &Fields,
    missing: &Range<usize>,
    variant: Option<Arch>,
    errors: &mut Vec<ConfigError>,
) {
    let mut report = |span: Range<usize>, kind| {
        errors.push(ConfigError {
            span,
            kind,
            variant,
        });
    };
    let later = |a: &Range<usize>, b: &Range<usize>| if a.start > b.start { a } else { b }.clone();
    let needs_arch = variant.is_none() && fields.arch.is_none();

    match (&fields.signature, &fields.address) {
        (None, None) => report(missing.clone(), ConfigErrorKind::MissingLocator),
        (Some(signature), Some(address)) => report(
            later(&signature.key, &address.key),
            ConfigErrorKind::LocatorConflict,
        ),
        _ => {}
    }
    if let Some(address) = &fields.address {
        if needs_arch {
            report(address.key.clone(), ConfigErrorKind::AddressNeedsArch);
        }
        let mut excluded: Vec<_> = [
            fields.offset.as_ref().map(|k| (&k.key, "offset")),
            fields.area.as_ref().map(|k| (&k.key, "segment")),
            fields.matches.as_ref().map(|k| (&k.key, "matches")),
            fields
                .skip_unmatched
                .as_ref()
                .map(|k| (&k.key, "skip_unmatched")),
        ]
        .into_iter()
        .flatten()
        .collect();
        excluded.sort_by_key(|(key, _)| key.start);
        for (key, name) in excluded {
            report(key.clone(), ConfigErrorKind::AddressExcludes(name));
        }
    }
    match (&fields.data, &fields.asm) {
        (None, None) => report(missing.clone(), ConfigErrorKind::MissingContent),
        (Some(data), Some(asm)) => {
            report(later(&data.key, &asm.key), ConfigErrorKind::ContentConflict);
        }
        _ => {}
    }
    if let Some(asm) = &fields.asm
        && needs_arch
    {
        report(asm.key.clone(), ConfigErrorKind::AsmNeedsArch);
    }
}

fn value<T>(keyed: Option<Keyed<T>>) -> Option<T> {
    keyed?.value
}

fn build(variant: Option<Arch>, fields: Fields) -> Option<VariantDef> {
    Some(VariantDef {
        arch: variant.or(value(fields.arch)),
        locator: match value(fields.address) {
            Some(address) => Locator::Address(address),
            None => Locator::Signature {
                signature: value::<Signature>(fields.signature)?,
                area: value(fields.area).unwrap_or_default(),
                offset: value(fields.offset).unwrap_or(0),
                matches: value(fields.matches).unwrap_or(Matches::All),
                skip_unmatched: value(fields.skip_unmatched).unwrap_or(false),
            },
        },
        content: match (value(fields.data), value(fields.asm)) {
            (Some(data), _) => Content::Data(data),
            (None, Some(asm)) => Content::Asm(asm),
            (None, None) => return None,
        },
        expect: value(fields.expect),
    })
}
