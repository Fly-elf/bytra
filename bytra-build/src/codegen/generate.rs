use std::collections::HashMap;

use log::trace;
use proc_macro2::{Ident, Literal, Span, TokenStream};
use quote::{format_ident, quote};

use super::{
    Area, Composite, Family, Locator, Matches, Module, Patch, Place, Scope, Select, Subtype,
    Variant,
};
use crate::error::{NameError, NameErrorKind};

pub(crate) fn generate(module: &Module, version: &str) -> Result<String, Vec<NameError>> {
    let idents = patch_idents(&module.patches, &module.composites)?;
    let (leaf_idents, composite_idents) = idents.split_at(module.patches.len());

    let scopes = scopes_module(&module.scopes);
    let patches = module
        .patches
        .iter()
        .zip(leaf_idents)
        .map(|(patch, ident)| patch_item(patch, ident));
    let composites = module
        .composites
        .iter()
        .zip(composite_idents)
        .map(|(composite, ident)| {
            let leaves: Vec<_> = composite
                .leaves
                .iter()
                .map(|&leaf| &leaf_idents[leaf])
                .collect();
            composite_item(composite, ident, &leaves)
        });

    for variant in module.patches.iter().flat_map(|patch| &patch.variants) {
        if let Locator::Signature { rule, .. } = &variant.locator {
            trace!("generating rule {rule}");
        }
    }
    let tokens = quote! {
        const _: () = ::bytra::__private::check_version(#version);
        #scopes
        #(#patches)*
        #(#composites)*
    };
    let file = syn::parse2::<syn::File>(tokens).expect("generated code is valid Rust");
    let source = prettyplease::unparse(&file);
    trace!("generated source, {} bytes", source.len());
    Ok(source)
}

fn patch_idents(patches: &[Patch], composites: &[Composite]) -> Result<Vec<Ident>, Vec<NameError>> {
    let names: Vec<&str> = patches
        .iter()
        .map(|patch| patch.name.as_str())
        .chain(composites.iter().map(|composite| composite.name.as_str()))
        .collect();
    let private = |index: usize| patches.get(index).is_some_and(|patch| !patch.public);
    let mut slots: Vec<Option<Ident>> = vec![None; names.len()];
    let mut errors = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();

    for (index, &name) in names.iter().enumerate() {
        if private(index) {
            continue;
        }
        let Some(ident) = identifier(name) else {
            errors.push(NameError {
                patch: index,
                kind: NameErrorKind::Invalid(name.to_owned()),
            });
            continue;
        };
        if let Some(&earlier) = seen.get(&ident.to_string()) {
            errors.push(NameError {
                patch: index,
                kind: NameErrorKind::Collision {
                    name: name.to_owned(),
                    other: names[earlier].to_owned(),
                },
            });
            continue;
        }
        seen.insert(ident.to_string(), index);
        slots[index] = Some(ident);
    }

    for (index, slot) in slots.iter_mut().enumerate() {
        if !private(index) {
            continue;
        }
        let mut text = format!("__LEAF_{index}");
        while seen.contains_key(&text) {
            text.push('_');
        }
        seen.insert(text.clone(), index);
        *slot = Some(Ident::new(&text, Span::call_site()));
    }

    if errors.is_empty() {
        Ok(slots.into_iter().flatten().collect())
    } else {
        Err(errors)
    }
}

fn identifier(name: &str) -> Option<Ident> {
    let mut chars = name.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    let upper = name.to_ascii_uppercase().replace('-', "_");
    syn::parse_str::<Ident>(&upper).ok()
}

fn scopes_module(scopes: &[Scope]) -> TokenStream {
    if scopes.is_empty() {
        return TokenStream::new();
    }
    let statics = scopes.iter().enumerate().map(|(n, s)| scope(n, s));
    quote! {
        mod __scopes {
            #(#statics)*
        }
    }
}

fn scope(index: usize, scope: &Scope) -> TokenStream {
    let ident = format_ident!("SCOPE_{index}");
    let select = select(&scope.select);
    let area = area(&scope.area);
    let file = &scope.rules_file;
    quote! {
        #[allow(dead_code)]
        pub(super) static #ident: ::bytra::__private::Scope = ::bytra::__private::Scope {
            select: #select,
            area: #area,
            rules: include_bytes!(concat!(env!("OUT_DIR"), "/bytra/", #file)),
        };
    }
}

fn select(select: &Select) -> TokenStream {
    match select {
        Select::Any => quote!(::bytra::__private::Select::Any),
        Select::Family(family) => {
            let family = match family {
                Family::Arm64 => quote!(Arm64),
                Family::X86_64 => quote!(X86_64),
            };
            quote!(::bytra::__private::Select::Family(::bytra::__private::Family::#family))
        }
        Select::Subtype(subtype) => {
            let arch = match subtype {
                Subtype::Arm64e => quote!(Arm64e),
                Subtype::Arm64eX1 => quote!(Arm64eX1),
                Subtype::X86_64h => quote!(X86_64h),
            };
            quote!(::bytra::__private::Select::Exact(::bytra::Arch::#arch))
        }
    }
}

fn area(area: &Area) -> TokenStream {
    match area {
        Area::Whole => quote!(::bytra::__private::Area::Whole),
        Area::Places(places) => {
            let places = places.iter().map(|place| match place {
                Place::Segment(name) => quote!(::bytra::__private::Place::Segment(#name)),
                Place::Section(segment, section) => {
                    quote!(::bytra::__private::Place::Section(#segment, #section))
                }
            });
            quote!(::bytra::__private::Area::Places(&[#(#places),*]))
        }
    }
}

fn patch_item(patch: &Patch, ident: &Ident) -> TokenStream {
    let name = &patch.name;
    let doc = patch
        .description
        .as_ref()
        .filter(|_| patch.public)
        .map(|d| {
            let text = format!(" {d}");
            quote!(#[doc = #text])
        });
    let vis = patch.public.then(|| quote!(pub));
    let variants = patch.variants.iter().map(variant);
    quote! {
        #doc
        #[allow(dead_code)]
        #vis const #ident: &::bytra::Patch = &::bytra::__private::leaf(
            #name,
            const { &[#(#variants),*] },
        );
    }
}

fn composite_item(composite: &Composite, ident: &Ident, leaves: &[&Ident]) -> TokenStream {
    let name = &composite.name;
    let doc = composite.description.as_ref().map(|d| {
        let text = format!(" {d}");
        quote!(#[doc = #text])
    });
    quote! {
        #doc
        #[allow(dead_code)]
        pub const #ident: &::bytra::Patch = &::bytra::__private::group(
            #name,
            const { &[#(#leaves),*] },
        );
    }
}

fn variant(variant: &Variant) -> TokenStream {
    let select = select(&variant.select);
    let locator = match &variant.locator {
        Locator::Signature {
            scope,
            rule,
            offset,
            matches,
            skip_unmatched,
        } => {
            let scope = format_ident!("SCOPE_{scope}");
            let offset = Literal::i64_unsuffixed(*offset);
            let matches = match matches {
                Matches::All => quote!(All),
                Matches::First => quote!(First),
                Matches::Exactly(n) => {
                    let n = Literal::usize_unsuffixed(*n);
                    quote!(Exactly(#n))
                }
            };
            quote! {
                ::bytra::__private::Locator::Signature {
                    scope: &__scopes::#scope,
                    rule: #rule,
                    offset: #offset,
                    matches: ::bytra::Matches::#matches,
                    skip_unmatched: #skip_unmatched,
                }
            }
        }
        Locator::Address(address) => {
            let address: Literal = format!("{address:#x}")
                .parse()
                .expect("a hex integer is a valid literal");
            quote!(::bytra::__private::Locator::Address(#address))
        }
    };
    let data = Literal::byte_string(&variant.data);
    let expect = match &variant.expect {
        Some(bytes) => {
            let bytes = Literal::byte_string(bytes);
            quote!(::core::option::Option::Some(#bytes))
        }
        None => quote!(::core::option::Option::None),
    };
    quote! {
        ::bytra::__private::Variant {
            select: #select,
            locator: #locator,
            data: #data,
            expect: #expect,
        }
    }
}
