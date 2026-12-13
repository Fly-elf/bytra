use crate::codegen;
use crate::config;
use crate::diagnostic::Location;
use crate::patch::{self, PatchSet};

pub(super) fn rules_file(index: usize) -> String {
    format!("scope_{index}.yarac")
}

impl From<config::Matches> for codegen::Matches {
    fn from(matches: config::Matches) -> Self {
        match matches {
            config::Matches::All => Self::All,
            config::Matches::First => Self::First,
            config::Matches::Exactly(n) => Self::Exactly(n),
        }
    }
}

impl From<&config::Place> for codegen::Place {
    fn from(place: &config::Place) -> Self {
        match place {
            config::Place::Segment(name) => Self::Segment(name.clone()),
            config::Place::Section(segment, section) => {
                Self::Section(segment.clone(), section.clone())
            }
        }
    }
}

pub(super) fn module(set: &PatchSet) -> codegen::Module {
    let scopes = set
        .scopes()
        .iter()
        .enumerate()
        .map(|(index, scope)| codegen::Scope {
            select: select(scope.arch),
            area: area(&scope.area),
            rules_file: rules_file(index),
        })
        .collect();
    let patches = set.patches().iter().map(patch).collect();
    let composites = set.composites().iter().map(composite).collect();
    codegen::Module {
        scopes,
        patches,
        composites,
    }
}

fn select(arch: Option<config::Arch>) -> codegen::Select {
    match arch {
        None => codegen::Select::Any,
        Some(config::Arch::Arm64) => codegen::Select::Family(codegen::Family::Arm64),
        Some(config::Arch::X86_64) => codegen::Select::Family(codegen::Family::X86_64),
        Some(config::Arch::Arm64e) => codegen::Select::Subtype(codegen::Subtype::Arm64e),
        Some(config::Arch::Arm64eX1) => codegen::Select::Subtype(codegen::Subtype::Arm64eX1),
        Some(config::Arch::X86_64h) => codegen::Select::Subtype(codegen::Subtype::X86_64h),
    }
}

fn area(places: &[config::Place]) -> codegen::Area {
    if places.is_empty() {
        return codegen::Area::Whole;
    }
    codegen::Area::Places(places.iter().map(codegen::Place::from).collect())
}

fn patch(patch: &patch::Patch) -> codegen::Patch {
    codegen::Patch {
        name: patch.name.clone(),
        description: patch.description.clone(),
        variants: patch
            .variants
            .iter()
            .map(|variant| codegen::Variant {
                select: select(variant.arch),
                locator: match &variant.locator {
                    patch::Locator::Signature {
                        scope,
                        rule,
                        offset,
                        matches,
                        skip_unmatched,
                    } => codegen::Locator::Signature {
                        scope: *scope,
                        rule: rule.clone(),
                        offset: *offset,
                        matches: (*matches).into(),
                        skip_unmatched: *skip_unmatched,
                    },
                    patch::Locator::Address(address) => codegen::Locator::Address(*address),
                },
                data: variant.data.clone(),
                expect: variant.expect.clone(),
            })
            .collect(),
        public: patch.public,
    }
}

fn composite(composite: &patch::Composite) -> codegen::Composite {
    codegen::Composite {
        name: composite.name.clone(),
        description: composite.description.clone(),
        leaves: composite.leaves.clone(),
    }
}

pub(super) fn name_location(set: &PatchSet, index: usize) -> Location {
    match set.patches().get(index) {
        Some(patch) => patch.location.clone(),
        None => set.composites()[index - set.patches().len()]
            .location
            .clone(),
    }
}
