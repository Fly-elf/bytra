use crate::codegen;
use crate::diagnostic::Location;
use crate::patch::{self, PatchSet};

pub(super) fn rules_file(index: usize) -> String {
    format!("scope_{index}.yarac")
}

impl From<patch::Matches> for codegen::Matches {
    fn from(matches: patch::Matches) -> Self {
        match matches {
            patch::Matches::All => Self::All,
            patch::Matches::First => Self::First,
            patch::Matches::Exactly(n) => Self::Exactly(n),
        }
    }
}

impl From<&patch::Place> for codegen::Place {
    fn from(place: &patch::Place) -> Self {
        match place {
            patch::Place::Segment(name) => Self::Segment(name.clone()),
            patch::Place::Section(segment, section) => {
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

fn select(arch: Option<patch::Arch>) -> codegen::Select {
    match arch {
        None => codegen::Select::Any,
        Some(patch::Arch::Arm64) => codegen::Select::Family(codegen::Family::Arm64),
        Some(patch::Arch::X86_64) => codegen::Select::Family(codegen::Family::X86_64),
        Some(patch::Arch::Arm64e) => codegen::Select::Subtype(codegen::Subtype::Arm64e),
        Some(patch::Arch::Arm64eX1) => codegen::Select::Subtype(codegen::Subtype::Arm64eX1),
        Some(patch::Arch::X86_64h) => codegen::Select::Subtype(codegen::Subtype::X86_64h),
    }
}

fn area(places: &[patch::Place]) -> codegen::Area {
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
