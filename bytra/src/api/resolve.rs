use std::collections::HashSet;
use std::ops::Range;
use std::ptr;

use log::{debug, warn};

use super::patch::Body;
use super::private::{Area, Locator, Place, Scope, Select, Variant};
use super::{Entry, Matches, Patch, Report, Status};
use crate::macho::{Arch, Slice};
use crate::scan::Hit;
use crate::{PatchError, PatchErrorKind};

pub(super) enum Scan {
    Missing,
    Hits(Vec<Hit>),
}

pub(super) struct Write {
    pub(super) offset: u64,
    pub(super) bytes: &'static [u8],
}

pub(super) struct Resolved {
    pub(super) writes: Vec<Write>,
    pub(super) report: Report,
}

struct Scanned {
    scope: &'static Scope,
    slices: Vec<usize>,
    results: Vec<Scan>,
}

struct Pending {
    order: usize,
    patch: &'static str,
    arch: Arch,
    offset: u64,
    end: u64,
    bytes: &'static [u8],
}

struct Expanded<'p> {
    leaves: Vec<Leaf<'p>>,
    groups: Vec<Group<'p>>,
}

struct Leaf<'p> {
    patch: &'p Patch,
    variants: &'static [Variant],
    direct: bool,
}

struct Group<'p> {
    patch: &'p Patch,
    leaves: Vec<usize>,
}

#[derive(Default)]
struct Outcome {
    errors: Vec<PatchError>,
    entries: Vec<Entry>,
    pending: Vec<Pending>,
}

pub(super) fn resolve(
    patches: &[&Patch],
    slices: &[Slice],
    bytes: &[u8],
    skip_unmatched: bool,
    mut scan: impl FnMut(&Scope, &[usize]) -> Vec<Scan>,
) -> Result<Resolved, Vec<PatchError>> {
    let expanded = expand(patches);
    let scanned = scan_scopes(&expanded.leaves, slices, &mut scan);
    let mut outcome = Outcome::default();

    let mut served = vec![false; expanded.leaves.len()];
    for (position, leaf) in expanded.leaves.iter().enumerate() {
        let patch = leaf.patch;
        let mut applicable = false;
        for (index, slice) in slices.iter().enumerate() {
            if let Some(variant) = serving(leaf.variants, slice.arch) {
                applicable = true;
                let scan = match variant.locator {
                    Locator::Signature { scope, .. } => Some(lookup(&scanned, scope, index)),
                    Locator::Address(_) => None,
                };
                resolve_variant(
                    &mut outcome,
                    patch,
                    slice,
                    variant,
                    scan,
                    bytes,
                    skip_unmatched,
                );
            }
        }
        served[position] = applicable;
        if applicable {
            continue;
        }
        if leaf.direct {
            debug!("{}: not applicable, no slice selected", patch.name);
            outcome.errors.push(PatchError {
                patch: patch.name,
                arch: None,
                kind: PatchErrorKind::NotApplicable,
            });
        } else if let Some(group) = expanded
            .groups
            .iter()
            .find(|group| group.leaves.contains(&position))
        {
            debug!(
                "{}: not applicable, skipped in {}",
                patch.name, group.patch.name
            );
        }
    }
    let unserved = expanded
        .groups
        .iter()
        .filter(|group| !group.leaves.iter().any(|&leaf| served[leaf]))
        .map(|group| {
            debug!(
                "{}: not applicable, no leaf selects a slice",
                group.patch.name
            );
            PatchError {
                patch: group.patch.name,
                arch: None,
                kind: PatchErrorKind::NotApplicable,
            }
        });
    finish(outcome, unserved)
}

fn expand<'p>(patches: &[&'p Patch]) -> Expanded<'p> {
    let mut leaves: Vec<Leaf<'p>> = Vec::new();
    let mut groups = Vec::new();
    for &patch in patches {
        match &patch.body {
            Body::Leaf(variants) => {
                let index = intern(&mut leaves, patch, variants);
                leaves[index].direct = true;
            }
            Body::Group(children) => {
                let mut indices = Vec::with_capacity(children.len());
                for &child in *children {
                    let Body::Leaf(variants) = &child.body else {
                        unreachable!("a group holds leaves only");
                    };
                    let index = intern(&mut leaves, child, variants);
                    if !indices.contains(&index) {
                        indices.push(index);
                    }
                }
                groups.push(Group {
                    patch,
                    leaves: indices,
                });
            }
        }
    }
    Expanded { leaves, groups }
}

// Index of the leaf equal to `patch`, added (not direct) when new.
fn intern<'p>(leaves: &mut Vec<Leaf<'p>>, patch: &'p Patch, variants: &'static [Variant]) -> usize {
    leaves
        .iter()
        .position(|leaf| leaf.patch == patch)
        .unwrap_or_else(|| {
            leaves.push(Leaf {
                patch,
                variants,
                direct: false,
            });
            leaves.len() - 1
        })
}

fn resolve_variant(
    outcome: &mut Outcome,
    patch: &Patch,
    slice: &Slice,
    variant: &Variant,
    scan: Option<&Scan>,
    bytes: &[u8],
    skip_unmatched: bool,
) {
    let fail = |kind| PatchError {
        patch: patch.name,
        arch: Some(slice.arch),
        kind,
    };
    let (starts, segment) = match variant.locator {
        Locator::Signature {
            scope,
            rule,
            offset,
            matches,
            skip_unmatched: own_skip,
        } => {
            let scan = scan.expect("a signature variant is scanned");
            let hits = match scan {
                Scan::Hits(hits) => hits,
                Scan::Missing => {
                    debug!(
                        "{} on {}: scope absent from the slice",
                        patch.name, slice.arch
                    );
                    outcome.errors.push(fail(PatchErrorKind::ScopeMissing {
                        scope: area_text(&scope.area),
                    }));
                    return;
                }
            };
            let mut offsets: Vec<usize> = hits
                .iter()
                .filter(|hit| hit.rule == rule)
                .map(|hit| hit.offset)
                .collect();
            offsets.sort_unstable();
            offsets.dedup();
            let found = offsets.len();
            debug!(
                "{} on {}: {found} hits, expected {matches:?}",
                patch.name, slice.arch
            );
            if found == 0 && (skip_unmatched || own_skip) {
                debug!("{} on {}: skipped, no match", patch.name, slice.arch);
                outcome.entries.push(Entry {
                    patch: patch.name,
                    arch: slice.arch,
                    status: Status::Skipped,
                });
                return;
            }
            let satisfied = found > 0
                && match matches {
                    Matches::Exactly(count) => found == count,
                    Matches::All | Matches::First => true,
                };
            if !satisfied {
                outcome.errors.push(fail(PatchErrorKind::MatchCount {
                    expected: matches,
                    found,
                }));
                return;
            }
            if matches == Matches::First {
                offsets.truncate(1);
            }
            let starts: Vec<i64> = offsets
                .into_iter()
                .map(|hit| {
                    i64::try_from(hit)
                        .unwrap_or(i64::MAX)
                        .saturating_add(offset)
                })
                .collect();
            (starts, None)
        }
        Locator::Address(address) => {
            let Some(mapped) = slice.map(address) else {
                debug!(
                    "{} on {}: address {address:#x} not in a segment's file bytes",
                    patch.name, slice.arch
                );
                outcome
                    .errors
                    .push(fail(PatchErrorKind::Unmapped { address }));
                return;
            };
            debug!(
                "{} on {}: address {address:#x} at file offset {:#x}",
                patch.name, slice.arch, mapped.offset
            );
            let start = i64::try_from(mapped.offset).unwrap_or(i64::MAX);
            (vec![start], Some((address, mapped.segment)))
        }
    };

    let mut kept = 0;
    let mut failed = false;
    for start in starts {
        match place(variant, start, &slice.range, bytes) {
            Ok(Some(range)) => {
                if let Some((address, segment)) = &segment
                    && range.end > segment.end
                {
                    warn!(
                        "{} on {}: write at address {address:#x} leaves its segment",
                        patch.name, slice.arch
                    );
                }
                kept += 1;
                outcome.pending.push(Pending {
                    order: outcome.pending.len(),
                    patch: patch.name,
                    arch: slice.arch,
                    offset: wide(range.start),
                    end: wide(range.end),
                    bytes: variant.data,
                });
            }
            Ok(None) => debug!(
                "{} on {}: already applied at {start:#x}",
                patch.name, slice.arch
            ),
            Err(kind) => {
                failed = true;
                outcome.errors.push(fail(kind));
            }
        }
    }
    if failed {
        return;
    }
    let status = if kept == 0 {
        Status::AlreadyApplied
    } else {
        Status::Applied { matches: kept }
    };
    outcome.entries.push(Entry {
        patch: patch.name,
        arch: slice.arch,
        status,
    });
}

// One write at `start`: its range, or `None` when `expect` finds the content already there.
fn place(
    variant: &Variant,
    start: i64,
    slice: &Range<usize>,
    bytes: &[u8],
) -> Result<Option<Range<usize>>, PatchErrorKind> {
    let outside = || PatchErrorKind::OutOfBounds { offset: start };
    let range = placed(start, variant.data.len(), slice).ok_or_else(outside)?;
    let Some(expected) = variant.expect else {
        return Ok(Some(range));
    };
    let anchor = placed(start, expected.len(), slice).ok_or_else(outside)?;
    if bytes[anchor.clone()] == *expected {
        Ok(Some(range))
    } else if bytes[range] == *variant.data {
        Ok(None)
    } else {
        Err(PatchErrorKind::ExpectMismatch {
            offset: wide(anchor.start),
            expected,
            found: bytes[anchor].to_vec(),
        })
    }
}

fn finish(
    outcome: Outcome,
    group_errors: impl IntoIterator<Item = PatchError>,
) -> Result<Resolved, Vec<PatchError>> {
    let Outcome {
        mut errors,
        entries,
        mut pending,
    } = outcome;
    let mut seen = HashSet::new();
    pending.retain(|write| seen.insert((write.offset, write.bytes)));
    pending.sort_by_key(|write| write.offset);
    errors.extend(overlaps(&pending));
    errors.extend(group_errors);

    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(Resolved {
        writes: pending
            .iter()
            .map(|write| Write {
                offset: write.offset,
                bytes: write.bytes,
            })
            .collect(),
        report: Report { entries },
    })
}

fn serving(variants: &'static [Variant], arch: Arch) -> Option<&'static Variant> {
    variants
        .iter()
        .filter(|variant| selects(variant.select, arch))
        .max_by_key(|variant| match variant.select {
            Select::Any => 0,
            Select::Family(_) => 1,
            Select::Exact(_) => 2,
        })
}

fn selects(select: Select, arch: Arch) -> bool {
    match select {
        Select::Any => true,
        Select::Family(family) => arch.family() == family,
        Select::Exact(exact) => arch == exact,
    }
}

// One `scan` call per distinct scope, in order of first use; a scope no serving variant uses is not scanned.
fn scan_scopes(
    leaves: &[Leaf<'_>],
    slices: &[Slice],
    scan: &mut impl FnMut(&Scope, &[usize]) -> Vec<Scan>,
) -> Vec<Scanned> {
    let mut scanned: Vec<Scanned> = Vec::new();
    let scopes = leaves
        .iter()
        .flat_map(|leaf| leaf.variants)
        .filter_map(|variant| match variant.locator {
            Locator::Signature { scope, .. } => Some(scope),
            Locator::Address(_) => None,
        });
    for scope in scopes {
        if scanned.iter().any(|done| ptr::eq(done.scope, scope)) {
            continue;
        }
        let selected: Vec<usize> = slices
            .iter()
            .enumerate()
            .filter(|(_, slice)| {
                leaves.iter().any(|leaf| {
                    serving(leaf.variants, slice.arch).is_some_and(|variant| {
                        matches!(variant.locator,
                            Locator::Signature { scope: used, .. } if ptr::eq(used, scope))
                    })
                })
            })
            .map(|(index, _)| index)
            .collect();
        let results = if selected.is_empty() {
            Vec::new()
        } else {
            scan(scope, &selected)
        };
        scanned.push(Scanned {
            scope,
            slices: selected,
            results,
        });
    }
    scanned
}

fn lookup<'s>(scanned: &'s [Scanned], scope: &Scope, slice: usize) -> &'s Scan {
    let entry = scanned
        .iter()
        .find(|entry| ptr::eq(entry.scope, scope))
        .expect("every scope of a patch is scanned");
    let position = entry
        .slices
        .binary_search(&slice)
        .expect("the scope selects the slice");
    &entry.results[position]
}

fn area_text(area: &Area) -> String {
    match area {
        Area::Whole => "(whole slice)".to_owned(),
        Area::Places(places) => places
            .iter()
            .map(|place| match place {
                Place::Segment(name) => (*name).to_owned(),
                Place::Section(segment, section) => format!("{segment},{section}"),
            })
            .collect::<Vec<_>>()
            .join(" | "),
    }
}

// `start` is signed: a negative hit-relative offset can reach below the file.
fn placed(start: i64, len: usize, within: &Range<usize>) -> Option<Range<usize>> {
    let start = usize::try_from(start).ok()?;
    let end = start.checked_add(len)?;
    (within.start <= start && end <= within.end).then_some(start..end)
}

fn wide(offset: usize) -> u64 {
    // Lossless: `usize` is never wider than 64 bits on a supported target.
    offset as u64
}

// Sweep over writes sorted by offset: a write ending at or before the current start can't meet a later one.
// `order` (input order) ranks the writes an overlap reports for one write.
fn overlaps(sorted: &[Pending]) -> Vec<PatchError> {
    let mut errors = Vec::new();
    let mut active: Vec<&Pending> = Vec::new();
    for write in sorted {
        active.retain(|earlier| earlier.end > write.offset);
        active.sort_unstable_by_key(|earlier| earlier.order);
        errors.extend(active.iter().map(|earlier| PatchError {
            patch: write.patch,
            arch: Some(write.arch),
            kind: PatchErrorKind::Overlap {
                other: earlier.patch,
                offset: write.offset,
            },
        }));
        active.push(write);
    }
    errors
}

#[cfg(test)]
#[path = "../unit_tests/api/resolve.rs"]
mod tests;
