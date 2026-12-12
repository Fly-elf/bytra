use std::collections::HashSet;
use std::ops::Range;
use std::ptr;

use log::debug;

use super::private::{Area, Scope, Select};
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

pub(super) fn resolve(
    patches: &[&Patch],
    slices: &[Slice],
    skip_unmatched: bool,
    mut scan: impl FnMut(&Scope, &[usize]) -> Vec<Scan>,
) -> Result<Resolved, Vec<PatchError>> {
    let scanned = scan_scopes(patches, slices, &mut scan);
    let mut errors = Vec::new();
    let mut entries = Vec::new();
    let mut pending = Vec::new();

    for patch in patches {
        let mut applicable = false;
        for (index, slice) in slices.iter().enumerate() {
            let variants = patch
                .variants
                .iter()
                .filter(|variant| selects(variant.scope.select, slice.arch));
            for variant in variants {
                applicable = true;
                let fail = |kind| PatchError {
                    patch: patch.name,
                    arch: Some(slice.arch),
                    kind,
                };
                let hits = match lookup(&scanned, variant.scope, index) {
                    Scan::Hits(hits) => hits,
                    Scan::Missing => {
                        debug!(
                            "{} on {}: scope absent from the slice",
                            patch.name, slice.arch
                        );
                        errors.push(fail(PatchErrorKind::ScopeMissing {
                            scope: area_text(&variant.scope.area),
                        }));
                        continue;
                    }
                };

                let mut offsets: Vec<usize> = hits
                    .iter()
                    .filter(|hit| hit.rule == variant.rule)
                    .map(|hit| hit.offset)
                    .collect();
                let found = offsets.len();
                debug!(
                    "{} on {}: {found} hits, expected {:?}",
                    patch.name, slice.arch, variant.matches
                );
                if found == 0 && (skip_unmatched || variant.skip_unmatched) {
                    debug!("{} on {}: skipped, no match", patch.name, slice.arch);
                    entries.push(Entry {
                        patch: patch.name,
                        arch: slice.arch,
                        status: Status::Skipped,
                    });
                    continue;
                }
                let satisfied = found > 0
                    && match variant.matches {
                        Matches::Exactly(count) => found == count,
                        Matches::All | Matches::First => true,
                    };
                if !satisfied {
                    errors.push(fail(PatchErrorKind::MatchCount {
                        expected: variant.matches,
                        found,
                    }));
                    continue;
                }

                offsets.sort_unstable();
                if variant.matches == Matches::First {
                    offsets.truncate(1);
                }
                entries.push(Entry {
                    patch: patch.name,
                    arch: slice.arch,
                    status: Status::Applied {
                        matches: offsets.len(),
                    },
                });
                for hit in offsets {
                    let start = i64::try_from(hit)
                        .unwrap_or(i64::MAX)
                        .saturating_add(variant.offset);
                    match placed(start, variant.data.len(), &slice.range) {
                        Some(range) => pending.push(Pending {
                            order: pending.len(),
                            patch: patch.name,
                            arch: slice.arch,
                            offset: wide(range.start),
                            end: wide(range.end),
                            bytes: variant.data,
                        }),
                        None => errors.push(fail(PatchErrorKind::OutOfBounds { offset: start })),
                    }
                }
            }
        }
        if !applicable {
            debug!("{}: not applicable, no slice selected", patch.name);
            errors.push(PatchError {
                patch: patch.name,
                arch: None,
                kind: PatchErrorKind::NotApplicable,
            });
        }
    }

    let mut seen = HashSet::new();
    pending.retain(|write| seen.insert((write.offset, write.bytes)));
    pending.sort_by_key(|write| write.offset);
    errors.extend(overlaps(&pending));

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

fn selects(select: Select, arch: Arch) -> bool {
    match select {
        Select::Any => true,
        Select::Family(family) => arch.family() == family,
        Select::Exact(exact) => arch == exact,
    }
}

// One `scan` call per distinct scope, in order of first use; a scope that selects no slice is not scanned.
fn scan_scopes(
    patches: &[&Patch],
    slices: &[Slice],
    scan: &mut impl FnMut(&Scope, &[usize]) -> Vec<Scan>,
) -> Vec<Scanned> {
    let mut scanned: Vec<Scanned> = Vec::new();
    for variant in patches.iter().flat_map(|patch| patch.variants) {
        if scanned
            .iter()
            .any(|done| ptr::eq(done.scope, variant.scope))
        {
            continue;
        }
        let selected: Vec<usize> = slices
            .iter()
            .enumerate()
            .filter(|(_, slice)| selects(variant.scope.select, slice.arch))
            .map(|(index, _)| index)
            .collect();
        let results = if selected.is_empty() {
            Vec::new()
        } else {
            scan(variant.scope, &selected)
        };
        scanned.push(Scanned {
            scope: variant.scope,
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
        Area::Segments(names) => names.join(" | "),
        Area::Sections(pairs) => pairs
            .iter()
            .map(|(segment, section)| format!("{segment},{section}"))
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
