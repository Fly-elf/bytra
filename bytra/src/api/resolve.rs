use std::collections::HashSet;
use std::ops::Range;
use std::ptr;

use log::{debug, warn};

use super::patch::Body;
use super::private::{Locator, Scope, Variant};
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
    let mut resolver = Resolver {
        bytes,
        skip_unmatched,
        scanned: scan_scopes(&expanded.leaves, slices, &mut scan),
        outcome: Outcome::default(),
    };

    let mut served = vec![false; expanded.leaves.len()];
    for (position, leaf) in expanded.leaves.iter().enumerate() {
        served[position] = resolver.leaf(leaf, slices);
        if served[position] {
            continue;
        }
        let patch = leaf.patch;
        if leaf.direct {
            debug!("{}: not applicable, no slice selected", patch.name);
            resolver.outcome.errors.push(not_applicable(patch.name));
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
            not_applicable(group.patch.name)
        });
    finish(resolver.outcome, unserved)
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

struct Resolver<'s> {
    bytes: &'s [u8],
    skip_unmatched: bool,
    scanned: Vec<Scanned>,
    outcome: Outcome,
}

impl Resolver<'_> {
    // Whether any slice is served by a variant of `leaf`; each served slice is resolved.
    fn leaf(&mut self, leaf: &Leaf<'_>, slices: &[Slice]) -> bool {
        let mut applicable = false;
        for (index, slice) in slices.iter().enumerate() {
            if let Some(variant) = serving(leaf.variants, slice.arch) {
                applicable = true;
                self.variant(leaf.patch, index, slice, variant);
            }
        }
        applicable
    }

    fn variant(&mut self, patch: &Patch, index: usize, slice: &Slice, variant: &Variant) {
        let (starts, segment) = match variant.locator {
            Locator::Signature { .. } => {
                let Some(starts) = self.signature_starts(patch, index, slice, &variant.locator)
                else {
                    return;
                };
                (starts, None)
            }
            Locator::Address(address) => {
                let Some((start, segment)) = self.address_start(patch, slice, address) else {
                    return;
                };
                (vec![start], Some(segment))
            }
        };
        self.place_all(patch, slice, variant, starts, segment);
    }

    // The write starts of a signature locator, or `None` once the slice is reported.
    fn signature_starts(
        &mut self,
        patch: &Patch,
        index: usize,
        slice: &Slice,
        locator: &Locator,
    ) -> Option<Vec<i64>> {
        let Locator::Signature {
            scope,
            rule,
            offset,
            matches,
            skip_unmatched: own_skip,
        } = *locator
        else {
            unreachable!("a signature locator");
        };
        let Scan::Hits(hits) = lookup(&self.scanned, scope, index) else {
            debug!(
                "{} on {}: scope absent from the slice",
                patch.name, slice.arch
            );
            let kind = PatchErrorKind::ScopeMissing {
                scope: scope.area.label(),
            };
            self.outcome.errors.push(failure(patch, slice.arch, kind));
            return None;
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
        if found == 0 && (self.skip_unmatched || own_skip) {
            debug!("{} on {}: skipped, no match", patch.name, slice.arch);
            self.outcome.entries.push(Entry {
                patch: patch.name,
                arch: slice.arch,
                status: Status::Skipped,
            });
            return None;
        }
        let satisfied = found > 0
            && match matches {
                Matches::Exactly(count) => found == count,
                Matches::All | Matches::First => true,
            };
        if !satisfied {
            let kind = PatchErrorKind::MatchCount {
                expected: matches,
                found,
            };
            self.outcome.errors.push(failure(patch, slice.arch, kind));
            return None;
        }
        if matches == Matches::First {
            offsets.truncate(1);
        }
        Some(
            offsets
                .into_iter()
                .map(|hit| signed(hit).saturating_add(offset))
                .collect(),
        )
    }

    // The file offset of an address locator and the address with its segment's file range.
    fn address_start(
        &mut self,
        patch: &Patch,
        slice: &Slice,
        address: u64,
    ) -> Option<(i64, (u64, Range<usize>))> {
        let Some(mapped) = slice.map(address) else {
            debug!(
                "{} on {}: address {address:#x} not in a segment's file bytes",
                patch.name, slice.arch
            );
            let kind = PatchErrorKind::Unmapped { address };
            self.outcome.errors.push(failure(patch, slice.arch, kind));
            return None;
        };
        debug!(
            "{} on {}: address {address:#x} at file offset {:#x}",
            patch.name, slice.arch, mapped.offset
        );
        Some((signed(mapped.offset), (address, mapped.segment)))
    }

    fn place_all(
        &mut self,
        patch: &Patch,
        slice: &Slice,
        variant: &Variant,
        starts: Vec<i64>,
        segment: Option<(u64, Range<usize>)>,
    ) {
        let mut kept = 0;
        let mut failed = false;
        for start in starts {
            match place(variant, start, &slice.range, self.bytes) {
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
                    self.outcome.pending.push(Pending {
                        order: self.outcome.pending.len(),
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
                    self.outcome.errors.push(failure(patch, slice.arch, kind));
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
        self.outcome.entries.push(Entry {
            patch: patch.name,
            arch: slice.arch,
            status,
        });
    }
}

fn not_applicable(name: &'static str) -> PatchError {
    PatchError {
        patch: name,
        arch: None,
        kind: PatchErrorKind::NotApplicable,
    }
}

fn failure(patch: &Patch, arch: Arch, kind: PatchErrorKind) -> PatchError {
    PatchError {
        patch: patch.name,
        arch: Some(arch),
        kind,
    }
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
        .filter(|variant| variant.select.selects(arch))
        .max_by_key(|variant| variant.select.rank())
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
        .filter_map(|variant| variant.locator.scope());
    for scope in scopes {
        if scanned.iter().any(|done| ptr::eq(done.scope, scope)) {
            continue;
        }
        let selected: Vec<usize> = slices
            .iter()
            .enumerate()
            .filter(|(_, slice)| {
                leaves.iter().any(|leaf| {
                    serving(leaf.variants, slice.arch)
                        .and_then(|variant| variant.locator.scope())
                        .is_some_and(|used| ptr::eq(used, scope))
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

// `start` is signed: a negative hit-relative offset can reach below the file.
fn placed(start: i64, len: usize, within: &Range<usize>) -> Option<Range<usize>> {
    let start = usize::try_from(start).ok()?;
    let end = start.checked_add(len)?;
    (within.start <= start && end <= within.end).then_some(start..end)
}

fn signed(offset: usize) -> i64 {
    i64::try_from(offset).unwrap_or(i64::MAX)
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
