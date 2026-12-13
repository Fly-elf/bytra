use std::ops::Range;

use log::{debug, trace};

use super::private::{Area, Place, Scope};
use super::resolve::Scan;
use crate::macho;
use crate::scan::Rules;

pub(super) fn scan_scope(
    data: &[u8],
    slices: &[macho::Slice],
    scope: &Scope,
    indices: &[usize],
) -> Vec<Scan> {
    let rules = Rules::load(scope.rules);
    trace!("scope scan over {} slices", indices.len());
    indices
        .iter()
        .map(|&index| {
            let slice = &slices[index];
            let ranges = area_ranges(slice, &scope.area);
            if ranges.is_empty() {
                debug!("{} slice: no listed segment or section present", slice.arch);
                return Scan::Missing;
            }
            Scan::Hits(
                ranges
                    .into_iter()
                    .flat_map(|range| {
                        let hits = rules.scan(data, range.clone());
                        trace!(
                            "scanned {} slice {:#x}..{:#x}: {} hits",
                            slice.arch,
                            range.start,
                            range.end,
                            hits.len()
                        );
                        hits
                    })
                    .collect(),
            )
        })
        .collect()
}

fn area_ranges(slice: &macho::Slice, area: &Area) -> Vec<Range<usize>> {
    match area {
        Area::Whole => vec![slice.range.clone()],
        Area::Places(places) => places
            .iter()
            .filter_map(|place| match place {
                Place::Segment(name) => {
                    let range = slice.segment(name);
                    if range.is_none() {
                        debug!("{} slice: segment {name} absent", slice.arch);
                    }
                    range
                }
                Place::Section(segment, section) => {
                    let range = slice.section(segment, section);
                    if range.is_none() {
                        debug!("{} slice: section {} absent", slice.arch, place.label());
                    }
                    range
                }
            })
            .collect(),
    }
}
