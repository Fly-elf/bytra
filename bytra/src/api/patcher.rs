use std::path::PathBuf;

use super::private::{Area, Scope};
use super::resolve::{Scan, resolve};
use super::{Patch, Report};
use crate::scan::Rules;
use crate::{Error, fs, macho};

#[must_use]
#[derive(Debug, Clone)]
#[expect(missing_docs, reason = "skeleton")]
pub struct Patcher {
    target: PathBuf,
    out: Option<PathBuf>,
    skip_unmatched: bool,
}

impl Patcher {
    #[expect(missing_docs, reason = "skeleton")]
    pub fn target(path: impl Into<PathBuf>) -> Self {
        Self {
            target: path.into(),
            out: None,
            skip_unmatched: false,
        }
    }

    #[expect(missing_docs, reason = "skeleton")]
    pub fn out(mut self, path: impl Into<PathBuf>) -> Self {
        self.out = Some(path.into());
        self
    }

    #[expect(missing_docs, reason = "skeleton")]
    pub fn skip_unmatched(mut self) -> Self {
        self.skip_unmatched = true;
        self
    }

    #[expect(clippy::missing_errors_doc, reason = "skeleton")]
    #[expect(missing_docs, reason = "skeleton")]
    pub fn apply<'p>(self, patches: impl IntoIterator<Item = &'p Patch>) -> Result<Report, Error> {
        let io = |path: &PathBuf| {
            let path = path.clone();
            move |source| Error::Io { path, source }
        };

        let mut unique: Vec<&Patch> = Vec::new();
        for patch in patches {
            if !unique.contains(&patch) {
                unique.push(patch);
            }
        }

        let map = fs::Map::open(&self.target).map_err(io(&self.target))?;
        let slices = macho::parse(&map).map_err(|macho_error| Error::Format {
            path: self.target.clone(),
            reason: macho_error.0,
        })?;

        let resolved = resolve(&unique, &slices, self.skip_unmatched, |scope, indices| {
            scan_scope(&map, &slices, scope, indices)
        })
        .map_err(Error::Patches)?;

        let writes: Vec<(u64, &[u8])> = resolved
            .writes
            .iter()
            .map(|write| (write.offset, write.bytes))
            .collect();

        match &self.out {
            Some(out) => {
                let staged = fs::Staged::create(&self.target, out).map_err(io(out))?;
                fs::write(staged.path(), &writes).map_err(io(out))?;
                staged.commit().map_err(io(out))?;
            }
            None => {
                drop(map);
                if !writes.is_empty() {
                    fs::write(&self.target, &writes).map_err(io(&self.target))?;
                }
            }
        }
        Ok(resolved.report)
    }
}

fn scan_scope(data: &[u8], slices: &[macho::Slice], scope: &Scope, indices: &[usize]) -> Vec<Scan> {
    let rules = Rules::load(scope.rules);
    indices
        .iter()
        .map(|&index| {
            let slice = &slices[index];
            let ranges: Vec<_> = match &scope.area {
                Area::Whole => vec![slice.range.clone()],
                Area::Segments(names) => names
                    .iter()
                    .filter_map(|name| slice.segment(name))
                    .collect(),
                Area::Sections(pairs) => pairs
                    .iter()
                    .filter_map(|(segment, section)| slice.section(segment, section))
                    .collect(),
            };
            if ranges.is_empty() {
                return Scan::Missing;
            }
            Scan::Hits(
                ranges
                    .into_iter()
                    .flat_map(|range| rules.scan(data, range))
                    .collect(),
            )
        })
        .collect()
}
