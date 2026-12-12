use std::{collections::HashSet, path::Path};

use super::files::Files;
use crate::diagnostic::{Diagnostic, Location};

#[derive(Default)]
pub(super) struct Failures {
    list: Vec<Diagnostic>,
    files: HashSet<usize>,
}

impl Failures {
    pub(super) fn push(&mut self, failure: Diagnostic) {
        self.list.push(failure);
    }

    pub(super) fn extend(&mut self, failures: impl IntoIterator<Item = Diagnostic>) {
        self.list.extend(failures);
    }

    pub(super) fn file(&mut self, index: usize, failure: Diagnostic) {
        if self.files.insert(index) {
            self.list.push(failure);
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    pub(super) fn finish(self, root: &Path, files: &Files) -> Vec<Diagnostic> {
        let rank = |path: &Path| {
            if path == root {
                0
            } else {
                files
                    .paths()
                    .position(|file| file == path)
                    .map_or(0, |i| i + 1)
            }
        };
        let mut failures = self.list;
        failures.sort_by_key(|d| {
            d.location
                .as_ref()
                .map_or((usize::MAX, 0, 0), |l| (rank(&l.path), l.line, l.column))
        });
        let mut unique: Vec<Diagnostic> = Vec::with_capacity(failures.len());
        for failure in failures {
            if !unique.contains(&failure) {
                unique.push(failure);
            }
        }
        unique
    }
}

pub(super) fn at(location: Location, message: String) -> Diagnostic {
    Diagnostic {
        location: Some(location),
        message,
    }
}
