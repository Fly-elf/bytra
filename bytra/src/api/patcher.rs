use std::path::PathBuf;

use super::{Patch, Report};
use crate::Error;

#[must_use]
#[derive(Debug, Clone)]
#[expect(dead_code, reason = "skeleton")]
#[expect(missing_docs, reason = "skeleton")]
pub struct Patcher {
    target: PathBuf,
    out: Option<PathBuf>,
    skip_unmatched: bool,
}

impl Patcher {
    #[expect(missing_docs, reason = "skeleton")]
    #[expect(unused_variables, reason = "skeleton")]
    pub fn target(path: impl Into<PathBuf>) -> Self {
        todo!()
    }

    #[expect(missing_docs, reason = "skeleton")]
    #[expect(unused_variables, reason = "skeleton")]
    pub fn out(self, path: impl Into<PathBuf>) -> Self {
        todo!()
    }

    #[expect(missing_docs, reason = "skeleton")]
    pub fn skip_unmatched(self) -> Self {
        todo!()
    }

    #[expect(clippy::missing_errors_doc, reason = "skeleton")]
    #[expect(missing_docs, reason = "skeleton")]
    #[expect(unused_variables, reason = "skeleton")]
    pub fn apply<'p>(self, patches: impl IntoIterator<Item = &'p Patch>) -> Result<Report, Error> {
        todo!()
    }
}
