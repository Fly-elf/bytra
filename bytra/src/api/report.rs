use crate::macho::Arch;

#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(missing_docs, reason = "skeleton")]
pub struct Report {
    pub(super) entries: Vec<Entry>,
}

impl Report {
    #[expect(missing_docs, reason = "skeleton")]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(missing_docs, reason = "skeleton")]
pub struct Entry {
    pub patch: &'static str,
    pub arch: Arch,
    pub status: Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(missing_docs, reason = "skeleton")]
pub enum Status {
    Applied { matches: usize },
    Skipped,
}
