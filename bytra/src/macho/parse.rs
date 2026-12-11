use std::ops::Range;

use super::Arch;
use crate::error::Malformed;

#[expect(dead_code, reason = "skeleton")]
pub(crate) struct Slice {
    pub(crate) arch: Arch,
    pub(crate) range: Range<usize>,
    segments: Vec<Segment>,
}

#[expect(dead_code, reason = "skeleton")]
struct Segment {
    name: String,
    range: Range<usize>,
    sections: Vec<Section>,
}

#[expect(dead_code, reason = "skeleton")]
struct Section {
    name: String,
    range: Range<usize>,
}

#[expect(dead_code, reason = "skeleton")]
#[expect(unused_variables, reason = "skeleton")]
pub(crate) fn parse(data: &[u8]) -> Result<Vec<Slice>, Malformed> {
    todo!()
}

impl Slice {
    #[cfg(test)]
    #[expect(dead_code, reason = "skeleton")]
    pub(crate) fn new(arch: Arch, range: Range<usize>) -> Self {
        Self {
            arch,
            range,
            segments: Vec::new(),
        }
    }

    #[expect(dead_code, reason = "skeleton")]
    #[expect(unused_variables, reason = "skeleton")]
    pub(crate) fn segment(&self, name: &str) -> Option<Range<usize>> {
        todo!()
    }

    #[expect(unused_variables, reason = "skeleton")]
    #[expect(dead_code, reason = "skeleton")]
    pub(crate) fn section(&self, segment: &str, section: &str) -> Option<Range<usize>> {
        todo!()
    }
}
