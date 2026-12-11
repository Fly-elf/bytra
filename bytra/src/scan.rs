use std::ops::Range;

#[expect(dead_code, reason = "skeleton")]
pub(crate) struct Rules(yara_x::Rules);

#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(dead_code, reason = "skeleton")]
pub(crate) struct Hit {
    pub(crate) rule: String,
    pub(crate) offset: usize,
}

impl Rules {
    #[expect(dead_code, reason = "skeleton")]
    #[expect(unused_variables, reason = "skeleton")]
    pub(crate) fn load(blob: &[u8]) -> Self {
        todo!()
    }

    #[expect(unused_variables, reason = "skeleton")]
    #[expect(dead_code, reason = "skeleton")]
    pub(crate) fn scan(&self, data: &[u8], range: Range<usize>) -> Vec<Hit> {
        todo!()
    }
}
