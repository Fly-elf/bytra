use super::failures::Failures;
use super::tree::{At, Tree};

#[expect(dead_code, reason = "skeleton")]
pub(super) struct Resolution {
    pub(super) leaves: Vec<Leaf>,
    pub(super) composites: Vec<Group>,
}

#[expect(dead_code, reason = "skeleton")]
pub(super) struct Leaf {
    pub(super) file: usize,
    pub(super) index: usize,
    pub(super) name: String,
    pub(super) public: bool,
    pub(super) at: At,
}

#[expect(dead_code, reason = "skeleton")]
pub(super) struct Group {
    pub(super) file: usize,
    pub(super) index: usize,
    pub(super) name: String,
    pub(super) at: At,
    pub(super) leaves: Vec<usize>,
}

#[expect(dead_code, reason = "skeleton")]
#[expect(unused_variables, reason = "skeleton")]
pub(super) fn resolve(tree: &Tree, failures: &mut Failures) -> Resolution {
    todo!()
}
