use std::path::{Path, PathBuf};

use object as _;

use crate::error::AsmError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(dead_code, reason = "skeleton")]
pub(crate) enum Isa {
    Arm64,
    X86_64,
}

#[expect(dead_code, reason = "skeleton")]
pub(crate) fn llc_path() -> Result<PathBuf, AsmError> {
    todo!()
}

#[expect(dead_code, unused_variables, reason = "skeleton")]
pub(crate) fn assemble(
    llc: &Path,
    isa: Isa,
    stubs: &[&str],
) -> Result<Vec<Vec<u8>>, Vec<AsmError>> {
    todo!()
}
