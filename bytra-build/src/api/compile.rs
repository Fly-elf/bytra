use std::path::Path;

use crate::error::Error;

#[expect(clippy::missing_errors_doc, reason = "skeleton")]
#[expect(missing_docs, reason = "skeleton")]
#[expect(unused_variables, reason = "skeleton")]
pub fn compile(path: impl AsRef<Path>) -> Result<(), Error> {
    todo!()
}
