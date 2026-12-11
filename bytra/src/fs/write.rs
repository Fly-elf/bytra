use std::{io, path::Path};

#[expect(dead_code, reason = "skeleton")]
#[expect(unused_variables, reason = "skeleton")]
pub(crate) fn write(path: &Path, writes: &[(u64, &[u8])]) -> io::Result<()> {
    todo!()
}
