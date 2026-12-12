use std::{fs::OpenOptions, io, os::unix::fs::FileExt, path::Path};

pub(crate) fn write(path: &Path, writes: &[(u64, &[u8])]) -> io::Result<()> {
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    writes
        .iter()
        .try_for_each(|&(offset, bytes)| file.write_all_at(bytes, offset))
}
