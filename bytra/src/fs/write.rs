use std::{fs::OpenOptions, io, os::unix::fs::FileExt, path::Path};

use log::trace;

pub(crate) fn write(path: &Path, writes: &[(u64, &[u8])]) -> io::Result<()> {
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    writes.iter().try_for_each(|&(offset, bytes)| {
        trace!("write {} bytes at {offset:#x}", bytes.len());
        file.write_all_at(bytes, offset)
    })
}
