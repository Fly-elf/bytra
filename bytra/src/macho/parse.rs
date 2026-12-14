use std::ops::Range;

use object::Endianness;
use object::macho::{
    FAT_MAGIC, FAT_MAGIC_64, MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64, MachHeader64,
    SegmentCommand64,
};
use object::read::macho::{FatArch, MachHeader, MachOFatFile, Section as _, Segment as _};

use log::debug;

use super::Arch;
use crate::error::Malformed;

pub(crate) struct Slice {
    pub(crate) arch: Arch,
    pub(crate) range: Range<usize>,
    segments: Vec<Segment>,
}

pub(crate) struct Mapped {
    pub(crate) offset: usize,
    pub(crate) segment: Range<usize>,
}

struct Segment {
    name: String,
    vmaddr: u64,
    range: Range<usize>,
    sections: Vec<Section>,
}

struct Section {
    name: String,
    range: Range<usize>,
}

pub(crate) fn parse(data: &[u8]) -> Result<Vec<Slice>, Malformed> {
    let Some(&magic) = data.first_chunk::<4>() else {
        return Err(malformed("truncated header"));
    };
    match u32::from_be_bytes(magic) {
        FAT_MAGIC => fat::<object::macho::FatArch32>(data),
        FAT_MAGIC_64 => fat::<object::macho::FatArch64>(data),
        MH_MAGIC_64 | MH_CIGAM_64 => {
            let (header, endian) = header(data)?;
            let cpu_type = header.cputype(endian).0;
            let cpu_subtype = header.cpusubtype(endian).0;
            let Some(arch) = known_arch(cpu_type, cpu_subtype) else {
                return Ok(Vec::new());
            };
            debug!("slice {arch} at 0x0, {:#x} bytes", data.len());
            Ok(vec![Slice {
                arch,
                range: 0..data.len(),
                segments: segments(data, 0)?,
            }])
        }
        MH_MAGIC | MH_CIGAM => {
            debug!("dropping 32-bit slice");
            Ok(Vec::new())
        }
        other => Err(Malformed(format!("unknown magic {other:#010x}"))),
    }
}

fn fat<A: FatArch>(data: &[u8]) -> Result<Vec<Slice>, Malformed> {
    let file = MachOFatFile::<A>::parse(data).map_err(|_| malformed("truncated fat header"))?;
    let mut slices = Vec::new();
    for entry in file.arches() {
        let (cpu_type, cpu_subtype) = (entry.cputype().0, entry.cpusubtype().0);
        let Some(arch) = known_arch(cpu_type, cpu_subtype) else {
            continue;
        };
        let (offset, size) = entry.file_range();
        debug!("slice {arch} at {offset:#x}, {size:#x} bytes");
        let range = file_range(0, offset, size, data.len())
            .ok_or_else(|| Malformed(format!("{arch} slice outside the file")))?;
        let segments = segments(&data[range.clone()], range.start)
            .map_err(|Malformed(reason)| Malformed(format!("{arch} slice: {reason}")))?;
        slices.push(Slice {
            arch,
            range,
            segments,
        });
    }
    slices.sort_by_key(|slice| slice.range.start);
    Ok(slices)
}

fn known_arch(cpu_type: u32, cpu_subtype: u32) -> Option<Arch> {
    let arch = Arch::from_cpu(cpu_type, cpu_subtype);
    if arch.is_none() {
        debug!("dropping slice with unknown cpu {cpu_type:#x}/{cpu_subtype:#x}");
    }
    arch
}

fn header(data: &[u8]) -> Result<(&MachHeader64<Endianness>, Endianness), Malformed> {
    let header = MachHeader64::<Endianness>::parse(data, 0)
        .map_err(|_| malformed("truncated or non-64-bit Mach-O header"))?;
    let endian = header
        .endian()
        .map_err(|_| malformed("unsupported Mach-O endianness"))?;
    Ok((header, endian))
}

// Ranges are absolute (`base` = slice start in the file); segments and sections without
// file bytes are not recorded, so every stored range is non-empty.
fn segments(data: &[u8], base: usize) -> Result<Vec<Segment>, Malformed> {
    let (header, endian) = header(data)?;
    let mut commands = header
        .load_commands(endian, data, 0)
        .map_err(|_| malformed("truncated load commands"))?;
    let mut segments = Vec::new();
    while let Some(command) = commands
        .next()
        .map_err(|_| malformed("malformed load command"))?
    {
        let Some((segment, section_data)) = command
            .segment_64()
            .map_err(|_| malformed("truncated segment command"))?
        else {
            continue;
        };
        let name = name(segment.name());
        let (offset, size) = segment.file_range(endian);
        if size == 0 {
            continue;
        }
        let range = file_range(base, offset, size, data.len())
            .ok_or_else(|| Malformed(format!("segment `{name}` outside the slice")))?;
        let sections = sections(segment, endian, section_data, &name, base, data.len())?;
        segments.push(Segment {
            name,
            vmaddr: segment.vmaddr(endian),
            range,
            sections,
        });
    }
    Ok(segments)
}

fn sections(
    segment: &SegmentCommand64<Endianness>,
    endian: Endianness,
    section_data: &[u8],
    segment_name: &str,
    base: usize,
    len: usize,
) -> Result<Vec<Section>, Malformed> {
    let headers = segment.sections(endian, section_data).map_err(|_| {
        Malformed(format!(
            "segment `{segment_name}`: truncated section headers"
        ))
    })?;
    let mut sections = Vec::new();
    for entry in segment.section_offsets(endian, headers) {
        let (section, offset) = entry
            .map_err(|_| Malformed(format!("segment `{segment_name}`: bad section offsets")))?;
        let Some((offset, size)) = section.file_range(endian, offset) else {
            continue;
        };
        if size == 0 {
            continue;
        }
        let section_name = name(section.name());
        let range = file_range(base, offset, size, len).ok_or_else(|| {
            Malformed(format!(
                "section `{segment_name},{section_name}` outside the slice"
            ))
        })?;
        sections.push(Section {
            name: section_name,
            range,
        });
    }
    Ok(sections)
}

fn file_range(base: usize, offset: u64, size: u64, len: usize) -> Option<Range<usize>> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    (end <= len).then(|| base + start..base + end)
}

fn name(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn malformed(reason: &str) -> Malformed {
    Malformed(reason.to_owned())
}

impl Slice {
    #[cfg(test)]
    pub(crate) fn new(arch: Arch, range: Range<usize>) -> Self {
        Self {
            arch,
            range,
            segments: Vec::new(),
        }
    }

    // Only file bytes count: a stored range is `filesize` long, so zerofill tails never map.
    pub(crate) fn map(&self, address: u64) -> Option<Mapped> {
        self.segments.iter().find_map(|segment| {
            let delta = usize::try_from(address.checked_sub(segment.vmaddr)?).ok()?;
            (delta < segment.range.len()).then(|| Mapped {
                offset: segment.range.start + delta,
                segment: segment.range.clone(),
            })
        })
    }

    pub(crate) fn segment(&self, name: &str) -> Option<Range<usize>> {
        self.segments
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.range.clone())
    }

    pub(crate) fn section(&self, segment: &str, section: &str) -> Option<Range<usize>> {
        self.segments
            .iter()
            .filter(|s| s.name == segment)
            .flat_map(|s| &s.sections)
            .find(|s| s.name == section)
            .map(|s| s.range.clone())
    }
}
