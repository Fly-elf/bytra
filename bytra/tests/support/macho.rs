//! Synthetic Mach-O files: thin 64-bit images with `LC_SEGMENT_64` segments and sections, bare 32-bit
//! headers, and fat 32/64 wrappers around any bytes, with any CPU type and subtype.
//!
//! ```ignore
//! let arm64 = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, 0x4000)
//!     .segment("__TEXT", 0, 0x4000, vec![Section::new("__text", 0x1000, 0x100)])
//!     .plant(0x1010, b"\xde\xad\xbe\xef")
//!     .build();
//! let (fat, ranges) = Fat::new_32()
//!     .slice(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm64)
//!     .slice(CPU_TYPE_X86, CPU_SUBTYPE_I386_ALL, thin32(CPU_TYPE_X86, CPU_SUBTYPE_I386_ALL, 0x100))
//!     .build();
//! ```
#![allow(dead_code, reason = "each test binary uses a part of the builder")]

use std::ops::Range;

pub const CPU_TYPE_X86: u32 = 7;
pub const CPU_TYPE_ARM: u32 = 12;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
pub const CPU_TYPE_POWERPC64: u32 = 0x0100_0012;
pub const CPU_TYPE_ARM64_32: u32 = 0x0200_000c;

pub const CPU_SUBTYPE_I386_ALL: u32 = 3;
pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
pub const CPU_SUBTYPE_ARM64E: u32 = 2;
pub const CPU_SUBTYPE_ARM64E_X1: u32 = 12;
pub const CPU_SUBTYPE_X86_64_ALL: u32 = 3;
pub const CPU_SUBTYPE_X86_64_H: u32 = 8;
/// Capability bit of the subtype's high byte, as set on system binaries (`0x80000002` = arm64e).
pub const CPU_SUBTYPE_CAPS: u32 = 0x8000_0000;

pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_UUID: u32 = 0x1b;
pub const LC_MAIN: u32 = 0x8000_0028;

/// Offsets inside an `LC_SEGMENT_64` command: `cmdsize`, `nsects`.
pub const CMDSIZE_OFFSET: usize = 4;
pub const NSECTS_OFFSET: usize = 64;

pub const S_REGULAR: u32 = 0x0;
pub const S_ZEROFILL: u32 = 0x1;
pub const S_GB_ZEROFILL: u32 = 0xc;
pub const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;

/// Byte offset of `sizeofcmds` in a 64-bit Mach-O header (little-endian `u32`).
pub const SIZEOFCMDS_OFFSET: usize = 20;
/// Length of a 64-bit Mach-O header; load commands start here.
pub const HEADER_64_LEN: usize = 32;

const MH_MAGIC: u32 = 0xfeed_face;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_EXECUTE: u32 = 2;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const SEGMENT_64_LEN: usize = 72;
const SECTION_64_LEN: usize = 80;
const VM_BASE: u64 = 0x1_0000_0000;
const FAT_ALIGN_LOG2: u32 = 14;

/// A section of an `LC_SEGMENT_64`; `offset` and `size` are relative to the image start.
#[derive(Clone)]
pub struct Section {
    name: &'static str,
    offset: u32,
    size: u64,
    flags: u32,
}

impl Section {
    pub fn new(name: &'static str, offset: u32, size: u64) -> Self {
        Self::with_flags(name, offset, size, S_REGULAR)
    }

    /// `S_ZEROFILL` section: no file bytes, `offset` 0.
    pub fn zerofill(name: &'static str, size: u64) -> Self {
        Self::with_flags(name, 0, size, S_ZEROFILL)
    }

    pub fn with_flags(name: &'static str, offset: u32, size: u64, flags: u32) -> Self {
        Self {
            name,
            offset,
            size,
            flags,
        }
    }
}

struct Segment {
    name: &'static str,
    vm: Option<(u64, u64)>,
    fileoff: u64,
    filesize: u64,
    sections: Vec<Section>,
}

/// A 64-bit Mach-O image of `len` bytes, little-endian unless `big_endian`: header, one load command per
/// `segment` (`LC_SEGMENT_64`) or `command` call in call order, zeros elsewhere, then the planted bytes. Ranges are not checked against
/// `len`, so malformed images can be built too.
pub struct Thin64 {
    cpu_type: u32,
    cpu_subtype: u32,
    len: usize,
    big_endian: bool,
    commands: Vec<Command>,
    planted: Vec<(usize, Vec<u8>)>,
}

impl Thin64 {
    pub fn new(cpu_type: u32, cpu_subtype: u32, len: usize) -> Self {
        Self {
            cpu_type,
            cpu_subtype,
            len,
            big_endian: false,
            commands: Vec::new(),
            planted: Vec::new(),
        }
    }

    /// Encodes every header field big-endian: the magic reads `MH_CIGAM_64` on a little-endian host.
    pub fn big_endian(mut self) -> Self {
        self.big_endian = true;
        self
    }

    /// A segment mapped at `0x1_0000_0000 + fileoff`, `max(filesize, 0x1000)` bytes of address space.
    pub fn segment(
        self,
        name: &'static str,
        fileoff: u64,
        filesize: u64,
        sections: Vec<Section>,
    ) -> Self {
        self.push_segment(name, None, fileoff, filesize, sections)
    }

    /// A segment with its own `vmaddr` and `vmsize`: `vmsize > filesize` leaves a zerofill tail without
    /// file bytes.
    pub fn segment_vm(
        self,
        name: &'static str,
        vm: (u64, u64),
        file: (u64, u64),
        sections: Vec<Section>,
    ) -> Self {
        self.push_segment(name, Some(vm), file.0, file.1, sections)
    }

    fn push_segment(
        mut self,
        name: &'static str,
        vm: Option<(u64, u64)>,
        fileoff: u64,
        filesize: u64,
        sections: Vec<Section>,
    ) -> Self {
        self.commands.push(Command::Segment(Segment {
            name,
            vm,
            fileoff,
            filesize,
            sections,
        }));
        self
    }

    /// Adds a load command other than `LC_SEGMENT_64`: `cmd`, `cmdsize`, then `payload` (pad it to 8 bytes).
    pub fn command(mut self, cmd: u32, payload: &[u8]) -> Self {
        self.commands.push(Command::Raw(cmd, payload.to_vec()));
        self
    }

    /// Writes `bytes` at image offset `at` after the headers (so it can also overwrite them).
    pub fn plant(mut self, at: usize, bytes: &[u8]) -> Self {
        self.planted.push((at, bytes.to_vec()));
        self
    }

    /// End of the load commands: the first byte free for content.
    pub fn load_commands_end(&self) -> usize {
        HEADER_64_LEN
            + self
                .commands
                .iter()
                .map(|c| match c {
                    Command::Segment(s) => SEGMENT_64_LEN + SECTION_64_LEN * s.sections.len(),
                    Command::Raw(_, payload) => 8 + payload.len(),
                })
                .sum::<usize>()
    }

    pub fn build(&self) -> Vec<u8> {
        let mut cmds = Encoder::new(self.big_endian);
        for command in &self.commands {
            match command {
                Command::Segment(segment) => cmds.segment(segment),
                Command::Raw(cmd, payload) => {
                    cmds.u32(*cmd);
                    cmds.u32(u32::try_from(8 + payload.len()).unwrap());
                    cmds.bytes.extend_from_slice(payload);
                }
            }
        }
        let mut out = Encoder::new(self.big_endian);
        for field in [
            MH_MAGIC_64,
            self.cpu_type,
            self.cpu_subtype,
            MH_EXECUTE,
            u32::try_from(self.commands.len()).unwrap(),
            u32::try_from(cmds.bytes.len()).unwrap(),
            0,
            0,
        ] {
            out.u32(field);
        }
        let mut out = out.bytes;
        out.extend_from_slice(&cmds.bytes);
        assert!(
            out.len() <= self.len,
            "headers ({} bytes) exceed the image length {}",
            out.len(),
            self.len
        );
        out.resize(self.len, 0);
        for (at, bytes) in &self.planted {
            out[*at..*at + bytes.len()].copy_from_slice(bytes);
        }
        out
    }
}

enum Command {
    Segment(Segment),
    Raw(u32, Vec<u8>),
}

struct Encoder {
    big_endian: bool,
    bytes: Vec<u8>,
}

impl Encoder {
    fn new(big_endian: bool) -> Self {
        Self {
            big_endian,
            bytes: Vec::new(),
        }
    }

    fn u32(&mut self, value: u32) {
        let bytes = if self.big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        self.bytes.extend_from_slice(&bytes);
    }

    fn u64(&mut self, value: u64) {
        let bytes = if self.big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        self.bytes.extend_from_slice(&bytes);
    }

    fn name(&mut self, name: &str) {
        self.bytes.extend_from_slice(&name16(name));
    }

    fn segment(&mut self, segment: &Segment) {
        let (vmaddr, vmsize) = segment.vm.unwrap_or_else(|| {
            (
                VM_BASE.wrapping_add(segment.fileoff),
                segment.filesize.max(0x1000),
            )
        });
        let cmdsize = SEGMENT_64_LEN + SECTION_64_LEN * segment.sections.len();
        self.u32(LC_SEGMENT_64);
        self.u32(u32::try_from(cmdsize).unwrap());
        self.name(segment.name);
        for field in [vmaddr, vmsize, segment.fileoff, segment.filesize] {
            self.u64(field);
        }
        for field in [7, 3, u32::try_from(segment.sections.len()).unwrap(), 0] {
            self.u32(field);
        }
        for section in &segment.sections {
            let addr = if section.offset == 0 {
                vmaddr.wrapping_add(segment.filesize)
            } else {
                vmaddr.wrapping_add(u64::from(section.offset).saturating_sub(segment.fileoff))
            };
            self.name(section.name);
            self.name(segment.name);
            self.u64(addr);
            self.u64(section.size);
            for field in [section.offset, 0, 0, 0, section.flags, 0, 0, 0] {
                self.u32(field);
            }
        }
    }
}

/// A 32-bit Mach-O header (`MH_MAGIC`, no load commands) padded with zeros to `len` bytes.
pub fn thin32(cpu_type: u32, cpu_subtype: u32, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for field in [MH_MAGIC, cpu_type, cpu_subtype, MH_EXECUTE, 0, 0, 0] {
        put_u32(&mut out, field);
    }
    assert!(out.len() <= len, "header exceeds the image length {len}");
    out.resize(len, 0);
    out
}

/// A big-endian fat file: `FAT_MAGIC` (`new_32`) or `FAT_MAGIC_64` (`new_64`), one arch entry per `slice`
/// call in call order, each slice aligned to 2^14 like system binaries.
pub struct Fat {
    wide: bool,
    slices: Vec<(u32, u32, Vec<u8>)>,
}

impl Fat {
    pub fn new_32() -> Self {
        Self {
            wide: false,
            slices: Vec::new(),
        }
    }

    pub fn new_64() -> Self {
        Self {
            wide: true,
            slices: Vec::new(),
        }
    }

    /// Adds an arch entry with this CPU type and raw subtype (capability bits included) over `data`.
    pub fn slice(mut self, cpu_type: u32, cpu_subtype: u32, data: Vec<u8>) -> Self {
        self.slices.push((cpu_type, cpu_subtype, data));
        self
    }

    /// The file bytes and the file range of each slice, in call order.
    pub fn build(&self) -> (Vec<u8>, Vec<Range<usize>>) {
        let align = 1usize << FAT_ALIGN_LOG2;
        let entry_len = if self.wide { 32 } else { 20 };
        let header_len = 8 + entry_len * self.slices.len();
        let mut start = header_len.next_multiple_of(align);
        let mut ranges = Vec::with_capacity(self.slices.len());
        for (_, _, data) in &self.slices {
            ranges.push(start..start + data.len());
            start = (start + data.len()).next_multiple_of(align);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&(if self.wide { FAT_MAGIC_64 } else { FAT_MAGIC }).to_be_bytes());
        out.extend_from_slice(&u32::try_from(self.slices.len()).unwrap().to_be_bytes());
        for ((cpu_type, cpu_subtype, _), range) in self.slices.iter().zip(&ranges) {
            out.extend_from_slice(&cpu_type.to_be_bytes());
            out.extend_from_slice(&cpu_subtype.to_be_bytes());
            if self.wide {
                out.extend_from_slice(&(range.start as u64).to_be_bytes());
                out.extend_from_slice(&(range.len() as u64).to_be_bytes());
                out.extend_from_slice(&FAT_ALIGN_LOG2.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
            } else {
                out.extend_from_slice(&u32::try_from(range.start).unwrap().to_be_bytes());
                out.extend_from_slice(&u32::try_from(range.len()).unwrap().to_be_bytes());
                out.extend_from_slice(&FAT_ALIGN_LOG2.to_be_bytes());
            }
        }
        out.resize(ranges.last().map_or(header_len, |r| r.end), 0);
        for ((_, _, data), range) in self.slices.iter().zip(&ranges) {
            out[range.clone()].copy_from_slice(data);
        }
        (out, ranges)
    }
}

/// Byte offset of arch entry `index` in a fat file's table (`wide` = `FAT_MAGIC_64`); the entry holds
/// `cputype`, `cpusubtype`, then the slice offset (`u32` or `u64`, big-endian).
pub fn fat_entry_offset(wide: bool, index: usize) -> usize {
    8 + index * if wide { 32 } else { 20 }
}

/// Swaps two arch entries of a fat file's table, leaving the slices in place: table order then differs
/// from offset order.
pub fn swap_fat_entries(bytes: &mut [u8], wide: bool, a: usize, b: usize) {
    let len = fat_entry_offset(wide, 1) - fat_entry_offset(wide, 0);
    let (a, b) = (
        fat_entry_offset(wide, a.min(b)),
        fat_entry_offset(wide, a.max(b)),
    );
    let (head, tail) = bytes.split_at_mut(b);
    head[a..a + len].swap_with_slice(&mut tail[..len]);
}

/// Overwrites a big-endian `u32` at `at`: corrupts a fat header field in place.
pub fn set_u32_be(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

/// Overwrites a little-endian `u32` at `at`: corrupts a header field in place.
pub fn set_u32_le(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn name16(name: &str) -> [u8; 16] {
    assert!(
        name.len() <= 16,
        "Mach-O names hold at most 16 bytes: {name}"
    );
    let mut out = [0; 16];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out
}
