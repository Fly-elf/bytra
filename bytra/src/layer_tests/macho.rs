#[path = "../../tests/support/macho.rs"]
mod synth;

use std::ops::Range;

use synth::*;

use crate::macho::{Arch, Family, Slice, parse};

const IMAGE_LEN: usize = 0x4000;

/// A typical executable layout: `__PAGEZERO` without file bytes, `__TEXT` from the header on, `__DATA`
/// with a `__const` named like the `__TEXT` one, a 16-byte section name and a zerofill `__bss`.
fn image(cpu_type: u32, cpu_subtype: u32) -> Thin64 {
    Thin64::new(cpu_type, cpu_subtype, IMAGE_LEN)
        .segment("__PAGEZERO", 0, 0, vec![])
        .segment(
            "__TEXT",
            0,
            0x2000,
            vec![
                Section::new("__text", 0x1000, 0x100),
                Section::new("__const", 0x1100, 0x40),
                Section::new("__cstring", 0x1140, 0x20),
            ],
        )
        .segment(
            "__DATA",
            0x2000,
            0x1000,
            vec![
                Section::new("__const", 0x2000, 0x80),
                Section::new("__objc_classlist", 0x2080, 0x10),
                Section::zerofill("__bss", 0x100),
            ],
        )
        .segment("__LINKEDIT", 0x3000, 0x1000, vec![])
}

fn arm64() -> Vec<u8> {
    image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL).build()
}

fn parsed(data: &[u8]) -> Vec<Slice> {
    parse(data).unwrap()
}

fn only_slice(data: &[u8]) -> Slice {
    let mut slices = parsed(data);
    assert_eq!(slices.len(), 1, "expected exactly one slice");
    slices.pop().unwrap()
}

fn archs(slices: &[Slice]) -> Vec<Arch> {
    slices.iter().map(|s| s.arch).collect()
}

fn ranges(slices: &[Slice]) -> Vec<Range<usize>> {
    slices.iter().map(|s| s.range.clone()).collect()
}

fn shifted(start: usize, range: Range<usize>) -> Option<Range<usize>> {
    Some(start + range.start..start + range.end)
}

fn assert_segments(slice: &Slice, start: usize) {
    assert_eq!(slice.segment("__TEXT"), shifted(start, 0..0x2000));
    assert_eq!(slice.segment("__DATA"), shifted(start, 0x2000..0x3000));
    assert_eq!(slice.segment("__LINKEDIT"), shifted(start, 0x3000..0x4000));
}

fn assert_sections(slice: &Slice, start: usize) {
    assert_eq!(
        slice.section("__TEXT", "__text"),
        shifted(start, 0x1000..0x1100)
    );
    assert_eq!(
        slice.section("__TEXT", "__const"),
        shifted(start, 0x1100..0x1140)
    );
    assert_eq!(
        slice.section("__TEXT", "__cstring"),
        shifted(start, 0x1140..0x1160)
    );
    assert_eq!(
        slice.section("__DATA", "__const"),
        shifted(start, 0x2000..0x2080)
    );
}

#[test]
fn thin_64_yields_one_slice_over_the_whole_file() {
    let data = arm64();
    let slice = only_slice(&data);
    assert_eq!(slice.arch, Arch::Arm64);
    assert_eq!(slice.range, 0..data.len());
}

#[test]
fn thin_64_segment_ranges_are_file_offsets() {
    assert_segments(&only_slice(&arm64()), 0);
}

#[test]
fn thin_64_section_ranges_are_file_offsets() {
    assert_sections(&only_slice(&arm64()), 0);
}

#[test]
fn thin_header_cpu_maps_to_its_arch() {
    let cases = [
        (CPU_TYPE_ARM64, 0, Arch::Arm64),
        (CPU_TYPE_ARM64, 2, Arch::Arm64e),
        (CPU_TYPE_ARM64, 12, Arch::Arm64eX1),
        (CPU_TYPE_X86_64, 3, Arch::X86_64),
        (CPU_TYPE_X86_64, 8, Arch::X86_64h),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_CAPS | 2, Arch::Arm64e),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_CAPS | 12, Arch::Arm64eX1),
        (CPU_TYPE_ARM64, 0xff00_0002, Arch::Arm64e),
        (CPU_TYPE_X86_64, CPU_SUBTYPE_CAPS | 3, Arch::X86_64),
        (
            CPU_TYPE_ARM64,
            1,
            Arch::Other {
                cpu_type: CPU_TYPE_ARM64,
                cpu_subtype: 1,
            },
        ),
        (
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_CAPS | 5,
            Arch::Other {
                cpu_type: CPU_TYPE_ARM64,
                cpu_subtype: 5,
            },
        ),
        (
            CPU_TYPE_ARM64,
            0x00ff_ffff,
            Arch::Other {
                cpu_type: CPU_TYPE_ARM64,
                cpu_subtype: 0x00ff_ffff,
            },
        ),
        (
            CPU_TYPE_X86_64,
            4,
            Arch::Other {
                cpu_type: CPU_TYPE_X86_64,
                cpu_subtype: 4,
            },
        ),
        (
            CPU_TYPE_X86_64,
            0,
            Arch::Other {
                cpu_type: CPU_TYPE_X86_64,
                cpu_subtype: 0,
            },
        ),
        (CPU_TYPE_X86_64, CPU_SUBTYPE_CAPS | 8, Arch::X86_64h),
    ];
    for (cpu_type, cpu_subtype, expected) in cases {
        let slice = only_slice(&image(cpu_type, cpu_subtype).build());
        assert_eq!(
            slice.arch, expected,
            "cpu {cpu_type:#x} subtype {cpu_subtype:#x}"
        );
    }
}

#[test]
fn thin_64_with_an_unsupported_cpu_type_yields_no_slices() {
    for cpu_type in [
        CPU_TYPE_X86,
        CPU_TYPE_ARM,
        CPU_TYPE_POWERPC64,
        CPU_TYPE_ARM64_32,
        0,
    ] {
        let slices = parsed(&image(cpu_type, 0).build());
        assert!(slices.is_empty(), "cpu {cpu_type:#x}");
    }
}

#[test]
fn thin_32_yields_no_slices() {
    for (cpu_type, cpu_subtype) in [(CPU_TYPE_X86, CPU_SUBTYPE_I386_ALL), (CPU_TYPE_ARM, 9)] {
        assert!(
            parsed(&thin32(cpu_type, cpu_subtype, 0x100)).is_empty(),
            "cpu {cpu_type:#x}"
        );
    }
}

/// The 4-slice layout of system binaries (capability bits set on arm64e) plus a 32-bit and a PowerPC slice.
fn system_fat(fat: Fat) -> (Vec<u8>, Vec<Range<usize>>) {
    let arm64e = CPU_SUBTYPE_CAPS | CPU_SUBTYPE_ARM64E;
    let arm64e_x1 = CPU_SUBTYPE_CAPS | CPU_SUBTYPE_ARM64E_X1;
    fat.slice(
        CPU_TYPE_X86_64,
        CPU_SUBTYPE_X86_64_ALL,
        image(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL).build(),
    )
    .slice(
        CPU_TYPE_X86,
        CPU_SUBTYPE_I386_ALL,
        thin32(CPU_TYPE_X86, CPU_SUBTYPE_I386_ALL, 0x1000),
    )
    .slice(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm64())
    .slice(CPU_TYPE_POWERPC64, 0, image(CPU_TYPE_POWERPC64, 0).build())
    .slice(
        CPU_TYPE_ARM64,
        arm64e,
        image(CPU_TYPE_ARM64, arm64e).build(),
    )
    .slice(
        CPU_TYPE_ARM64,
        arm64e_x1,
        image(CPU_TYPE_ARM64, arm64e_x1).build(),
    )
    .build()
}

#[test]
fn fat_keeps_supported_slices_in_file_order() {
    for (magic, fat) in [
        ("FAT_MAGIC", Fat::new_32()),
        ("FAT_MAGIC_64", Fat::new_64()),
    ] {
        let (data, file_ranges) = system_fat(fat);
        let slices = parsed(&data);
        assert_eq!(
            archs(&slices),
            [Arch::X86_64, Arch::Arm64, Arch::Arm64e, Arch::Arm64eX1],
            "{magic}"
        );
        assert_eq!(
            ranges(&slices),
            [0, 2, 4, 5].map(|i| file_ranges[i].clone()),
            "{magic}"
        );
    }
}

#[test]
fn fat_with_a_32_bit_slice_parses() {
    let (data, file_ranges) = Fat::new_32()
        .slice(
            CPU_TYPE_X86,
            CPU_SUBTYPE_I386_ALL,
            thin32(CPU_TYPE_X86, CPU_SUBTYPE_I386_ALL, 0x1000),
        )
        .slice(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm64())
        .build();
    let slices = parsed(&data);
    assert_eq!(archs(&slices), [Arch::Arm64]);
    assert_eq!(ranges(&slices), [file_ranges[1].clone()]);
}

#[test]
fn fat_with_no_supported_slice_yields_no_slices() {
    let (data, _) = Fat::new_32()
        .slice(
            CPU_TYPE_X86,
            CPU_SUBTYPE_I386_ALL,
            thin32(CPU_TYPE_X86, CPU_SUBTYPE_I386_ALL, 0x1000),
        )
        .slice(CPU_TYPE_POWERPC64, 0, image(CPU_TYPE_POWERPC64, 0).build())
        .build();
    assert!(parsed(&data).is_empty());
}

#[test]
fn fat_keeps_an_unknown_subtype_of_a_known_family_as_other() {
    let (data, _) = Fat::new_64()
        .slice(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_CAPS | 7,
            image(CPU_TYPE_ARM64, CPU_SUBTYPE_CAPS | 7).build(),
        )
        .slice(CPU_TYPE_X86_64, 4, image(CPU_TYPE_X86_64, 4).build())
        .build();
    assert_eq!(
        archs(&parsed(&data)),
        [
            Arch::Other {
                cpu_type: CPU_TYPE_ARM64,
                cpu_subtype: 7
            },
            Arch::Other {
                cpu_type: CPU_TYPE_X86_64,
                cpu_subtype: 4
            },
        ]
    );
}

#[test]
fn fat_slice_ranges_are_offset_by_the_slice_start() {
    for (magic, fat) in [
        ("FAT_MAGIC", Fat::new_32()),
        ("FAT_MAGIC_64", Fat::new_64()),
    ] {
        let (data, _) = system_fat(fat);
        let slices = parsed(&data);
        for slice in &slices {
            assert_ne!(slice.range.start, 0, "{magic}");
            assert_segments(slice, slice.range.start);
            assert_sections(slice, slice.range.start);
        }
    }
}

#[test]
fn segment_is_none_when_absent() {
    let slice = only_slice(&arm64());
    for name in ["__DATA_CONST", "__TEX", "__TEXT_", "__text", ""] {
        assert_eq!(slice.segment(name), None, "{name:?}");
    }
}

#[test]
fn segment_without_file_bytes_is_none() {
    assert_eq!(only_slice(&arm64()).segment("__PAGEZERO"), None);
}

#[test]
fn section_is_none_when_absent() {
    let slice = only_slice(&arm64());
    for (segment, section) in [
        ("__TEXT", "__data"),
        ("__TEXT", "__tex"),
        ("__DATA", "__text"),
        ("__DATA_CONST", "__const"),
        ("__PAGEZERO", "__text"),
        ("", ""),
    ] {
        assert_eq!(slice.section(segment, section), None, "{segment},{section}");
    }
}

#[test]
fn section_is_looked_up_within_its_segment() {
    let slice = only_slice(&arm64());
    assert_eq!(slice.section("__TEXT", "__const"), Some(0x1100..0x1140));
    assert_eq!(slice.section("__DATA", "__const"), Some(0x2000..0x2080));
}

#[test]
fn section_with_a_sixteen_byte_name_is_found() {
    assert_eq!(
        only_slice(&arm64()).section("__DATA", "__objc_classlist"),
        Some(0x2080..0x2090)
    );
}

#[test]
fn zerofill_section_is_none() {
    for flags in [S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL] {
        let data = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
            .segment(
                "__DATA",
                0,
                0x4000,
                vec![
                    Section::new("__data", 0x1000, 0x100),
                    Section::with_flags("__zero", 0, 0x100, flags),
                ],
            )
            .build();
        let slice = only_slice(&data);
        assert_eq!(slice.section("__DATA", "__zero"), None, "flags {flags:#x}");
        assert_eq!(
            slice.section("__DATA", "__data"),
            Some(0x1000..0x1100),
            "flags {flags:#x}"
        );
    }
}

#[test]
fn image_without_segments_has_no_ranges() {
    let slice = only_slice(&Thin64::new(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, 0x100).build());
    assert_eq!(slice.range, 0..0x100);
    assert_eq!(slice.segment("__TEXT"), None);
    assert_eq!(slice.section("__TEXT", "__text"), None);
}

#[test]
fn family_follows_the_cpu_type() {
    let cases = [
        (Arch::Arm64, Family::Arm64),
        (Arch::Arm64e, Family::Arm64),
        (Arch::Arm64eX1, Family::Arm64),
        (
            Arch::Other {
                cpu_type: CPU_TYPE_ARM64,
                cpu_subtype: 7,
            },
            Family::Arm64,
        ),
        (Arch::X86_64, Family::X86_64),
        (Arch::X86_64h, Family::X86_64),
        (
            Arch::Other {
                cpu_type: CPU_TYPE_X86_64,
                cpu_subtype: 4,
            },
            Family::X86_64,
        ),
    ];
    for (arch, family) in cases {
        assert_eq!(arch.family(), family, "{arch:?}");
    }
}

#[test]
fn family_of_parsed_unknown_subtypes() {
    let (data, _) = Fat::new_32()
        .slice(CPU_TYPE_ARM64, 9, image(CPU_TYPE_ARM64, 9).build())
        .slice(CPU_TYPE_X86_64, 5, image(CPU_TYPE_X86_64, 5).build())
        .build();
    let families: Vec<Family> = parsed(&data).iter().map(|s| s.arch.family()).collect();
    assert_eq!(families, [Family::Arm64, Family::X86_64]);
}

fn malformed_cases() -> Vec<(&'static str, Vec<u8>)> {
    let thin = arm64();
    let mut too_many_cmds = thin.clone();
    set_u32_le(
        &mut too_many_cmds,
        SIZEOFCMDS_OFFSET,
        u32::try_from(IMAGE_LEN).unwrap(),
    );
    let in_load_commands = image(CPU_TYPE_ARM64, 0).load_commands_end() - 8;
    let text_first = || {
        Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
            .segment(
                "__TEXT",
                0,
                0x2000,
                vec![Section::new("__text", 0x1000, 0x100)],
            )
            .segment("__DATA", 0x2000, 0x1000, vec![])
            .build()
    };
    let mut command_below_its_header = text_first();
    set_u32_le(
        &mut command_below_its_header,
        HEADER_64_LEN + CMDSIZE_OFFSET,
        4,
    );
    let mut segment_command_cut_short = text_first();
    set_u32_le(
        &mut segment_command_cut_short,
        HEADER_64_LEN + CMDSIZE_OFFSET,
        16,
    );
    let mut nsects_past_the_command = text_first();
    set_u32_le(
        &mut nsects_past_the_command,
        HEADER_64_LEN + NSECTS_OFFSET,
        4,
    );

    let segment_past_end = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
        .segment("__TEXT", 0, 0x2000, vec![])
        .segment("__LINKEDIT", 0x3000, 0x2000, vec![])
        .build();
    let section_past_end = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
        .segment(
            "__TEXT",
            0,
            0x4000,
            vec![Section::new("__text", 0x3f80, 0x100)],
        )
        .build();
    let segment_offset_overflow = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
        .segment("__TEXT", u64::MAX - 0x10, 0x100, vec![])
        .build();

    let (fat32, fat32_ranges) = Fat::new_32()
        .slice(
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            image(CPU_TYPE_X86_64, 3).build(),
        )
        .slice(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm64())
        .build();
    let (fat64, fat64_ranges) = Fat::new_64()
        .slice(
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            image(CPU_TYPE_X86_64, 3).build(),
        )
        .slice(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm64())
        .build();
    let (fat_garbage, _) = Fat::new_32()
        .slice(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, vec![0xab; 0x1000])
        .build();
    let (fat_thin32_as_arm64, _) = Fat::new_32()
        .slice(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            thin32(CPU_TYPE_ARM64, 0, 0x1000),
        )
        .build();
    let (fat_bad_segment, _) = Fat::new_64()
        .slice(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            section_past_end.clone(),
        )
        .build();

    vec![
        ("empty", Vec::new()),
        ("shorter than a magic", vec![0xcf, 0xfa, 0xed]),
        (
            "ELF magic",
            b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".repeat(4),
        ),
        ("unknown magic", 0xdead_beef_u32.to_le_bytes().repeat(16)),
        ("thin header cut short", thin[..HEADER_64_LEN - 4].to_vec()),
        (
            "thin cut inside the load commands",
            thin[..in_load_commands].to_vec(),
        ),
        ("sizeofcmds past the end", too_many_cmds),
        (
            "load command size below its header",
            command_below_its_header,
        ),
        (
            "segment command shorter than a segment",
            segment_command_cut_short,
        ),
        ("nsects past the segment command", nsects_past_the_command),
        ("segment past the end", segment_past_end),
        ("section past the end", section_past_end),
        ("segment offset overflowing", segment_offset_overflow),
        ("fat 32 header cut short", fat32[..6].to_vec()),
        ("fat 32 arch table cut short", fat32[..8 + 20 + 10].to_vec()),
        (
            "fat 32 slice past the end",
            fat32[..fat32_ranges[1].end - 1].to_vec(),
        ),
        ("fat 64 arch table cut short", fat64[..8 + 32 + 16].to_vec()),
        (
            "fat 64 slice past the end",
            fat64[..fat64_ranges[1].start + 0x100].to_vec(),
        ),
        ("fat slice not a Mach-O", fat_garbage),
        (
            "fat arm64 slice holding a 32-bit header",
            fat_thin32_as_arm64,
        ),
        ("fat slice with a section past its end", fat_bad_segment),
    ]
}

#[test]
fn malformed_input_is_rejected_with_a_reason() {
    for (case, data) in malformed_cases() {
        match parse(&data) {
            Ok(slices) => panic!("{case}: parsed {} slices", slices.len()),
            Err(error) => assert!(!error.0.is_empty(), "{case}: empty reason"),
        }
    }
}

#[test]
fn thin_64_is_read_in_either_byte_order() {
    let data = image(CPU_TYPE_ARM64, CPU_SUBTYPE_CAPS | CPU_SUBTYPE_ARM64E)
        .big_endian()
        .build();
    let slice = only_slice(&data);
    assert_eq!(slice.arch, Arch::Arm64e);
    assert_eq!(slice.range, 0..data.len());
    assert_segments(&slice, 0);
    assert_sections(&slice, 0);
}

#[test]
fn fat_without_entries_yields_no_slices() {
    for (magic, fat) in [
        ("FAT_MAGIC", Fat::new_32()),
        ("FAT_MAGIC_64", Fat::new_64()),
    ] {
        let (data, _) = fat.build();
        assert!(parsed(&data).is_empty(), "{magic}");
    }
}

#[test]
fn fat_slices_follow_file_offsets_not_table_order() {
    for (magic, wide, fat) in [
        ("FAT_MAGIC", false, Fat::new_32()),
        ("FAT_MAGIC_64", true, Fat::new_64()),
    ] {
        let (mut data, file_ranges) = fat
            .slice(
                CPU_TYPE_X86_64,
                CPU_SUBTYPE_X86_64_ALL,
                image(CPU_TYPE_X86_64, 3).build(),
            )
            .slice(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm64())
            .build();
        swap_fat_entries(&mut data, wide, 0, 1);
        let slices = parsed(&data);
        assert_eq!(archs(&slices), [Arch::X86_64, Arch::Arm64], "{magic}");
        assert_eq!(ranges(&slices), file_ranges, "{magic}");
    }
}

#[test]
fn unsupported_fat_slices_are_neither_range_checked_nor_parsed() {
    let (mut data, file_ranges) = Fat::new_32()
        .slice(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, arm64())
        .slice(CPU_TYPE_X86, CPU_SUBTYPE_I386_ALL, vec![0xab; 0x100])
        .slice(CPU_TYPE_POWERPC64, 0, vec![0xcd; 0x100])
        .build();
    let ppc_offset = fat_entry_offset(false, 2) + 8;
    set_u32_be(&mut data, ppc_offset, u32::MAX - 0x10);
    let slices = parsed(&data);
    assert_eq!(archs(&slices), [Arch::Arm64]);
    assert_eq!(ranges(&slices), [file_ranges[0].clone()]);
}

#[test]
fn ranges_past_the_slice_end_are_malformed_even_inside_the_file() {
    let segment_past_slice = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
        .segment("__TEXT", 0, 0x2000, vec![])
        .segment("__LINKEDIT", 0x3000, 0x2000, vec![])
        .build();
    let section_past_slice = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
        .segment(
            "__TEXT",
            0,
            0x4000,
            vec![Section::new("__text", 0x3f80, 0x100)],
        )
        .build();
    for (case, first) in [
        ("segment", segment_past_slice),
        ("section", section_past_slice),
    ] {
        for fat in [Fat::new_32(), Fat::new_64()] {
            let (data, _) = fat
                .slice(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, first.clone())
                .slice(
                    CPU_TYPE_X86_64,
                    CPU_SUBTYPE_X86_64_ALL,
                    image(CPU_TYPE_X86_64, 3).build(),
                )
                .build();
            match parse(&data) {
                Ok(slices) => panic!("{case}: parsed {} slices", slices.len()),
                Err(error) => assert!(!error.0.is_empty(), "{case}: empty reason"),
            }
        }
    }
}

#[test]
fn empty_section_is_none() {
    let data = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
        .segment(
            "__TEXT",
            0,
            0x4000,
            vec![Section::new("__empty", 0x1000, 0)],
        )
        .build();
    assert_eq!(only_slice(&data).section("__TEXT", "__empty"), None);
}

#[test]
fn section_of_a_segment_without_file_bytes_is_none() {
    let data = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
        .segment("__TEXT", 0, 0x2000, vec![])
        .segment(
            "__DATA",
            0x2000,
            0,
            vec![Section::new("__data", 0x2000, 0x100)],
        )
        .build();
    let slice = only_slice(&data);
    assert_eq!(slice.segment("__DATA"), None);
    assert_eq!(slice.section("__DATA", "__data"), None);
}

#[test]
fn non_segment_load_commands_are_skipped() {
    let data = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
        .command(LC_UUID, &[0x5a; 16])
        .segment(
            "__TEXT",
            0,
            0x2000,
            vec![Section::new("__text", 0x1000, 0x100)],
        )
        .command(LC_MAIN, &[0; 16])
        .segment("__DATA", 0x2000, 0x1000, vec![])
        .build();
    let slice = only_slice(&data);
    assert_eq!(slice.segment("__TEXT"), Some(0..0x2000));
    assert_eq!(slice.section("__TEXT", "__text"), Some(0x1000..0x1100));
    assert_eq!(slice.segment("__DATA"), Some(0x2000..0x3000));
}

const VM_TEXT: u64 = 0x1_0000_0000;
// Far from the file offset of `__BYTRA` (0x3000), like a segment placed with `-segaddr`.
const VM_BYTRA: u64 = 0x1_0010_0000;

/// `__PAGEZERO` without file bytes; `__TEXT` file 0..0x2000 at `VM_TEXT`; `__DATA` file 0x2000..0x3000 with
/// a zerofill tail up to `VM_TEXT + 0x5000`; `__BYTRA` file 0x3000..0x4000 at `VM_BYTRA`.
fn mapped_image(cpu_type: u32, cpu_subtype: u32) -> Thin64 {
    Thin64::new(cpu_type, cpu_subtype, IMAGE_LEN)
        .segment_vm("__PAGEZERO", (0, VM_TEXT), (0, 0), vec![])
        .segment_vm("__TEXT", (VM_TEXT, 0x2000), (0, 0x2000), vec![])
        .segment_vm(
            "__DATA",
            (VM_TEXT + 0x2000, 0x3000),
            (0x2000, 0x1000),
            vec![Section::new("__const", 0x2000, 0x80)],
        )
        .segment_vm("__BYTRA", (VM_BYTRA, 0x1000), (0x3000, 0x1000), vec![])
}

fn mapped_arm64() -> Slice {
    only_slice(&mapped_image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL).build())
}

fn mapping(slice: &Slice, address: u64) -> Option<(usize, Range<usize>)> {
    slice
        .map(address)
        .map(|mapped| (mapped.offset, mapped.segment))
}

#[test]
fn map_gives_the_file_offset_and_the_segment_of_an_address() {
    let slice = mapped_arm64();
    let cases = [
        ("first byte of __TEXT", VM_TEXT, 0, 0..0x2000),
        ("inside __TEXT", VM_TEXT + 0x1234, 0x1234, 0..0x2000),
        ("last byte of __TEXT", VM_TEXT + 0x1fff, 0x1fff, 0..0x2000),
        (
            "first byte of __DATA",
            VM_TEXT + 0x2000,
            0x2000,
            0x2000..0x3000,
        ),
        (
            "last file byte of __DATA",
            VM_TEXT + 0x2fff,
            0x2fff,
            0x2000..0x3000,
        ),
        ("first byte of __BYTRA", VM_BYTRA, 0x3000, 0x3000..0x4000),
        ("inside __BYTRA", VM_BYTRA + 0x10, 0x3010, 0x3000..0x4000),
        (
            "last byte of __BYTRA",
            VM_BYTRA + 0xfff,
            0x3fff,
            0x3000..0x4000,
        ),
    ];
    for (what, address, offset, segment) in cases {
        assert_eq!(mapping(&slice, address), Some((offset, segment)), "{what}");
    }
}

#[test]
fn map_leaves_out_every_address_without_file_bytes() {
    let slice = mapped_arm64();
    let cases = [
        ("address 0", 0),
        ("inside __PAGEZERO, which has no file bytes", 0x1000),
        ("last byte of __PAGEZERO", VM_TEXT - 1),
        ("first byte of the __DATA zerofill tail", VM_TEXT + 0x3000),
        ("inside the __DATA zerofill tail", VM_TEXT + 0x3abc),
        ("last byte of the __DATA zerofill tail", VM_TEXT + 0x4fff),
        ("gap between __DATA and __BYTRA", VM_TEXT + 0x5000),
        ("last byte before __BYTRA", VM_BYTRA - 1),
        ("first byte after __BYTRA", VM_BYTRA + 0x1000),
        ("highest address", u64::MAX),
    ];
    for (what, address) in cases {
        assert_eq!(mapping(&slice, address), None, "{what}");
    }
}

#[test]
fn map_follows_the_file_bytes_when_the_segment_is_smaller_than_its_address_space() {
    let data = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
        .segment_vm("__DATA", (VM_TEXT, 0x4000), (0x1000, 0x100), vec![])
        .build();
    let slice = only_slice(&data);
    assert_eq!(
        mapping(&slice, VM_TEXT + 0xff),
        Some((0x10ff, 0x1000..0x1100))
    );
    assert_eq!(mapping(&slice, VM_TEXT + 0x100), None);
}

#[test]
fn map_finds_the_segment_whatever_its_position_in_the_load_commands() {
    let data = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
        .segment_vm("__BYTRA", (VM_BYTRA, 0x1000), (0x3000, 0x1000), vec![])
        .segment_vm("__TEXT", (VM_TEXT, 0x2000), (0, 0x2000), vec![])
        .build();
    let slice = only_slice(&data);
    assert_eq!(mapping(&slice, VM_TEXT + 0x10), Some((0x10, 0..0x2000)));
    assert_eq!(
        mapping(&slice, VM_BYTRA + 0x10),
        Some((0x3010, 0x3000..0x4000))
    );
}

#[test]
fn map_does_not_depend_on_sections() {
    let slice = only_slice(&arm64());
    // `arm64()` maps each segment at `0x1_0000_0000 + fileoff`; `__DATA,__bss` has no file bytes.
    assert_eq!(
        mapping(&slice, VM_TEXT + 0x2090),
        Some((0x2090, 0x2000..0x3000))
    );
    assert_eq!(mapping(&slice, VM_TEXT + 0x1000), Some((0x1000, 0..0x2000)));
}

#[test]
fn map_of_a_fat_slice_gives_absolute_file_offsets() {
    let (data, ranges) = Fat::new_32()
        .slice(
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            mapped_image(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL).build(),
        )
        .slice(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            mapped_image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL).build(),
        )
        .build();
    let slices = parsed(&data);
    assert_eq!(archs(&slices), [Arch::X86_64, Arch::Arm64]);
    assert_eq!(ranges.len(), 2);
    for (slice, range) in slices.iter().zip(&ranges) {
        let start = range.start;
        assert_ne!(start, 0);
        assert_eq!(
            mapping(slice, VM_BYTRA + 0x10),
            Some((start + 0x3010, start + 0x3000..start + 0x4000))
        );
        assert_eq!(
            mapping(slice, VM_TEXT),
            Some((start, start..start + 0x2000))
        );
        assert_eq!(mapping(slice, VM_TEXT + 0x3000), None);
    }
}

#[test]
fn map_is_safe_at_the_top_of_the_address_space() {
    let top = u64::MAX - 0xfff;
    let data = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
        .segment_vm("__TOP", (top, 0x1000), (0x1000, 0x1000), vec![])
        .build();
    let slice = only_slice(&data);
    assert_eq!(mapping(&slice, top), Some((0x1000, 0x1000..0x2000)));
    assert_eq!(mapping(&slice, u64::MAX), Some((0x1fff, 0x1000..0x2000)));
    assert_eq!(mapping(&slice, top - 1), None);
    assert_eq!(mapping(&slice, 0), None);
}

#[test]
fn map_does_not_overflow_on_a_segment_reaching_past_the_address_space() {
    let start = u64::MAX - 0x10;
    let data = Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, IMAGE_LEN)
        .segment_vm("__WRAP", (start, 0x2000), (0x1000, 0x1000), vec![])
        .build();
    let slice = only_slice(&data);
    // Spec gap: a range that wraps is unspecified; the lookups must only not panic.
    for address in [0, 0x10, start - 1, start, u64::MAX] {
        let _ = slice.map(address);
    }
}

#[test]
fn map_of_a_slice_without_segments_is_none() {
    let slice = only_slice(&Thin64::new(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, 0x100).build());
    assert_eq!(mapping(&slice, 0), None);
    assert_eq!(mapping(&slice, VM_TEXT), None);
}
