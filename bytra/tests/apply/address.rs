//! Patches located by virtual address: the segment mapping, unmapped addresses and segment crossings.

use bytra::__private::{Family, Select};
use bytra::{Arch, Patch, PatchErrorKind, Status};

use crate::harness::*;
use crate::support::macho::*;
use crate::support::patches::*;

const BASE: u64 = 0x1_0000_0000;
/// `__BYTRA`, mapped far from its file offset (0x3000).
const BYTRA: u64 = 0x1_0010_0000;
const BYTRA_FILE: usize = 0x3000;
const DATA: &[u8] = &[0x11, 0x22, 0x33, 0x44];

/// `__PAGEZERO` without file bytes; `__TEXT` file 0..0x2000 at `BASE`; `__DATA` file 0x2000..0x3000 with
/// a zerofill tail up to `BASE + 0x5000`; `__BYTRA` file 0x3000..0x4000 at `BYTRA`.
fn va_image(cpu_type: u32, cpu_subtype: u32) -> Thin64 {
    Thin64::new(cpu_type, cpu_subtype, IMAGE_LEN)
        .segment_vm("__PAGEZERO", (0, BASE), (0, 0), vec![])
        .segment_vm("__TEXT", (BASE, 0x2000), (0, 0x2000), vec![])
        .segment_vm("__DATA", (BASE + 0x2000, 0x3000), (0x2000, 0x1000), vec![])
        .segment_vm(
            "__BYTRA",
            (BYTRA, 0x1000),
            (BYTRA_FILE as u64, 0x1000),
            vec![],
        )
}

fn va_arm64() -> Vec<u8> {
    va_image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL).build()
}

/// An arm64 then an x86_64 slice, both in the `va_image` layout.
fn va_fat() -> (Vec<u8>, Vec<std::ops::Range<usize>>) {
    Fat::new_32()
        .slice(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, va_arm64())
        .slice(
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            va_image(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL).build(),
        )
        .build()
}

fn at(name: &'static str, va: u64) -> &'static Patch {
    single_address(name, address(va, DATA))
}

fn unmapped(name: &'static str, address: u64) -> (&'static str, Option<Arch>, PatchErrorKind) {
    (
        name,
        Some(Arch::Arm64),
        PatchErrorKind::Unmapped { address },
    )
}

#[test]
fn an_address_is_written_at_the_file_offset_of_its_segment() {
    let cases = [
        ("start of __TEXT", BASE, 0),
        ("inside __TEXT", BASE + 0x1234, 0x1234),
        ("start of __DATA", BASE + 0x2000, 0x2000),
        ("end of the file bytes of __DATA", BASE + 0x2ffc, 0x2ffc),
        ("start of __BYTRA", BYTRA, BYTRA_FILE),
        ("inside __BYTRA", BYTRA + 0x10, BYTRA_FILE + 0x10),
        ("end of __BYTRA", BYTRA + 0xffc, BYTRA_FILE + 0xffc),
    ];
    for (case, address, offset) in cases {
        let run = run(&va_arm64(), [at("p", address)]);
        assert_eq!(
            run.entries(),
            vec![("p", Arch::Arm64, applied(1))],
            "{case}"
        );
        assert_eq!(&run.after[offset..offset + 4], DATA, "{case}");
        let expected: Vec<usize> = (offset..offset + 4).collect();
        assert_eq!(run.changed(), expected, "{case}");
    }
}

#[test]
fn an_address_goes_to_the_file_offset_in_each_slice_of_a_fat_file() {
    let (bytes, ranges) = va_fat();
    let run = run(&bytes, [at("p", BYTRA + 0x10)]);
    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::Arm64, applied(1)),
            ("p", Arch::X86_64, applied(1)),
        ]
    );
    let expected: Vec<usize> = ranges
        .iter()
        .flat_map(|range| range.start + BYTRA_FILE + 0x10..range.start + BYTRA_FILE + 0x14)
        .collect();
    assert_eq!(run.changed(), expected);
}

#[test]
fn an_address_variant_is_written_only_to_the_slices_it_selects() {
    let cases = [
        (Select::Family(Family::X86_64), vec![Arch::X86_64], 1),
        (Select::Exact(Arch::Arm64), vec![Arch::Arm64], 0),
        (Select::Any, vec![Arch::Arm64, Arch::X86_64], 0),
    ];
    for (select, archs, first) in cases {
        let (bytes, ranges) = va_fat();
        let patch = single_address("p", address(BYTRA, DATA).select(select));
        let run = run(&bytes, [patch]);
        let expected: Vec<_> = archs.iter().map(|&arch| ("p", arch, applied(1))).collect();
        assert_eq!(run.entries(), expected, "{select:?}");
        let expected: Vec<usize> = ranges[first..first + archs.len()]
            .iter()
            .flat_map(|range| range.start + BYTRA_FILE..range.start + BYTRA_FILE + 4)
            .collect();
        assert_eq!(run.changed(), expected, "{select:?}");
    }
}

#[test]
fn the_variants_of_one_patch_each_use_the_slice_they_select() {
    let (bytes, ranges) = va_fat();
    let patch = patch(
        "p",
        vec![
            address(BYTRA, &[1])
                .select(Select::Exact(Arch::Arm64))
                .variant(),
            address(BASE + 0x100, &[2])
                .select(Select::Exact(Arch::X86_64))
                .variant(),
        ],
    );
    let run = run(&bytes, [patch]);
    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::Arm64, applied(1)),
            ("p", Arch::X86_64, applied(1)),
        ]
    );
    assert_eq!(
        run.changed(),
        vec![ranges[0].start + BYTRA_FILE, ranges[1].start + 0x100]
    );
    assert_eq!(run.after[ranges[0].start + BYTRA_FILE], 1);
    assert_eq!(run.after[ranges[1].start + 0x100], 2);
}

#[test]
fn an_address_outside_every_segments_file_bytes_is_unmapped() {
    let cases = [
        ("address 0", 0),
        ("__PAGEZERO, which has no file bytes", 0x1000),
        ("just before __TEXT", BASE - 1),
        ("start of the __DATA zerofill tail", BASE + 0x3000),
        ("end of the __DATA zerofill tail", BASE + 0x4fff),
        ("gap before __BYTRA", BASE + 0x5000),
        ("just before __BYTRA", BYTRA - 1),
        ("just after __BYTRA", BYTRA + 0x1000),
        ("highest address", u64::MAX),
    ];
    for (case, address) in cases {
        let run = run(&va_arm64(), [at("p", address)]);
        assert_eq!(run.failures(), vec![unmapped("p", address)], "{case}");
        assert_eq!(run.after, run.before, "{case}");
    }
}

#[test]
fn an_unmapped_address_names_each_slice_that_lacks_it() {
    let (bytes, _) = va_fat();
    let address = BASE + 0x4000;
    let run = run(&bytes, [at("lost", address)]);
    assert_eq!(
        run.failures(),
        vec![
            unmapped("lost", address),
            (
                "lost",
                Some(Arch::X86_64),
                PatchErrorKind::Unmapped { address }
            ),
        ]
    );
}

#[test]
fn an_unmapped_address_in_one_slice_fails_the_whole_run_untouched() {
    let (bytes, ranges) = Fat::new_32()
        .slice(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, va_arm64())
        .slice(
            CPU_TYPE_X86_64,
            CPU_SUBTYPE_X86_64_ALL,
            Thin64::new(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, IMAGE_LEN)
                .segment_vm("__TEXT", (BASE, 0x2000), (0, 0x2000), vec![])
                .build(),
        )
        .build();
    let run = run(&bytes, [at("p", BYTRA)]);
    assert_eq!(
        run.failures(),
        vec![(
            "p",
            Some(Arch::X86_64),
            PatchErrorKind::Unmapped { address: BYTRA }
        )]
    );
    assert_eq!(run.after, run.before);
    assert_eq!(ranges.len(), 2);
}

#[test]
fn an_unmapped_patch_fails_beside_a_good_one_and_nothing_is_written() {
    let run = run(&va_arm64(), [at("good", BYTRA), at("lost", BASE + 0x4000)]);
    assert_eq!(run.failures(), vec![unmapped("lost", BASE + 0x4000)]);
    assert_eq!(run.after, run.before);
}

#[test]
fn skipping_unmatched_signatures_does_not_excuse_an_unmapped_address() {
    let run = run_skipping(&va_arm64(), [at("p", BASE + 0x4000)]);
    assert_eq!(run.failures(), vec![unmapped("p", BASE + 0x4000)]);
    assert_eq!(run.after, run.before);
}

#[test]
fn an_address_write_past_the_end_of_its_slice_is_out_of_bounds() {
    let run = run(&va_arm64(), [at("p", BYTRA + 0xffe)]);
    assert_eq!(
        run.failures(),
        vec![(
            "p",
            Some(Arch::Arm64),
            PatchErrorKind::OutOfBounds { offset: 0x3ffe }
        )]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn an_address_write_ending_at_the_end_of_its_slice_is_in_bounds() {
    let run = run(&va_arm64(), [at("p", BYTRA + 0xffc)]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(&run.after[0x3ffc..], DATA);
}

#[test]
fn a_fat_slice_does_not_let_an_address_write_into_the_next_slice() {
    let (bytes, ranges) = va_fat();
    let run = run(&bytes, [at("p", BYTRA + 0xffe)]);
    assert_eq!(
        run.failures(),
        vec![
            (
                "p",
                Some(Arch::Arm64),
                PatchErrorKind::OutOfBounds {
                    offset: i64::try_from(ranges[0].start + 0x3ffe).unwrap()
                }
            ),
            (
                "p",
                Some(Arch::X86_64),
                PatchErrorKind::OutOfBounds {
                    offset: i64::try_from(ranges[1].start + 0x3ffe).unwrap()
                }
            ),
        ]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn an_address_write_running_out_of_its_segment_inside_the_slice_is_still_written() {
    let cases = [
        ("__TEXT into __DATA", BASE + 0x1ffe, 0x1ffe),
        ("__DATA into __BYTRA", BASE + 0x2ffe, 0x2ffe),
    ];
    for (case, address, offset) in cases {
        let run = run(&va_arm64(), [at("p", address)]);
        assert_eq!(
            run.entries(),
            vec![("p", Arch::Arm64, applied(1))],
            "{case}"
        );
        assert_eq!(&run.after[offset..offset + 4], DATA, "{case}");
    }
}

#[test]
fn address_patches_are_all_or_nothing_with_overlaps() {
    let run = run(&va_arm64(), [at("a", BYTRA + 0x10), at("b", BYTRA + 0x12)]);
    assert_eq!(
        run.failures(),
        vec![(
            "b",
            Some(Arch::Arm64),
            PatchErrorKind::Overlap {
                other: "a",
                offset: (BYTRA_FILE + 0x12) as u64,
            }
        )]
    );
    assert_eq!(run.after, run.before);
}

#[test]
fn an_address_patch_on_a_file_without_its_arch_is_not_applicable() {
    let patch = single_address(
        "p",
        address(BYTRA, DATA).select(Select::Exact(Arch::X86_64)),
    );
    let run = run(&va_arm64(), [patch]);
    assert_eq!(
        run.failures(),
        vec![("p", None, PatchErrorKind::NotApplicable)]
    );
}

#[test]
fn an_address_patch_and_a_signature_patch_apply_together() {
    let bytes = va_image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .plant(TEXT, &SIG)
        .build();
    let signature = single("sig", spec(SIG_PATTERN, &[9]));
    let run = run(&bytes, [at("addr", BYTRA), signature]);
    assert_eq!(
        run.entries(),
        vec![
            ("addr", Arch::Arm64, applied(1)),
            ("sig", Arch::Arm64, applied(1)),
        ]
    );
    assert_eq!(&run.after[BYTRA_FILE..BYTRA_FILE + 4], DATA);
    assert_eq!(run.after[TEXT], 9);
}

#[test]
fn an_address_patch_applied_to_another_file_with_out_leaves_the_target_alone() {
    let sandbox = Sandbox::new();
    let bytes = va_arm64();
    let target = sandbox.file("target", &bytes);
    let out = sandbox.path("out");
    let report = bytra::Patcher::target(&target)
        .out(&out)
        .apply([at("p", BYTRA)])
        .unwrap();
    assert_eq!(
        entries(&report),
        vec![("p", Arch::Arm64, Status::Applied { matches: 1 })]
    );
    assert_eq!(read(&target), bytes);
    assert_eq!(
        changed(&bytes, &read(&out)),
        (BYTRA_FILE..BYTRA_FILE + 4).collect::<Vec<_>>()
    );
}
