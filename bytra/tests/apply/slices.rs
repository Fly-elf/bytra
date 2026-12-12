//! Which slices a patch selects, fat layouts and architectures.

use bytra::__private::{Family, Select};
use bytra::{Arch, PatchErrorKind};

use crate::harness::*;
use crate::support::macho::*;
use crate::support::patches::*;

const DATA: &[u8] = &[0x11, 0x22];

fn sig(name: &'static str, select: Select) -> &'static bytra::Patch {
    single(name, spec(SIG_PATTERN, DATA).select(select))
}

fn not_applicable(name: &'static str) -> (&'static str, Option<Arch>, PatchErrorKind) {
    (name, None, PatchErrorKind::NotApplicable)
}

/// x86_64, arm64, arm64e, arm64e.x1 and an arm64 with an unnamed subtype, `SIG` planted in each.
fn five_arch_fat(wide: bool) -> (Vec<u8>, Vec<std::ops::Range<usize>>) {
    let slices = [
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E_X1),
        (CPU_TYPE_ARM64, 5),
    ];
    let fat = if wide { Fat::new_64() } else { Fat::new_32() };
    slices
        .iter()
        .fold(fat, |fat, &(cpu_type, cpu_subtype)| {
            fat.slice(
                cpu_type,
                cpu_subtype,
                planted(cpu_type, cpu_subtype, &[TEXT]),
            )
        })
        .build()
}

const FIVE: [Arch; 5] = [
    Arch::X86_64,
    Arch::Arm64,
    Arch::Arm64e,
    Arch::Arm64eX1,
    ARM64_OTHER,
];

#[test]
fn each_select_applies_to_the_slices_it_selects_in_both_fat_formats() {
    let cases = [
        (Select::Any, vec![0, 1, 2, 3, 4]),
        (Select::Family(Family::Arm64), vec![1, 2, 3, 4]),
        (Select::Family(Family::X86_64), vec![0]),
        (Select::Exact(Arch::Arm64), vec![1]),
        (Select::Exact(Arch::Arm64e), vec![2]),
        (Select::Exact(Arch::Arm64eX1), vec![3]),
        (Select::Exact(ARM64_OTHER), vec![4]),
        (Select::Exact(Arch::X86_64), vec![0]),
    ];
    for wide in [false, true] {
        let (bytes, ranges) = five_arch_fat(wide);
        for (select, selected) in &cases {
            let run = run(&bytes, [sig("p", *select)]);
            let expected: Vec<_> = selected
                .iter()
                .map(|&index| ("p", FIVE[index], applied(1)))
                .collect();
            assert_eq!(run.entries(), expected, "{select:?}, wide {wide}");
            let expected: Vec<usize> = selected
                .iter()
                .flat_map(|&index| [ranges[index].start + TEXT, ranges[index].start + TEXT + 1])
                .collect();
            assert_eq!(run.changed(), expected, "{select:?}, wide {wide}");
        }
    }
}

#[test]
fn an_exact_arch_absent_from_the_target_is_not_applicable() {
    let cases = [
        ("a thin file", arm64(&[TEXT]), Select::Exact(Arch::Arm64e)),
        (
            "a thin file",
            arm64(&[TEXT]),
            Select::Family(Family::X86_64),
        ),
        (
            "a fat file",
            fat(&[(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[TEXT][..])]).0,
            Select::Exact(Arch::X86_64h),
        ),
        (
            "an unnamed subtype",
            arm64(&[TEXT]),
            Select::Exact(ARM64_OTHER),
        ),
    ];
    for (case, bytes, select) in cases {
        let run = run(&bytes, [sig("p", select)]);
        assert_eq!(run.failures(), vec![not_applicable("p")], "{case}");
        assert_eq!(run.after, run.before, "{case}");
    }
}

#[test]
fn not_applicable_is_not_excused_by_skipping_and_has_no_report_entry() {
    let run = run_skipping(&arm64(&[TEXT]), [sig("p", Select::Exact(Arch::X86_64))]);
    assert_eq!(run.failures(), vec![not_applicable("p")]);
}

#[test]
fn a_patch_that_applies_still_fails_the_run_beside_one_that_does_not() {
    let applies = sig("applies", Select::Any);
    let never = sig("never", Select::Exact(Arch::X86_64));
    let run = run(&arm64(&[TEXT]), [applies, never]);
    assert_eq!(run.failures(), vec![not_applicable("never")]);
    assert_eq!(run.after, run.before);
}

#[test]
fn a_patch_with_variants_for_several_archs_uses_the_ones_the_target_has() {
    let patch = patch(
        "p",
        vec![
            spec(SIG_PATTERN, &[1, 1])
                .select(Select::Family(Family::X86_64))
                .variant(),
            spec(SIG_PATTERN, &[2, 2])
                .select(Select::Family(Family::Arm64))
                .variant(),
        ],
    );

    let thin = run(&arm64(&[TEXT]), [patch]);
    assert_eq!(thin.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(&thin.after[TEXT..TEXT + 2], &[2, 2]);

    let slices = [
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &[TEXT][..]),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[TEXT][..]),
    ];
    let (bytes, ranges) = fat(&slices);
    let fat_run = run(&bytes, [patch]);
    assert_eq!(
        fat_run.entries(),
        vec![
            ("p", Arch::X86_64, applied(1)),
            ("p", Arch::Arm64, applied(1))
        ]
    );
    assert_eq!(&fat_run.after[ranges[0].start + TEXT..][..2], &[1, 1]);
    assert_eq!(&fat_run.after[ranges[1].start + TEXT..][..2], &[2, 2]);
}

#[test]
fn a_32_bit_thin_file_has_no_slice_for_any_patch() {
    let bytes = thin32(CPU_TYPE_X86, CPU_SUBTYPE_I386_ALL, 0x400);
    let run = run(
        &bytes,
        [
            sig("a", Select::Any),
            sig("b", Select::Family(Family::X86_64)),
        ],
    );
    assert_eq!(
        run.failures(),
        vec![not_applicable("a"), not_applicable("b")]
    );
}

#[test]
fn a_fat_file_of_unsupported_slices_only_has_no_slice_for_any_patch() {
    let (bytes, _) = Fat::new_32()
        .slice(
            CPU_TYPE_X86,
            CPU_SUBTYPE_I386_ALL,
            thin32(CPU_TYPE_X86, CPU_SUBTYPE_I386_ALL, 0x400),
        )
        .slice(CPU_TYPE_POWERPC64, 0, vec![0; 0x400])
        .build();
    let run = run(&bytes, [sig("p", Select::Any)]);
    assert_eq!(run.failures(), vec![not_applicable("p")]);
}

#[test]
fn unsupported_slices_of_a_fat_file_are_ignored_and_left_alone() {
    let thin32 = thin32(CPU_TYPE_X86, CPU_SUBTYPE_I386_ALL, 0x4000);
    let (bytes, ranges) = Fat::new_32()
        .slice(CPU_TYPE_X86, CPU_SUBTYPE_I386_ALL, thin32)
        .slice(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            planted(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[TEXT]),
        )
        .build();
    let run = run(&bytes, [sig("p", Select::Any)]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
    assert_eq!(
        run.changed(),
        vec![ranges[1].start + TEXT, ranges[1].start + TEXT + 1]
    );
}

#[test]
fn capability_bits_in_the_subtype_do_not_change_the_arch() {
    let (bytes, _) = Fat::new_32()
        .slice(
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_CAPS | CPU_SUBTYPE_ARM64E,
            planted(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, &[TEXT]),
        )
        .build();
    let run = run(&bytes, [sig("p", Select::Exact(Arch::Arm64e))]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64e, applied(1))]);
}

#[test]
fn a_thin_file_with_a_named_subtype_is_one_slice_of_that_arch() {
    let cases = [
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, Arch::Arm64e),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E_X1, Arch::Arm64eX1),
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, Arch::X86_64),
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_H, Arch::X86_64h),
    ];
    for (cpu_type, cpu_subtype, arch) in cases {
        let run = run(
            &planted(cpu_type, cpu_subtype, &[TEXT]),
            [sig("p", Select::Exact(arch))],
        );
        assert_eq!(run.entries(), vec![("p", arch, applied(1))], "{arch}");
    }
}

#[test]
fn an_unnamed_subtype_is_a_slice_of_its_own() {
    let bytes = planted(CPU_TYPE_ARM64, 5, &[TEXT]);
    let run = run(&bytes, [sig("p", Select::Exact(ARM64_OTHER))]);
    assert_eq!(run.entries(), vec![("p", ARM64_OTHER, applied(1))]);
}

#[test]
fn every_slice_is_scanned_for_its_own_matches() {
    let slices = [
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &[TEXT][..]),
        (
            CPU_TYPE_ARM64,
            CPU_SUBTYPE_ARM64_ALL,
            &[DATA_CONST, LINKEDIT][..],
        ),
    ];
    let (bytes, ranges) = fat(&slices);
    let run = run(&bytes, [sig("p", Select::Any)]);
    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::X86_64, applied(1)),
            ("p", Arch::Arm64, applied(2))
        ]
    );
    let starts = [
        ranges[0].start + TEXT,
        ranges[1].start + DATA_CONST,
        ranges[1].start + LINKEDIT,
    ];
    assert_eq!(
        run.changed(),
        starts
            .iter()
            .flat_map(|&at| [at, at + 1])
            .collect::<Vec<_>>()
    );
}

#[test]
fn the_report_lists_patches_in_input_order_by_slice_in_file_order() {
    let slices = [
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &[TEXT][..]),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[TEXT][..]),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, &[TEXT][..]),
    ];
    let (bytes, _) = fat(&slices);
    let b = single("b", spec("{ de ad }", &[1]));
    let a = single(
        "a",
        spec("{ be ef }", &[2]).select(Select::Family(Family::Arm64)),
    );
    let run = run(&bytes, [b, a]);
    assert_eq!(
        run.entries(),
        vec![
            ("b", Arch::X86_64, applied(1)),
            ("b", Arch::Arm64, applied(1)),
            ("b", Arch::Arm64e, applied(1)),
            ("a", Arch::Arm64, applied(1)),
            ("a", Arch::Arm64e, applied(1)),
        ]
    );
}

#[test]
fn fat_slices_are_reported_in_file_order_not_table_order() {
    let slices = [
        (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, &[TEXT][..]),
        (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, &[TEXT][..]),
    ];
    let (mut bytes, _) = fat(&slices);
    swap_fat_entries(&mut bytes, false, 0, 1);
    let run = run(&bytes, [sig("p", Select::Any)]);
    assert_eq!(
        run.entries(),
        vec![
            ("p", Arch::X86_64, applied(1)),
            ("p", Arch::Arm64, applied(1))
        ]
    );
}

#[test]
fn a_big_endian_thin_file_is_patched_like_any_other() {
    let bytes = image(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
        .big_endian()
        .plant(TEXT, &SIG)
        .build();
    let run = run(&bytes, [sig("p", Select::Any)]);
    assert_eq!(run.entries(), vec![("p", Arch::Arm64, applied(1))]);
}
