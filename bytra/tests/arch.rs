//! `Display` of `bytra::Arch`.

use bytra::Arch;

const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;

#[test]
fn known_arch_displays_its_lipo_name() {
    let cases = [
        (Arch::Arm64, "arm64"),
        (Arch::Arm64e, "arm64e"),
        (Arch::Arm64eX1, "arm64e.x1"),
        (Arch::X86_64, "x86_64"),
        (Arch::X86_64h, "x86_64h"),
    ];
    for (arch, expected) in cases {
        assert_eq!(arch.to_string(), expected, "{arch:?}");
    }
}

#[test]
fn unknown_subtype_displays_its_family_and_subtype() {
    let cases = [
        (CPU_TYPE_ARM64, 1, "arm64 (subtype 1)"),
        (CPU_TYPE_ARM64, 7, "arm64 (subtype 7)"),
        (CPU_TYPE_X86_64, 4, "x86_64 (subtype 4)"),
        (CPU_TYPE_X86_64, 0, "x86_64 (subtype 0)"),
        (CPU_TYPE_ARM64, 13, "arm64 (subtype 13)"),
        (CPU_TYPE_X86_64, 255, "x86_64 (subtype 255)"),
    ];
    for (cpu_type, cpu_subtype, expected) in cases {
        let arch = Arch::Other {
            cpu_type,
            cpu_subtype,
        };
        assert_eq!(arch.to_string(), expected, "{arch:?}");
    }
}
