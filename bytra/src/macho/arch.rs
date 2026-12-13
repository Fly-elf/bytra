use std::fmt;

use object::macho;

const CPU_TYPE_ARM64: u32 = macho::CPU_TYPE_ARM64.0;
const CPU_TYPE_X86_64: u32 = macho::CPU_TYPE_X86_64.0;
// The high byte of `cpusubtype` carries capability bits, not the subtype.
const CPU_SUBTYPE_ID_MASK: u32 = !macho::CPU_SUBTYPE_MASK;

/// A Mach-O slice architecture: a CPU type plus its exact subtype.
///
/// Subtypes within a family share the base instruction set but compile to different code, so a
/// signature that matches one slice may not match another of the same family. The capability bits
/// the linker stores in the high byte of the subtype are ignored.
///
/// The `Display` form is the name `lipo` uses: `arm64`, `arm64e`, `arm64e.x1`, `x86_64`, `x86_64h`.
/// A subtype without a name of its own prints as the family and the subtype number.
///
/// # Examples
///
/// ```
/// use bytra::Arch;
///
/// assert_eq!(Arch::Arm64e.to_string(), "arm64e");
/// assert_eq!(Arch::X86_64h.to_string(), "x86_64h");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Arch {
    /// Base 64-bit ARM (`arm64`, subtype 0).
    Arm64,
    /// ARM64 with pointer authentication (`arm64e`, subtype 2), as in current macOS system binaries.
    Arm64e,
    /// `arm64e` built for newer `AArch64` extensions (`arm64e.x1`, subtype 12).
    Arm64eX1,
    /// Base 64-bit Intel (`x86_64`, subtype 3).
    X86_64,
    /// Intel Haswell and later (`x86_64h`, subtype 8).
    X86_64h,
    /// An ARM64 or x86-64 slice with a subtype that has no variant of its own.
    Other {
        /// The raw Mach-O CPU type: that of ARM64 or of x86-64.
        cpu_type: u32,
        /// The CPU subtype with the capability bits cleared.
        cpu_subtype: u32,
    },
}

impl Arch {
    pub(super) fn from_cpu(cpu_type: u32, cpu_subtype: u32) -> Option<Self> {
        let cpu_subtype = cpu_subtype & CPU_SUBTYPE_ID_MASK;
        Some(match (cpu_type, cpu_subtype) {
            (CPU_TYPE_ARM64, 0) => Self::Arm64,
            (CPU_TYPE_ARM64, 2) => Self::Arm64e,
            (CPU_TYPE_ARM64, 12) => Self::Arm64eX1,
            (CPU_TYPE_X86_64, 3) => Self::X86_64,
            (CPU_TYPE_X86_64, 8) => Self::X86_64h,
            (CPU_TYPE_ARM64 | CPU_TYPE_X86_64, _) => Self::Other {
                cpu_type,
                cpu_subtype,
            },
            _ => return None,
        })
    }

    pub(crate) fn family(self) -> Family {
        match self {
            Self::Arm64 | Self::Arm64e | Self::Arm64eX1 => Family::Arm64,
            Self::X86_64 | Self::X86_64h => Family::X86_64,
            Self::Other { cpu_type, .. } if cpu_type == CPU_TYPE_ARM64 => Family::Arm64,
            Self::Other { .. } => Family::X86_64,
        }
    }
}

/// The CPU family of an [`Arch`]; generated code selects slices by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Every ARM64 subtype.
    Arm64,
    /// Every x86-64 subtype.
    X86_64,
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Arm64 => "arm64",
            Self::Arm64e => "arm64e",
            Self::Arm64eX1 => "arm64e.x1",
            Self::X86_64 => "x86_64",
            Self::X86_64h => "x86_64h",
            Self::Other { cpu_subtype, .. } => {
                let family = match self.family() {
                    Family::Arm64 => "arm64",
                    Family::X86_64 => "x86_64",
                };
                return write!(f, "{family} (subtype {cpu_subtype})");
            }
        };
        f.write_str(name)
    }
}

#[cfg(test)]
#[path = "../unit_tests/macho/arch.rs"]
mod tests;
