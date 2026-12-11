use std::fmt;

use object::macho;

const CPU_TYPE_ARM64: u32 = macho::CPU_TYPE_ARM64.0;
const CPU_TYPE_X86_64: u32 = macho::CPU_TYPE_X86_64.0;
// The high byte of `cpusubtype` carries capability bits, not the subtype.
const CPU_SUBTYPE_ID_MASK: u32 = !macho::CPU_SUBTYPE_MASK;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[expect(missing_docs, reason = "skeleton")]
pub enum Arch {
    Arm64,
    Arm64e,
    Arm64eX1,
    X86_64,
    X86_64h,
    Other { cpu_type: u32, cpu_subtype: u32 },
}

impl Arch {
    #[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Arm64,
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
