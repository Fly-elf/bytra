use std::fmt;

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
    #[expect(dead_code, reason = "skeleton")]
    #[expect(unused_variables, reason = "skeleton")]
    pub(super) fn from_cpu(cpu_type: u32, cpu_subtype: u32) -> Option<Self> {
        todo!()
    }

    #[expect(dead_code, reason = "skeleton")]
    pub(crate) fn family(self) -> Family {
        todo!()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Arm64,
    X86_64,
}

impl fmt::Display for Arch {
    #[expect(unused_variables, reason = "skeleton")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!()
    }
}

#[cfg(test)]
#[path = "../unit_tests/macho/arch.rs"]
mod tests;
