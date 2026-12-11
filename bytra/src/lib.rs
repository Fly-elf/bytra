#![expect(missing_docs, reason = "skeleton")]
mod api {
    mod patch;
    mod patcher;
    #[doc(hidden)]
    pub mod private;
    mod report;
    mod resolve;

    pub use patch::{Matches, Patch};
    pub use patcher::Patcher;
    pub use report::{Entry, Report, Status};
}

mod error;

mod fs {
    mod map;
    mod stage;
    mod write;

    #[cfg_attr(not(test), expect(unused_imports, reason = "skeleton"))]
    pub(crate) use map::Map;
    #[cfg_attr(not(test), expect(unused_imports, reason = "skeleton"))]
    pub(crate) use stage::Staged;
    #[cfg_attr(not(test), expect(unused_imports, reason = "skeleton"))]
    pub(crate) use write::write;
}

mod macho {
    mod arch;
    mod parse;

    pub use arch::{Arch, Family};
    #[cfg_attr(not(test), expect(unused_imports, reason = "skeleton"))]
    pub(crate) use parse::{Slice, parse};
}

mod scan;

pub use api::{Entry, Matches, Patch, Patcher, Report, Status};
pub use error::{Error, PatchError, PatchErrorKind};
pub use macho::Arch;

#[doc(hidden)]
pub use api::private as __private;

#[macro_export]
#[expect(missing_docs, reason = "skeleton")]
macro_rules! include_patches {
    () => {
        include!(concat!(env!("OUT_DIR"), "/bytra/patches.rs"));
    };
}

#[cfg(test)]
mod layer_tests {
    mod fs;
    mod macho;
    mod scan;
}
