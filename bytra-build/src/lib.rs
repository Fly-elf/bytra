#![expect(missing_docs, reason = "skeleton")]
mod api {
    mod compile;

    pub use compile::compile;
}

mod diagnostic;
mod error;

mod codegen {
    mod generate;
    mod model;

    #[expect(unused_imports, reason = "skeleton")]
    pub(crate) use generate::generate;
    #[expect(unused_imports, reason = "skeleton")]
    pub(crate) use model::{Area, Family, Matches, Module, Patch, Scope, Select, Subtype, Variant};
}

mod config {
    mod model;
    mod parse;

    #[expect(unused_imports, reason = "skeleton")]
    pub(crate) use model::{Arch, Area, Config, Matches, PatchDef, Spanned};
    #[expect(unused_imports, reason = "skeleton")]
    pub(crate) use parse::parse;
}

mod patch {
    mod model;
    mod set;

    #[expect(unused_imports, reason = "skeleton")]
    pub(crate) use model::{Patch, Scope, Variant};
    #[expect(unused_imports, reason = "skeleton")]
    pub(crate) use set::PatchSet;
}

mod rules;

pub use api::compile;
pub use error::Error;

#[cfg(test)]
mod layer_tests {
    mod codegen;
    mod config;
    mod patch;
    mod rules;
}
