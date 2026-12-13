use toml::de::DeTable;

use crate::{
    config::{CompositeDef, Spanned as Located},
    error::ConfigError,
};

#[expect(dead_code, reason = "skeleton")]
#[expect(unused_variables, reason = "skeleton")]
#[expect(clippy::ptr_arg, reason = "skeleton")]
pub(super) fn composite_def(
    name: Located<String>,
    table: &DeTable<'_>,
    errors: &mut Vec<ConfigError>,
) -> Option<CompositeDef> {
    todo!()
}
