use std::ops::Range;

use toml::de::DeValue;

use crate::{
    config::{Include, Qualified},
    error::ConfigError,
};

#[expect(dead_code, reason = "skeleton")]
#[expect(unused_variables, reason = "skeleton")]
#[expect(clippy::ptr_arg, reason = "skeleton")]
pub(super) fn includes(
    value: &DeValue<'_>,
    span: Range<usize>,
    errors: &mut Vec<ConfigError>,
) -> Vec<Include> {
    todo!()
}

#[expect(dead_code, reason = "skeleton")]
#[expect(unused_variables, reason = "skeleton")]
pub(super) fn qualified(text: &str, span: Range<usize>) -> Result<Qualified, ConfigError> {
    todo!()
}
