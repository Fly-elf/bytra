use crate::error::RuleError;

#[expect(dead_code, reason = "skeleton")]
pub(crate) struct Rule<'a> {
    pub(crate) ident: &'a str,
    pub(crate) pattern: &'a str,
}

#[expect(dead_code, reason = "skeleton")]
#[expect(unused_variables, reason = "skeleton")]
pub(crate) fn compile(rules: &[Rule<'_>]) -> Result<Vec<u8>, Vec<RuleError>> {
    todo!()
}
