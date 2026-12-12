use yara_x::Compiler;

use crate::error::{CutError, RuleError};

pub(crate) struct Rule<'a> {
    pub(crate) ident: &'a str,
    pub(crate) body: Body<'a>,
}

#[expect(dead_code, reason = "skeleton")]
pub(crate) enum Body<'a> {
    Pattern(&'a str),
    Source(&'a str),
}

#[expect(dead_code, reason = "skeleton")]
pub(crate) struct YarFile<'s> {
    source: &'s str,
}

#[expect(dead_code, reason = "skeleton")]
pub(crate) struct CutRule {
    pub(crate) text: String,
}

#[expect(dead_code, unused_variables, reason = "skeleton")]
impl<'s> YarFile<'s> {
    pub(crate) fn parse(source: &'s str) -> Result<Self, Vec<CutError>> {
        todo!()
    }

    pub(crate) fn cut(&self, rule: Option<&str>, ident: &str) -> Result<CutRule, CutError> {
        todo!()
    }
}

#[expect(dead_code, unused_variables, reason = "skeleton")]
impl CutRule {
    pub(crate) fn source_offset(&self, offset: usize) -> usize {
        todo!()
    }
}

pub(crate) fn compile(rules: &[Rule<'_>]) -> Result<Vec<u8>, Vec<RuleError>> {
    let mut compiler = Compiler::new();
    let mut errors = Vec::new();
    for (rule, Rule { ident, body }) in rules.iter().enumerate() {
        let source = match body {
            Body::Pattern(pattern) => {
                format!("rule {ident} {{ strings: $a = {pattern} condition: $a }}")
            }
            Body::Source(_) => todo!(),
        };
        if let Err(error) = compiler.add_source(source.as_str()) {
            let label = error.labels().next().map(|label| label.text().to_owned());
            let message = match label {
                Some(label) => format!("{}: {label}", error.title()),
                None => error.title().to_owned(),
            };
            errors.push(RuleError {
                rule,
                message,
                offset: None,
            });
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(compiler
        .build()
        .serialize()
        .expect("serializing freshly compiled rules cannot fail"))
}
