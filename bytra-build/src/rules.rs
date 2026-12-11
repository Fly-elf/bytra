use yara_x::Compiler;

use crate::error::RuleError;

pub(crate) struct Rule<'a> {
    pub(crate) ident: &'a str,
    pub(crate) pattern: &'a str,
}

pub(crate) fn compile(rules: &[Rule<'_>]) -> Result<Vec<u8>, Vec<RuleError>> {
    let mut compiler = Compiler::new();
    let mut errors = Vec::new();
    for (rule, Rule { ident, pattern }) in rules.iter().enumerate() {
        let source = format!("rule {ident} {{ strings: $a = {pattern} condition: $a }}");
        if let Err(error) = compiler.add_source(source.as_str()) {
            let label = error.labels().next().map(|label| label.text().to_owned());
            let message = match label {
                Some(label) => format!("{}: {label}", error.title()),
                None => error.title().to_owned(),
            };
            errors.push(RuleError { rule, message });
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
