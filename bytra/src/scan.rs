use std::ops::Range;

use log::trace;

pub(crate) struct Rules(yara_x::Rules);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hit {
    pub(crate) rule: String,
    pub(crate) offset: usize,
}

impl Rules {
    pub(crate) fn load(blob: &[u8]) -> Self {
        trace!("loading rules blob of {} bytes", blob.len());
        match yara_x::Rules::deserialize(blob) {
            Ok(rules) => Self(rules),
            Err(error) => panic!(
                "cannot load the compiled rules ({error}): the bytra and bytra-build versions \
                 differ, or the rules blob is corrupt"
            ),
        }
    }

    pub(crate) fn scan(&self, data: &[u8], range: Range<usize>) -> Vec<Hit> {
        let start = range.start;
        let mut scanner = yara_x::Scanner::new(&self.0);
        let results = scanner
            .scan(&data[range])
            .unwrap_or_else(|error| panic!("rule scan failed: {error}"));
        let mut hits = Vec::new();
        for rule in results.matching_rules() {
            for pattern in rule.patterns() {
                hits.extend(pattern.matches().map(|found| Hit {
                    rule: rule.identifier().to_owned(),
                    offset: start + found.range().start,
                }));
            }
        }
        hits
    }
}
