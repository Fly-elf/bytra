use std::{ops::Range, path::PathBuf};

use super::super::paths::{parent, same_dir};
use super::Loader;
use crate::config::{Config, Settings, Spanned};
use crate::error::LinkError;

#[derive(Clone, Copy)]
pub(super) enum Setting {
    Rules,
    Data,
}

impl Setting {
    fn name(self) -> &'static str {
        match self {
            Setting::Rules => "rules",
            Setting::Data => "data",
        }
    }

    pub(super) fn of(self, settings: &Settings) -> Option<&Spanned<PathBuf>> {
        match self {
            Setting::Rules => settings.rules.as_ref(),
            Setting::Data => settings.data.as_ref(),
        }
    }

    fn used_by(self, config: &Config) -> bool {
        config
            .patches
            .iter()
            .flat_map(|patch| &patch.variants)
            .any(|variant| match self {
                Setting::Rules => variant.rules_file().is_some(),
                Setting::Data => variant.data_files().next().is_some(),
            })
    }
}

pub(super) struct Bases {
    pub(super) rules: Option<PathBuf>,
    pub(super) data: Option<PathBuf>,
}

impl Bases {
    pub(super) fn get(&self, setting: Setting) -> Option<&PathBuf> {
        match setting {
            Setting::Rules => self.rules.as_ref(),
            Setting::Data => self.data.as_ref(),
        }
    }
}

// A base a file got: the explicit dir (`None`: the file's own), and the entry that brought it into
// the chain of files without the setting.
#[derive(Clone)]
struct Inherited {
    base: Option<PathBuf>,
    from: usize,
    span: Range<usize>,
}

impl Loader {
    // A file without its own setting passes on every base it got, so a conflict shows wherever an
    // `"@path"` resolves through it, however many files without the setting lie in between.
    pub(super) fn bases(&mut self, setting: Setting) {
        let originates =
            |file: usize, loader: &Loader| file == 0 || loader.explicit_own(file, setting);
        let mut got: Vec<Vec<Inherited>> = vec![Vec::new(); self.files.len()];
        let mut changed = true;
        while changed {
            changed = false;
            for (from, target, span) in &self.edges {
                let (from, target) = (*from, *target);
                if originates(target, self) {
                    continue;
                }
                let passed: Vec<Inherited> = if originates(from, self) {
                    let base = Inherited {
                        base: self.explicit[from].get(setting).cloned(),
                        from,
                        span: span.clone(),
                    };
                    vec![base]
                } else {
                    got[from].clone()
                };
                for base in passed {
                    if !got[target].iter().any(|known| known.base == base.base) {
                        got[target].push(base);
                        changed = true;
                    }
                }
            }
        }
        for (file, bases) in got.iter().enumerate() {
            if bases.len() < 2 || !setting.used_by(&self.files[file].config) {
                continue;
            }
            let own_dir = parent(&self.files[file].path);
            let dir =
                |base: &Option<PathBuf>| base.clone().unwrap_or_else(|| own_dir.to_path_buf());
            let first = &bases[0];
            let Some(second) = bases
                .iter()
                .find(|other| !same_dir(&dir(&other.base), &dir(&first.base)))
            else {
                continue;
            };
            let error = LinkError::BaseConflict {
                file: self.display(&self.files[file].path),
                setting: setting.name(),
                first: self.display(&self.files[first.from].path),
                second: self.display(&self.files[second.from].path),
            };
            self.link(second.from, second.span.clone(), error);
        }
    }

    fn explicit_own(&self, file: usize, setting: Setting) -> bool {
        setting.of(&self.files[file].config.settings).is_some()
    }
}
