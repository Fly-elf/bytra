mod bases;

use std::{
    collections::{HashMap, HashSet},
    fs, io,
    ops::Range,
    path::{Path, PathBuf},
};

use log::debug;

use self::bases::{Bases, Setting};
use super::files::Files;
use super::paths::{io_path, normalize, parent, relative, relative_to, toml_files_below};
use super::place::{Places, locate};
use crate::config::{self, Config, Include, Reference};
use crate::diagnostic::{Diagnostic, Location};
use crate::error::LinkError;

pub(super) struct Tree {
    pub(super) files: Vec<TomlFile>,
    pub(super) dirs: Vec<PathBuf>,
}

pub(super) struct TomlFile {
    pub(super) path: PathBuf,
    pub(super) source: String,
    pub(super) config: Config,
    pub(super) rules_dir: PathBuf,
    pub(super) data_dir: PathBuf,
    pub(super) includes: Vec<Vec<usize>>,
    pub(super) references: Vec<Vec<Option<usize>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct At {
    pub(super) file: usize,
    pub(super) span: Range<usize>,
}

impl At {
    pub(super) fn new(file: usize, span: &Range<usize>) -> At {
        At {
            file,
            span: span.clone(),
        }
    }
}

#[derive(Default)]
struct Loader {
    files: Vec<TomlFile>,
    dirs: Vec<PathBuf>,
    root_dir: PathBuf,
    canonical: HashMap<PathBuf, usize>,
    // per file, the explicit `rules` and `data` dirs it passes on: its own, else inherited
    explicit: Vec<Bases>,
    // (from, to, entry span) of every include, rename and qualified child, in the order reached
    edges: Vec<(usize, usize, Range<usize>)>,
    // (file the diagnostic is in, diagnostic): grouped by file at the end, each file's in the order
    // found, as `config::parse` gives them
    diagnostics: Vec<(usize, Diagnostic)>,
}

pub(super) fn load(root: &Path) -> Result<Tree, Vec<Diagnostic>> {
    let source = fs::read_to_string(root)
        .map_err(|error| vec![Diagnostic::unplaced(format!("{}: {error}", root.display()))])?;
    let mut loader = Loader {
        root_dir: normalize(parent(root)),
        ..Loader::default()
    };
    let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    loader.add(root.to_path_buf(), canonical, source, None);
    loader.cycles();
    loader.bases(Setting::Rules);
    loader.bases(Setting::Data);
    debug!(
        "loaded {} TOML files, {} directories",
        loader.files.len(),
        loader.dirs.len()
    );
    if loader.diagnostics.is_empty() {
        return Ok(Tree {
            files: loader.files,
            dirs: loader.dirs,
        });
    }
    let mut diagnostics = loader.diagnostics;
    diagnostics.sort_by_key(|(file, _)| *file);
    Err(diagnostics.into_iter().map(|(_, d)| d).collect())
}

impl Tree {
    pub(super) fn places<'a>(&'a self, file: usize, files: &'a Files) -> Places<'a> {
        let toml = &self.files[file];
        Places {
            file,
            path: &toml.path,
            source: &toml.source,
            files,
        }
    }

    pub(super) fn locate(&self, at: &At) -> Location {
        self.files[at.file].locate(at.span.start)
    }

    pub(super) fn display_name(&self, file: usize) -> PathBuf {
        relative_to(&self.files[file].path, parent(&self.files[0].path))
    }
}

impl TomlFile {
    pub(super) fn locate(&self, offset: usize) -> Location {
        locate(&self.path, &self.source, offset)
    }
}

impl Loader {
    fn add(
        &mut self,
        path: PathBuf,
        canonical: PathBuf,
        source: String,
        from: Option<usize>,
    ) -> usize {
        let index = self.files.len();
        let (config, errors) = match config::parse(&source) {
            Ok(config) => (config, Vec::new()),
            Err(errors) => (Config::default(), errors),
        };
        let dir = parent(&path);
        let inherited = |setting| from.and_then(|from| self.explicit[from].get(setting).cloned());
        let base = |setting: Setting| {
            setting
                .of(&config.settings)
                .map_or_else(|| inherited(setting), |own| Some(dir.join(&own.value)))
        };
        let explicit = Bases {
            rules: base(Setting::Rules),
            data: base(Setting::Data),
        };
        let or_own = |base: &Option<PathBuf>| base.clone().unwrap_or_else(|| dir.to_path_buf());
        let (rules_dir, data_dir) = (or_own(&explicit.rules), or_own(&explicit.data));
        let includes = vec![Vec::new(); config.includes.len()];
        let references = config
            .composites
            .iter()
            .map(|composite| vec![None; composite.children.len()])
            .collect();
        self.files.push(TomlFile {
            path,
            source,
            config,
            rules_dir,
            data_dir,
            includes,
            references,
        });
        for error in errors {
            let location = self.files[index].locate(error.span.start);
            self.diagnostics
                .push((index, Diagnostic::at(location, error.to_string())));
        }
        self.canonical.insert(canonical, index);
        self.explicit.push(explicit);
        self.walk(index);
        index
    }

    fn walk(&mut self, file: usize) {
        for entry in 0..self.files[file].config.includes.len() {
            let targets = match &self.files[file].config.includes[entry] {
                Include::Path(path) => {
                    let (path, span) = (path.value.clone(), path.span.clone());
                    self.path_entry(file, &path, span)
                }
                Include::Rename { target, .. } => {
                    let (path, span) = (target.value.file.clone(), target.span.clone());
                    self.reach(file, &path, span).into_iter().collect()
                }
            };
            self.files[file].includes[entry] = targets;
        }
        for composite in 0..self.files[file].config.composites.len() {
            for child in 0..self.files[file].config.composites[composite].children.len() {
                let child_def = &self.files[file].config.composites[composite].children[child];
                if let Reference::Qualified(qualified) = &child_def.value {
                    let (path, span) = (qualified.file.clone(), child_def.span.clone());
                    self.files[file].references[composite][child] = self.reach(file, &path, span);
                }
            }
        }
    }

    fn path_entry(&mut self, file: usize, entry: &Path, span: Range<usize>) -> Vec<usize> {
        let path = parent(&self.files[file].path).join(entry);
        let shown = normalize(&path);
        let metadata = match fs::metadata(io_path(&path)) {
            Ok(metadata) => metadata,
            Err(error) => {
                self.unreadable(file, span, &shown, &error);
                return Vec::new();
            }
        };
        if !metadata.is_dir() {
            return self.reach(file, entry, span).into_iter().collect();
        }
        let own = fs::canonicalize(io_path(&self.files[file].path)).ok();
        let mut found = Vec::new();
        if let Err((dir, error)) = toml_files_below(&path, &mut HashSet::new(), &mut found) {
            self.unreadable(file, span, &normalize(&dir), &error);
            return Vec::new();
        }
        found.sort();
        let found: Vec<(PathBuf, PathBuf)> = found
            .into_iter()
            .filter_map(|path| Some((fs::canonicalize(&path).ok()?, path)))
            .filter(|(canonical, _)| Some(canonical) != own.as_ref())
            .collect();
        if found.is_empty() {
            let dir = self.display(&shown);
            self.link(file, span, LinkError::EmptyDir(dir));
            return Vec::new();
        }
        let dir = if shown.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            shown
        };
        if !self.dirs.contains(&dir) {
            self.dirs.push(dir);
        }
        found
            .into_iter()
            .filter_map(|(canonical, path)| self.reach_canonical(file, path, canonical, &span))
            .collect()
    }

    fn reach(&mut self, file: usize, entry: &Path, span: Range<usize>) -> Option<usize> {
        let path = parent(&self.files[file].path).join(entry);
        match fs::canonicalize(io_path(&path)) {
            Ok(canonical) => self.reach_canonical(file, path, canonical, &span),
            Err(error) => {
                self.unreadable(file, span, &normalize(&path), &error);
                None
            }
        }
    }

    fn reach_canonical(
        &mut self,
        from: usize,
        path: PathBuf,
        canonical: PathBuf,
        span: &Range<usize>,
    ) -> Option<usize> {
        if let Some(&index) = self.canonical.get(&canonical) {
            self.edges.push((from, index, span.clone()));
            return Some(index);
        }
        match fs::read_to_string(io_path(&path)) {
            Ok(source) => {
                debug!("read {} ({} bytes)", path.display(), source.len());
                self.edges.push((from, self.files.len(), span.clone()));
                Some(self.add(normalize(&path), canonical, source, Some(from)))
            }
            Err(error) => {
                self.unreadable(from, span.clone(), &normalize(&path), &error);
                None
            }
        }
    }

    // Include and rename edges only: a qualified composite child loads its file but is no edge.
    fn cycles(&mut self) {
        #[derive(Clone, Copy, PartialEq)]
        enum State {
            Pending,
            Open,
            Done,
        }
        fn visit(loader: &mut Loader, file: usize, states: &mut [State], open: &mut Vec<usize>) {
            states[file] = State::Open;
            open.push(file);
            for entry in 0..loader.files[file].includes.len() {
                let span = match &loader.files[file].config.includes[entry] {
                    Include::Path(path) => path.span.clone(),
                    Include::Rename { target, .. } => target.span.clone(),
                };
                for target in loader.files[file].includes[entry].clone() {
                    match states[target] {
                        State::Pending => visit(loader, target, states, open),
                        State::Open => {
                            let start = open.iter().position(|&i| i == target).unwrap_or(0);
                            let path = open[start..]
                                .iter()
                                .chain([&target])
                                .map(|&i| loader.display(&loader.files[i].path))
                                .collect();
                            loader.link(file, span.clone(), LinkError::Cycle(path));
                        }
                        State::Done => {}
                    }
                }
            }
            open.pop();
            states[file] = State::Done;
        }
        let mut states = vec![State::Pending; self.files.len()];
        for file in 0..self.files.len() {
            if states[file] == State::Pending {
                visit(self, file, &mut states, &mut Vec::new());
            }
        }
    }

    fn unreadable(&mut self, file: usize, span: Range<usize>, path: &Path, error: &io::Error) {
        let error = LinkError::Unreadable {
            path: self.display(path),
            reason: error.to_string(),
        };
        self.link(file, span, error);
    }

    fn link(&mut self, file: usize, span: Range<usize>, error: LinkError) {
        let location = self.files[file].locate(span.start);
        self.diagnostics
            .push((file, Diagnostic::at(location, error.to_string())));
    }

    fn display(&self, path: &Path) -> PathBuf {
        relative(&normalize(path), &self.root_dir)
    }
}
