use std::{
    collections::{HashMap, HashSet},
    fs, io,
    ops::Range,
    path::{Component, Path, PathBuf},
};

use log::debug;

use super::failures::at;
use super::files::Files;
use super::place::{Places, locate};
use crate::config::{
    self, Config, Content, Include, Locator, Reference, Settings, Signature, Spanned, Value,
};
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

#[derive(Clone, Copy)]
enum Setting {
    Rules,
    Data,
}

// A base a file got: the explicit dir (`None`: the file's own), and the entry that brought it into
// the chain of files without the setting.
#[derive(Clone)]
struct Inherited {
    base: Option<PathBuf>,
    from: usize,
    span: Range<usize>,
}

#[derive(Default)]
struct Loader {
    files: Vec<TomlFile>,
    dirs: Vec<PathBuf>,
    root_dir: PathBuf,
    canonical: HashMap<PathBuf, usize>,
    // per file, the explicit `rules` and `data` dirs it passes on: its own, else inherited
    explicit: Vec<[Option<PathBuf>; 2]>,
    // (from, to, entry span) of every include, rename and qualified child, in the order reached
    edges: Vec<(usize, usize, Range<usize>)>,
    // (file the diagnostic is in, diagnostic): grouped by file at the end, each file's in the order
    // found, as `config::parse` gives them
    diagnostics: Vec<(usize, Diagnostic)>,
}

pub(super) fn load(root: &Path) -> Result<Tree, Vec<Diagnostic>> {
    let source = fs::read_to_string(root).map_err(|error| {
        vec![Diagnostic {
            location: None,
            message: format!("{}: {error}", root.display()),
        }]
    })?;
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
        let toml = &self.files[at.file];
        locate(&toml.path, &toml.source, at.span.start)
    }

    pub(super) fn display_name(&self, file: usize) -> PathBuf {
        relative_to(&self.files[file].path, parent(&self.files[0].path))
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
        let config = match config::parse(&source) {
            Ok(config) => config,
            Err(errors) => {
                for error in errors {
                    let location = locate(&path, &source, error.span.start);
                    self.diagnostics
                        .push((index, at(location, error.to_string())));
                }
                Config {
                    settings: Settings::default(),
                    patches: Vec::new(),
                    composites: Vec::new(),
                    includes: Vec::new(),
                }
            }
        };
        let dir = parent(&path);
        let inherited = |setting: usize| from.and_then(|from| self.explicit[from][setting].clone());
        let base = |own: &Option<Spanned<PathBuf>>, setting| {
            own.as_ref()
                .map_or_else(|| inherited(setting), |own| Some(dir.join(&own.value)))
        };
        let explicit = [
            base(&config.settings.rules, 0),
            base(&config.settings.data, 1),
        ];
        let [rules_dir, data_dir] = explicit
            .clone()
            .map(|base| base.unwrap_or_else(|| dir.to_path_buf()));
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
        if let Err((dir, error)) = scan(&path, &mut HashSet::new(), &mut found) {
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

    // A file without its own setting passes on every base it got, so a conflict shows wherever an
    // `"@path"` resolves through it, however many files without the setting lie in between.
    fn bases(&mut self, setting: Setting) {
        let (name, index) = match setting {
            Setting::Rules => ("rules", 0),
            Setting::Data => ("data", 1),
        };
        let originates =
            |file: usize, loader: &Loader| file == 0 || loader.explicit_own(file, index);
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
                        base: self.explicit[from][index].clone(),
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
            if bases.len() < 2 || !uses(&self.files[file].config, setting) {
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
                setting: name,
                first: self.display(&self.files[first.from].path),
                second: self.display(&self.files[second.from].path),
            };
            self.link(second.from, second.span.clone(), error);
        }
    }

    fn explicit_own(&self, file: usize, index: usize) -> bool {
        let settings = &self.files[file].config.settings;
        [&settings.rules, &settings.data][index].is_some()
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
        let toml = &self.files[file];
        let location = locate(&toml.path, &toml.source, span.start);
        self.diagnostics
            .push((file, at(location, error.to_string())));
    }

    fn display(&self, path: &Path) -> PathBuf {
        relative(&normalize(path), &self.root_dir)
    }
}

fn uses(config: &Config, setting: Setting) -> bool {
    config
        .patches
        .iter()
        .flat_map(|patch| &patch.variants)
        .any(|variant| match setting {
            Setting::Rules => matches!(
                variant.locator,
                Locator::Signature {
                    signature: Signature::File { .. },
                    ..
                }
            ),
            Setting::Data => {
                matches!(
                    variant.content,
                    Content::Data(Value::File(_)) | Content::Asm(Value::File(_))
                ) || matches!(
                    variant.expect,
                    Some(Spanned {
                        value: Value::File(_),
                        ..
                    })
                )
            }
        })
}

// Every `*.toml` below `dir`, skipping names that start with `.`; symlinked directories are
// followed once each.
fn scan(
    dir: &Path,
    seen: &mut HashSet<PathBuf>,
    found: &mut Vec<PathBuf>,
) -> Result<(), (PathBuf, io::Error)> {
    let fail = |error| (dir.to_path_buf(), error);
    if !seen.insert(fs::canonicalize(io_path(dir)).map_err(fail)?) {
        return Ok(());
    }
    for entry in fs::read_dir(io_path(dir)).map_err(fail)? {
        let path = entry.map_err(fail)?.path();
        let hidden = path
            .file_name()
            .is_some_and(|name| name.as_encoded_bytes().starts_with(b"."));
        if hidden {
            continue;
        }
        if path.is_dir() {
            scan(&path, seen, found)?;
        } else if path.extension().is_some_and(|ext| ext == "toml") {
            found.push(path);
        }
    }
    Ok(())
}

fn same_dir(a: &Path, b: &Path) -> bool {
    let key = |path: &Path| fs::canonicalize(io_path(path)).unwrap_or_else(|_| normalize(path));
    key(a) == key(b)
}

fn parent(path: &Path) -> &Path {
    path.parent().unwrap_or(Path::new(""))
}

fn io_path(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

// Drops `.` and folds `x/..` only when `x` is a normal component.
fn normalize(path: &Path) -> PathBuf {
    let mut normal = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir
                if matches!(normal.components().next_back(), Some(Component::Normal(_))) =>
            {
                normal.pop();
            }
            other => normal.push(other),
        }
    }
    normal
}

// `path` relative to `base`, both normalised; `path` itself when `base` has a `..` past the
// common prefix.
fn relative(path: &Path, base: &Path) -> PathBuf {
    let path: Vec<_> = path.components().collect();
    let base: Vec<_> = base.components().collect();
    let common = path.iter().zip(&base).take_while(|(a, b)| a == b).count();
    if base[common..]
        .iter()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return path.iter().collect();
    }
    base[common..]
        .iter()
        .map(|_| Component::ParentDir)
        .chain(path[common..].iter().copied())
        .collect()
}

pub(super) fn relative_to(path: &Path, dir: &Path) -> PathBuf {
    relative(&normalize(path), &normalize(dir))
}
