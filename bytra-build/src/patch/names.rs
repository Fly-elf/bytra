use std::{
    collections::{HashMap, HashSet},
    ops::Range,
    path::Path,
};

use super::failures::Failures;
use super::paths::{parent, relative_to};
use super::tree::{At, Tree};
use crate::config::{Include, Reference};
use crate::diagnostic::Diagnostic;
use crate::error::{CompositeError, LinkError};

pub(super) struct Resolution {
    pub(super) leaves: Vec<Leaf>,
    pub(super) composites: Vec<Group>,
}

pub(super) struct Leaf {
    pub(super) file: usize,
    pub(super) index: usize,
    pub(super) name: String,
    pub(super) public: bool,
    pub(super) at: At,
}

pub(super) struct Group {
    pub(super) file: usize,
    pub(super) index: usize,
    pub(super) name: String,
    pub(super) at: At,
    pub(super) leaves: Vec<usize>,
}

// (file, index in its config): leaves and composites are indexed apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Id {
    Leaf(usize, usize),
    Composite(usize, usize),
}

impl Id {
    fn file(self) -> usize {
        match self {
            Id::Leaf(file, _) | Id::Composite(file, _) => file,
        }
    }
}

struct Named {
    name: String,
    id: Id,
    at: At,
}

// A file's visible set: one identity may show under several names, a name names one identity.
#[derive(Default)]
struct Visible {
    list: Vec<Named>,
    names: HashMap<String, usize>,
}

impl Visible {
    fn get(&self, name: &str) -> Option<Id> {
        self.names.get(name).map(|&index| self.list[index].id)
    }
}

struct Candidate {
    name: String,
    id: Id,
    at: At,
    // the `file.toml::name` that imports this identity under another name
    hint: String,
    entry: At,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Open,
    Done,
}

struct Resolver<'a> {
    tree: &'a Tree,
    failures: &'a mut Failures,
    sets: Vec<Option<Visible>>,
    states: HashMap<(usize, usize), State>,
    flat: HashMap<(usize, usize), Vec<(usize, usize)>>,
    open: Vec<(usize, usize)>,
}

// Leaves in `Resolution` order, indexed by identity.
#[derive(Default)]
struct Leaves {
    list: Vec<Leaf>,
    indices: HashMap<(usize, usize), usize>,
}

// Identity → (include entry, new name, rename key).
type Renames = HashMap<Id, (usize, String, At)>;

pub(super) fn resolve(tree: &Tree, failures: &mut Failures) -> Resolution {
    let mut resolver = Resolver {
        tree,
        failures,
        sets: (0..tree.files.len()).map(|_| None).collect(),
        states: HashMap::new(),
        flat: HashMap::new(),
        open: Vec::new(),
    };
    resolver.visible(0);
    let mut leaves = Leaves::default();
    let mut composites = resolver.root(&mut leaves);
    for group in &mut composites {
        group.leaves = resolver.members(group.file, group.index, &mut leaves);
    }
    Resolution {
        leaves: leaves.list,
        composites,
    }
}

impl Resolver<'_> {
    // Each identity of the root's visible set once: leaves as public leaves, composites as groups
    // still without members.
    fn root(&self, leaves: &mut Leaves) -> Vec<Group> {
        let mut groups = Vec::new();
        let mut seen = HashSet::new();
        for named in &self.sets[0]
            .as_ref()
            .expect("the root set is resolved")
            .list
        {
            if !seen.insert(named.id) {
                continue;
            }
            match named.id {
                Id::Leaf(file, index) => {
                    leaves.indices.insert((file, index), leaves.list.len());
                    leaves.list.push(Leaf {
                        file,
                        index,
                        name: named.name.clone(),
                        public: true,
                        at: named.at.clone(),
                    });
                }
                Id::Composite(file, index) => groups.push(Group {
                    file,
                    index,
                    name: named.name.clone(),
                    at: named.at.clone(),
                    leaves: Vec::new(),
                }),
            }
        }
        groups
    }

    // A composite's leaves as indices into `leaves`; one the root doesn't see is added, not
    // public, as `file.toml::name`.
    fn members(&mut self, file: usize, index: usize, leaves: &mut Leaves) -> Vec<usize> {
        self.flatten(file, index);
        let tree = self.tree;
        self.flat[&(file, index)]
            .iter()
            .map(|&(leaf_file, leaf)| {
                *leaves.indices.entry((leaf_file, leaf)).or_insert_with(|| {
                    let def = &tree.files[leaf_file].config.patches[leaf];
                    leaves.list.push(Leaf {
                        file: leaf_file,
                        index: leaf,
                        name: format!(
                            "{}::{}",
                            tree.display_name(leaf_file).display(),
                            def.name.value
                        ),
                        public: false,
                        at: At::new(leaf_file, &def.name.span),
                    });
                    leaves.list.len() - 1
                })
            })
            .collect()
    }

    fn visible(&mut self, file: usize) {
        if self.sets[file].is_some() {
            return;
        }
        for &target in self.tree.files[file].includes.iter().flatten() {
            self.visible(target);
        }
        let candidates = self.candidates(file);
        self.sets[file] = Some(self.admit(candidates));
    }

    // Own patches and composites first, then each include entry's names in entry order.
    fn candidates(&mut self, file: usize) -> Vec<Candidate> {
        let tree = self.tree;
        let toml = &tree.files[file];
        let mut candidates = self.own(file);
        let renames = self.renames(file);
        let dir = parent(&toml.path);
        for (entry, include) in toml.config.includes.iter().enumerate() {
            match include {
                Include::Path(path) => {
                    let entry_at = At::new(file, &path.span);
                    for &target in &toml.includes[entry] {
                        candidates.extend(self.included(target, dir, &renames, &entry_at));
                    }
                }
                Include::Rename { name, target } => {
                    let Some((id, _)) = renames.iter().find(|(_, (e, ..))| *e == entry) else {
                        continue;
                    };
                    let at = At::new(file, &name.span);
                    candidates.push(Candidate {
                        name: name.value.clone(),
                        id: *id,
                        at: at.clone(),
                        hint: format!("{}::{}", target.value.file.display(), target.value.name),
                        entry: at,
                    });
                }
            }
        }
        candidates
    }

    fn own(&self, file: usize) -> Vec<Candidate> {
        let config = &self.tree.files[file].config;
        let own = |id: Id, span: &Range<usize>, name: &str| {
            let at = At::new(file, span);
            Candidate {
                name: name.to_owned(),
                id,
                at: at.clone(),
                hint: name.to_owned(),
                entry: at,
            }
        };
        config
            .patches
            .iter()
            .enumerate()
            .map(|(index, def)| own(Id::Leaf(file, index), &def.name.span, &def.name.value))
            .chain(config.composites.iter().enumerate().map(|(index, def)| {
                own(Id::Composite(file, index), &def.name.span, &def.name.value)
            }))
            .collect()
    }

    // The names `target`'s set shows through a path include at `entry`, renames applied.
    fn included<'s>(
        &'s self,
        target: usize,
        dir: &Path,
        renames: &'s Renames,
        entry: &'s At,
    ) -> impl Iterator<Item = Candidate> + 's {
        let target_path = relative_to(&self.tree.files[target].path, dir);
        let set = self.sets[target]
            .as_ref()
            .expect("included sets come first");
        set.list.iter().map(move |named| {
            let (name, at) = match renames.get(&named.id) {
                Some((_, name, at)) => (name.clone(), at.clone()),
                None => (named.name.clone(), named.at.clone()),
            };
            Candidate {
                name,
                id: named.id,
                at,
                hint: format!("{}::{}", target_path.display(), named.name),
                entry: entry.clone(),
            }
        })
    }

    // The first identity to claim a name keeps it; a clash is reported once per name.
    fn admit(&mut self, candidates: Vec<Candidate>) -> Visible {
        let tree = self.tree;
        let mut set = Visible::default();
        let mut clashed = HashSet::new();
        for candidate in candidates {
            match set.names.get(&candidate.name) {
                Some(&index) if set.list[index].id == candidate.id => {}
                Some(&index) => {
                    if clashed.insert(candidate.name.clone()) {
                        let error = LinkError::Clash {
                            first: tree.display_name(set.list[index].id.file()),
                            second: tree.display_name(candidate.id.file()),
                            hint: candidate.hint,
                            name: candidate.name,
                        };
                        self.link(&candidate.entry, error.to_string());
                    }
                }
                None => {
                    set.names.insert(candidate.name.clone(), set.list.len());
                    set.list.push(Named {
                        name: candidate.name,
                        id: candidate.id,
                        at: candidate.at,
                    });
                }
            }
        }
        set
    }

    // Identity → (include entry, new name, rename key) for each valid rename of `file`.
    fn renames(&mut self, file: usize) -> Renames {
        let tree = self.tree;
        let toml = &tree.files[file];
        let mut renames = Renames::new();
        for (entry, include) in toml.config.includes.iter().enumerate() {
            let Include::Rename { name, target } = include else {
                continue;
            };
            let target_file = toml.includes[entry][0];
            let found = self.sets[target_file]
                .as_ref()
                .and_then(|set| set.get(&target.value.name));
            let Some(id) = found else {
                let error = LinkError::UnknownIn {
                    file: tree.display_name(target_file),
                    name: target.value.name.clone(),
                };
                let at = At::new(file, &target.span);
                self.link(&at, error.to_string());
                continue;
            };
            let key = At::new(file, &name.span);
            if let Some((_, first, _)) = renames.get(&id) {
                let error = LinkError::RenamedTwice {
                    file: tree.display_name(id.file()),
                    name: self.def_name(id).to_owned(),
                    first: first.clone(),
                    second: name.value.clone(),
                };
                self.link(&key, error.to_string());
                continue;
            }
            renames.insert(id, (entry, name.value.clone(), key));
        }
        renames
    }

    // Distinct leaves of a composite in first-reached order; a cycle is reported once, at the
    // entry that closes it, and the members it cuts contribute no leaves.
    fn flatten(&mut self, file: usize, index: usize) {
        if self.states.contains_key(&(file, index)) {
            return;
        }
        self.states.insert((file, index), State::Open);
        self.open.push((file, index));
        let tree = self.tree;
        let mut leaves: Vec<(usize, usize)> = Vec::new();
        let mut add = |leaf: (usize, usize)| {
            if !leaves.contains(&leaf) {
                leaves.push(leaf);
            }
        };
        for (child, def) in tree.files[file].config.composites[index]
            .children
            .iter()
            .enumerate()
        {
            let (set_file, name) = match &def.value {
                Reference::Local(name) => (file, name),
                Reference::Qualified(qualified) => (
                    tree.files[file].references[index][child]
                        .expect("the tree loads every qualified child"),
                    &qualified.name,
                ),
            };
            self.visible(set_file);
            let at = At::new(file, &def.span);
            match self.sets[set_file].as_ref().and_then(|set| set.get(name)) {
                None => {
                    let message = match &def.value {
                        Reference::Local(_) => {
                            CompositeError::UnknownPatch(name.clone()).to_string()
                        }
                        Reference::Qualified(_) => LinkError::UnknownIn {
                            file: tree.display_name(set_file),
                            name: name.clone(),
                        }
                        .to_string(),
                    };
                    self.link(&at, message);
                }
                Some(Id::Leaf(leaf_file, leaf)) => add((leaf_file, leaf)),
                Some(Id::Composite(inner_file, inner))
                    if self.states.get(&(inner_file, inner)) == Some(&State::Open) =>
                {
                    let path = self.cycle((inner_file, inner));
                    self.link(&at, CompositeError::Cycle(path).to_string());
                }
                Some(Id::Composite(inner_file, inner)) => {
                    self.flatten(inner_file, inner);
                    self.flat[&(inner_file, inner)]
                        .iter()
                        .copied()
                        .for_each(&mut add);
                }
            }
        }
        self.open.pop();
        self.states.insert((file, index), State::Done);
        self.flat.insert((file, index), leaves);
    }

    // Names of the open composites from `closing` on, then `closing` again.
    fn cycle(&self, closing: (usize, usize)) -> Vec<String> {
        let start = self
            .open
            .iter()
            .position(|&open| open == closing)
            .unwrap_or(0);
        self.open[start..]
            .iter()
            .chain([&closing])
            .map(|&(f, c)| self.tree.files[f].config.composites[c].name.value.clone())
            .collect()
    }

    fn def_name(&self, id: Id) -> &str {
        let config = &self.tree.files[id.file()].config;
        match id {
            Id::Leaf(_, index) => &config.patches[index].name.value,
            Id::Composite(_, index) => &config.composites[index].name.value,
        }
    }

    fn link(&mut self, at: &At, message: String) {
        self.failures
            .push(Diagnostic::at(self.tree.locate(at), message));
    }
}
