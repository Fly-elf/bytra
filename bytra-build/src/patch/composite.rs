use std::collections::HashMap;

use super::Composite;
use super::Patch;
use super::failures::{Failures, at};
use super::place::Places;
use crate::config::{CompositeDef, Reference};
use crate::error::CompositeError;

#[derive(Clone, Copy)]
enum Target {
    Leaf(usize),
    Composite(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Pending,
    Open,
    Done,
}

struct Walk<'a> {
    places: Places<'a>,
    defs: &'a [CompositeDef],
    names: HashMap<&'a str, Target>,
    states: Vec<State>,
    leaves: Vec<Vec<usize>>,
    open: Vec<usize>,
}

// A cycle is reported once, at the entry that closes it; the members it cuts contribute no leaves.
pub(super) fn flatten(
    places: Places<'_>,
    defs: Vec<CompositeDef>,
    patches: &[Patch],
    failures: &mut Failures,
) -> Vec<Composite> {
    let names = patches
        .iter()
        .enumerate()
        .map(|(i, patch)| (patch.name.as_str(), Target::Leaf(i)))
        .chain(
            defs.iter()
                .enumerate()
                .map(|(i, def)| (def.name.value.as_str(), Target::Composite(i))),
        )
        .collect();
    let mut walk = Walk {
        places,
        defs: &defs,
        names,
        states: vec![State::Pending; defs.len()],
        leaves: vec![Vec::new(); defs.len()],
        open: Vec::new(),
    };
    for index in 0..defs.len() {
        walk.visit(index, failures);
    }
    let leaves = walk.leaves;
    defs.into_iter()
        .zip(leaves)
        .map(|(def, leaves)| Composite {
            location: places.value(&def.name.span),
            name: def.name.value,
            description: def.description,
            leaves,
        })
        .collect()
}

impl Walk<'_> {
    fn visit(&mut self, index: usize, failures: &mut Failures) {
        if self.states[index] != State::Pending {
            return;
        }
        self.states[index] = State::Open;
        self.open.push(index);
        let mut leaves: Vec<usize> = Vec::new();
        let mut add = |leaf: usize| {
            if !leaves.contains(&leaf) {
                leaves.push(leaf);
            }
        };
        for child in &self.defs[index].children {
            let location = self.places.value(&child.span);
            let Reference::Local(name) = &child.value else {
                todo!()
            };
            match self.names.get(name.as_str()).copied() {
                None => failures.push(at(
                    location,
                    CompositeError::UnknownPatch(name.clone()).to_string(),
                )),
                Some(Target::Leaf(leaf)) => add(leaf),
                Some(Target::Composite(inner)) if self.states[inner] == State::Open => {
                    let start = self.open.iter().position(|&i| i == inner).unwrap_or(0);
                    let path = self.open[start..]
                        .iter()
                        .chain([&inner])
                        .map(|&i| self.defs[i].name.value.clone())
                        .collect();
                    failures.push(at(location, CompositeError::Cycle(path).to_string()));
                }
                Some(Target::Composite(inner)) => {
                    self.visit(inner, failures);
                    self.leaves[inner].iter().copied().for_each(&mut add);
                }
            }
        }
        self.open.pop();
        self.states[index] = State::Done;
        self.leaves[index] = leaves;
    }
}
