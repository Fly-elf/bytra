//! Builders for `Patch` values the way generated code makes them: a `Scope` with a compiled yara
//! rules blob, `Variant`s pointing at it, and `leaf`.
//!
//! ```ignore
//! let p = single(
//!     "disable-check",
//!     spec("{ de ad be ef }", &[0x90, 0x90])
//!         .area(Area::Places(&[Place::Segment("__TEXT")]))
//!         .offset(4),
//! );
//! ```
#![allow(dead_code, reason = "each test binary uses a part of the builders")]

use bytra::__private::{Area, Scope, Select, Variant, leaf};
use bytra::{Matches, Patch};

/// Rule identifier `single` and `Spec::variant` give the one rule of their scope.
pub const RULE: &str = "r0";

/// Serialized rules, one `rule <ident> { strings: $a = <pattern> condition: $a }` each.
pub fn blob(rules: &[(&str, &str)]) -> &'static [u8] {
    let mut compiler = yara_x::Compiler::new();
    for (ident, pattern) in rules {
        let source = format!("rule {ident} {{ strings: $a = {pattern} condition: $a }}");
        compiler
            .add_source(source.as_str())
            .expect("test rules compile");
    }
    Vec::leak(compiler.build().serialize().expect("test rules serialize"))
}

pub fn scope(select: Select, area: Area, rules: &[(&str, &str)]) -> &'static Scope {
    Box::leak(Box::new(Scope {
        select,
        area,
        rules: blob(rules),
    }))
}

/// A scope whose rules blob is not a valid serialized `Rules`.
pub fn corrupt_scope(select: Select) -> &'static Scope {
    Box::leak(Box::new(Scope {
        select,
        area: Area::Whole,
        rules: &[1, 2, 3, 4],
    }))
}

pub fn variant(scope: &'static Scope, rule: &'static str) -> Variant {
    Variant {
        scope,
        rule,
        offset: 0,
        data: &[0x90],
        matches: Matches::All,
        skip_unmatched: false,
    }
}

pub fn patch(name: &'static str, variants: Vec<Variant>) -> &'static Patch {
    Box::leak(Box::new(owned(name, variants)))
}

/// A `Patch` by value, for `Vec<Patch>` and `&Patch` arguments.
pub fn owned(name: &'static str, variants: Vec<Variant>) -> Patch {
    leaf(name, Vec::leak(variants))
}

/// One variant: a signature, the bytes to write and how to select where.
pub struct Spec {
    select: Select,
    area: Area,
    pattern: &'static str,
    offset: i64,
    data: &'static [u8],
    matches: Matches,
    skip_unmatched: bool,
}

/// A variant on every slice, whole slice, offset 0, `Matches::All`.
pub fn spec(pattern: &'static str, data: &'static [u8]) -> Spec {
    Spec {
        select: Select::Any,
        area: Area::Whole,
        pattern,
        offset: 0,
        data,
        matches: Matches::All,
        skip_unmatched: false,
    }
}

impl Spec {
    pub fn select(mut self, select: Select) -> Self {
        self.select = select;
        self
    }

    pub fn area(mut self, area: Area) -> Self {
        self.area = area;
        self
    }

    pub fn offset(mut self, offset: i64) -> Self {
        self.offset = offset;
        self
    }

    pub fn matches(mut self, matches: Matches) -> Self {
        self.matches = matches;
        self
    }

    pub fn skip_unmatched(mut self) -> Self {
        self.skip_unmatched = true;
        self
    }

    /// The variant over a scope of its own.
    pub fn variant(self) -> Variant {
        Variant {
            offset: self.offset,
            data: self.data,
            matches: self.matches,
            skip_unmatched: self.skip_unmatched,
            ..variant(scope(self.select, self.area, &[(RULE, self.pattern)]), RULE)
        }
    }
}

/// A patch of one variant.
pub fn single(name: &'static str, spec: Spec) -> &'static Patch {
    patch(name, vec![spec.variant()])
}
