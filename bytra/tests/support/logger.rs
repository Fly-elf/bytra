//! A process-wide `log` logger that records, per thread, what the crate logs.
//!
//! Tests run on parallel threads and `log` allows one logger per process, so each thread
//! records only while it is inside [`capture`]. Targets not starting with `bytra` (yara-x and
//! cranelift log through `log` too) are dropped.
//!
//! ```ignore
//! let (result, records) = capture(|| Patcher::target(&path).apply(patch));
//! assert_eq!(records[0].message, "patching ...");
//! ```
#![allow(dead_code, reason = "only some test binaries capture logs")]

use std::{cell::RefCell, sync::Once};

use log::{Level, LevelFilter, Log, Metadata, Record};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    pub level: Level,
    pub target: String,
    pub message: String,
}

thread_local! {
    static RECORDS: RefCell<Option<Vec<Captured>>> = const { RefCell::new(None) };
}

struct Capturing;

impl Log for Capturing {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target().starts_with("bytra")
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        RECORDS.with_borrow_mut(|records| {
            if let Some(records) = records {
                records.push(Captured {
                    level: record.level(),
                    target: record.target().to_owned(),
                    message: record.args().to_string(),
                });
            }
        });
    }

    fn flush(&self) {}
}

static LOGGER: Capturing = Capturing;
static INSTALL: Once = Once::new();

/// Runs `f` and returns its result with every `bytra*` record this thread logged meanwhile, at
/// any level.
pub fn capture<T>(f: impl FnOnce() -> T) -> (T, Vec<Captured>) {
    INSTALL.call_once(|| {
        log::set_logger(&LOGGER).expect("no other logger is installed");
        log::set_max_level(LevelFilter::Trace);
    });
    RECORDS.with_borrow_mut(|records| *records = Some(Vec::new()));
    let result = f();
    let records = RECORDS.with_borrow_mut(Option::take).unwrap_or_default();
    (result, records)
}
