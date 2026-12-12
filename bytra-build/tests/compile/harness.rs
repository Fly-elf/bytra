//! A fake crate on disk and a child process that calls `compile` the way a build script does.
//!
//! `compile` reads `OUT_DIR` from the environment and prints `cargo::` lines on stdout, both
//! process-wide: running it in a child keeps tests parallel and lets the parent read its stdout.
//! The logger is process-wide too: the child installs one and writes the records to `report/`.

use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
};

use log::{Level, LevelFilter, Log, Metadata};
use tempfile::TempDir;

const CHILD_TEST: &str = "harness::child";
const PATH_VAR: &str = "BYTRA_BUILD_TEST_COMPILE_PATH";
const REPORT_VAR: &str = "BYTRA_BUILD_TEST_COMPILE_REPORT";
/// Cranelift logs through `log` too: only the crate's own records are kept.
const LOG_TARGET: &str = "bytra_build";
/// Separates records in `report/log`: a message may span lines.
const RECORD_END: char = '\0';

pub const CONFIG: &str = "patches.toml";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// One patch, any slice, whole slice.
pub const MINIMAL: &str = "[p]\nsignature = \"90 90\"\ndata = \"90\"\n";

/// The build script side of `compile`: runs only when a parent test spawns it.
#[test]
#[ignore = "runs only as the child process of a compile test"]
fn child() {
    let (Some(path), Some(report)) = (env::var_os(PATH_VAR), env::var_os(REPORT_VAR)) else {
        println!("skipped: not started by a compile test, nothing to compile");
        return;
    };
    let report = PathBuf::from(report);
    log::set_logger(&CAPTURE).expect("the only logger of the child");
    log::set_max_level(LevelFilter::Trace);
    let result = bytra_build::compile(PathBuf::from(path));
    let records = CAPTURE.0.lock().unwrap().concat();
    fs::write(report.join("log"), records).unwrap();
    match result {
        Ok(()) => fs::write(report.join("ok"), "").unwrap(),
        Err(error) => {
            fs::write(report.join("display"), error.to_string()).unwrap();
            fs::write(report.join("debug"), format!("{error:?}")).unwrap();
        }
    }
}

static CAPTURE: Capture = Capture(Mutex::new(Vec::new()));

/// Keeps every record of the crate as `level \t message` + `RECORD_END`.
struct Capture(Mutex<Vec<String>>);

impl Log for Capture {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target().starts_with(LOG_TARGET)
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            let line = format!("{}\t{}{RECORD_END}", record.level(), record.args());
            self.0.lock().unwrap().push(line);
        }
    }

    fn flush(&self) {}
}

/// A temp dir holding `crate/` (the build script's working directory), `out/` (`OUT_DIR`) and
/// `report/` (the child's result).
pub struct Crate {
    dir: TempDir,
}

/// What a child run of `compile` produced.
pub struct Outcome {
    pub error: Option<Failure>,
    /// `cargo:` lines of the child's stdout, in order.
    pub cargo_lines: Vec<String>,
    /// The crate's log records, in emission order.
    pub log: Vec<Record>,
}

/// One log record of the crate.
#[derive(Debug)]
pub struct Record {
    pub level: Level,
    pub message: String,
}

/// `Display` and `Debug` of the returned `Error`.
pub struct Failure {
    pub display: String,
    pub debug: String,
}

pub enum OutDir<'a> {
    Default,
    Unset,
    At(&'a Path),
}

impl Crate {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        for sub in ["crate", "out", "report"] {
            fs::create_dir(dir.path().join(sub)).expect("temp subdir");
        }
        Self { dir }
    }

    /// A crate whose `patches.toml` holds `config`.
    pub fn with_config(config: &str) -> Self {
        let krate = Self::new();
        krate.write(CONFIG, config);
        krate
    }

    pub fn temp(&self) -> &Path {
        self.dir.path()
    }

    pub fn root(&self) -> PathBuf {
        self.temp().join("crate")
    }

    pub fn out_dir(&self) -> PathBuf {
        self.temp().join("out")
    }

    pub fn bytra_dir(&self) -> PathBuf {
        self.out_dir().join("bytra")
    }

    /// Writes `contents` at `rel` under the crate root.
    pub fn write(&self, rel: &str, contents: &str) {
        let path = self.root().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("config dir");
        }
        fs::write(path, contents).expect("write config");
    }

    /// `compile(path)` with `OUT_DIR` = `out/`.
    pub fn compile(&self, path: impl AsRef<Path>) -> Outcome {
        self.compile_with(path, OutDir::Default)
    }

    pub fn compile_with(&self, path: impl AsRef<Path>, out_dir: OutDir<'_>) -> Outcome {
        let report = self.temp().join("report");
        for name in ["ok", "display", "debug", "log"] {
            let _ = fs::remove_file(report.join(name));
        }
        let mut command = Command::new(env::current_exe().expect("test binary path"));
        command
            .args([CHILD_TEST, "--exact", "--ignored", "--nocapture", "--quiet"])
            .args(["--test-threads", "1"])
            .current_dir(self.root())
            .env(PATH_VAR, path.as_ref())
            .env(REPORT_VAR, &report)
            .env_remove("OUT_DIR");
        match out_dir {
            OutDir::Default => command.env("OUT_DIR", self.out_dir()),
            OutDir::Unset => &mut command,
            OutDir::At(dir) => command.env("OUT_DIR", dir),
        };
        let output = command.output().expect("spawn the child test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "child failed ({}):\n--- stdout\n{stdout}\n--- stderr\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let cargo_lines = stdout
            .lines()
            .filter_map(|line| line.find("cargo:").map(|at| line[at..].to_owned()))
            .collect();
        let log = fs::read_to_string(report.join("log"))
            .expect("child wrote its log")
            .split_terminator(RECORD_END)
            .map(|record| {
                let (level, message) = record.split_once('\t').expect("level and message");
                Record {
                    level: level.parse().expect("a log level"),
                    message: message.to_owned(),
                }
            })
            .collect();
        let error = if report.join("ok").exists() {
            None
        } else {
            Some(Failure {
                display: fs::read_to_string(report.join("display")).expect("child reported"),
                debug: fs::read_to_string(report.join("debug")).expect("child reported"),
            })
        };
        Outcome {
            error,
            cargo_lines,
            log,
        }
    }

    /// `$OUT_DIR/bytra/patches.rs`.
    pub fn generated(&self) -> String {
        fs::read_to_string(self.bytra_dir().join("patches.rs")).expect("generated module")
    }

    /// File names directly inside `dir`.
    pub fn entries(dir: &Path) -> BTreeSet<String> {
        fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| entry.expect("dir entry").file_name().into_string().unwrap())
            .collect()
    }

    /// Identifiers of the rules in `$OUT_DIR/bytra/<rules_file>` that match `data`.
    pub fn matching_rules(&self, rules_file: &str, data: &[u8]) -> BTreeSet<String> {
        let blob = fs::read(self.bytra_dir().join(rules_file)).expect("rules file");
        let rules = yara_x::Rules::deserialize(&blob).expect("the blob loads in yara-x");
        let mut scanner = yara_x::Scanner::new(&rules);
        let results = scanner.scan(data).expect("scan");
        results
            .matching_rules()
            .map(|rule| rule.identifier().to_owned())
            .collect()
    }
}

impl Outcome {
    pub fn unwrap_ok(&self) {
        if let Some(failure) = &self.error {
            panic!("expected Ok, got:\n{}", failure.display);
        }
    }

    pub fn unwrap_err(&self) -> &Failure {
        self.error.as_ref().expect("expected an Error, got Ok")
    }

    /// Messages of the crate's `info` records, in order.
    pub fn info_lines(&self) -> Vec<&str> {
        self.log
            .iter()
            .filter(|record| record.level == Level::Info)
            .map(|record| record.message.as_str())
            .collect()
    }

    /// The `cargo::rerun-if-changed=` values, in order.
    pub fn rerun(&self) -> Vec<&str> {
        self.cargo_lines
            .iter()
            .filter_map(|line| line.strip_prefix("cargo::rerun-if-changed="))
            .collect()
    }
}

impl Failure {
    pub fn lines(&self) -> Vec<&str> {
        self.display.split('\n').collect()
    }
}

/// `src` without whitespace and without the trailing commas a formatter adds before a closing
/// delimiter: formatting-independent substring checks.
pub fn squeeze(src: &str) -> String {
    let squeezed: String = src.split_whitespace().collect();
    squeezed
        .replace(",)", ")")
        .replace(",]", "]")
        .replace(",}", "}")
}

/// Every string literal of `squeezed` that follows `prefix` (e.g. `rule:"`), in order.
pub fn quoted_after<'a>(squeezed: &'a str, prefix: &str) -> Vec<&'a str> {
    squeezed
        .match_indices(prefix)
        .map(|(at, _)| {
            let rest = &squeezed[at + prefix.len()..];
            &rest[..rest.find('"').expect("closing quote")]
        })
        .collect()
}
