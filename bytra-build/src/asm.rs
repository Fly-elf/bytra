use std::{
    env,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    process::Command,
};

use log::{debug, trace};
use object::{Object, ObjectSection, ObjectSymbol, SectionFlags, elf::SHF_ALLOC};

use crate::error::{AsmError, AsmErrorKind};

// Emitted after the stub: the section it lands in is the section the stub ended in.
const END_SYMBOL: &str = "__bytra_stub_end";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
pub(crate) enum Isa {
    Arm64,
    X86_64,
}

#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
pub(crate) fn llc_path() -> Result<PathBuf, AsmError> {
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
    let sysroot = rustc_output(&rustc, &["--print", "sysroot"])?;
    let host = match env::var("HOST") {
        Ok(host) => host,
        Err(_) => rustc_output(&rustc, &["-vV"])?
            .lines()
            .find_map(|line| line.strip_prefix("host:"))
            .map(|host| host.trim().to_owned())
            .filter(|host| !host.is_empty())
            .ok_or_else(|| {
                locate(format!(
                    "`{} -vV` printed no host",
                    Path::new(&rustc).display()
                ))
            })?,
    };
    let mut path = PathBuf::from(sysroot.trim());
    path.extend(["lib", "rustlib", &host, "bin", "llc"]);
    Ok(path)
}

fn rustc_output(rustc: &OsString, args: &[&str]) -> Result<String, AsmError> {
    let command = format!("{} {}", Path::new(rustc).display(), args.join(" "));
    let output = Command::new(rustc)
        .args(args)
        .output()
        .map_err(|error| locate(format!("cannot run `{command}`: {error}")))?;
    if !output.status.success() {
        return Err(locate(format!("`{command}` failed: {}", output.status)));
    }
    String::from_utf8(output.stdout)
        .map_err(|_| locate(format!("`{command}` printed invalid UTF-8")))
}

fn locate(reason: String) -> AsmError {
    AsmError {
        stub: None,
        kind: AsmErrorKind::Locate(reason),
    }
}

#[cfg_attr(not(test), expect(dead_code, reason = "skeleton"))]
pub(crate) fn assemble(
    llc: &Path,
    isa: Isa,
    stubs: &[&str],
) -> Result<Vec<Vec<u8>>, Vec<AsmError>> {
    if stubs.is_empty() {
        return Ok(vec![]);
    }
    let dir = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(error) => {
            let reason = format!("cannot create a temporary directory: {error}");
            return Err((0..stubs.len())
                .map(|stub| AsmError {
                    stub: Some(stub),
                    kind: AsmErrorKind::Run(reason.clone()),
                })
                .collect());
        }
    };
    let mut bytes = Vec::with_capacity(stubs.len());
    let mut errors = Vec::new();
    for (stub, source) in stubs.iter().enumerate() {
        match assemble_one(llc, isa, dir.path(), stub, source) {
            Ok(data) => bytes.push(data),
            Err(Failure::LlcMissing) => {
                return Err(vec![AsmError {
                    stub: None,
                    kind: AsmErrorKind::LlcMissing(llc.to_path_buf()),
                }]);
            }
            Err(Failure::Errors(kinds)) => errors.extend(kinds.into_iter().map(|kind| AsmError {
                stub: Some(stub),
                kind,
            })),
        }
    }
    if errors.is_empty() {
        Ok(bytes)
    } else {
        Err(errors)
    }
}

enum Failure {
    LlcMissing,
    Errors(Vec<AsmErrorKind>),
}

impl From<AsmErrorKind> for Failure {
    fn from(kind: AsmErrorKind) -> Self {
        Self::Errors(vec![kind])
    }
}

fn assemble_one(
    llc: &Path,
    isa: Isa,
    dir: &Path,
    stub: usize,
    source: &str,
) -> Result<Vec<u8>, Failure> {
    let module = ModuleAsm::new(isa, stub, source);
    trace!(
        "generated .ll for {isa:?} stub {stub}: {} bytes",
        module.text.len()
    );
    let ll = dir.join(format!("p{stub}.ll"));
    let object = dir.join(format!("p{stub}.o"));
    fs::write(&ll, &module.text)
        .map_err(|error| AsmErrorKind::Run(format!("cannot write `{}`: {error}", ll.display())))?;

    let mut command = Command::new(llc);
    command.arg("-filetype=obj");
    match isa {
        Isa::Arm64 => command.args(["-mtriple=aarch64-unknown-linux-gnu", "-mattr=+all"]),
        Isa::X86_64 => command.arg("-mtriple=x86_64-unknown-linux-gnu"),
    };
    command.arg("-o").arg(&object).arg(&ll);
    debug!("running {command:?}");

    let output = command.output().map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => Failure::LlcMissing,
        _ => AsmErrorKind::Run(format!("cannot run `{}`: {error}", llc.display())).into(),
    })?;
    debug!("llc exited with {}", output.status);
    if !output.status.success() {
        return Err(Failure::Errors(llc_errors(
            &module,
            &String::from_utf8_lossy(&output.stderr),
            &output.status.to_string(),
        )));
    }
    let object = fs::read(&object).map_err(|error| {
        AsmErrorKind::Run(format!("cannot read `{}`: {error}", object.display()))
    })?;
    extract(&object, stub).map_err(Failure::Errors)
}

struct ModuleAsm {
    text: String,
    lines: usize,
    // First module asm line (1-based) of the stub's own lines.
    first: usize,
    count: usize,
}

impl ModuleAsm {
    fn new(isa: Isa, stub: usize, source: &str) -> Self {
        let mut module = Self {
            text: String::new(),
            lines: 0,
            first: 0,
            count: 0,
        };
        module.push(&format!(".section .text.p{stub},\"ax\",@progbits"));
        if isa == Isa::X86_64 {
            module.push(".intel_syntax noprefix");
        }
        module.first = module.lines + 1;
        for line in source.lines() {
            module.push(line);
        }
        module.count = module.lines + 1 - module.first;
        module.push(&format!("{END_SYMBOL}:"));
        module
    }

    fn push(&mut self, line: &str) {
        self.text.push_str("module asm \"");
        for c in line.chars() {
            match c {
                '"' => self.text.push_str("\\22"),
                '\\' => self.text.push_str("\\5C"),
                c => self.text.push(c),
            }
        }
        self.text.push_str("\"\n");
        self.lines += 1;
    }

    // Module asm line → the stub's own 1-based line, if it is one of the stub's lines.
    fn stub_line(&self, line: usize) -> Option<usize> {
        (self.first..self.first + self.count)
            .contains(&line)
            .then(|| line - self.first + 1)
    }
}

fn llc_errors(module: &ModuleAsm, stderr: &str, status: &str) -> Vec<AsmErrorKind> {
    let mut errors = Vec::new();
    for line in stderr.lines() {
        let Some((line, column, message)) = parse_error(line) else {
            continue;
        };
        errors.push(match module.stub_line(line) {
            Some(line) => AsmErrorKind::Syntax {
                line,
                column,
                message: message.to_owned(),
            },
            None => AsmErrorKind::Run(message.to_owned()),
        });
    }
    if errors.is_empty() {
        let stderr = stderr.trim();
        errors.push(AsmErrorKind::Run(if stderr.is_empty() {
            format!("llc failed: {status}")
        } else {
            stderr.to_owned()
        }));
    }
    errors
}

// `<inline asm>:L:C: error: message` → (L, C, message).
fn parse_error(line: &str) -> Option<(usize, usize, &str)> {
    let rest = line.strip_prefix("<inline asm>:")?;
    let (line, rest) = rest.split_once(':')?;
    let (column, rest) = rest.split_once(':')?;
    let message = rest.strip_prefix(" error: ")?;
    Some((line.parse().ok()?, column.parse().ok()?, message))
}

fn extract(object: &[u8], stub: usize) -> Result<Vec<u8>, Vec<AsmErrorKind>> {
    let file = object::File::parse(object).map_err(|error| {
        vec![AsmErrorKind::Run(format!(
            "cannot read llc's object file: {error}"
        ))]
    })?;
    let section = file
        .section_by_name(&format!(".text.p{stub}"))
        .ok_or_else(|| {
            vec![AsmErrorKind::Run(
                "llc emitted no section for the stub".to_owned(),
            )]
        })?;
    let data = section.data().map_err(|error| {
        vec![AsmErrorKind::Run(format!(
            "cannot read the stub's bytes: {error}"
        ))]
    })?;

    let mut errors = Vec::new();
    if section.relocations().next().is_some() {
        errors.push(AsmErrorKind::Relocation);
    }
    let ends_inside = file
        .symbol_by_name(END_SYMBOL)
        .and_then(|symbol| symbol.section_index())
        == Some(section.index());
    let stray = file.sections().any(|other| {
        other.index() != section.index()
            && other.size() > 0
            && matches!(other.flags(), SectionFlags::Elf { sh_flags, .. } if sh_flags.contains(SHF_ALLOC))
    });
    if !ends_inside || stray {
        errors.push(AsmErrorKind::LeavesSection);
    }
    if errors.is_empty() && data.is_empty() {
        errors.push(AsmErrorKind::Empty);
    }

    if errors.is_empty() {
        Ok(data.to_vec())
    } else {
        Err(errors)
    }
}
