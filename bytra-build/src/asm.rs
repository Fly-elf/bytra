use std::{
    collections::HashSet,
    env,
    ffi::OsString,
    io,
    ops::Range,
    path::{Path, PathBuf},
    process::Command,
};

use log::{debug, trace};
use object::{Object, ObjectSection, ObjectSymbol, SectionFlags, elf::SHF_ALLOC};

use crate::error::{AsmError, AsmErrorKind};

// Emitted after each stub: the section it lands in is the section the stub ended in.
const END_SYMBOL: &str = "__bytra_stub_end_";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(dead_code, reason = "skeleton")]
pub(crate) enum Isa {
    Arm64,
    X86_64,
}

#[expect(dead_code, reason = "skeleton")]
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

#[expect(dead_code, reason = "skeleton")]
pub(crate) fn assemble(
    llc: &Path,
    isa: Isa,
    stubs: &[&str],
) -> Result<Vec<Vec<u8>>, Vec<AsmError>> {
    if stubs.is_empty() {
        return Ok(vec![]);
    }
    let module = ModuleAsm::new(isa, stubs);
    trace!("generated .ll for {isa:?}: {} bytes", module.text.len());
    let object = run_llc(llc, isa, &module)?;
    extract(&object, stubs.len())
}

struct ModuleAsm {
    text: String,
    lines: usize,
    // Module asm lines (1-based) holding each stub's own lines.
    stubs: Vec<Range<usize>>,
}

impl ModuleAsm {
    fn new(isa: Isa, stubs: &[&str]) -> Self {
        let mut module = Self {
            text: String::new(),
            lines: 0,
            stubs: Vec::with_capacity(stubs.len()),
        };
        for (index, stub) in stubs.iter().enumerate() {
            module.push(&format!(".section .text.p{index},\"ax\",@progbits"));
            if isa == Isa::X86_64 {
                module.push(".intel_syntax noprefix");
            }
            let start = module.lines + 1;
            for line in stub.lines() {
                module.push(line);
            }
            module.stubs.push(start..module.lines + 1);
            module.push(&format!("{END_SYMBOL}{index}:"));
        }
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

    fn stub_at(&self, line: usize) -> Option<(usize, usize)> {
        self.stubs
            .iter()
            .position(|range| range.contains(&line))
            .map(|stub| (stub, line - self.stubs[stub].start + 1))
    }
}

fn run_llc(llc: &Path, isa: Isa, module: &ModuleAsm) -> Result<Vec<u8>, Vec<AsmError>> {
    let dir = tempfile::tempdir()
        .map_err(|error| vec![run(format!("cannot create a temporary directory: {error}"))])?;
    let source = dir.path().join("stubs.ll");
    let object = dir.path().join("stubs.o");
    std::fs::write(&source, &module.text)
        .map_err(|error| vec![run(format!("cannot write `{}`: {error}", source.display()))])?;

    let mut command = Command::new(llc);
    command.arg("-filetype=obj");
    match isa {
        Isa::Arm64 => command.args(["-mtriple=aarch64-unknown-linux-gnu", "-mattr=+all"]),
        Isa::X86_64 => command.arg("-mtriple=x86_64-unknown-linux-gnu"),
    };
    command.arg("-o").arg(&object).arg(&source);
    debug!("running {command:?}");

    let output = command.output().map_err(|error| {
        vec![match error.kind() {
            io::ErrorKind::NotFound => AsmError {
                stub: None,
                kind: AsmErrorKind::LlcMissing(llc.to_path_buf()),
            },
            _ => run(format!("cannot run `{}`: {error}", llc.display())),
        }]
    })?;
    debug!("llc exited with {}", output.status);
    if !output.status.success() {
        return Err(llc_errors(
            module,
            &String::from_utf8_lossy(&output.stderr),
            &output.status.to_string(),
        ));
    }
    std::fs::read(&object)
        .map_err(|error| vec![run(format!("cannot read `{}`: {error}", object.display()))])
}

fn llc_errors(module: &ModuleAsm, stderr: &str, status: &str) -> Vec<AsmError> {
    let mut errors = Vec::new();
    for line in stderr.lines() {
        let Some((line, column, message)) = parse_error(line) else {
            continue;
        };
        errors.push(match module.stub_at(line) {
            Some((stub, line)) => AsmError {
                stub: Some(stub),
                kind: AsmErrorKind::Syntax {
                    line,
                    column,
                    message: message.to_owned(),
                },
            },
            None => run(message.to_owned()),
        });
    }
    if errors.is_empty() {
        let stderr = stderr.trim();
        errors.push(run(if stderr.is_empty() {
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

fn extract(object: &[u8], count: usize) -> Result<Vec<Vec<u8>>, Vec<AsmError>> {
    let file = object::File::parse(object)
        .map_err(|error| vec![run(format!("cannot read llc's object file: {error}"))])?;
    let mut errors = Vec::new();
    let mut bytes = Vec::with_capacity(count);
    let mut blamed = HashSet::new();

    for stub in 0..count {
        let Some(section) = file.section_by_name(&format!(".text.p{stub}")) else {
            errors.push(run(format!("llc emitted no section for stub {stub}")));
            continue;
        };
        blamed.insert(section.index());
        let at = |kind| AsmError {
            stub: Some(stub),
            kind,
        };
        let mut failed = false;
        if section.relocations().next().is_some() {
            errors.push(at(AsmErrorKind::Relocation));
            failed = true;
        }
        let end = file
            .symbol_by_name(&format!("{END_SYMBOL}{stub}"))
            .and_then(|symbol| symbol.section_index());
        if end != Some(section.index()) {
            blamed.extend(end);
            errors.push(at(AsmErrorKind::LeavesSection));
            failed = true;
        }
        match section.data() {
            Ok([]) => {
                if !failed {
                    errors.push(at(AsmErrorKind::Empty));
                }
            }
            Ok(data) => bytes.push(data.to_vec()),
            Err(error) => errors.push(run(format!("cannot read stub {stub}'s bytes: {error}"))),
        }
    }

    let stray = file.sections().any(|section| {
        !blamed.contains(&section.index())
            && section.size() > 0
            && matches!(section.flags(), SectionFlags::Elf { sh_flags, .. } if sh_flags.contains(SHF_ALLOC))
    });
    if stray {
        errors.push(AsmError {
            stub: None,
            kind: AsmErrorKind::LeavesSection,
        });
    }

    if errors.is_empty() {
        Ok(bytes)
    } else {
        Err(errors)
    }
}

fn run(reason: String) -> AsmError {
    AsmError {
        stub: None,
        kind: AsmErrorKind::Run(reason),
    }
}
