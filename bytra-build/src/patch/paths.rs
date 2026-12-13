use std::{
    collections::HashSet,
    fs, io,
    path::{Component, Path, PathBuf},
};

// Every `*.toml` below `dir`, skipping names that start with `.`; symlinked directories are
// followed once each.
pub(super) fn toml_files_below(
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
            toml_files_below(&path, seen, found)?;
        } else if path.extension().is_some_and(|ext| ext == "toml") {
            found.push(path);
        }
    }
    Ok(())
}

pub(super) fn same_dir(a: &Path, b: &Path) -> bool {
    let key = |path: &Path| fs::canonicalize(io_path(path)).unwrap_or_else(|_| normalize(path));
    key(a) == key(b)
}

pub(super) fn parent(path: &Path) -> &Path {
    path.parent().unwrap_or(Path::new(""))
}

pub(super) fn io_path(path: &Path) -> &Path {
    if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    }
}

// Drops `.` and folds `x/..` only when `x` is a normal component.
pub(super) fn normalize(path: &Path) -> PathBuf {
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
pub(super) fn relative(path: &Path, base: &Path) -> PathBuf {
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
