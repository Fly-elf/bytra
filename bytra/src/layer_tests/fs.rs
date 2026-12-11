use std::{
    fs as stdfs, io,
    path::{Path, PathBuf},
};

use tempfile::TempDir;

use crate::fs::{Map, Staged, write};

fn file(dir: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.path().join(name);
    stdfs::write(&path, bytes).unwrap();
    path
}

fn read(path: &Path) -> Vec<u8> {
    stdfs::read(path).unwrap()
}

fn entries(dir: &TempDir) -> Vec<String> {
    let mut names: Vec<_> = stdfs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn map_exposes_the_file_bytes() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "in.bin", b"hello mapped world");
    let map = Map::open(&path).unwrap();
    assert_eq!(&*map, b"hello mapped world");
}

#[test]
fn map_of_an_empty_file_is_an_empty_slice() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "empty.bin", b"");
    let map = Map::open(&path).unwrap();
    assert!(map.is_empty());
}

#[test]
fn map_exposes_a_multi_page_file_in_full() {
    let dir = TempDir::new().unwrap();
    let bytes: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let path = file(&dir, "big.bin", &bytes);
    let map = Map::open(&path).unwrap();
    assert_eq!(map.len(), bytes.len());
    assert_eq!(&*map, &bytes[..]);
}

#[test]
fn map_of_a_missing_file_is_not_found() {
    let dir = TempDir::new().unwrap();
    let err = Map::open(&dir.path().join("missing")).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
}

#[test]
fn map_stays_readable_after_a_new_open_of_the_same_file() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "in.bin", b"abcdef");
    let first = Map::open(&path).unwrap();
    let second = Map::open(&path).unwrap();
    assert_eq!(&*first, &*second);
}

#[test]
fn staged_path_holds_a_copy_of_the_source() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"source bytes");
    let staged = Staged::create(&src, &dir.path().join("out.bin")).unwrap();
    assert_eq!(read(staged.path()), b"source bytes");
}

#[test]
fn staged_path_is_beside_out_and_is_not_out() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"x");
    let out = dir.path().join("out.bin");
    let staged = Staged::create(&src, &out).unwrap();
    assert_eq!(staged.path().parent(), out.parent());
    assert_ne!(staged.path(), out);
    assert_ne!(staged.path(), src);
}

#[test]
fn staged_create_does_not_create_out() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"x");
    let out = dir.path().join("out.bin");
    let _staged = Staged::create(&src, &out).unwrap();
    assert!(!out.exists());
}

#[test]
fn staged_create_leaves_the_source_untouched() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"source bytes");
    let _staged = Staged::create(&src, &dir.path().join("out.bin")).unwrap();
    assert_eq!(read(&src), b"source bytes");
}

#[test]
fn staged_commit_produces_out_with_the_staged_bytes() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"source bytes");
    let out = dir.path().join("out.bin");
    Staged::create(&src, &out).unwrap().commit().unwrap();
    assert_eq!(read(&out), b"source bytes");
}

#[test]
fn staged_commit_replaces_an_existing_out() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"new");
    let out = file(&dir, "out.bin", b"old and longer contents");
    Staged::create(&src, &out).unwrap().commit().unwrap();
    assert_eq!(read(&out), b"new");
}

#[test]
fn staged_commit_of_an_empty_source_gives_an_empty_out() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"");
    let out = dir.path().join("out.bin");
    Staged::create(&src, &out).unwrap().commit().unwrap();
    assert_eq!(read(&out), b"");
}

#[test]
fn staged_commit_leaves_no_temporary_file_behind() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"x");
    let out = dir.path().join("out.bin");
    let staged = Staged::create(&src, &out).unwrap();
    let temp = staged.path().to_owned();
    staged.commit().unwrap();
    assert!(!temp.exists());
    assert_eq!(entries(&dir), ["out.bin", "src.bin"]);
}

#[test]
fn staged_commit_keeps_the_source_untouched() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"source bytes");
    let out = dir.path().join("out.bin");
    Staged::create(&src, &out).unwrap().commit().unwrap();
    assert_eq!(read(&src), b"source bytes");
}

#[test]
fn writing_to_the_staged_copy_does_not_change_the_source() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"0123456789");
    let out = dir.path().join("out.bin");
    let staged = Staged::create(&src, &out).unwrap();
    write(staged.path(), &[(2, b"AB")]).unwrap();
    assert_eq!(read(&src), b"0123456789");
    staged.commit().unwrap();
    assert_eq!(read(&out), b"01AB456789");
    assert_eq!(read(&src), b"0123456789");
}

#[test]
fn staged_dropped_without_commit_removes_the_temporary_file() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"x");
    let out = dir.path().join("out.bin");
    let staged = Staged::create(&src, &out).unwrap();
    let temp = staged.path().to_owned();
    assert!(temp.exists());
    drop(staged);
    assert!(!temp.exists());
    assert!(!out.exists());
    assert_eq!(entries(&dir), ["src.bin"]);
}

#[test]
fn staged_dropped_without_commit_leaves_an_existing_out_alone() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"new");
    let out = file(&dir, "out.bin", b"old");
    drop(Staged::create(&src, &out).unwrap());
    assert_eq!(read(&out), b"old");
    assert_eq!(entries(&dir), ["out.bin", "src.bin"]);
}

#[test]
fn staged_create_fails_when_the_source_is_missing() {
    let dir = TempDir::new().unwrap();
    let err = Staged::create(&dir.path().join("missing"), &dir.path().join("out.bin"))
        .err()
        .unwrap();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert_eq!(entries(&dir), Vec::<String>::new());
}

#[test]
fn staged_create_fails_when_the_out_directory_is_missing() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"x");
    let out = dir.path().join("no-such-dir").join("out.bin");
    let err = Staged::create(&src, &out).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
}

#[test]
fn staged_commit_fails_when_out_is_a_directory() {
    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"x");
    let out = dir.path().join("out");
    stdfs::create_dir(&out).unwrap();
    let staged = Staged::create(&src, &out).unwrap();
    assert!(staged.commit().is_err());
    assert!(out.is_dir());
}

#[test]
fn staged_with_a_bare_file_name_stages_in_the_current_directory() {
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = stdfs::remove_file(&self.0);
        }
    }

    let dir = TempDir::new().unwrap();
    let src = file(&dir, "src.bin", b"bare");
    let out = PathBuf::from(format!("bytra-fs-layer-test-{}.bin", std::process::id()));
    let _cleanup = Cleanup(out.clone());
    let staged = Staged::create(&src, &out).unwrap();
    assert_eq!(
        staged.path().parent().unwrap(),
        std::env::current_dir().unwrap()
    );
    staged.commit().unwrap();
    assert_eq!(read(&out), b"bare");
}

#[test]
fn write_stores_bytes_at_the_given_offsets() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "t.bin", b"0123456789");
    write(&path, &[(0, b"AB"), (5, b"xyz")]).unwrap();
    assert_eq!(read(&path), b"AB234xyz89");
}

#[test]
fn write_does_not_truncate_the_file() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "t.bin", b"0123456789");
    write(&path, &[(3, b"Z")]).unwrap();
    assert_eq!(read(&path), b"012Z456789");
}

#[test]
fn write_reaches_the_last_byte_of_the_file() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "t.bin", b"0123456789");
    write(&path, &[(9, b"Z")]).unwrap();
    assert_eq!(read(&path), b"012345678Z");
}

#[test]
fn write_replaces_the_whole_file_when_given_its_full_length() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "t.bin", b"abcd");
    write(&path, &[(0, b"WXYZ")]).unwrap();
    assert_eq!(read(&path), b"WXYZ");
}

#[test]
fn write_applies_every_write_of_the_list() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "t.bin", &[0u8; 16]);
    write(
        &path,
        &[(1, &[1]), (4, &[2, 2]), (9, &[3, 3, 3]), (15, &[4])],
    )
    .unwrap();
    let mut expected = [0u8; 16];
    expected[1] = 1;
    expected[4..6].fill(2);
    expected[9..12].fill(3);
    expected[15] = 4;
    assert_eq!(read(&path), expected);
}

#[test]
fn write_of_an_empty_list_leaves_the_file_unchanged() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "t.bin", b"unchanged");
    write(&path, &[]).unwrap();
    assert_eq!(read(&path), b"unchanged");
}

#[test]
fn write_of_empty_data_leaves_the_file_unchanged() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "t.bin", b"unchanged");
    write(&path, &[(4, b"")]).unwrap();
    assert_eq!(read(&path), b"unchanged");
}

#[test]
fn write_to_a_missing_file_fails_without_creating_it() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("missing.bin");
    let err = write(&path, &[(0, b"x")]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(!path.exists());
}

#[test]
fn write_to_a_read_only_file_fails_and_leaves_it_intact() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "ro.bin", b"readonly");
    let mut perms = stdfs::metadata(&path).unwrap().permissions();
    perms.set_readonly(true);
    stdfs::set_permissions(&path, perms).unwrap();
    if stdfs::OpenOptions::new().write(true).open(&path).is_ok() {
        eprintln!("skipped: read-only permission is not enforced for this user");
        return;
    }
    let err = write(&path, &[(0, b"x")]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(read(&path), b"readonly");
}

#[test]
fn write_is_visible_through_a_new_map() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "t.bin", b"0123456789");
    write(&path, &[(2, b"ab")]).unwrap();
    let map = Map::open(&path).unwrap();
    assert_eq!(&*map, b"01ab456789");
}

#[test]
fn write_applies_overlapping_writes_in_order_so_the_later_wins() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "t.bin", b"0123456789");
    write(&path, &[(2, b"AAAA"), (4, b"BBBB")]).unwrap();
    assert_eq!(read(&path), b"01AABBBB89");
    write(&path, &[(4, b"CC"), (2, b"DDDD")]).unwrap();
    assert_eq!(read(&path), b"01DDDDBB89");
}

#[test]
fn write_past_the_end_grows_the_file() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "t.bin", b"0123");
    write(&path, &[(6, b"XY")]).unwrap();
    assert_eq!(read(&path), b"0123\0\0XY");
}

#[test]
fn write_straddling_the_end_grows_the_file() {
    let dir = TempDir::new().unwrap();
    let path = file(&dir, "t.bin", b"0123");
    write(&path, &[(3, b"XYZ")]).unwrap();
    assert_eq!(read(&path), b"012XYZ");
}
