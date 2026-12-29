use rpg_archive_launcher::volumes::VolumeChain;
use std::{
    fs,
    io::{self, Read, Seek, SeekFrom},
    path::PathBuf,
};

fn chain(parts: &[&[u8]]) -> (tempfile::TempDir, Vec<PathBuf>, VolumeChain) {
    let root = tempfile::tempdir().unwrap();
    let paths: Vec<_> = parts
        .iter()
        .enumerate()
        .map(|(i, bytes)| {
            let p = root.path().join(format!("fixture.7z.{:03}", i + 1));
            fs::write(&p, bytes).unwrap();
            p
        })
        .collect();
    let c = VolumeChain::open(&paths).unwrap();
    (root, paths, c)
}

#[test]
fn read_once_crosses_empty_parts() {
    let (_root, _, mut c) = chain(&[b"", b"abc", b"", b"", b"def", b""]);
    let mut buf = [0; 6];
    assert_eq!(c.read(&mut buf).unwrap(), 6);
    assert_eq!(&buf, b"abcdef");
    assert_eq!(c.logical_position(), 6);
    assert_eq!(c.read(&mut buf).unwrap(), 0);
}
#[test]
fn read_to_end_matches_concatenation() {
    let (_root, _, mut c) = chain(&[b"abc", b"", b"def"]);
    let mut data = Vec::new();
    c.read_to_end(&mut data).unwrap();
    assert_eq!(data, b"abcdef");
}
#[test]
fn read_exact_crosses_empty_parts_from_offset() {
    let (_root, _, mut c) = chain(&[b"abc", b"", b"def"]);
    c.seek(SeekFrom::Start(1)).unwrap();
    let mut data = [0; 4];
    c.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"bcde");
    assert_eq!(c.logical_position(), 5);
}
#[test]
fn empty_chain_bytes() {
    let (_root, _, mut c) = chain(&[b"", b"", b""]);
    assert_eq!(c.total_len(), 0);
    assert_eq!(c.read(&mut [0; 1]).unwrap(), 0);
}
#[test]
fn truncated_part_returns_already_read_then_error() {
    let (_root, p, mut c) = chain(&[b"abc", b"def", b"ghi"]);
    fs::OpenOptions::new()
        .write(true)
        .open(&p[1])
        .unwrap()
        .set_len(1)
        .unwrap();
    let mut data = [0; 9];
    assert_eq!(c.read(&mut data).unwrap(), 4);
    assert_eq!(&data[..4], b"abcd");
    assert_eq!(c.logical_position(), 4);
    assert_eq!(
        c.read(&mut data).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(c.logical_position(), 4);
    assert!(c.volume_metadata_unchanged().is_err());
}
#[test]
fn truncated_part_is_not_silent_eof_in_read_to_end() {
    let (_root, p, mut c) = chain(&[b"abc", b"def"]);
    fs::OpenOptions::new()
        .write(true)
        .open(&p[1])
        .unwrap()
        .set_len(0)
        .unwrap();
    let mut data = Vec::new();
    assert_eq!(
        c.read_to_end(&mut data).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(data, b"abc");
}
#[test]
fn ordinary_parts_and_zero_buffer() {
    let (_root, _, mut c) = chain(&[b"abc", b"def"]);
    assert_eq!(c.read(&mut []).unwrap(), 0);
    assert_eq!(c.logical_position(), 0);
    let mut data = [0; 6];
    assert_eq!(c.read(&mut data).unwrap(), 6);
    assert_eq!(&data, b"abcdef");
}
