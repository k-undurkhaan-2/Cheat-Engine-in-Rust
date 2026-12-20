use super::*;

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("data.bin"),
        [0x90, 0xc3, 0xaa, 0xbb, 0xcc, 0xdd],
    )
    .unwrap();
    std::fs::write(dir.path().join("valid.bin"), [3, 1, 3]).unwrap();
    let mut index = std::fs::File::create(dir.path().join("blocks.jsonl")).unwrap();
    for (i, base) in [0x1000, 0x1002, 0x1006].into_iter().enumerate() {
        writeln!(
            index,
            "{}",
            serde_json::to_string(&SnapshotBlock {
                base,
                length: 2,
                data_offset: (i * 2) as u64,
                valid_offset: i as u64,
                started_us: 0,
                finished_us: 1,
            })
            .unwrap()
        )
        .unwrap();
    }
    dir
}

#[test]
fn coverage_preserves_adjacent_blocks_unreadable_bytes_and_gaps() {
    let dir = fixture();
    let w = DataCursor::new(dir.path(), 2)
        .unwrap()
        .read_with_coverage(0xfff, 10, &Cancellation::default())
        .unwrap();
    assert_eq!(w.captured, [0, 1, 1, 1, 1, 0, 0, 1, 1, 0]);
    assert_eq!(w.valid, [0, 1, 1, 1, 0, 0, 0, 1, 1, 0]);
    assert_eq!(w.bytes[1..4], [0x90, 0xc3, 0xaa]);
    assert!(
        DataCursor::new(dir.path(), 2)
            .unwrap()
            .read(0x1001, 6)
            .is_err()
    );
    let (bytes, valid) = DataCursor::new(dir.path(), 2)
        .unwrap()
        .read(0x1001, 3)
        .unwrap();
    assert_eq!(bytes, [0xc3, 0xaa, 0xbb]);
    assert_eq!(valid, [1, 1, 0]);
}

#[test]
fn coverage_skips_unselected_payload_and_checks_bounds_and_cancellation() {
    let dir = fixture();
    // Bad padding in an unselected mask must not be decoded as selected payload.
    std::fs::write(dir.path().join("valid.bin"), [0xff, 1, 3]).unwrap();
    let w = DataCursor::new(dir.path(), 2)
        .unwrap()
        .read_with_coverage(0x1006, 2, &Cancellation::default())
        .unwrap();
    assert_eq!(w.bytes, [0xcc, 0xdd]);
    let cancel = Cancellation::default();
    cancel.cancel();
    assert!(matches!(
        DataCursor::new(dir.path(), 2)
            .unwrap()
            .read_with_coverage(0x1006, 2, &cancel),
        Err(Error::Cancelled)
    ));
    for (address, length) in [(u64::MAX, 2), (0, 0), (0, 16 * 1024 * 1024 + 1)] {
        assert!(
            DataCursor::new(dir.path(), 2)
                .unwrap()
                .read_with_coverage(address, length, &Cancellation::default())
                .is_err()
        );
    }
}

#[test]
fn coverage_rejects_truncated_files_and_overlapping_indices() {
    let dir = fixture();
    std::fs::write(dir.path().join("data.bin"), [0x90]).unwrap();
    assert!(
        DataCursor::new(dir.path(), 2)
            .unwrap()
            .read_with_coverage(0x1000, 2, &Cancellation::default())
            .is_err()
    );
    let dir = fixture();
    let path = dir.path().join("blocks.jsonl");
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("0000000000001002", "0000000000001001");
    std::fs::write(path, text).unwrap();
    assert!(
        DataCursor::new(dir.path(), 2)
            .unwrap()
            .read_with_coverage(0x1000, 8, &Cancellation::default())
            .is_err()
    );
}
