//! The persistence codec and its restart semantics: tape bytes + consumed
//! pointers round-trip, conflicting rewrites are refused, and the
//! establishment records replay piecewise.
use std::fs;

use t3s_cli::persist;
use t3s_core::pad::StreamId;
use t3s_tape::EndpointTag;

fn tmpdir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("t3s-cli-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

#[test]
fn tape_bytes_persist_once_and_refuse_conflicts() {
    let dir = tmpdir("tape-bytes");
    let stream = StreamId([9; 16]);
    let bytes: Vec<u8> = (0..64).map(|i| i as u8).collect();
    persist::write_tape_bytes(&dir, &stream, &bytes).expect("first write");
    // Idempotent rewrite of identical bytes is fine.
    persist::write_tape_bytes(&dir, &stream, &bytes).expect("idempotent rewrite");
    // A conflicting rewrite is a ceremony fault.
    let mut other = bytes.clone();
    other[0] ^= 1;
    assert!(
        persist::write_tape_bytes(&dir, &stream, &other).is_err(),
        "conflicting rewrite must refuse"
    );
    assert_eq!(
        persist::read_tape_bytes(&dir, &stream).expect("read back"),
        bytes
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn endpoint_state_round_trips_with_deliveries() {
    let dir = tmpdir("endpoint-state");
    let tapes = vec![
        persist::TapeState {
            stream: StreamId([1; 16]),
            kdc: [1, 0, 0, 0, 0, 0, 0, 0],
            consumed: 5200,
            deliveries: vec![
                persist::RecordedDelivery {
                    from: EndpointTag([2, 0, 0, 0, 0, 0, 0, 0]),
                    base: 16,
                    len: 5120,
                },
                persist::RecordedDelivery {
                    from: EndpointTag([2, 0, 0, 0, 0, 0, 0, 0]),
                    base: 5152,
                    len: 32,
                },
            ],
        },
        persist::TapeState {
            stream: StreamId([3; 16]),
            kdc: [3, 0, 0, 0, 0, 0, 0, 0],
            consumed: 0,
            deliveries: vec![],
        },
    ];
    persist::write_endpoint_state(&dir, &tapes).expect("write");
    let back = persist::read_endpoint_state(&dir)
        .expect("read")
        .expect("some state");
    assert_eq!(back, tapes, "round trip must be exact");
    // No state file at all reads as None.
    let empty = tmpdir("endpoint-empty");
    assert!(persist::read_endpoint_state(&empty)
        .expect("read")
        .is_none());
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&empty);
}

#[test]
fn establishment_records_replay_piecewise() {
    let dir = tmpdir("kdc-records");
    let rec = persist::EstablishmentRecord {
        req_id: 3,
        session: StreamId([7; 16]),
        a: "A".to_string(),
        b: "B".to_string(),
        audit_key: [5; 32],
        for_a: vec![persist::KdcDelivery {
            stream: StreamId([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
            base: 16,
            masked: vec![1, 2, 3],
            tag: [9; 16],
        }],
        for_b: vec![],
    };
    persist::write_establishment(&dir, &rec).expect("write");
    let all = persist::read_establishments(&dir).expect("read");
    assert_eq!(all, vec![rec], "the record must replay exactly");
    // Session counter + audit key persist.
    persist::write_session_seq(&dir, 3).expect("seq");
    assert_eq!(persist::read_session_seq(&dir).expect("seq read"), 3);
    persist::write_audit_key(&dir, &[5; 32]).expect("key");
    assert!(persist::read_audit_key(&dir).expect("key read").is_some());
    assert!(
        persist::write_audit_key(&dir, &[6; 32]).is_err(),
        "audit key conflict refuses"
    );
    let _ = fs::remove_dir_all(&dir);
}
