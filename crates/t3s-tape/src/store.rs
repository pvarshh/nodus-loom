//! Persistence: the append-only event log, byte-encoded.
//!
//! The event log is the ledger of record (fork-freedom: replaying it is the
//! state), so persistence is exactly a strict byte encoding of
//! [`LedgerEvent`]s plus an append-only store around it. Filesystem I/O
//! belongs to the CLI wave (row 7); this module defines the format and its
//! parser so every writer produces identical bytes and every reader refuses
//! anything else.
//!
//! Format (28 §4's tiny-parser discipline: fixed-width records, strict
//! parse, hard errors on magic/version/kind/truncation/trailing bytes):
//!
//! ```text
//! "T3SL" | version u8 (=1) | record*
//! record = kind u8 | seq u64 LE | payload (fixed width per kind)
//! ```
//!
//! The records carry no MAC of their own: the log's integrity story is
//! replay + load-time conservation checks plus the IT-authenticated
//! artifacts it references (destruction certificates). A deployment that
//! wants per-record authentication MACs each record under its audit pad —
//! the format is fixed-width, so the MAC input is unambiguous.
use crate::ledger::{
    ByteRange, ConservationError, EventKind, HolderLedger, IssuerLedger, LedgerEvent,
    WriteOffReason,
};
use crate::EndpointTag;
use alloc::vec::Vec;
use core::fmt;
use t3s_core::pad::StreamId;

const MAGIC: [u8; 4] = *b"T3SL";
const VERSION: u8 = 1;

const KIND_ISSUED: u8 = 0;
const KIND_DISPATCHED: u8 = 1;
const KIND_ACKED: u8 = 2;
const KIND_CONSUMED: u8 = 3;
const KIND_CONSUMED_AT: u8 = 4;
const KIND_WRITTEN_OFF: u8 = 5;
const KIND_DESTROYED: u8 = 6;
const KIND_RESYNCED: u8 = 7;
const KIND_SUPERSEDED: u8 = 8;

const REASON_LOST_IN_FLIGHT: u8 = 0;
const REASON_SUPERSEDED: u8 = 1;
const REASON_BURNED_ON_SIGNAL: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogCodecError {
    BadMagic,
    BadVersion(u8),
    UnknownKind(u8),
    UnknownWriteOffReason(u8),
    BadSupersededFlag(u8),
    Truncated { at: usize, need: usize },
    TrailingBytes { extra: usize },
    SeqGap { got: u64, expected: u64 },
}

impl fmt::Display for LogCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogCodecError::BadMagic => write!(f, "not a t3s event log (bad magic)"),
            LogCodecError::BadVersion(v) => write!(f, "unknown event-log version {}", v),
            LogCodecError::UnknownKind(k) => write!(f, "unknown event kind byte {}", k),
            LogCodecError::UnknownWriteOffReason(r) => {
                write!(f, "unknown write-off reason byte {}", r)
            }
            LogCodecError::BadSupersededFlag(b) => {
                write!(f, "bad superseded-successor flag byte {}", b)
            }
            LogCodecError::Truncated { at, need } => {
                write!(f, "log truncated at byte {} (need {} more)", at, need)
            }
            LogCodecError::TrailingBytes { extra } => {
                write!(f, "{} trailing bytes after the last record", extra)
            }
            LogCodecError::SeqGap { got, expected } => {
                write!(
                    f,
                    "event seq {} breaks log continuity (expected {})",
                    got, expected
                )
            }
        }
    }
}

impl core::error::Error for LogCodecError {}

fn put_range(out: &mut Vec<u8>, r: &ByteRange) {
    out.extend_from_slice(&r.base.to_le_bytes());
    out.extend_from_slice(&r.len.to_le_bytes());
}

/// Encode one event as a self-delimiting fixed-width record.
pub fn encode_event(ev: &LedgerEvent, out: &mut Vec<u8>) {
    let kind = match &ev.kind {
        EventKind::Issued { .. } => KIND_ISSUED,
        EventKind::Dispatched { .. } => KIND_DISPATCHED,
        EventKind::DeliveryAcked { .. } => KIND_ACKED,
        EventKind::Consumed { .. } => KIND_CONSUMED,
        EventKind::ConsumedAt { .. } => KIND_CONSUMED_AT,
        EventKind::WrittenOff { .. } => KIND_WRITTEN_OFF,
        EventKind::Destroyed { .. } => KIND_DESTROYED,
        EventKind::Resynced { .. } => KIND_RESYNCED,
        EventKind::Superseded { .. } => KIND_SUPERSEDED,
    };
    out.push(kind);
    out.extend_from_slice(&ev.seq.to_le_bytes());
    match &ev.kind {
        EventKind::Issued { range } => put_range(out, range),
        EventKind::Dispatched {
            range,
            to,
            seq,
            epoch,
        } => {
            put_range(out, range);
            out.extend_from_slice(&to.0);
            out.extend_from_slice(&seq.to_le_bytes());
            out.extend_from_slice(&epoch.to_le_bytes());
        }
        EventKind::DeliveryAcked { range, from, seq } => {
            put_range(out, range);
            out.extend_from_slice(&from.0);
            out.extend_from_slice(&seq.to_le_bytes());
        }
        EventKind::Consumed { range } => put_range(out, range),
        EventKind::ConsumedAt { range, epoch, seq } => {
            put_range(out, range);
            out.extend_from_slice(&epoch.to_le_bytes());
            out.extend_from_slice(&seq.to_le_bytes());
        }
        EventKind::WrittenOff { range, reason } => {
            put_range(out, range);
            out.push(match reason {
                WriteOffReason::LostInFlight => REASON_LOST_IN_FLIGHT,
                WriteOffReason::Superseded => REASON_SUPERSEDED,
                WriteOffReason::BurnedOnSignal => REASON_BURNED_ON_SIGNAL,
            });
        }
        EventKind::Destroyed { range, cert } => {
            put_range(out, range);
            out.extend_from_slice(&cert.to_le_bytes());
        }
        EventKind::Resynced { aligned_to, burned } => {
            out.extend_from_slice(&aligned_to.to_le_bytes());
            put_range(out, burned);
        }
        EventKind::Superseded { successor } => match successor {
            Some(s) => {
                out.push(1);
                out.extend_from_slice(&s.0);
            }
            None => out.push(0),
        },
    }
}

/// Encode a whole log: header + records back to back.
pub fn encode_log(events: &[LedgerEvent]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + events.len() * 32);
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    for ev in events {
        encode_event(ev, &mut out);
    }
    out
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], LogCodecError> {
        if self.at + n > self.bytes.len() {
            return Err(LogCodecError::Truncated {
                at: self.at,
                need: n,
            });
        }
        let slice = &self.bytes[self.at..self.at + n];
        self.at += n;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, LogCodecError> {
        Ok(self.take(1)?[0])
    }

    fn u32_le(&mut self) -> Result<u32, LogCodecError> {
        let b: [u8; 4] = self.take(4)?.try_into().expect("4 bytes");
        Ok(u32::from_le_bytes(b))
    }

    fn u64_le(&mut self) -> Result<u64, LogCodecError> {
        let b: [u8; 8] = self.take(8)?.try_into().expect("8 bytes");
        Ok(u64::from_le_bytes(b))
    }

    fn range(&mut self) -> Result<ByteRange, LogCodecError> {
        let base = self.u64_le()?;
        let len = self.u64_le()?;
        Ok(ByteRange::new(base, len))
    }
}

/// Strict decoder: magic, version, and kind bytes are hard errors; the
/// input must end exactly at a record boundary; sequence numbers must be
/// continuous from 1 (the replay layer re-checks, but a spliced log is
/// cheaper to reject here).
pub fn decode_log(bytes: &[u8]) -> Result<Vec<LedgerEvent>, LogCodecError> {
    let mut c = Cursor { bytes, at: 0 };
    if c.take(4)? != MAGIC {
        return Err(LogCodecError::BadMagic);
    }
    let version = c.u8()?;
    if version != VERSION {
        return Err(LogCodecError::BadVersion(version));
    }
    let mut events = Vec::new();
    let mut expected_seq = 0u64;
    while c.at < c.bytes.len() {
        let kind_byte = c.u8()?;
        let seq = c.u64_le()?;
        expected_seq += 1;
        if seq != expected_seq {
            return Err(LogCodecError::SeqGap {
                got: seq,
                expected: expected_seq,
            });
        }
        let kind = match kind_byte {
            KIND_ISSUED => EventKind::Issued { range: c.range()? },
            KIND_DISPATCHED => {
                let range = c.range()?;
                let to_bytes: [u8; 8] = c.take(8)?.try_into().expect("8 bytes");
                let seq = c.u64_le()?;
                let epoch = c.u32_le()?;
                EventKind::Dispatched {
                    range,
                    to: EndpointTag(to_bytes),
                    seq,
                    epoch,
                }
            }
            KIND_ACKED => {
                let range = c.range()?;
                let from_bytes: [u8; 8] = c.take(8)?.try_into().expect("8 bytes");
                let seq = c.u64_le()?;
                EventKind::DeliveryAcked {
                    range,
                    from: EndpointTag(from_bytes),
                    seq,
                }
            }
            KIND_CONSUMED => EventKind::Consumed { range: c.range()? },
            KIND_CONSUMED_AT => {
                let range = c.range()?;
                let epoch = c.u32_le()?;
                let seq = c.u64_le()?;
                EventKind::ConsumedAt { range, epoch, seq }
            }
            KIND_WRITTEN_OFF => {
                let range = c.range()?;
                let reason = match c.u8()? {
                    REASON_LOST_IN_FLIGHT => WriteOffReason::LostInFlight,
                    REASON_SUPERSEDED => WriteOffReason::Superseded,
                    REASON_BURNED_ON_SIGNAL => WriteOffReason::BurnedOnSignal,
                    r => return Err(LogCodecError::UnknownWriteOffReason(r)),
                };
                EventKind::WrittenOff { range, reason }
            }
            KIND_DESTROYED => {
                let range = c.range()?;
                let cert = c.u64_le()?;
                EventKind::Destroyed { range, cert }
            }
            KIND_RESYNCED => {
                let aligned_to = c.u64_le()?;
                let burned = c.range()?;
                EventKind::Resynced { aligned_to, burned }
            }
            KIND_SUPERSEDED => {
                let flag = c.u8()?;
                let successor = match flag {
                    0 => None,
                    1 => {
                        let id: [u8; 16] = c.take(16)?.try_into().expect("16 bytes");
                        Some(StreamId(id))
                    }
                    b => return Err(LogCodecError::BadSupersededFlag(b)),
                };
                EventKind::Superseded { successor }
            }
            k => return Err(LogCodecError::UnknownKind(k)),
        };
        events.push(LedgerEvent { kind, seq });
    }
    if c.at != c.bytes.len() {
        return Err(LogCodecError::TrailingBytes {
            extra: c.bytes.len() - c.at,
        });
    }
    Ok(events)
}

/// The append-only event-log store: the ledger of record's backing
/// structure. Appends only (a shared store across the waves); loading goes
/// through the ledgers' `replay`, which re-checks continuity and
/// conservation, so a truncated or forked log never becomes live state.
pub struct EventLogStore {
    events: Vec<LedgerEvent>,
}

impl EventLogStore {
    pub fn new() -> EventLogStore {
        EventLogStore { events: Vec::new() }
    }

    /// Append one event; the store assigns the sequence number (1-based,
    /// strictly continuous). Returns the assigned seq.
    pub fn append(&mut self, kind: EventKind) -> u64 {
        let seq = self.events.len() as u64 + 1;
        self.events.push(LedgerEvent { kind, seq });
        seq
    }

    pub fn events(&self) -> &[LedgerEvent] {
        &self.events
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encode_log(&self.events)
    }

    /// Load a log. Sequence continuity is enforced here; conservation and
    /// the per-ledger guards are enforced by the `replay` the caller loads
    /// through.
    pub fn from_bytes(bytes: &[u8]) -> Result<EventLogStore, LogCodecError> {
        Ok(EventLogStore {
            events: decode_log(bytes)?,
        })
    }

    pub fn load_issuer(&self, stream: StreamId) -> Result<IssuerLedger, ConservationError> {
        IssuerLedger::replay(stream, &self.events)
    }

    pub fn load_holder(&self, stream: StreamId) -> Result<HolderLedger, ConservationError> {
        HolderLedger::replay(stream, &self.events)
    }
}

impl Default for EventLogStore {
    fn default() -> EventLogStore {
        EventLogStore::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{
        ByteRange, ConservationError, EventKind, HolderCounters, HolderLedger, IssuerCounters,
        IssuerLedger, LedgerEvent, WriteOffReason,
    };
    use crate::EndpointTag;
    use t3s_core::pad::StreamId;

    fn ev(seq: u64, kind: EventKind) -> LedgerEvent {
        LedgerEvent { kind, seq }
    }

    fn sample_log() -> Vec<LedgerEvent> {
        vec![
            ev(
                1,
                EventKind::Issued {
                    range: ByteRange::new(0, 100),
                },
            ),
            ev(
                2,
                EventKind::Dispatched {
                    range: ByteRange::new(0, 50),
                    to: EndpointTag([1; 8]),
                    seq: 1,
                    epoch: 3,
                },
            ),
            ev(
                3,
                EventKind::DeliveryAcked {
                    range: ByteRange::new(0, 50),
                    from: EndpointTag([1; 8]),
                    seq: 1,
                },
            ),
            ev(
                4,
                EventKind::Consumed {
                    range: ByteRange::new(0, 16),
                },
            ),
            ev(
                5,
                EventKind::ConsumedAt {
                    range: ByteRange::new(16, 16),
                    epoch: 1,
                    seq: 4,
                },
            ),
            ev(
                6,
                EventKind::WrittenOff {
                    range: ByteRange::new(32, 8),
                    reason: WriteOffReason::BurnedOnSignal,
                },
            ),
            ev(
                7,
                EventKind::Destroyed {
                    range: ByteRange::new(32, 8),
                    cert: 42,
                },
            ),
            ev(
                8,
                EventKind::Resynced {
                    aligned_to: 96,
                    burned: ByteRange::new(50, 46),
                },
            ),
            ev(
                9,
                EventKind::Superseded {
                    successor: Some(StreamId([9; 16])),
                },
            ),
            ev(10, EventKind::Superseded { successor: None }),
        ]
    }

    #[test]
    fn roundtrip_all_event_kinds() {
        let log = sample_log();
        let bytes = encode_log(&log);
        let decoded = decode_log(&bytes).expect("roundtrip");
        assert_eq!(decoded, log);
    }

    #[test]
    fn store_roundtrip_and_load() {
        let mut store = EventLogStore::new();
        let s = StreamId([3; 16]);
        store.append(EventKind::Issued {
            range: ByteRange::new(0, 64),
        });
        store.append(EventKind::WrittenOff {
            range: ByteRange::new(0, 64),
            reason: WriteOffReason::Superseded,
        });
        store.append(EventKind::Superseded { successor: None });
        store.append(EventKind::Destroyed {
            range: ByteRange::new(0, 64),
            cert: 1,
        });
        let bytes = store.to_bytes();
        let loaded = EventLogStore::from_bytes(&bytes).expect("load");
        assert_eq!(loaded.events(), store.events());
        let mut issuer = loaded.load_issuer(s).expect("replay");
        assert_eq!(issuer.counters.destroyed, 64);
        assert_eq!(issuer.counters.written_off, 64);
        assert!(
            issuer.superseded(),
            "the superseded event must restore the flag"
        );
        // The loaded ledger continues under the loaded lifecycle state.
        assert!(matches!(
            issuer.issue(ByteRange::new(64, 8)),
            Err(ConservationError::LedgerSuperseded)
        ));
        assert_eq!(store.len(), 4);
    }

    #[test]
    fn corruption_is_refused() {
        let log = sample_log();
        let bytes = encode_log(&log);
        assert!(matches!(decode_log(&bytes), Ok(_)));
        // Truncation.
        for cut in [0, 1, 4, 6, bytes.len() / 2] {
            assert!(
                decode_log(&bytes[..cut]).is_err(),
                "cut at {} must fail",
                cut
            );
        }
        // A valid header with no records is a valid empty log.
        assert!(matches!(decode_log(&bytes[..5]), Ok(ref events) if events.is_empty()));
        // Trailing junk: whatever the junk byte parses as, the log refuses.
        let mut with_junk = bytes.clone();
        with_junk.push(0);
        assert!(decode_log(&with_junk).is_err());
        // Bad magic / version.
        let mut bad = bytes.clone();
        bad[0] = b'X';
        assert!(matches!(decode_log(&bad), Err(LogCodecError::BadMagic)));
        let mut bad_ver = bytes.clone();
        bad_ver[4] = 9;
        assert!(matches!(
            decode_log(&bad_ver),
            Err(LogCodecError::BadVersion(9))
        ));
        // Unknown kind byte.
        let mut bad_kind = bytes.clone();
        bad_kind[5] = 200;
        assert!(matches!(
            decode_log(&bad_kind),
            Err(LogCodecError::UnknownKind(200))
        ));
        // Sequence gap.
        let gapped = vec![
            ev(
                1,
                EventKind::Issued {
                    range: ByteRange::new(0, 8),
                },
            ),
            ev(
                3,
                EventKind::Issued {
                    range: ByteRange::new(8, 8),
                },
            ),
        ];
        let gapped_bytes = encode_log(&gapped);
        assert!(matches!(
            decode_log(&gapped_bytes),
            Err(LogCodecError::SeqGap {
                got: 3,
                expected: 2
            })
        ));
    }

    #[test]
    fn replay_refuses_unrepresentable_ranges() {
        // Fuzzer-found (campaign 12-25): a corrupted log whose range end
        // (base + len) overflows u64 must be a clean conservation error in
        // replay — never a panic (debug) and never a silent wrap (release,
        // which would corrupt the conservation identity).
        let bytes = encode_log(&[ev(
            1,
            EventKind::Issued {
                range: ByteRange::new(u64::MAX - 1, 3),
            },
        )]);
        let events = decode_log(&bytes).expect("codec-level framing is fine");
        assert!(matches!(
            IssuerLedger::replay(StreamId([3; 16]), &events),
            Err(ConservationError::RangeOverflow(_))
        ));
        // Holder-reachable form: a consumption record with the same poison.
        let bytes = encode_log(&[ev(
            1,
            EventKind::Consumed {
                range: ByteRange::new(u64::MAX - 1, 3),
            },
        )]);
        let events = decode_log(&bytes).expect("codec-level framing is fine");
        assert!(matches!(
            HolderLedger::replay(StreamId([3; 16]), &events),
            Err(ConservationError::RangeOverflow(_))
        ));
    }

    #[test]
    fn replay_survives_seq_space_edge() {
        // Fuzzer-found: a dispatch seq at u64::MAX made `prev + 1` overflow
        // on the NEXT dispatch. Saturating keeps the no-skip guard (vacuous
        // at the top of the seq space) and replay stays panic-free.
        let log = vec![
            ev(
                1,
                EventKind::Issued {
                    range: ByteRange::new(0, 64),
                },
            ),
            ev(
                2,
                EventKind::Dispatched {
                    range: ByteRange::new(0, 16),
                    to: EndpointTag([1; 8]),
                    seq: u64::MAX,
                    epoch: 0,
                },
            ),
            ev(
                3,
                EventKind::Dispatched {
                    range: ByteRange::new(16, 16),
                    to: EndpointTag([1; 8]),
                    seq: 5,
                    epoch: 0,
                },
            ),
        ];
        let bytes = encode_log(&log);
        let events = decode_log(&bytes).expect("codec-level framing is fine");
        assert!(IssuerLedger::replay(StreamId([3; 16]), &events).is_ok());
    }

    #[test]
    fn conservation_holds_never_overflows() {
        // The public identity check takes arbitrary counters; a sum past
        // u64::MAX must report broken, not panic.
        let counters = IssuerCounters {
            issued: u64::MAX,
            acked: u64::MAX,
            outstanding: u64::MAX,
            written_off: u64::MAX,
            destroyed: 0,
        };
        assert!(!counters.conservation_holds());
        let counters = HolderCounters {
            received: u64::MAX,
            consumed: u64::MAX,
            reserved: u64::MAX,
            destroyed: u64::MAX,
        };
        assert!(!counters.conservation_holds());
    }
}
