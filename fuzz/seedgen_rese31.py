#!/usr/bin/env python3
"""Deterministic seed generator for the RESE-31 semantic fuzz targets.

Op-program encodings (see each target's header):
  ledger_replay       9 bytes/op: [op u8][a u16][b u16][c u16][d u16] LE
  pad_lifecycle       5 bytes/op: [op u8][a u16][b u16][c u16] LE
  establish_schedule 13 bytes/op: [op u8][a u16][b u16][c u16][d u16][e u16][f u16] LE

Ledger BASES = [0,1,2,3,7,8,16,64,255,4096,65536,2^64-1]
      LENS   = [0,1,2,3,7,8,16,24,33,64,128,256,1024,4096,65536,2^64-1]
"""
import os, struct

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "corpus")

def u16(x):
    return struct.pack("<H", x & 0xFFFF)

def ledger_ops(ops):
    out = b""
    for (op, a, b, c, d) in ops:
        out += bytes([op]) + u16(a) + u16(b) + u16(c) + u16(d)
    return out

def pad_ops(ops):
    out = b""
    for (op, a, b) in ops:
        out += bytes([op]) + u16(a) + u16(b)
    return out

def est_ops(ops):
    out = b""
    for op in ops:
        vals = list(op) + [0] * (5 - len(op))
        out += bytes([vals[0]]) + u16(vals[1]) + u16(vals[2]) + u16(vals[3]) + u16(vals[4]) + u16(0) + u16(0)
    return out

def w(target, name, blob):
    d = os.path.join(CORPUS, target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(blob)

# ---- ledger_replay --------------------------------------------------------
# Canonical mirror: deep roundtrips (op 18) building a clean double-entry
# state, then hostile re-targeting through the address book.
deep = [(18, i % 2, 3, i, 0) for i in range(24)]           # 24 canonical roundtrips, len 3
w("ledger_replay", "seed-canonical-roundtrips", ledger_ops(deep))
big = [(18, 0, 13, 0, 0)] + [(18, 1, 13, 1, 0)] + [(18, 0, 13, 2, 0)]
w("ledger_replay", "seed-big-roundtrips", ledger_ops(big))  # len 1024 chunks
mixed = deep[:8] + [
    (0, 11, 12, 0, 0),      # issue [4096,4096+256)
    (1, 0, 12, 1, 1),       # dispatch
    (8, 0, 12, 1, 0),       # receive (hostile: base != pointer -> refused)
    (2, 0, 12, 1, 0),       # ack
    (9, 0, 12, 0, 0),       # consume
    (6, 0, 0, 8, 0),        # resync_forward to base 16
    (7, 0, 0, 0, 0),        # paired resync
    (3, 0, 12, 0, 0),       # write off
    (4, 1, 2, 0, 0),        # destroy w/ cert
    (5, 0, 0, 0, 0),        # supersede both ledgers
    (9, 0, 0, 0, 0),        # consume after supersede (refused)
    (11, 0, 3, 1, 1),       # watermark record
    (11, 0, 3, 1, 2),       # watermark record (punctual)
    (11, 0, 3, 1, 4),       # skip -> ConsumptionNotPunctual
    (12, 0, 3, 1, 3),       # record_frame
    (13, 0, 0, 0, 0),       # fork check
    (14, 0, 0, 0, 0),       # reconcile
    (15, 0, 3, 0, 0),       # burn issuer window
    (16, 0, 0, 0, 0),       # audit
    (17, 1, 2, 0, 0),       # chain append
    (17, 1, 2, 0, 0),       # chain append (overlap -> refused)
]
w("ledger_replay", "seed-mixed-hostile", ledger_ops(mixed))
overflow = [
    (0, 10, 0, 0, 0),       # issue base 0
    (0, 11, 0x0f, 0, 0),    # hostile overflow shape (u64::MAX-...)
    (8, 0, 0x0f, 1, 0),     # receive overflow range
    (9, 0, 0x0f, 0, 0),     # consume overflow range
    (6, 0, 0, 11, 0),       # resync to u64::MAX-1
    (7, 0, 0, 0, 0),
    (2, 0, 0x0f, 1, 0),     # ack overflow range
    (13, 0, 0, 0, 0),
]
w("ledger_replay", "seed-overflow-shapes", ledger_ops(overflow))
custody = [
    (18, 0, 2, 0, 0),       # canonical roundtrip len 2
    (18, 0, 2, 0, 0),
    (18, 0, 2, 0, 0),
    (2, 0, 0, 1, 0),        # re-ack [0,2) -> DoubleAck
    (8, 0, 0, 1, 0),        # re-receive same range -> refused (punctual)
    (9, 0, 0, 0, 0),        # re-consume [0,2) -> OverlappingConsume
    (18, 1, 2, 0, 0),
    (18, 1, 2, 0, 0),
    (10, 0, 0, 7, 3),       # consume_at hostile epoch/seq
    (11, 0, 0, 7, 3),
    (13, 0, 0, 0, 0),
]
w("ledger_replay", "seed-double-custody", ledger_ops(custody))

# ---- pad_lifecycle --------------------------------------------------------
pad_basic = (
    [(0, 15, 0)]                     # New(1024)
    + [(1, 8, 0), (1, 8, 0), (1, 8, 0)]  # take 8 x3
    + [(2, 16, 0), (2, 16, 0)]           # xor 16 x2
    + [(1, 0, 0), (2, 0, 0)]             # zero-length carves
    + [(1, 2048, 0)]                      # take beyond -> refused
    + [(5, 0, 0), (1, 8, 0)]              # re-erase + take
    + [(3, 0, 6)]                         # resync to pad end (burn gap)
    + [(1, 8, 0)]                         # take on empty -> refused
    + [(4, 0, 0), (1, 8, 0)]              # drop, take no-op
)
w("pad_lifecycle", "seed-basic", pad_ops(pad_basic))
pad_resync = (
    [(0, 17, 0)]                     # New(16384)
    + [(1, 64, 0)] * 8               # take 64 x8 -> 512
    + [(3, 0, 3)]                    # resync next+1 (burn 1)
    + [(1, 64, 0)] * 4
    + [(3, 0, 4)]                    # resync next+2
    + [(2, 32, 0)] * 4
    + [(3, 0, 8)]                    # resync 2^32 (clamped to pad end)
    + [(1, 8, 0)]
)
w("pad_lifecycle", "seed-resync-chain", pad_ops(pad_resync))
pad_edge = [(0, 0, 0), (1, 0, 0), (2, 0, 0), (3, 0, 0), (4, 0, 0), (0, 1, 0), (1, 1, 0), (1, 2, 0), (3, 0, 1), (1, 1, 0), (4, 0, 0), (1, 1, 0)]
w("pad_lifecycle", "seed-tiny-pads", pad_ops(pad_edge))

# ---- establish_schedule ---------------------------------------------------
est_basic = (
    [(1, 0, 7)]                      # commission ep0 4096
    + [(1, 1, 7)]                    # commission ep1 4096
    + [(2, 0, 1)]                    # federated establish
    + [(3, 0, 1)]                    # ring establish
    + [(4, 0, 1)]                    # physics establish
    + [(6, 0, 1, 4)]                 # prep deliver depth 4
    + [(7, 0, 0), (7, 1, 0), (7, 0, 1), (7, 1, 1)]  # open halves
    + [(8, 8, 0, 0)]                 # revoke
    + [(9, 0, 1, 0)]                 # wire REQ
    + [(10, 0, 1, 0)]                # wire BRIDGE
    + [(11, 0, 0, 0)]                # wire DELIVERY
    + [(12, 1, 2, 3, 4)]             # wire FINISH
    + [(5, 0, 0, 3)]                 # threshold t=3
)
w("establish_schedule", "seed-basic", est_ops(est_basic))
est_deep = (
    [(0, 2, 7)]                      # federation of 4, mpe 8
    + [(1, 0, 9)] + [(1, 1, 9)]      # commission 32768
    + [(2, 0, 1)] * 2                # federated establishes
    + [(6, 0, 1, 8)]                 # prep depth 8
    + [(7, i % 2, i) for i in range(8)]
    + [(11, 0, 1, 0), (11, 1, 1, 0), (11, 0, 1, 1), (11, 1, 1, 1)]
    + [(13, 0, 4, 3)]                # ring rebuild 51200, mpe 4
    + [(3, 0, 1)] * 3
)
w("establish_schedule", "seed-deep", est_ops(est_deep))
est_hostile = (
    [(1, 0, 0), (1, 1, 1), (1, 0, 2), (1, 1, 3)]  # hostile tape lens 0/1/32/304
    + [(2, 0, 0)]                     # self-session establish (refused)
    + [(2, 0, 1)]                     # establish without tapes (refused)
    + [(5, 0, 0, 0)]                  # threshold t=0 (refused)
    + [(6, 0, 0, 0)]                  # prep depth 0 (refused)
    + [(6, 0, 0, 100)]                # prep depth 100 (refused)
    + [(7, 0, 99)]                    # open nonexistent slot
    + [(8, 0, 0)]                     # revoke empty
    + [(9, 0, 0, 0)]                  # REQ without tapes
    + [(12, 0, 0, 0, 0)]              # FINISH
)
w("establish_schedule", "seed-hostile", est_ops(est_hostile))
est_recommission = [(1, 0, 7), (1, 0, 7), (1, 0, 7), (9, 0, 1, 0), (9, 0, 1, 0), (2, 0, 1), (11, 0, 0, 0)]
w("establish_schedule", "seed-recommission", est_ops(est_recommission))

print("seeds written")
