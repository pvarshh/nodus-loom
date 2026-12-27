# Wire format v1 proposal  - reducing the +54 B/frame overhead

**Status: PROPOSAL ONLY.** Wire format v0 is frozen (`WIRE_VERSION = 0`,
`docs/implementation-spec.md` §wire). Nothing in this document changes a
byte of shipped code. Any v1 adoption is a ruling for the integrator
(RESE-20) and the person, and would carry a v0→v1 transition frame (the
version byte already exists in the header).

## Where the +54 B/frame lives

Counted TCP bytes per frame, per direction (measured exactly at 1500 B and
64 KiB  - `benches/compare/t3s_e2e.rs --wire`):

| bytes | component | notes |
|---|---|---|
| 4 | link length prefix | external framer (`link::write_frame`), 4-byte LE |
| 4 | magic `"T3S1"` | constant on every frame |
| 1 | version | 0 |
| 1 | frame type | 8 values |
| 1 | tier | 5 values |
| 1 | flags | bit 0 = OTP-protected |
| 4 | epoch | LE |
| 4 | seq | LE |
| 16 | stream_id | per-frame |
| 2 | payload length | LE u16 |
| 16 | WC tag | the 2^-128 authentication |

Total 54 B  - vs the TLS 1.3 record's +22 B (5 hdr + 1 inner type + 16 tag,
RFC 8446 §5.2, byte-exact measured). TLS wins the per-frame row at ≤ ~33 KiB
payloads; t3s wins above it.

## Which bytes are redundant (the honest decomposition)

1. **magic (4 B)  - pure redundancy.** A constant on every frame; the link
   length prefix already establishes "a t3s stream". Dropping it loses the
   accidental-misuse canary (pasting a frame into the wrong transport
   fails earlier), which is a debugging nicety, not a security control.
2. **payload length (2 B)  - derivable redundancy.** The outer link prefix
   already carries the full frame length; in-frame payload length = frame
   length − 50 (v0) or − 32/14 (v1 candidates). The u16 cap (64 KiB) is
   enforced by `link::MAX_FRAME` either way. Keeping it inside the frame
   only helps a parser that sees frames without the outer prefix  - e.g.
   the audit log  - where an explicit length is genuinely convenient.
3. **stream_id (16 B)  - conditional redundancy.** Needed per-frame only
   when one link multiplexes several streams. The demos (and the bulk path)
   run one stream per link; the stream_id can be bound once at session
   open (it is already carried by the establishment FINISH exchange) and
   omitted per-frame. Multiplexed links would keep it.

## The v1 candidates

| layout | per-frame overhead | what it keeps |
|---|---|---|
| v0 (shipped) | +54 B | magic canary, self-describing frames |
| v1-min (drop magic + pay_len) | +48 B | self-describing via version/type/tier |
| v1-streamless (also bind stream_id at open) | +32 B | per-link single-stream default |
| v1-packed (type‖tier‖flags into 1 byte, 3-bit type + 2-bit tier + 1 flag) | +29 B | version byte kept for transition |

Even the most aggressive v1 (29 B) does not reach TLS's 22 B: the 16-byte
tag is the authentication (TLS's tag is also 16) and the 4+4 epoch/seq are
what makes replay structurally rejectable without an anti-replay service  - 
TLS re-derives equivalent discipline from its stateful record counter plus
mandatory single-stream connections. The crossover payload size moves from
~33 KiB (v0) to ~15 KiB (v1-streamless)  - both are documented honestly in
the comparison doc; this is a wire-efficiency improvement, not a class flip.

## Why this document, not code

The captain's ruling is required for any v1 work (wire format v0 is out of
bounds for the perf effort). If a v1 is wanted later, the seam is already
clean: `wire::encode_header_into` is the single v0 header encoder on both
the send and receive paths (landed with the zero-copy framing change), so a
v1 header would be one new encoder + one version byte branch at decode.
