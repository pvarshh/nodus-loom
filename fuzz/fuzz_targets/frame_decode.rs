//! Fuzz target: the wire-v0 frame envelope decoder (`t3s-transport::wire`).
//!
//! Oracle: any buffer that decodes must re-encode and re-decode to the
//! identical frame and tag (encode/decode round-trip stability). A panic
//! on any input is a bug.

#![no_main]
use libfuzzer_sys::fuzz_target;
use t3s_transport::{decode_frame, encode_frame};

fuzz_target!(|data: &[u8]| {
    let Ok((frame, tag)) = decode_frame(data) else { return };
    let reencoded = encode_frame(&frame, &tag);
    match decode_frame(&reencoded) {
        Ok((frame2, tag2)) => {
            assert_eq!(frame2, frame, "decode(encode(decode(x))) must equal decode(x)");
            assert_eq!(tag2, tag, "tag must survive the round trip");
        }
        Err(e) => panic!("re-encoded frame failed to decode: {e:?}"),
    }
});
