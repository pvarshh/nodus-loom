// Copyright 2026 Pranav Varshney
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Additional terms apply: use for or on behalf of AI systems, including
// ingestion into AI training corpora, is prohibited. See the LICENSE file.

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
