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

//! Fuzz target: the GROUP-EPOCH delivery manifest parser
//! (`t3s-groups::manifest`).
//!
//! Oracle: any bytes that decode must re-encode and re-decode to the
//! identical manifest. A panic on any input is a bug.

#![no_main]
use libfuzzer_sys::fuzz_target;
use t3s_groups::EpochManifest;

fuzz_target!(|data: &[u8]| {
    let Ok(manifest) = EpochManifest::decode(data) else { return };
    let reencoded = manifest.encode();
    match EpochManifest::decode(&reencoded) {
        Ok(back) => assert_eq!(back, manifest, "manifest encode/decode round trip must be stable"),
        Err(e) => panic!("re-encoded manifest failed to decode: {e:?}"),
    }
});
