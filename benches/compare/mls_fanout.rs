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

//! MLS group fan-out bench — the honest external comparator for the
//! t3s-groups fan-out row of docs/benchmark-comparison.md.
//!
//! OpenMLS 0.10 (RFC 9420 + draft-ietf-mls-pq-ciphersuites), libcrux crypto
//! provider. Two ciphersuites, both reported:
//!   - classical:  MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 (0x0001)
//!   - PQ hybrid:  MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519 (0x0010)
//!     — the SAME hybrid KEM family the TLS baseline negotiates
//!       (X25519MLKEM768), so the rows are directly comparable.
//!
//! Measured (the group-establishment cost path, mirroring what t3s-groups'
//! epoch-delivery-open measures — bookkeeping plus the per-member crypto the
//! protocol REQUIRES):
//!   - `key-packages-N`      N member key packages (per-member provisioning:
//!                           signature key + HPKE init key + key package)
//!   - `group-create`        1-member group (creator's tree init)
//!   - `add-commit-N`        add N-1 members + merge the commit — the MLS
//!                           epoch-establishment cost at N (the tree's
//!                           asymmetric encryption per member is the point)
//!
//! Run: cargo bench -p t3s-benches --bench mls_fanout
#![allow(dead_code)]

use std::time::Instant;

use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider;

const CLASSICAL: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const PQ: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;

fn member(i: usize) -> Vec<u8> {
    format!("member-{i}").into_bytes()
}

/// One member's full provisioning: signature key pair + stored + key package.
fn provision(
    cs: Ciphersuite,
    i: usize,
) -> (
    Provider,
    SignatureKeyPair,
    CredentialWithKey,
    KeyPackageBundle,
) {
    let provider = Provider::default();
    let signer = SignatureKeyPair::new(cs.signature_algorithm()).expect("sig key");
    signer.store(provider.storage()).expect("store sig key");
    let cwk = CredentialWithKey {
        credential: BasicCredential::new(member(i)).into(),
        signature_key: signer.public().into(),
    };
    let kp = KeyPackage::builder()
        .build(cs, &provider, &signer, cwk.clone())
        .expect("key package");
    (provider, signer, cwk, kp)
}

fn measure<F: FnMut()>(mut f: F, reps: usize) -> Vec<f64> {
    (0..reps)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect()
}

fn report(label: &str, cs_name: &str, mut ns: Vec<f64>) {
    ns.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = ns.len();
    let p50 = ns[n / 2];
    let min = ns[0];
    let unit = if p50 >= 1000.0 { "ms" } else { "µs" };
    let scale = |v: f64| if v >= 1000.0 { v / 1000.0 } else { v };
    println!(
        "MLS({cs_name}) {label} n={n} min={:.1}{unit} p50={:.1}{unit}",
        scale(min),
        scale(p50)
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--bench") {
        // cargo's filter arg; value may follow — our single bench runs all cases
    }
    for (cs, name) in [
        (CLASSICAL, "0x0001-classical"),
        (PQ, "0x0010-MLKEM768X25519"),
    ] {
        println!("== ciphersuite {name} ==");
        // per-member provisioning cost
        for n in [100usize, 1000] {
            let ns = measure(
                || {
                    for i in 0..n {
                        let _ = provision(cs, i);
                    }
                },
                5.min(1 + n / 500),
            );
            report(&format!("key-packages-{n}"), name, ns);
        }
        // creator group init
        let ns = measure(
            || {
                let (provider, signer, cwk, _kp) = provision(cs, 0);
                let _g = MlsGroup::builder()
                    .ciphersuite(cs)
                    .build(&provider, &signer, cwk)
                    .expect("group create");
            },
            10,
        );
        report("group-create-1", name, ns);
        // the epoch-establishment commit at N members
        for n in [100usize, 1000] {
            let reps = if n >= 1000 { 3 } else { 5 };
            let ns = measure(
                || {
                    let (provider, signer, cwk, _kp) = provision(cs, 0);
                    let mut group = MlsGroup::builder()
                        .ciphersuite(cs)
                        .build(&provider, &signer, cwk)
                        .expect("group create");
                    let kps: Vec<_> = (1..n)
                        .map(|i| provision(cs, i))
                        .map(|(_p, _s, _c, kp)| kp.key_package().clone())
                        .collect();
                    let (_commit, _welcome, _gi) = group
                        .add_members(&provider, &signer, &kps)
                        .expect("add members");
                    group.merge_pending_commit(&provider).expect("merge commit");
                },
                reps,
            );
            report(&format!("add-commit-{n}"), name, ns);
        }
    }
}
