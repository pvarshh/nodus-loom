//! Exhaustive bounded-state model check of the GroupEpochs port.
//!
//! Mirrors the TLC run of `GroupEpochs.tla` (config: Persons {m1,m2,m3} ·
//! InitialMembers {m1,m2} · MaxEpochs 2 · MaxMsgs 1 — 53,567 generated /
//! 14,066 distinct states, PASS). Every reachable state must satisfy both FS
//! invariants. The same bounds keep the state space small enough for a unit
//! test; full-scale bounds stay the TLC cluster's job.

use t3s_groups::{GroupError, GroupState, MemberId};

fn m(i: u8) -> MemberId {
    MemberId([i; 4])
}

#[test]
fn exhaustive_model_check_matches_tlc_bounds() {
    let start = GroupState::new([m(1), m(2), m(3)], [m(1), m(2)], 2, 1);

    let mut visited: std::collections::HashSet<GroupState> = std::collections::HashSet::new();
    let mut queue: std::collections::VecDeque<GroupState> = std::collections::VecDeque::new();
    queue.push_back(start.clone());
    visited.insert(start);

    let mut checked = 0usize;
    while let Some(state) = queue.pop_front() {
        checked += 1;
        assert!(visited.len() < 2_000_000, "state space blew past the model bound");
        assert!(
            state.fs_invariants_hold(),
            "FS invariant violated in reachable state: {state:?}"
        );

        for next in successors(&state) {
            if visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }
    }
    // The exploration must be non-trivial (the TLC run found ~14k distinct).
    assert!(checked > 1000, "exploration too small to be meaningful: {checked} states");
}

/// Enumerate every successor state (the PlusCal action set, one step each).
fn successors(s: &GroupState) -> Vec<GroupState> {
    let mut out = Vec::new();

    // Authority: init epoch
    let mut s1 = s.clone();
    if s1.init_epoch().is_ok() {
        out.push(s1);
    }

    // Authority: open each openable epoch
    for e in 0..s.epochs_initialized() {
        let mut s2 = s.clone();
        if s2.open_epoch(e).is_ok() {
            out.push(s2);
        }
    }

    // Authority: remove / add members
    for mbr in s.members().iter().copied().collect::<Vec<_>>() {
        let mut s3 = s.clone();
        if s3.remove_member(mbr).is_ok() {
            out.push(s3);
        }
    }
    for p in [m(1), m(2), m(3)] {
        let mut s4 = s.clone();
        if s4.add_member(p).is_ok() {
            out.push(s4);
        }
    }

    // Persons: deliver
    for e in 0..s.epochs_initialized() {
        for p in [m(1), m(2), m(3)] {
            let mut s5 = s.clone();
            if s5.deliver(e, p).is_ok() {
                out.push(s5);
            }
        }
    }

    // Persons: compose under each openable (member, epoch) pair
    for p in [m(1), m(2), m(3)] {
        for e in 0..s.epochs_initialized() {
            let mut s6 = s.clone();
            if s6.compose(p, e).is_ok() {
                out.push(s6);
            }
        }
    }

    // Persons: read composed messages they hold material for
    let messages: Vec<_> = s.composed_messages().copied().collect();
    for p in [m(1), m(2), m(3)] {
        for msg in &messages {
            let mut s7 = s.clone();
            if s7.read(p, msg).is_ok() {
                out.push(s7);
            }
        }
    }

    out
}

// ---------------------------------------------------------------------------
// Behavior tests for the two design pins the TLC diagnostics surfaced
// (2.D1 prep-bridge, 2.D2 permissive compose) — encoded as refusals here,
// because the corrected design simply has no such action.
// ---------------------------------------------------------------------------

#[test]
fn removed_member_composes_nothing() {
    let mut g = GroupState::new([m(1), m(2)], [m(1), m(2)], 4, 4);
    let e0 = g.init_epoch().expect("init");
    g.deliver(e0, m(1)).expect("deliver");
    g.deliver(e0, m(2)).expect("deliver");
    g.open_epoch(e0).expect("open");
    g.remove_member(m(1)).expect("remove");
    // The removed member still holds epoch 0's material (they keep what they
    // received — that is why the delivery gate is the enforcement point)…
    assert!(g.held_epochs(m(1)).unwrap().contains(&e0));
    // …but they are out of the member list, so composition is refused.
    assert!(matches!(g.compose(m(1), e0), Err(GroupError::NotMember(_))));
    // And a straggler cannot compose under the still-open old epoch after a
    // removal: the floor closed it (diagnostic 2.D2's exact lesson).
    assert!(matches!(
        g.compose(m(2), e0),
        Err(GroupError::BelowComposeFloor { .. })
    ));
}

#[test]
fn removal_takes_effect_at_the_next_epoch_boundary() {
    let mut g = GroupState::new([m(1), m(2)], [m(1), m(2)], 4, 4);
    let e0 = g.init_epoch().unwrap();
    g.deliver(e0, m(1)).unwrap();
    g.deliver(e0, m(2)).unwrap();
    g.open_epoch(e0).unwrap();
    g.remove_member(m(1)).unwrap();
    // The next epoch is bound to the post-removal list: m1 is not a
    // recipient and the delivery gate refuses them (mail stops).
    let e1 = g.init_epoch().unwrap();
    assert!(!g.recipients_of(e1).unwrap().contains(&m(1)));
    assert!(matches!(g.deliver(e1, m(1)), Err(GroupError::NotRecipient { .. })));
    // m2 reads e1; m1 can never hold e1 ⟹ HeldWithinMembership holds.
    g.deliver(e1, m(2)).unwrap();
    g.open_epoch(e1).unwrap();
    assert!(g.held_within_membership());
}

#[test]
fn epoch_open_erases_older_held_material() {
    let mut g = GroupState::new([m(1), m(2)], [m(1), m(2)], 4, 4);
    let e0 = g.init_epoch().unwrap();
    g.deliver(e0, m(1)).unwrap();
    g.deliver(e0, m(2)).unwrap();
    g.open_epoch(e0).unwrap();
    let e1 = g.init_epoch().unwrap();
    g.deliver(e1, m(1)).unwrap();
    g.deliver(e1, m(2)).unwrap();
    g.open_epoch(e1).unwrap();
    // Opening e1 erased e0's material from holders' sets.
    assert!(!g.held_epochs(m(1)).unwrap().contains(&e0), "FS by erasure at epoch open");
    assert!(g.held_epochs(m(1)).unwrap().contains(&e1));
}

#[test]
fn sender_auth_price_table_matches_dd13() {
    use t3s_groups::SenderAuth;
    assert_eq!(SenderAuth::MembershipClaimed.tags_per_message(100, 5), 1);
    assert_eq!(SenderAuth::PerSenderAttribution.tags_per_message(100, 5), 100);
    assert_eq!(SenderAuth::CommitteeAttested.tags_per_message(100, 5), 5);
}
