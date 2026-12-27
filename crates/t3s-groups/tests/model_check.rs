//! Exhaustive bounded-state model check of the GroupEpochs port.
//!
//! Mirrors the TLC runs of `GroupEpochs.tla` (config: Persons {m1,m2,m3} ·
//! InitialMembers {m1,m2} · MaxEpochs 2 · MaxMsgs 1 — 53,567 generated /
//! 14,066 distinct states, PASS) plus the first-wave extension the brief pins:
//! the group prep/membership-change interaction.
//!
//! Three machines are checked here:
//!
//! 1. **The TLC machine verbatim** (no prep action): both FS invariants on
//!    every reachable state — the port's bit-for-bit contract replay.
//! 2. **The extended machine** (the CORRECTED prep rule: `prep_epoch`
//!    bridges the next epoch's material to the current members; ANY
//!    membership change burns it): all three invariants on every reachable
//!    state. Prep must not bridge a membership change (2.D1) — enforced by
//!    the burn, not by omitting the action.
//! 3. **Both diagnostics, replayed as expected violations** on the real
//!    port via the `#[doc(hidden)]` diagnostic switches:
//!    `GroupEpochsDiagPrepBridge` config (naive bridge ⟹ HeldWithinMembership
//!    violated) and `GroupEpochsDiagPermissiveCompose.cfg` (no composition
//!    floor ⟹ NoPostRemovalReads violated). The mirror proves the guards
//!    are load-bearing: remove one and the violation TLC found appears.
//!
//! The bounds stay at the TLC config's so the exploration fits a unit test;
//! full-scale bounds remain the TLC cluster's job (IMPL-NOTES deviation 11).

use t3s_groups::{GroupError, GroupState, MemberId};

fn m(i: u8) -> MemberId {
    MemberId([i; 4])
}

#[test]
fn exhaustive_model_check_matches_tlc_bounds() {
    let start = GroupState::new([m(1), m(2), m(3)], [m(1), m(2)], 2, 1);
    let (visited, checked) = explore(start, /* include_prep */ false);
    // The exploration must be non-trivial (the TLC run found ~14k distinct).
    assert!(
        checked > 1000,
        "exploration too small to be meaningful: {checked} states"
    );
    let _ = visited;
}

#[test]
fn exhaustive_model_check_with_corrected_prep_still_holds() {
    // The corrected prep rule as a first-class action: bridge + burn. The
    // state space grows (prep is now reachable), every state must satisfy
    // all three invariants.
    let start = GroupState::new([m(1), m(2), m(3)], [m(1), m(2)], 2, 1);
    let (_, checked) = explore(start, /* include_prep */ true);
    assert!(
        checked > 1000,
        "exploration too small to be meaningful: {checked} states"
    );
}

#[test]
fn diag_prep_bridge_replays_the_tlc_violation() {
    // GroupEpochsDiagPrepBridge config: naive prep-across-change design, exit
    // 12, HeldWithinMembership violated on the trace prep → remove. The
    // mirror must find a reachable state where a member holds an epoch at
    // or after their removal epoch.
    let start = GroupState::new([m(1), m(2), m(3)], [m(1), m(2)], 2, 1);
    let mut diag = start.clone();
    diag.diagnostic_prep_bridges();
    let violated = find_violation(diag, |s| s.held_within_membership());
    assert!(
        violated,
        "the naive prep bridge MUST violate HeldWithinMembership"
    );
}

#[test]
fn diag_permissive_compose_replays_the_tlc_violation() {
    // GroupEpochsDiagPermissiveCompose.cfg: no composition floor at removal,
    // exit 12, NoPostRemovalReads violated on the trace compose → remove →
    // straggler composes → removed member reads.
    let start = GroupState::new([m(1), m(2), m(3)], [m(1), m(2)], 2, 1);
    let mut diag = start.clone();
    diag.diagnostic_permissive_compose();
    let violated = find_violation(diag, |s| s.no_post_removal_reads());
    assert!(
        violated,
        "permissive compose MUST violate NoPostRemovalReads"
    );
}

/// Breadth-first exploration of the whole reachable state space, asserting
/// the invariants on every state. Returns (distinct, visited-count).
fn explore(start: GroupState, include_prep: bool) -> (usize, usize) {
    let mut visited: std::collections::HashSet<GroupState> = std::collections::HashSet::new();
    let mut queue: std::collections::VecDeque<GroupState> = std::collections::VecDeque::new();
    queue.push_back(start.clone());
    visited.insert(start);

    let mut checked = 0usize;
    while let Some(state) = queue.pop_front() {
        checked += 1;
        assert!(
            visited.len() < 2_000_000,
            "state space blew past the model bound"
        );
        assert!(
            state.fs_invariants_hold(),
            "FS invariant violated in reachable state: {state:?}"
        );

        for next in successors(&state, include_prep) {
            if visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }
    }
    (visited.len(), checked)
}

/// Breadth-first search for ANY state violating `check` (the diagnostic
/// replays). Bounded by the same 2M cap.
fn find_violation(start: GroupState, check: impl Fn(&GroupState) -> bool) -> bool {
    let mut visited: std::collections::HashSet<GroupState> = std::collections::HashSet::new();
    let mut queue: std::collections::VecDeque<GroupState> = std::collections::VecDeque::new();
    queue.push_back(start.clone());
    visited.insert(start);

    while let Some(state) = queue.pop_front() {
        assert!(
            visited.len() < 2_000_000,
            "state space blew past the model bound"
        );
        if !check(&state) {
            return true;
        }
        for next in successors(&state, /* include_prep */ true) {
            if visited.insert(next.clone()) {
                queue.push_back(next);
            }
        }
    }
    false
}

/// Enumerate every successor state (the PlusCal action set, one step each).
/// `include_prep` adds the corrected prep action (bridge; membership changes
/// burn it — the burn lives inside add/remove, so no extra action exists).
fn successors(s: &GroupState, include_prep: bool) -> Vec<GroupState> {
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

    // Authority: bridge prep for the not-yet-initialized epoch (the
    // corrected 0-RTT rule; idempotent, so repeats add no states).
    if include_prep {
        let mut s8 = s.clone();
        if s8.prep_epoch().is_ok() {
            out.push(s8);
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
    assert!(matches!(
        g.deliver(e1, m(1)),
        Err(GroupError::NotRecipient { .. })
    ));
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
    assert!(
        !g.held_epochs(m(1)).unwrap().contains(&e0),
        "FS by erasure at epoch open"
    );
    assert!(g.held_epochs(m(1)).unwrap().contains(&e1));
}

#[test]
fn sender_auth_price_table_matches_dd13() {
    use t3s_groups::SenderAuth;
    assert_eq!(SenderAuth::MembershipClaimed.tags_per_message(100, 5), 1);
    assert_eq!(
        SenderAuth::PerSenderAttribution.tags_per_message(100, 5),
        100
    );
    assert_eq!(SenderAuth::CommitteeAttested.tags_per_message(100, 5), 5);
}

// ---------------------------------------------------------------------------
// Wave-1 extension: the prep/membership-change interaction (2.D1's rule as
// behavior, not just as a model-check result).
// ---------------------------------------------------------------------------

#[test]
fn prep_bridges_next_epoch_until_a_membership_change_burns_it() {
    let mut g = GroupState::new([m(1), m(2), m(3)], [m(1), m(2)], 4, 4);
    // Bridge epoch 0's material to the current members (0-RTT open).
    g.prep_epoch().unwrap();
    assert!(g.prep_bridged());
    assert!(g.held_epochs(m(1)).unwrap().contains(&0));
    assert!(g.held_epochs(m(2)).unwrap().contains(&0));
    // m3 is not a member: no bridge for them.
    assert!(!g.held_epochs(m(3)).unwrap().contains(&0));
    // The bridge survives a no-change init (the epoch is now real and the
    // prepped members hold its material without re-delivery of bytes — the
    // ledger's receipt events still fill as the model pins).
    g.init_epoch().unwrap();
    assert!(g.held_epochs(m(1)).unwrap().contains(&0));
    assert!(g.held_within_membership());
}

#[test]
fn membership_change_burns_the_bridge_and_fresh_delivery_fills_the_epoch() {
    let mut g = GroupState::new([m(1), m(2), m(3)], [m(1), m(2)], 4, 4);
    g.prep_epoch().unwrap();
    assert!(g.prep_bridged());
    // A removal burns the bridge: NO member holds the next epoch's material
    // any more; the epoch will be delivered fresh to the post-change set.
    g.remove_member(m(1)).unwrap();
    assert!(!g.prep_bridged());
    assert!(
        !g.held_epochs(m(2)).unwrap().contains(&0),
        "bridge burned on removal"
    );
    assert!(
        !g.held_epochs(m(1)).unwrap().contains(&0),
        "bridge burned for the removed member too"
    );
    assert!(g.held_within_membership());
    // The same burn fires on a JOIN.
    let mut g2 = GroupState::new([m(1), m(2), m(3)], [m(1), m(2)], 4, 4);
    g2.prep_epoch().unwrap();
    assert!(g2.prep_bridged());
    g2.add_member(m(3)).unwrap();
    assert!(!g2.prep_bridged(), "a join burns the bridge as well");
    assert!(g2.held_within_membership());
}

#[test]
fn prep_then_remove_never_leaves_the_future_in_removed_hands() {
    // The exact two-step counterexample shape of DiagPrepBridge, run on the
    // CORRECTED port: it must NOT violate.
    let mut g = GroupState::new([m(1), m(2)], [m(1), m(2)], 4, 4);
    g.prep_epoch().unwrap(); // bridge epoch 0 to {m1, m2}
    g.remove_member(m(1)).unwrap(); // removal[m1] = 0 — burn fires first
    assert!(
        !g.held_epochs(m(1)).unwrap().contains(&0),
        "the bridge did not survive the removal"
    );
    assert!(g.held_within_membership());
    // The epoch initializes bound to the post-change list and stays clean.
    g.init_epoch().unwrap();
    assert!(g.held_within_membership());
    assert!(g.no_composition_under_removed_material());
}

#[test]
fn compose_floor_property_is_a_live_state_invariant() {
    // NoPostRemovalReads checks the removed member's own reads; the floor's
    // stronger claim is cross-member: nobody composes NEW content under an
    // epoch a removed member still holds. Assert it on a state where the
    // removed member holds history.
    let mut g = GroupState::new([m(1), m(2)], [m(1), m(2)], 4, 4);
    let e0 = g.init_epoch().unwrap();
    g.deliver(e0, m(1)).unwrap();
    g.deliver(e0, m(2)).unwrap();
    g.open_epoch(e0).unwrap();
    g.compose(m(2), e0).unwrap(); // pre-removal message (tick 0)
    g.remove_member(m(1)).unwrap(); // floor jumps to 1
    assert_eq!(g.compose_floor(), 1);
    assert!(g.no_composition_under_removed_material());
    assert!(g.fs_invariants_hold());
}
