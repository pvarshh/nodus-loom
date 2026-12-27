//! The audit surface: plain-text reports a CLI prints as-is.
//!
//! 09 §3's reconciliation audits and 09 §1.1's compromise accounting,
//! rendered. The `t3s-cli` wave (row 7) calls these and prints; everything
//! they report is already derived from the ledgers' public snapshots, so a
//! report is a pure function of ledger state — deterministic, no I/O, no
//! ambient trust.
use crate::ledger::{ConsumptionStamp, HolderLedger, IssuerLedger};
use crate::reconcile::{reconcile, Discrepancy};
use alloc::format;
use alloc::string::String;

/// One-sided issuer report: counters, conservation, lifecycle state.
pub fn issuer_audit(issuer: &IssuerLedger) -> String {
    let c = issuer.counters;
    let mut s = String::new();
    s.push_str(&format!("issuer stream={}\n", issuer.stream()));
    s.push_str(&format!(
        "  counters: issued={} acked={} outstanding={} written_off={} destroyed={}\n",
        c.issued, c.acked, c.outstanding, c.written_off, c.destroyed
    ));
    s.push_str(&format!(
        "  conservation (F-05): {}\n",
        if issuer.check_conservation().is_ok() {
            "OK"
        } else {
            "BROKEN"
        }
    ));
    s.push_str(&format!("  poisoned: {}\n", issuer.is_poisoned()));
    s.push_str(&format!("  superseded: {}\n", issuer.superseded()));
    s.push_str(&format!("  next offset: {}\n", issuer.next_offset()));
    let in_flight = issuer.outstanding_ranges();
    s.push_str(&format!(
        "  in flight (dispatched, unacked): {} range(s)\n",
        in_flight.len()
    ));
    for r in &in_flight {
        s.push_str(&format!("    {}\n", r));
    }
    s
}

/// One-sided holder report: counters, conservation, and the compromise
/// accounting — every consumption event enumerated (09 §1.1: the stolen
/// ledger's damage is finite, countable, auditable).
pub fn holder_audit(holder: &HolderLedger) -> String {
    let c = holder.counters;
    let mut s = String::new();
    s.push_str(&format!("holder stream={}\n", holder.stream()));
    s.push_str(&format!(
        "  counters: received={} consumed={} reserved={} destroyed={}\n",
        c.received, c.consumed, c.reserved, c.destroyed
    ));
    s.push_str(&format!(
        "  conservation (F-05): {}\n",
        if holder.check_conservation().is_ok() {
            "OK"
        } else {
            "BROKEN"
        }
    ));
    s.push_str(&format!("  poisoned: {}\n", holder.is_poisoned()));
    s.push_str(&format!("  superseded: {}\n", holder.superseded()));
    s.push_str(&format!(
        "  pointer (next expected): {}\n",
        holder.next_offset()
    ));
    let records = holder.consumption_records();
    s.push_str(&format!(
        "  compromise accounting: {} event(s), {} byte(s) countable (bounded by issued)\n",
        records.len(),
        c.consumed
    ));
    for r in &records {
        let stamp = match r.stamp {
            ConsumptionStamp::Frame { epoch, seq } => format!("frame epoch={} seq={}", epoch, seq),
            ConsumptionStamp::Unstamped => "unstamped purpose".to_string(),
        };
        s.push_str(&format!("    {} ({})\n", r.range, stamp));
    }
    s
}

/// The two-sided audit: reconciliation findings plus both counters. Clean
/// output is the audit's pass mark; every finding names the repair path
/// (resyncable burn vs route-to-audit-process).
pub fn audit_report(issuer: &IssuerLedger, holder: &HolderLedger) -> String {
    let recon = reconcile(issuer, holder);
    let mut s = String::new();
    s.push_str(&format!(
        "audit stream={} (issuer vs holder)\n",
        issuer.stream()
    ));
    s.push_str(&format!(
        "  pointers: issuer next={}, holder next={} (delta={})\n",
        recon.issuer_next,
        recon.holder_next,
        recon.issuer_next.saturating_sub(recon.holder_next)
    ));
    s.push_str(&format!(
        "  reconciliation: {}\n",
        if recon.clean() { "CLEAN" } else { "FINDINGS" }
    ));
    for d in &recon.discrepancies {
        s.push_str(&format!("    {}\n", describe_discrepancy(d)));
    }
    s.push_str(&format!(
        "  in flight (dispatched, unacked): {} range(s)\n",
        recon.in_flight.len()
    ));
    for r in &recon.in_flight {
        s.push_str(&format!(
            "    {} (resyncable: burn on the next resync)\n",
            r
        ));
    }
    s.push_str(&format!(
        "  conservation: issuer {}, holder {}\n",
        if issuer.check_conservation().is_ok() {
            "OK"
        } else {
            "BROKEN"
        },
        if holder.check_conservation().is_ok() {
            "OK"
        } else {
            "BROKEN"
        },
    ));
    let records = holder.consumption_records();
    s.push_str(&format!(
        "  compromise accounting (09 §1.1): {} consumption event(s), {} byte(s) countable (bounded by issued {})\n",
        records.len(),
        holder.counters.consumed,
        issuer.counters.issued
    ));
    s
}

fn describe_discrepancy(d: &Discrepancy) -> String {
    match d {
        Discrepancy::IssuerAhead { range } => format!(
            "{} delivered on the issuer ledger, denied by the holder's — double-entry break, route to the audit process",
            range
        ),
        Discrepancy::HolderAhead { range } => format!(
            "{} received by the holder, never acked by the issuer — double-entry break, route to the audit process",
            range
        ),
        Discrepancy::UnauthorizedConsumption { range } => {
            format!("{} consumed without a covering delivery — theft signal", range)
        }
        Discrepancy::OverlapDetected { where_, range } => {
            format!("overlap detected in {} at {} — reuse; the ledger itself is suspect", where_, range)
        }
    }
}
