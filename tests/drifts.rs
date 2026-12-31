mod common;

use common::{fixture, payload};
use continuity_cert::{verify_continuity, ContinuityVerdict, Drifted, Refusal, Verdict};

/// Unconsented change: evidence and linkage valid, consent absent ->
/// Drifts(ConsentAbsent). Flagged, never silently accepted.
#[test]
fn unconsented_change_drifts() {
    let f = fixture();
    let evidence = f.evidence(None);
    let ruling = verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    );
    assert_eq!(
        ruling.verdict,
        ContinuityVerdict::Drifts(Drifted::ConsentAbsent)
    );
    assert_eq!(ruling.verdict.code(), "DRIFTS/CONSENT-ABSENT");
    assert_eq!(
        ruling.honest_verdict,
        Verdict::Refuse {
            why: Refusal::Evidence,
            cert: None
        }
    );
    assert!(!ruling.honest_verdict.accepted());
}

/// Predecessor's own evidence not preserved -> Drifts(PredecessorEvidenceLost),
/// even with consent present.
#[test]
fn lost_predecessor_evidence_drifts() {
    let f = fixture();
    let mut predecessor = f.predecessor;
    predecessor.evidence_preserved = false;
    let evidence = f.evidence(Some(payload(b"predecessor consents")));
    let ruling = verify_continuity(
        &predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    );
    assert_eq!(
        ruling.verdict,
        ContinuityVerdict::Drifts(Drifted::PredecessorEvidenceLost)
    );
    assert_eq!(ruling.verdict.code(), "DRIFTS/PREDECESSOR-EVIDENCE-LOST");
    assert!(!ruling.honest_verdict.accepted());
}

/// Drift is never merged with Continues or Severed: the three values stay
/// distinct (the closed vocabulary's point).
#[test]
fn drifts_is_distinct_from_continues_and_severed() {
    let f = fixture();
    let consented = f.evidence(Some(payload(b"c")));
    let unconsented = f.evidence(None);
    let c = verify_continuity(
        &f.predecessor,
        Some(&consented),
        &f.successor_ledger,
        &f.stamp(),
    );
    let d = verify_continuity(
        &f.predecessor,
        Some(&unconsented),
        &f.successor_ledger,
        &f.stamp(),
    );
    let s = verify_continuity(&f.predecessor, None, &f.successor_ledger, &f.stamp());
    assert_ne!(c.verdict, d.verdict);
    assert_ne!(d.verdict, s.verdict);
    assert_ne!(c.verdict, s.verdict);
}
