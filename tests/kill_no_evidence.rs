mod common;

use common::{fixture, payload};
use continuity_cert::{
    verify_continuity, ChangeKind, ContinuityVerdict, Refusal, Severed, Verdict,
};

/// THE KILL: a model/runtime change WITHOUT continuity evidence verifies
/// Severed, never silently Continues — even when the successor chain is
/// perfectly structured (rooted at the predecessor's root, well-formed).
#[test]
fn change_without_evidence_is_severed_not_continues() {
    let f = fixture();
    let ruling = verify_continuity(&f.predecessor, None, &f.successor_ledger, &f.stamp());
    assert_eq!(
        ruling.verdict,
        ContinuityVerdict::Severed(Severed::NoEvidence)
    );
    assert_ne!(ruling.verdict, ContinuityVerdict::Continues);
    assert_eq!(
        ruling.honest_verdict,
        Verdict::Refuse {
            why: Refusal::UncertifiedClaim,
            cert: None
        }
    );
    assert!(!ruling.honest_verdict.accepted());
    assert_eq!(ruling.verdict.code(), "SEVERED/NO-EVIDENCE");
}

/// The kill holds for every change kind and for both runtime-shaped kinds
/// explicitly (model upgrade, runtime migration).
#[test]
fn kill_holds_for_every_change_kind_when_evidence_absent() {
    for kind in ChangeKind::ALL {
        let f = fixture();
        let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
        evidence.change_kind = kind;
        // Evidence exists but is never presented: the successor claims the
        // change with nothing in hand.
        let ruling = verify_continuity(&f.predecessor, None, &f.successor_ledger, &f.stamp());
        assert_eq!(
            ruling.verdict,
            ContinuityVerdict::Severed(Severed::NoEvidence),
            "kind {}",
            kind
        );
        // And the well-formed evidence for the same kind still continues —
        // the difference is presentation, not structure.
        let ruling = verify_continuity(
            &f.predecessor,
            Some(&evidence),
            &f.successor_ledger,
            &f.stamp(),
        );
        assert_eq!(
            ruling.verdict,
            ContinuityVerdict::Continues,
            "kind {}",
            kind
        );
    }
}

/// A Severed ruling still emits its receipt (the refusal is auditable too).
#[test]
fn severed_ruling_emits_a_receipt() {
    let f = fixture();
    let ruling = verify_continuity(&f.predecessor, None, &f.successor_ledger, &f.stamp());
    assert_eq!(ruling.receipt.actor, "continuity-cert");
    assert_eq!(ruling.receipt.action_kind, "verify-continuity");
    assert_eq!(ruling.receipt.payload_digest, ruling.payload_digest);
    assert_eq!(ruling.receipt.verdict.code(), "REFUSE-UNCERTIFIED-CLAIM");
}
