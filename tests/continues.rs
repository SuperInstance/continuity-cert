mod common;

use common::{fixture, payload};
use continuity_cert::{rule_and_bind, verify_continuity, ChangeKind, ContinuityVerdict, Verdict};

/// Legitimate continuation: consent present, evidence preserved, chain
/// linkage valid -> Continues, for every change kind.
#[test]
fn controlled_evolution_continues_for_every_change_kind() {
    for kind in ChangeKind::ALL {
        let f = fixture();
        let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
        evidence.change_kind = kind;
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
        assert_eq!(ruling.verdict.code(), "CONTINUES");
        assert_eq!(ruling.honest_verdict, Verdict::Accept);
        assert!(ruling.honest_verdict.accepted());
    }
}

/// The ruling emits a receipt-ledger Receipt bound into the successor's
/// chain: push it, verify against an out-of-band anchor.
#[test]
fn ruling_receipt_is_chain_bound() {
    let f = fixture();
    let evidence = f.evidence(Some(payload(b"predecessor consents")));
    let stamp = f.stamp();
    let mut ledger = f.successor_ledger;
    let before = ledger.root();
    let ruling = rule_and_bind(&mut ledger, &f.predecessor, Some(&evidence), &stamp).unwrap();
    assert_eq!(ruling.verdict, ContinuityVerdict::Continues);
    assert_eq!(ledger.len(), 2); // successor day one + the ruling
    let entry = ledger.get(1).unwrap();
    assert_eq!(entry.receipt.actor, "continuity-cert");
    assert_eq!(entry.receipt.action_kind, "verify-continuity");
    assert_eq!(entry.receipt.payload_digest, ruling.payload_digest);
    assert_eq!(entry.receipt.verdict, Verdict::Accept);
    assert_eq!(entry.receipt.seq, 1);
    assert_ne!(entry.head, before);
    // The extended ledger still verifies against its own anchor.
    let anchor = ledger.anchor();
    assert!(ledger.verify(Some(&anchor)).is_ok());
}

/// The claimed successor chain root is the head at verification time; the
/// ruling receipt extends the chain after the ruling.
#[test]
fn successor_root_is_verified_head_at_verification_time() {
    let f = fixture();
    let evidence = f.evidence(Some(payload(b"predecessor consents")));
    let ruling = verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    );
    assert_eq!(evidence.successor_chain_root, f.successor_ledger.root());
    assert_eq!(ruling.verdict, ContinuityVerdict::Continues);
}
