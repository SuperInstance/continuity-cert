mod common;

use common::{fixture, payload};
use continuity_cert::{verify_continuity, ContinuityVerdict, Refusal, Severed, Verdict};
use receipt_ledger::Ledger;

/// Claimed predecessor root differs from the preserved record ->
/// Severed(ForgedLinkage).
#[test]
fn forged_predecessor_root_is_severed() {
    let f = fixture();
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.predecessor_chain_root = payload(b"a fabricated predecessor root");
    let ruling = verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    );
    assert_eq!(
        ruling.verdict,
        ContinuityVerdict::Severed(Severed::ForgedLinkage)
    );
    assert_eq!(ruling.verdict.code(), "SEVERED/FORGED-LINKAGE");
    assert_eq!(
        ruling.honest_verdict,
        Verdict::Refuse {
            why: Refusal::Malformed,
            cert: None
        }
    );
}

/// Evidence names a different predecessor identity -> Severed(IdentityMismatch).
#[test]
fn foreign_predecessor_identity_is_severed() {
    let f = fixture();
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.predecessor_id = f.foreign_id();
    let ruling = verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    );
    assert_eq!(
        ruling.verdict,
        ContinuityVerdict::Severed(Severed::IdentityMismatch)
    );
    assert_eq!(ruling.verdict.code(), "SEVERED/IDENTITY-MISMATCH");
}

/// Claimed successor root is not the successor ledger's actual head ->
/// Severed(ForgedLinkage).
#[test]
fn forged_successor_root_is_severed() {
    let f = fixture();
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.successor_chain_root = payload(b"a fabricated successor root");
    let ruling = verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    );
    assert_eq!(
        ruling.verdict,
        ContinuityVerdict::Severed(Severed::ForgedLinkage)
    );
}

/// Successor ledger NOT rooted at the predecessor's chain root ->
/// Severed(ForgedLinkage): the chain itself tells the forgery.
#[test]
fn successor_ledger_not_rooted_at_predecessor_is_severed() {
    let f = fixture();
    // A successor ledger over the DEFAULT genesis: it does not continue the
    // predecessor's chain at all.
    let rogue = Ledger::new();
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.successor_chain_root = rogue.root();
    let ruling = verify_continuity(&f.predecessor, Some(&evidence), &rogue, &f.stamp());
    assert_eq!(
        ruling.verdict,
        ContinuityVerdict::Severed(Severed::ForgedLinkage)
    );
}

/// Consent does not launder a forgery: fully consented but structurally
/// forged evidence is still Severed (structural checks fire first).
#[test]
fn consent_does_not_launder_forgery() {
    let f = fixture();
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.predecessor_chain_root = payload(b"fabricated");
    evidence.successor_chain_root = payload(b"fabricated too");
    let ruling = verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    );
    assert_eq!(
        ruling.verdict,
        ContinuityVerdict::Severed(Severed::ForgedLinkage)
    );
}

/// A forged ruling still emits its refusal receipt (auditable refusal).
#[test]
fn forged_ruling_emits_a_receipt() {
    let f = fixture();
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.predecessor_id = f.foreign_id();
    let ruling = verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    );
    assert_eq!(ruling.receipt.action_kind, "verify-continuity");
    assert_eq!(ruling.receipt.payload_digest, ruling.payload_digest);
    assert_eq!(ruling.receipt.verdict.code(), "REFUSE-MALFORMED");
    let mut ledger = f.successor_ledger;
    ledger.push(ruling.receipt).unwrap();
    let anchor = ledger.anchor();
    assert!(ledger.verify(Some(&anchor)).is_ok());
}
