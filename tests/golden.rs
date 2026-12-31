mod common;

use common::{fixture, payload, ts};
use continuity_cert::{
    digest_hex, rule_and_bind, verify_continuity, ChangeKind, ContinuityEvidence,
    ContinuityVerdict, Verdict,
};

// Golden pins for the fixed fixture (predecessor ledger: two receipts over
// DEFAULT_GENESIS; successor ledger rooted at the predecessor root; model
// upgrade with consent). Values pinned 2026-12-30, stage 1.
const PIN_PRED_ROOT: &str = "290c98f4ae9197dddd183b6db317632055f742683ee34a08ca2d1ca7db1155f6";
const PIN_SUCCESSOR_ROOT: &str = "3e28bde63c9b24494f9a08c9508234a7f855607524e87c361df88444b83c634e";
const PIN_EVIDENCE_DIGEST: &str =
    "c98824fc2b0b41b097e6e35e27a20e0b9013299d24b734234c4dda3ffbd39fb5";
const PIN_PAYLOAD_CONTINUES: &str =
    "29f702c1e04c445499fced090aef1418b5b0f420861a76576186ace91606b9e5";
const PIN_PAYLOAD_SEVERED: &str =
    "492e5588596d35b395ab7c352c65cc5b25b14c0fed23cdf3d554256e46d8b995";
const PIN_LEDGER_IMAGE_SHA: &str =
    "e25198078d4a9a93808709d687665bd2b36e50a32fe25bf8b5087f1c7f95aab6";
const PIN_FINAL_HEAD: &str = "f3304265115f951cc014770c6735ed524205f4c9bc0c40cfe6b828974d02029e";

fn golden_evidence(f: &common::Fixture) -> ContinuityEvidence {
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.change_kind = ChangeKind::ModelUpgrade;
    evidence
}

#[test]
fn golden_pinned_verdicts_and_receipts() {
    let f = fixture();
    assert_eq!(digest_hex(&f.pred_root), PIN_PRED_ROOT);
    assert_eq!(digest_hex(&f.successor_root), PIN_SUCCESSOR_ROOT);

    let evidence = golden_evidence(&f);
    assert_eq!(digest_hex(&evidence.digest()), PIN_EVIDENCE_DIGEST);

    let continues = verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    );
    assert_eq!(continues.verdict, ContinuityVerdict::Continues);
    assert_eq!(continues.honest_verdict, Verdict::Accept);
    assert_eq!(digest_hex(&continues.payload_digest), PIN_PAYLOAD_CONTINUES);
    assert_eq!(continues.receipt.timestamp_logical, ts());

    let severed = verify_continuity(&f.predecessor, None, &f.successor_ledger, &f.stamp());
    assert_eq!(
        severed.verdict,
        ContinuityVerdict::Severed(continuity_cert::Severed::NoEvidence)
    );
    assert_eq!(digest_hex(&severed.payload_digest), PIN_PAYLOAD_SEVERED);

    // The bound ruling extends the successor ledger; pin the full image hash.
    // Drift ruling computed before the ledger is moved into the bind.
    let unconsented = f.evidence(None);
    let drifts = verify_continuity(
        &f.predecessor,
        Some(&unconsented),
        &f.successor_ledger,
        &f.stamp(),
    );

    let stamp = f.stamp();
    let mut ledger = f.successor_ledger;
    rule_and_bind(&mut ledger, &f.predecessor, Some(&evidence), &stamp).unwrap();
    let image = ledger.to_bytes();
    let image_sha = honest_core::Sha256::digest_parts(&[&image]);
    assert_eq!(digest_hex(&image_sha), PIN_LEDGER_IMAGE_SHA);
    assert_eq!(digest_hex(&ledger.root()), PIN_FINAL_HEAD);

    // Verdict vocabulary pins: the three values stay distinct and map onto
    // the closed honest-core vocabulary.
    assert_eq!(continues.verdict.code(), "CONTINUES");
    assert_eq!(continues.honest_verdict.code(), "ACCEPT");
    assert_eq!(drifts.verdict.code(), "DRIFTS/CONSENT-ABSENT");
    assert_eq!(drifts.honest_verdict.code(), "REFUSE-EVIDENCE");
    assert_eq!(severed.verdict.code(), "SEVERED/NO-EVIDENCE");
    assert_eq!(severed.honest_verdict.code(), "REFUSE-UNCERTIFIED-CLAIM");
}
