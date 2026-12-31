mod common;

use common::{fixture, payload};
use continuity_cert::{rule_and_bind, verify_continuity, ContinuityVerdict, Digest, Severed};

type RunSnapshot = (Vec<u8>, Digest, Digest, Vec<u8>, ContinuityVerdict);

/// Two-run determinism: independent runs over freshly built fixtures
/// produce byte-identical evidence encodings, ruling payloads and receipts.
#[test]
fn two_runs_are_byte_identical() {
    let mut runs: Vec<RunSnapshot> = Vec::new();
    for _ in 0..2 {
        let f = fixture();
        let evidence = f.evidence(Some(payload(b"predecessor consents")));
        let ruling = verify_continuity(
            &f.predecessor,
            Some(&evidence),
            &f.successor_ledger,
            &f.stamp(),
        );
        runs.push((
            evidence.encode_vec(),
            evidence.digest(),
            ruling.payload_digest,
            ruling.receipt.encode_vec(),
            ruling.verdict,
        ));
    }
    assert_eq!(runs[0], runs[1]);
}

/// Determinism of the bound chain: two independent runs produce the same
/// full ledger image bytes and head.
#[test]
fn bound_ledgers_are_identical_across_runs() {
    let mut runs: Vec<(Vec<u8>, Digest)> = Vec::new();
    for _ in 0..2 {
        let f = fixture();
        let evidence = f.evidence(Some(payload(b"predecessor consents")));
        let stamp = f.stamp();
        let mut ledger = f.successor_ledger;
        rule_and_bind(&mut ledger, &f.predecessor, Some(&evidence), &stamp).unwrap();
        runs.push((ledger.to_bytes(), ledger.root()));
    }
    assert_eq!(runs[0], runs[1]);
}

/// Severed and Drifts rulings are deterministic too.
#[test]
fn negative_rulings_are_deterministic() {
    let mut runs: Vec<(Vec<u8>, Vec<u8>, ContinuityVerdict, ContinuityVerdict)> = Vec::new();
    for _ in 0..2 {
        let f = fixture();
        let severed = verify_continuity(&f.predecessor, None, &f.successor_ledger, &f.stamp());
        let unconsented = f.evidence(None);
        let drifts = verify_continuity(
            &f.predecessor,
            Some(&unconsented),
            &f.successor_ledger,
            &f.stamp(),
        );
        assert_eq!(
            severed.verdict,
            ContinuityVerdict::Severed(Severed::NoEvidence)
        );
        assert_eq!(drifts.verdict.code(), "DRIFTS/CONSENT-ABSENT");
        runs.push((
            severed.receipt.encode_vec(),
            drifts.receipt.encode_vec(),
            severed.verdict,
            drifts.verdict,
        ));
    }
    assert_eq!(runs[0], runs[1]);
}
