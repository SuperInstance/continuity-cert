//! Frozen kill printers for continuity-cert 0.2.0. See PRE-REGISTRATION.md.

mod common;

use common::{fixture, payload};
use continuity_cert::{digest_hex, verify_continuity, ChangeKind, ContinuityVerdict, Severed};

#[test]
fn no_evidence_severed_denominator() {
    let mut pass = 0usize;
    for kind in ChangeKind::ALL {
        let f = fixture();
        let _kind = kind;
        let ruling = verify_continuity(&f.predecessor, None, &f.successor_ledger, &f.stamp());
        if ruling.verdict == ContinuityVerdict::Severed(Severed::NoEvidence) {
            pass += 1;
        }
    }
    println!("no_evidence_severed {pass}/4");
    assert_eq!(pass, 4);
}

#[test]
fn forged_controls_severed_denominator() {
    // The six controls live in tests/forged.rs. This printer re-checks the
    // same six structural forgeries and prints the frozen denominator.
    use continuity_cert::Ledger;
    let mut pass = 0usize;

    let f = fixture();
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.predecessor_chain_root = payload(b"a fabricated predecessor root");
    if verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    )
    .verdict
        == ContinuityVerdict::Severed(Severed::ForgedLinkage)
    {
        pass += 1;
    }

    let f = fixture();
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.predecessor_id = f.foreign_id();
    if verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    )
    .verdict
        == ContinuityVerdict::Severed(Severed::IdentityMismatch)
    {
        pass += 1;
    }

    let f = fixture();
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.successor_chain_root = payload(b"a fabricated successor root");
    if verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    )
    .verdict
        == ContinuityVerdict::Severed(Severed::ForgedLinkage)
    {
        pass += 1;
    }

    let f = fixture();
    let rogue = Ledger::new();
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.successor_chain_root = rogue.root();
    if verify_continuity(&f.predecessor, Some(&evidence), &rogue, &f.stamp()).verdict
        == ContinuityVerdict::Severed(Severed::ForgedLinkage)
    {
        pass += 1;
    }

    let f = fixture();
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.predecessor_chain_root = payload(b"fabricated");
    evidence.successor_chain_root = payload(b"fabricated too");
    if verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    )
    .verdict
        == ContinuityVerdict::Severed(Severed::ForgedLinkage)
    {
        pass += 1;
    }

    let f = fixture();
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.predecessor_id = f.foreign_id();
    let ruling = verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    );
    if ruling.verdict == ContinuityVerdict::Severed(Severed::IdentityMismatch)
        && ruling.receipt.verdict.code() == "REFUSE-MALFORMED"
    {
        pass += 1;
    }

    println!("forged_controls_severed {pass}/6");
    assert_eq!(pass, 6);
}

#[test]
fn legacy_goldens_denominator() {
    let f = fixture();
    let mut evidence = f.evidence(Some(payload(b"predecessor consents")));
    evidence.change_kind = ChangeKind::ModelUpgrade;
    let continues = verify_continuity(
        &f.predecessor,
        Some(&evidence),
        &f.successor_ledger,
        &f.stamp(),
    );
    let severed = verify_continuity(&f.predecessor, None, &f.successor_ledger, &f.stamp());
    let pins = [
        (
            digest_hex(&f.pred_root),
            "290c98f4ae9197dddd183b6db317632055f742683ee34a08ca2d1ca7db1155f6",
        ),
        (
            digest_hex(&f.successor_root),
            "3e28bde63c9b24494f9a08c9508234a7f855607524e87c361df88444b83c634e",
        ),
        (
            digest_hex(&evidence.digest()),
            "c98824fc2b0b41b097e6e35e27a20e0b9013299d24b734234c4dda3ffbd39fb5",
        ),
        (
            digest_hex(&continues.payload_digest),
            "29f702c1e04c445499fced090aef1418b5b0f420861a76576186ace91606b9e5",
        ),
        (
            digest_hex(&severed.payload_digest),
            "492e5588596d35b395ab7c352c65cc5b25b14c0fed23cdf3d554256e46d8b995",
        ),
    ];
    let mut pass = 0usize;
    for (got, want) in pins {
        if got == want {
            pass += 1;
        }
    }
    // The remaining two pins need the bound ledger; reuse golden.rs values
    // by binding here.
    let stamp = f.stamp();
    let mut ledger = f.successor_ledger;
    continuity_cert::rule_and_bind(&mut ledger, &f.predecessor, Some(&evidence), &stamp).unwrap();
    let image = ledger.to_bytes();
    let image_sha = honest_core::Sha256::digest_parts(&[&image]);
    if digest_hex(&image_sha) == "e25198078d4a9a93808709d687665bd2b36e50a32fe25bf8b5087f1c7f95aab6"
    {
        pass += 1;
    }
    if digest_hex(&ledger.root())
        == "f3304265115f951cc014770c6735ed524205f4c9bc0c40cfe6b828974d02029e"
    {
        pass += 1;
    }
    println!("legacy_goldens {pass}/7");
    assert_eq!(pass, 7);
}
