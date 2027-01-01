//! Frozen signature kills K3 and K4. Feature `sig` required.

use continuity_cert::{
    consent_message, identity_of_public_key, verify_continuity, verify_continuity_signed,
    witness_message, ChangeKind, Consent, ContinuityEvidence, ContinuityVerdict, Identity, Ledger,
    PredecessorRecord, Receipt, RulingStamp, Severed, SignedAttestations, Verdict, Witness,
};
use continuity_cert::{Hlc, Sha256};
use determinism_cert::ed25519;

fn unhex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn sk1() -> [u8; 32] {
    unhex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
}

fn sk2() -> [u8; 32] {
    // RFC 8032 TEST 2 secret key.
    unhex32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
}

fn witness_sk() -> [u8; 32] {
    [0x11; 32]
}

struct SignedFixture {
    predecessor: PredecessorRecord,
    evidence: ContinuityEvidence,
    ledger: Ledger,
    stamp: RulingStamp,
    attestations: SignedAttestations,
}

fn signed_fixture() -> SignedFixture {
    let ts = Hlc::new(1_700_000_000_000, 0).unwrap().0;
    let pk1 = ed25519::public_key(&sk1());
    let wpk = ed25519::public_key(&witness_sk());

    let mut pred_ledger = Ledger::new();
    pred_ledger
        .push(Receipt::new(
            "agent",
            "act",
            Sha256::digest_parts(&[b"predecessor day one"]),
            Verdict::Accept,
            ts,
            None,
        ))
        .unwrap();
    let pred_root = pred_ledger.root();
    let pred = Identity::from_key_material(&pk1, pred_root);
    let predecessor = PredecessorRecord {
        identity: pred,
        chain_root: pred_root,
        evidence_preserved: true,
    };
    let mut ledger = Ledger::with_genesis(&pred_root);
    ledger
        .push(Receipt::new(
            "agent",
            "act",
            Sha256::digest_parts(&[b"successor day one"]),
            Verdict::Accept,
            ts,
            None,
        ))
        .unwrap();
    let successor_root = ledger.root();
    let evidence = ContinuityEvidence {
        predecessor_id: pred.public_id,
        successor_id: Identity::from_key_material(b"successor public key", successor_root)
            .public_id,
        change_kind: ChangeKind::ModelUpgrade,
        predecessor_chain_root: pred_root,
        successor_chain_root: successor_root,
        evolution_consent: Some(Consent(Sha256::digest_parts(&[b"predecessor consents"]))),
        witness: Witness(Sha256::digest_parts(&[b"witness record"])),
    };
    let consent_sig = ed25519::sign(&sk1(), &consent_message(&evidence));
    let witness_sig = ed25519::sign(&witness_sk(), &witness_message(&evidence, &consent_sig));
    SignedFixture {
        predecessor,
        evidence,
        ledger,
        stamp: RulingStamp {
            timestamp_logical: ts,
            locus: None,
        },
        attestations: SignedAttestations {
            predecessor_pk: pk1,
            consent_sig,
            witness_pk: wpk,
            witness_sig,
        },
    }
}

#[test]
fn valid_signatures_continue() {
    let f = signed_fixture();
    assert_eq!(
        identity_of_public_key(&f.attestations.predecessor_pk),
        f.predecessor.identity.public_id
    );
    let legacy = verify_continuity(&f.predecessor, Some(&f.evidence), &f.ledger, &f.stamp);
    assert_eq!(legacy.verdict, ContinuityVerdict::Continues);
    let signed = verify_continuity_signed(
        &f.predecessor,
        Some(&f.evidence),
        &f.ledger,
        &f.stamp,
        &f.attestations,
    );
    assert_eq!(signed.verdict, ContinuityVerdict::Continues);
}

#[test]
fn wrong_key_valid_signature_never_continues() {
    let f = signed_fixture();
    let mut rejected = 0usize;

    // Consent signed by TEST 2, whose public key is not the predecessor.
    let wrong_pk = ed25519::public_key(&sk2());
    let wrong_sig = ed25519::sign(&sk2(), &consent_message(&f.evidence));
    assert!(ed25519::verify(
        &wrong_pk,
        &consent_message(&f.evidence),
        &wrong_sig
    ));
    let mut att = f.attestations;
    att.predecessor_pk = wrong_pk;
    att.consent_sig = wrong_sig;
    att.witness_sig = ed25519::sign(&witness_sk(), &witness_message(&f.evidence, &wrong_sig));
    let ruling =
        verify_continuity_signed(&f.predecessor, Some(&f.evidence), &f.ledger, &f.stamp, &att);
    assert_ne!(ruling.verdict, ContinuityVerdict::Continues);
    if ruling.verdict == ContinuityVerdict::Severed(Severed::ForgedSignature) {
        rejected += 1;
    }

    // Correct predecessor signature. The witness signature is valid under a
    // different witness key, while the trusted witness key stays the fixture key.
    let mut att = f.attestations;
    let other_witness = [0x22; 32];
    let other_sig = ed25519::sign(
        &other_witness,
        &witness_message(&f.evidence, &att.consent_sig),
    );
    assert!(ed25519::verify(
        &ed25519::public_key(&other_witness),
        &witness_message(&f.evidence, &att.consent_sig),
        &other_sig
    ));
    att.witness_sig = other_sig;
    let ruling =
        verify_continuity_signed(&f.predecessor, Some(&f.evidence), &f.ledger, &f.stamp, &att);
    assert_ne!(ruling.verdict, ContinuityVerdict::Continues);
    if ruling.verdict == ContinuityVerdict::Severed(Severed::ForgedSignature) {
        rejected += 1;
    }

    println!("wrong_key_rejected {rejected}/2");
    assert_eq!(rejected, 2);
}

#[test]
fn forged_signatures_rejected() {
    let f = signed_fixture();
    let mut rejected = 0usize;
    let planted = 3usize;

    let mut att = f.attestations;
    att.consent_sig[0] ^= 1;
    let r = verify_continuity_signed(&f.predecessor, Some(&f.evidence), &f.ledger, &f.stamp, &att);
    if r.verdict == ContinuityVerdict::Severed(Severed::ForgedSignature)
        && r.verdict != ContinuityVerdict::Continues
    {
        rejected += 1;
    }

    let mut att = f.attestations;
    att.consent_sig = [0u8; 64];
    let r = verify_continuity_signed(&f.predecessor, Some(&f.evidence), &f.ledger, &f.stamp, &att);
    if r.verdict == ContinuityVerdict::Severed(Severed::ForgedSignature)
        && r.verdict != ContinuityVerdict::Continues
    {
        rejected += 1;
    }

    let mut att = f.attestations;
    att.witness_sig[0] ^= 1;
    let r = verify_continuity_signed(&f.predecessor, Some(&f.evidence), &f.ledger, &f.stamp, &att);
    if r.verdict == ContinuityVerdict::Severed(Severed::ForgedSignature)
        && r.verdict != ContinuityVerdict::Continues
    {
        rejected += 1;
    }

    println!("forged_signatures_rejected {rejected}/{planted}");
    assert_eq!(rejected, planted);
}
