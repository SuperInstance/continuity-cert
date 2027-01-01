//! Signed continuity verification.
//!
//! Legacy [`crate::verify_continuity`] still checks consent and witness
//! presence only. This module, compiled with feature `sig`, verifies
//! Ed25519 signatures through `determinism-cert` 0.2.0.

use honest_core::Sha256;

use crate::evidence::ContinuityEvidence;
use crate::identity::IdentityId;
use crate::verify::{
    seal_ruling, verify_continuity, ContinuityRuling, ContinuityVerdict, Drifted,
    PredecessorRecord, RulingStamp, Severed,
};
use receipt_ledger::Ledger;

/// Domain tag for the predecessor consent signature.
pub const CONSENT_DOMAIN: &[u8] = b"continuity-cert/consent/v1";
/// Domain tag for the witness signature.
pub const WITNESS_DOMAIN: &[u8] = b"continuity-cert/witness/v1";

/// Public keys and signatures checked by [`verify_continuity_signed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedAttestations {
    /// Ed25519 public key claimed to be the predecessor.
    pub predecessor_pk: [u8; 32],
    /// Predecessor consent signature over [`consent_message`].
    pub consent_sig: [u8; 64],
    /// Caller-supplied trusted witness public key.
    pub witness_pk: [u8; 32],
    /// Witness signature over [`witness_message`].
    pub witness_sig: [u8; 64],
}

/// Bytes the predecessor signs: domain tag followed by the CER1 record.
pub fn consent_message(evidence: &ContinuityEvidence) -> Vec<u8> {
    let mut msg = Vec::with_capacity(CONSENT_DOMAIN.len() + 198);
    msg.extend_from_slice(CONSENT_DOMAIN);
    msg.extend_from_slice(&evidence.encode_vec());
    msg
}

/// Bytes the witness signs: domain tag, CER1 record, and the consent signature.
pub fn witness_message(evidence: &ContinuityEvidence, consent_sig: &[u8; 64]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(WITNESS_DOMAIN.len() + 198 + 64);
    msg.extend_from_slice(WITNESS_DOMAIN);
    msg.extend_from_slice(&evidence.encode_vec());
    msg.extend_from_slice(consent_sig);
    msg
}

/// Verify a succession claim and the consent/witness signatures.
///
/// Structural legacy checks run first and keep their verdicts. When consent
/// is present, a missing identity bind or a failed signature returns
/// [`Severed::ForgedSignature`], never [`ContinuityVerdict::Continues`].
pub fn verify_continuity_signed(
    predecessor: &PredecessorRecord,
    evidence: Option<&ContinuityEvidence>,
    successor_ledger: &Ledger,
    stamp: &RulingStamp,
    attestations: &SignedAttestations,
) -> ContinuityRuling {
    let legacy = verify_continuity(predecessor, evidence, successor_ledger, stamp);
    match legacy.verdict {
        ContinuityVerdict::Severed(_) | ContinuityVerdict::Drifts(Drifted::ConsentAbsent) => legacy,
        ContinuityVerdict::Continues
        | ContinuityVerdict::Drifts(Drifted::PredecessorEvidenceLost) => {
            let Some(ev) = evidence else {
                return legacy;
            };
            if signatures_hold(predecessor, ev, attestations) {
                legacy
            } else {
                seal_ruling(
                    ContinuityVerdict::Severed(Severed::ForgedSignature),
                    evidence,
                    predecessor,
                    successor_ledger,
                    stamp,
                )
            }
        }
    }
}

fn signatures_hold(
    predecessor: &PredecessorRecord,
    evidence: &ContinuityEvidence,
    attestations: &SignedAttestations,
) -> bool {
    let bound = IdentityId::from_key_material(&attestations.predecessor_pk);
    if bound != predecessor.identity.public_id || bound != evidence.predecessor_id {
        return false;
    }
    let consent_msg = consent_message(evidence);
    if !determinism_cert::ed25519::verify(
        &attestations.predecessor_pk,
        &consent_msg,
        &attestations.consent_sig,
    ) {
        return false;
    }
    let witness_msg = witness_message(evidence, &attestations.consent_sig);
    determinism_cert::ed25519::verify(
        &attestations.witness_pk,
        &witness_msg,
        &attestations.witness_sig,
    )
}

/// SHA-256 identity of an Ed25519 public key, the bind used by the signed path.
pub fn identity_of_public_key(pk: &[u8; 32]) -> IdentityId {
    IdentityId::from_key_material(pk)
}

/// Digest helper kept for callers that pin consent preimages the 0.1.0 way.
pub fn digest_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest_parts(&[bytes])
}
