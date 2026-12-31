#![allow(dead_code)]

use continuity_cert::{
    ChangeKind, Consent, ContinuityEvidence, Digest, Identity, IdentityId, PredecessorRecord,
    RulingStamp, Verdict, Witness,
};
use receipt_ledger::{Hlc, Ledger, Receipt};

/// Fixed logical timestamp for every fixture (determinism).
pub fn ts() -> u64 {
    Hlc::new(1_700_000_000_000, 0).unwrap().0
}

/// SHA-256 of payload bytes (family convention).
pub fn payload(b: &[u8]) -> Digest {
    honest_core::Sha256::digest_parts(&[b])
}

/// A full succession fixture: predecessor ledger + preserved record +
/// successor ledger rooted at the predecessor's chain root.
pub struct Fixture {
    pub predecessor: PredecessorRecord,
    pub pred_root: Digest,
    pub successor_ledger: Ledger,
    pub successor_root: Digest,
}

pub fn fixture() -> Fixture {
    let mut pred_ledger = Ledger::new();
    let t = ts();
    pred_ledger
        .push(Receipt::new(
            "agent",
            "act",
            payload(b"predecessor day one"),
            Verdict::Accept,
            t,
            None,
        ))
        .unwrap();
    pred_ledger
        .push(Receipt::new(
            "agent",
            "act",
            payload(b"predecessor day two"),
            Verdict::Accept,
            t,
            None,
        ))
        .unwrap();
    let pred_root = pred_ledger.root();
    let pred = Identity::from_key_material(b"predecessor public key", pred_root);
    let predecessor = PredecessorRecord {
        identity: pred,
        chain_root: pred_root,
        evidence_preserved: true,
    };
    let mut successor_ledger = Ledger::with_genesis(&pred_root);
    successor_ledger
        .push(Receipt::new(
            "agent",
            "act",
            payload(b"successor day one"),
            Verdict::Accept,
            t,
            None,
        ))
        .unwrap();
    let successor_root = successor_ledger.root();
    Fixture {
        predecessor,
        pred_root,
        successor_ledger,
        successor_root,
    }
}

impl Fixture {
    /// Well-formed evidence of a model upgrade; `consent` controls whether
    /// evolution consent is present.
    pub fn evidence(&self, consent: Option<Digest>) -> ContinuityEvidence {
        ContinuityEvidence {
            predecessor_id: self.predecessor.identity.public_id,
            successor_id: Identity::from_key_material(b"successor public key", self.successor_root)
                .public_id,
            change_kind: ChangeKind::ModelUpgrade,
            predecessor_chain_root: self.pred_root,
            successor_chain_root: self.successor_root,
            evolution_consent: consent.map(Consent),
            witness: Witness(payload(b"witness record")),
        }
    }

    pub fn stamp(&self) -> RulingStamp {
        RulingStamp {
            timestamp_logical: ts(),
            locus: None,
        }
    }

    /// A distinct successor identity id (for mismatch tests).
    pub fn foreign_id(&self) -> IdentityId {
        Identity::from_key_material(b"some other agent", self.successor_root).public_id
    }
}
