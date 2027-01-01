//! Continuity evidence: the record that links a predecessor identity to a
//! successor across a change (model upgrade, memory accumulation, runtime
//! migration, org handoff).

use honest_core::{Digest, Row, Sha256, Sink};

use crate::identity::IdentityId;

/// What kind of change a continuity event declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChangeKind {
    /// The successor runs a different model.
    ModelUpgrade,
    /// The successor accumulated memory over its predecessor.
    MemoryAccumulation,
    /// The successor runs on a different runtime.
    RuntimeMigration,
    /// The successor belongs to a different organization.
    OrgHandoff,
}

impl ChangeKind {
    /// Every kind, in wire order.
    pub const ALL: [ChangeKind; 4] = [
        Self::ModelUpgrade,
        Self::MemoryAccumulation,
        Self::RuntimeMigration,
        Self::OrgHandoff,
    ];

    /// The wire value (u8).
    pub const fn wire(self) -> u8 {
        match self {
            Self::ModelUpgrade => 0,
            Self::MemoryAccumulation => 1,
            Self::RuntimeMigration => 2,
            Self::OrgHandoff => 3,
        }
    }

    /// The stable label.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ModelUpgrade => "model-upgrade",
            Self::MemoryAccumulation => "memory-accumulation",
            Self::RuntimeMigration => "runtime-migration",
            Self::OrgHandoff => "org-handoff",
        }
    }

    /// Parse a wire value.
    pub const fn from_wire(w: u8) -> Option<Self> {
        match w {
            0 => Some(Self::ModelUpgrade),
            1 => Some(Self::MemoryAccumulation),
            2 => Some(Self::RuntimeMigration),
            3 => Some(Self::OrgHandoff),
            _ => None,
        }
    }
}

impl core::fmt::Display for ChangeKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

/// An evolution consent attestation: a digest of the predecessor's consent
/// to this change. [`crate::verify_continuity`] checks presence. With
/// feature `sig`, [`crate::verify_continuity_signed`] also checks the
/// predecessor's Ed25519 signature over the CER1 record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Consent(pub Digest);

/// A witness attestation for the continuity event: a digest of the witness
/// record. Like consent, [`crate::verify_continuity`] checks presence.
/// With feature `sig`, the signed verifier checks the witness signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Witness(pub Digest);

/// A continuity evidence record linking a predecessor identity to a
/// successor across a declared change.
///
/// Canonical encoding (version tag "CER1", fixed-width fields, no strings —
/// the family's certificate-row conventions):
///
/// ```text
/// "CER1"
/// predecessor_id          32 bytes
/// successor_id            32 bytes
/// change_kind             u8
/// predecessor_chain_root  32 bytes
/// successor_chain_root    32 bytes
/// evolution_consent       0x00 | 0x01 || 32 bytes
/// witness                 32 bytes
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContinuityEvidence {
    /// The identity of the predecessor instance.
    pub predecessor_id: IdentityId,
    /// The identity of the successor instance.
    pub successor_id: IdentityId,
    /// The kind of change this record attests.
    pub change_kind: ChangeKind,
    /// The chain root of the predecessor's audit ledger at succession.
    pub predecessor_chain_root: Digest,
    /// The chain root the successor claims its ledger reached.
    pub successor_chain_root: Digest,
    /// The predecessor's consent to the change, when present.
    pub evolution_consent: Option<Consent>,
    /// The witness attestation digest.
    pub witness: Witness,
}

impl ContinuityEvidence {
    /// The record's canonical row bytes.
    pub fn encode_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(198);
        self.encode(&mut VecSink(&mut out));
        out
    }

    /// The record's SHA-256 digest over its canonical bytes.
    pub fn digest(&self) -> Digest {
        Sha256::digest_parts(&[&self.encode_vec()])
    }
}

impl Row for ContinuityEvidence {
    fn encode<S: Sink>(&self, out: &mut S) {
        out.put(b"CER1");
        out.put(self.predecessor_id.as_bytes());
        out.put(self.successor_id.as_bytes());
        out.put(&[self.change_kind.wire()]);
        out.put(&self.predecessor_chain_root);
        out.put(&self.successor_chain_root);
        match self.evolution_consent {
            None => out.put(&[0]),
            Some(Consent(d)) => {
                out.put(&[1]);
                out.put(&d);
            }
        }
        out.put(&self.witness.0);
    }
}

/// A minimal sink that appends to a Vec of bytes (the family's rows encode
/// into any Sink; this materialises bytes for pinning and hashing).
struct VecSink<'a>(&'a mut Vec<u8>);

impl Sink for VecSink<'_> {
    fn put(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentityId;

    fn evidence(consent: Option<Digest>) -> ContinuityEvidence {
        ContinuityEvidence {
            predecessor_id: IdentityId::from_key_material(b"pred"),
            successor_id: IdentityId::from_key_material(b"succ"),
            change_kind: ChangeKind::RuntimeMigration,
            predecessor_chain_root: [1u8; 32],
            successor_chain_root: [2u8; 32],
            evolution_consent: consent.map(Consent),
            witness: Witness([3u8; 32]),
        }
    }

    #[test]
    fn encoding_has_fixed_widths() {
        assert_eq!(evidence(None).encode_vec().len(), 166);
        assert_eq!(evidence(Some([9u8; 32])).encode_vec().len(), 198);
        assert_eq!(&evidence(None).encode_vec()[..4], b"CER1".as_slice());
    }

    #[test]
    fn consent_presence_is_a_single_tag_byte() {
        let without = evidence(None).encode_vec();
        let with = evidence(Some([9u8; 32])).encode_vec();
        // The consent tag sits at byte 133 (4 + 32 + 32 + 1 + 32 + 32).
        assert_eq!(without[133], 0);
        assert_eq!(with[133], 1);
        assert_eq!(&with[134..166], &[9u8; 32][..]);
        // The witness follows at 166 (present) / 134 (absent).
        assert_eq!(&without[134..166], &[3u8; 32][..]);
        assert_eq!(&with[166..198], &[3u8; 32][..]);
    }

    #[test]
    fn digest_is_deterministic_and_consent_sensitive() {
        assert_eq!(evidence(None).digest(), evidence(None).digest());
        assert_ne!(evidence(None).digest(), evidence(Some([9u8; 32])).digest());
    }

    #[test]
    fn change_kind_wire_roundtrips() {
        for kind in ChangeKind::ALL {
            assert_eq!(ChangeKind::from_wire(kind.wire()), Some(kind));
        }
        assert_eq!(ChangeKind::from_wire(4), None);
        assert_eq!(ChangeKind::ModelUpgrade.code(), "model-upgrade");
        assert_eq!(ChangeKind::OrgHandoff.to_string(), "org-handoff");
    }
}
