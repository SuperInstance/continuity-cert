//! Persistent identity: a public-key-like identifier plus its receipt-chain
//! lineage root. Deliberately NOT an endpoint URL: URLs are platform-bound
//! and rot, while an identity must survive a runtime migration.

use honest_core::{Digest, Sha256};

/// An agent's persistent identity identifier: the SHA-256 of its declared
/// public-key material (a public-key-like identifier; stage 1 records it as
/// a digest — signature verification of consents and witnesses is stage 2).
///
/// A newtype so an identity can never be confused with a chain root or any
/// other digest in the family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IdentityId(Digest);

impl IdentityId {
    /// The identifier of the key material `material`:
    /// `SHA256(material)`.
    pub fn from_key_material(material: &[u8]) -> Self {
        Self(Sha256::digest_parts(&[material]))
    }

    /// The raw 32 bytes of the identifier.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Display for IdentityId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", receipt_ledger::digest_hex(&self.0))
    }
}

/// An agent's persistent identity: its public-key-like identifier and the
/// root of its receipt-chain lineage. Not an endpoint URL — an identity that
/// must be portable across runtimes, models and orgs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    /// The public-key-like identifier.
    pub public_id: IdentityId,
    /// The root of this identity's receipt-chain lineage (the head of its
    /// audit ledger at the moment it is recorded here).
    pub lineage_root: Digest,
}

impl Identity {
    /// An identity from its declared public-key material and lineage root.
    pub fn from_key_material(material: &[u8], lineage_root: Digest) -> Self {
        Self {
            public_id: IdentityId::from_key_material(material),
            lineage_root,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_is_deterministic_sha256_of_key_material() {
        let a = IdentityId::from_key_material(b"agent key");
        let b = IdentityId::from_key_material(b"agent key");
        assert_eq!(a, b);
        assert_eq!(a.as_bytes().len(), 32);
    }

    #[test]
    fn different_key_material_gives_different_identifiers() {
        let a = IdentityId::from_key_material(b"agent key");
        let b = IdentityId::from_key_material(b"other agent key");
        assert_ne!(a, b);
    }

    #[test]
    fn identity_separates_identifier_from_lineage_root() {
        let id = Identity::from_key_material(b"key", [7u8; 32]);
        assert_eq!(id.lineage_root, [7u8; 32]);
        assert_eq!(id.public_id, IdentityId::from_key_material(b"key"));
    }

    #[test]
    fn display_is_lowercase_hex() {
        let id = IdentityId::from_key_material(b"");
        let s = id.to_string();
        assert_eq!(s.len(), 64);
        assert!(s.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(!s.chars().any(|c| c.is_ascii_uppercase()));
    }
}
