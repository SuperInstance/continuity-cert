//! Retirement hook for forget-cert 0.2.1 interop.
//!
//! The hook binds a predecessor identity to a `FCERT` version 1 receipt by
//! digest. It checks the receipt's own magic, version, and trailing digest.
//! It does not decide whether the target was erased; that verdict stays
//! with forget-cert.

use honest_core::{Digest, Sha256};

use crate::identity::IdentityId;

/// forget-cert receipt magic.
pub const FCERT_MAGIC: &[u8; 5] = b"FCERT";
/// forget-cert receipt format version accepted by this hook.
pub const FCERT_VERSION: u8 = 1;
/// Minimum full receipt length: logical-erasure body plus trailing digest.
pub const FCERT_MIN_LEN: usize = 188;

/// Why a retirement binding was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetirementError {
    /// Bytes are shorter than a forget-cert logical receipt.
    Truncated,
    /// Magic is not `FCERT`.
    Magic,
    /// Version is not 1.
    Version,
    /// Trailing digest does not match the body.
    DigestMismatch,
}

/// A predecessor identity bound to one forget-cert receipt digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetirementBinding {
    /// Predecessor identity being retired.
    pub predecessor_id: IdentityId,
    /// SHA-256 of the full `FCERT` receipt bytes.
    pub forget_receipt_digest: Digest,
}

/// Bind `predecessor_id` to forget-cert 0.2.1 receipt bytes.
pub fn bind_retirement(
    predecessor_id: IdentityId,
    receipt_bytes: &[u8],
) -> Result<RetirementBinding, RetirementError> {
    if receipt_bytes.len() < FCERT_MIN_LEN {
        return Err(RetirementError::Truncated);
    }
    if &receipt_bytes[..5] != FCERT_MAGIC {
        return Err(RetirementError::Magic);
    }
    if receipt_bytes[5] != FCERT_VERSION {
        return Err(RetirementError::Version);
    }
    let body = &receipt_bytes[..receipt_bytes.len() - 32];
    let trailer = &receipt_bytes[receipt_bytes.len() - 32..];
    let digest = Sha256::digest_parts(&[body]);
    if digest.as_slice() != trailer {
        return Err(RetirementError::DigestMismatch);
    }
    Ok(RetirementBinding {
        predecessor_id,
        forget_receipt_digest: Sha256::digest_parts(&[receipt_bytes]),
    })
}
