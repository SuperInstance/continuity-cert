//! # continuity-cert
//!
//! Provable identity continuity across instantiations — the Ship of
//! Theseus. When a persistent agent's model, memory, runtime or org
//! changes, what proves instance N+1 is a legitimate continuation of
//! instance N?
//!
//! Platform lock-in makes identity non-portable: an agent's "identity" is
//! usually an endpoint URL on someone's platform, and nothing verifies that
//! a new instance legitimately continues the old one. This crate supplies
//! the missing organ of the constitutional stack (LINEAGE):
//!
//! - [`Identity`] — a persistent identity is a public-key-like identifier
//!   plus its receipt-chain lineage root, never an endpoint URL.
//! - [`ContinuityEvidence`] — a record linking predecessor to successor:
//!   both ids, the [`ChangeKind`], both chain roots, evolution consent
//!   (present/absent) and a witness.
//! - [`verify_continuity`] — THREE values: `Continues` (predecessor
//!   evidence present + consent + valid chain linkage), `Drifts` (change
//!   occurred but evidence/consent incomplete — flagged, never silently
//!   accepted), `Severed` (no valid predecessor linkage — NOT a legitimate
//!   continuation).
//! - Every ruling emits a receipt-ledger [`Receipt`], so the continuity
//!   ruling is auditable and chain-bound.
//!
//! The kill property: a model/runtime change WITHOUT continuity evidence
//! verifies `Severed(NoEvidence)`, never silently `Continues`. Controlled
//! evolution (consent + evidence + valid chain linkage) verifies
//! `Continues`; an unconsented overwrite verifies `Drifts`.
//!
//! ## Usage
//!
//! ```rust
//! use continuity_cert::{
//!     verify_continuity, ChangeKind, Consent, ContinuityEvidence, ContinuityVerdict,
//!     Digest, Identity, PredecessorRecord, Receipt, RulingStamp, Severed, Sha256,
//!     Verdict, WhereMeasured, Witness,
//! };
//! use continuity_cert::{Hlc, Ledger};
//!
//! fn payload(b: &[u8]) -> Digest {
//!     Sha256::digest_parts(&[b])
//! }
//!
//! // The predecessor's audit ledger, and its preserved root.
//! let mut pred_ledger = Ledger::new();
//! let ts = Hlc::new(1_700_000_000_000, 0).unwrap().0;
//! pred_ledger
//!     .push(Receipt::new(
//!         "agent",
//!         "act",
//!         payload(b"day one"),
//!         Verdict::Accept,
//!         ts,
//!         None,
//!     ))
//!     .unwrap();
//! let pred_root = pred_ledger.root();
//!
//! let pred = Identity::from_key_material(b"agent-1 public key", pred_root);
//! let predecessor = PredecessorRecord {
//!     identity: pred,
//!     chain_root: pred_root,
//!     evidence_preserved: true,
//! };
//!
//! // The successor: its own ledger, rooted at the predecessor's root.
//! let mut succ_ledger = Ledger::with_genesis(&pred_root);
//! let successor_root = succ_ledger.root();
//!
//! let evidence = ContinuityEvidence {
//!     predecessor_id: pred.public_id,
//!     successor_id: Identity::from_key_material(b"agent-2 public key", successor_root).public_id,
//!     change_kind: ChangeKind::ModelUpgrade,
//!     predecessor_chain_root: pred_root,
//!     successor_chain_root: successor_root,
//!     evolution_consent: Some(Consent(payload(b"predecessor consents"))),
//!     witness: Witness(payload(b"witness record")),
//! };
//!
//! let stamp = RulingStamp { timestamp_logical: ts, locus: None };
//! let ruling = verify_continuity(&predecessor, Some(&evidence), &succ_ledger, &stamp);
//! assert_eq!(ruling.verdict, ContinuityVerdict::Continues);
//! assert_eq!(ruling.honest_verdict.code(), "ACCEPT");
//!
//! // THE KILL: the same successor, but no evidence presented.
//! let ruling = verify_continuity(&predecessor, None, &succ_ledger, &stamp);
//! assert_eq!(ruling.verdict, ContinuityVerdict::Severed(Severed::NoEvidence));
//! assert!(!ruling.honest_verdict.accepted());
//! let _ = WhereMeasured::default();
//! ```
//!
//! ## What this does not do
//!
//! - [`verify_continuity`] still checks consent and witness presence only.
//!   With feature `sig`, [`verify_continuity_signed`] checks Ed25519
//!   signatures through determinism-cert 0.2.0.
//! - It does not prove behavioural continuity: `Continues` says the chain
//!   linkage and consent hold, not that the successor behaves like the
//!   predecessor.
//! - The preserved [`PredecessorRecord`] is the trust root: an adversary
//!   who controls both the preserved record and the successor chain can
//!   manufacture consistent evidence. The record's root must be anchored
//!   out of band.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod evidence;
pub mod identity;
pub mod lineage;
pub mod retirement;
pub mod verify;

#[cfg(feature = "sig")]
pub mod signed;

pub use evidence::{ChangeKind, Consent, ContinuityEvidence, Witness};
pub use identity::{Identity, IdentityId};
pub use lineage::{verify_lineage, LineageHop, LineageRuling};
pub use retirement::{bind_retirement, RetirementBinding, RetirementError};
pub use verify::{
    rule_and_bind, verify_continuity, ContinuityRuling, ContinuityVerdict, Drifted,
    PredecessorRecord, RulingStamp, Severed, ACTION, ACTOR,
};

#[cfg(feature = "sig")]
pub use lineage::verify_lineage_signed;
#[cfg(feature = "sig")]
pub use signed::{
    consent_message, identity_of_public_key, verify_continuity_signed, witness_message,
    SignedAttestations,
};

pub use honest_core::{Digest, Refusal, Sha256, Verdict, WhereMeasured};
pub use receipt_ledger::{digest_hex, Hlc, Ledger, Receipt};
