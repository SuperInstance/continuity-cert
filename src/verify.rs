//! Three-valued continuity verification.
//!
//! [`verify_continuity`] answers the Ship-of-Theseus question with exactly
//! three values: **Continues**, **Drifts**, **Severed**. The kill property:
//! a change without continuity evidence verifies Severed, never silently
//! Continues.

use honest_core::{Digest, Refusal, Row, Sha256, Sink, Verdict, WhereMeasured};
use receipt_ledger::{Ledger, Receipt};

use crate::evidence::ContinuityEvidence;
use crate::identity::Identity;

/// The preserved predecessor: the out-of-band trust root a succession claim
/// is checked against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PredecessorRecord {
    /// The predecessor's persistent identity.
    pub identity: Identity,
    /// The preserved chain root (head) of the predecessor's audit ledger
    /// at the moment of succession.
    pub chain_root: Digest,
    /// Whether the predecessor's own continuity evidence was preserved.
    pub evidence_preserved: bool,
}

/// The stamp a continuity ruling is recorded under (logical time and locus,
/// exactly like a [`Receipt`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RulingStamp {
    /// Logical timestamp: a weight-journal HLC word.
    pub timestamp_logical: u64,
    /// Where the ruling was measured, when known.
    pub locus: Option<WhereMeasured>,
}

/// Why a succession is flagged as drift: the change occurred, but the
/// evidence or consent is incomplete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Drifted {
    /// No evolution consent was presented.
    ConsentAbsent,
    /// The predecessor's own continuity evidence was not preserved.
    PredecessorEvidenceLost,
}

impl Drifted {
    /// The wire value (u8).
    pub const fn wire(self) -> u8 {
        match self {
            Self::ConsentAbsent => 0,
            Self::PredecessorEvidenceLost => 1,
        }
    }

    /// The stable label.
    pub const fn code(self) -> &'static str {
        match self {
            Self::ConsentAbsent => "consent-absent",
            Self::PredecessorEvidenceLost => "predecessor-evidence-lost",
        }
    }
}

impl core::fmt::Display for Drifted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

/// Why a succession is severed: the successor is NOT a legitimate
/// continuation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Severed {
    /// No continuity evidence was presented at all. The kill value: a change
    /// without evidence is always Severed, never Continues.
    NoEvidence,
    /// The evidence names a different predecessor identity than the
    /// preserved record.
    IdentityMismatch,
    /// The claimed chain linkage fails verification against the preserved
    /// predecessor record or the successor's own ledger.
    ForgedLinkage,
    /// A consent or witness signature failed verification, or the signing
    /// key does not match the predecessor identity. Returned only by the
    /// signed verifier; legacy [`verify_continuity`] never emits this.
    ForgedSignature,
}

impl Severed {
    /// The wire value (u8).
    pub const fn wire(self) -> u8 {
        match self {
            Self::NoEvidence => 0,
            Self::IdentityMismatch => 1,
            Self::ForgedLinkage => 2,
            Self::ForgedSignature => 3,
        }
    }

    /// The stable label.
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoEvidence => "no-evidence",
            Self::IdentityMismatch => "identity-mismatch",
            Self::ForgedLinkage => "forged-linkage",
            Self::ForgedSignature => "forged-signature",
        }
    }
}

impl core::fmt::Display for Severed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

/// The three-valued continuity verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContinuityVerdict {
    /// Predecessor evidence present, consent present, chain linkage valid:
    /// the successor is a legitimate continuation.
    Continues,
    /// A change occurred but evidence or consent is incomplete. Flagged,
    /// never silently accepted.
    Drifts(Drifted),
    /// No valid predecessor linkage: the successor is NOT a legitimate
    /// continuation.
    Severed(Severed),
}

impl ContinuityVerdict {
    /// The stable wire code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Continues => "CONTINUES",
            Self::Drifts(d) => {
                // const fn cannot format; use a static pair per variant.
                match d {
                    Drifted::ConsentAbsent => "DRIFTS/CONSENT-ABSENT",
                    Drifted::PredecessorEvidenceLost => "DRIFTS/PREDECESSOR-EVIDENCE-LOST",
                }
            }
            Self::Severed(s) => match s {
                Severed::NoEvidence => "SEVERED/NO-EVIDENCE",
                Severed::IdentityMismatch => "SEVERED/IDENTITY-MISMATCH",
                Severed::ForgedLinkage => "SEVERED/FORGED-LINKAGE",
                Severed::ForgedSignature => "SEVERED/FORGED-SIGNATURE",
            },
        }
    }

    /// The wire tag: 0 continues, 1 drifts, 2 severed.
    pub const fn tag(self) -> u8 {
        match self {
            Self::Continues => 0,
            Self::Drifts(_) => 1,
            Self::Severed(_) => 2,
        }
    }

    /// The reason wire value: the variant's wire value for Drifts/Severed,
    /// 0 for Continues.
    pub const fn reason_wire(self) -> u8 {
        match self {
            Self::Continues => 0,
            Self::Drifts(d) => d.wire(),
            Self::Severed(s) => s.wire(),
        }
    }

    /// Map onto the closed honest-core verdict vocabulary.
    ///
    /// - Continues -> Accept.
    /// - Drifts -> Refuse(Evidence): not enough evidence; flagged, never
    ///   accepted.
    /// - Severed(NoEvidence) -> Refuse(UncertifiedClaim): the succession
    ///   claim rests on no certificate at all.
    /// - Severed(IdentityMismatch | ForgedLinkage | ForgedSignature) ->
    ///   Refuse(Malformed): the record violates the declared linkage or
    ///   signature rule.
    pub const fn to_honest(self) -> Verdict {
        match self {
            Self::Continues => Verdict::Accept,
            Self::Drifts(_) => Verdict::refuse(Refusal::Evidence),
            Self::Severed(Severed::NoEvidence) => Verdict::refuse(Refusal::UncertifiedClaim),
            Self::Severed(_) => Verdict::refuse(Refusal::Malformed),
        }
    }
}

impl core::fmt::Display for ContinuityVerdict {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

/// A continuity ruling: the verdict, its honest-core mapping, the canonical
/// payload digest, and the receipt that makes the ruling auditable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContinuityRuling {
    /// The three-valued verdict.
    pub verdict: ContinuityVerdict,
    /// The same ruling in the closed honest-core vocabulary.
    pub honest_verdict: Verdict,
    /// SHA-256 of the canonical ruling payload (verdict + inputs), the
    /// digest the receipt carries.
    pub payload_digest: Digest,
    /// The ruling receipt, ready to be pushed into any receipt-ledger
    /// Ledger.
    pub receipt: Receipt,
}

/// Verify a succession claim. Returns the ruling; push [`ContinuityRuling::receipt`]
/// into the successor's ledger (or use [`rule_and_bind`]) to make it
/// chain-bound.
///
/// Checks, in order (structural forgery is never laundered by consent):
///
/// 1. No evidence presented -> `Severed(NoEvidence)`. **The kill property.**
/// 2. Evidence names a different predecessor identity ->
///    `Severed(IdentityMismatch)`.
/// 3. Evidence's predecessor chain root differs from the preserved record,
///    the successor ledger's genesis is not that root, or the claimed
///    successor root is not the ledger's actual head ->
///    `Severed(ForgedLinkage)`.
/// 4. The predecessor's own evidence was not preserved ->
///    `Drifts(PredecessorEvidenceLost)`.
/// 5. No evolution consent -> `Drifts(ConsentAbsent)`.
/// 6. Otherwise -> `Continues`.
pub fn verify_continuity(
    predecessor: &PredecessorRecord,
    evidence: Option<&ContinuityEvidence>,
    successor_ledger: &Ledger,
    stamp: &RulingStamp,
) -> ContinuityRuling {
    let verdict = match evidence {
        None => ContinuityVerdict::Severed(Severed::NoEvidence),
        Some(ev) => {
            if ev.predecessor_id != predecessor.identity.public_id {
                ContinuityVerdict::Severed(Severed::IdentityMismatch)
            } else if ev.predecessor_chain_root != predecessor.chain_root
                || successor_ledger.genesis() != &ev.predecessor_chain_root[..]
                || ev.successor_chain_root != successor_ledger.root()
            {
                ContinuityVerdict::Severed(Severed::ForgedLinkage)
            } else if !predecessor.evidence_preserved {
                ContinuityVerdict::Drifts(Drifted::PredecessorEvidenceLost)
            } else if ev.evolution_consent.is_none() {
                ContinuityVerdict::Drifts(Drifted::ConsentAbsent)
            } else {
                ContinuityVerdict::Continues
            }
        }
    };

    seal_ruling(verdict, evidence, predecessor, successor_ledger, stamp)
}

/// Build the receipted ruling for an already decided verdict.
pub(crate) fn seal_ruling(
    verdict: ContinuityVerdict,
    evidence: Option<&ContinuityEvidence>,
    predecessor: &PredecessorRecord,
    successor_ledger: &Ledger,
    stamp: &RulingStamp,
) -> ContinuityRuling {
    let payload_digest = ruling_payload_digest(verdict, evidence, predecessor, successor_ledger);
    let honest_verdict = verdict.to_honest();
    let receipt = Receipt::new(
        ACTOR,
        ACTION,
        payload_digest,
        honest_verdict,
        stamp.timestamp_logical,
        stamp.locus,
    );
    ContinuityRuling {
        verdict,
        honest_verdict,
        payload_digest,
        receipt,
    }
}

/// Verify and append the ruling receipt to the successor's ledger in one
/// step. The claimed successor chain root refers to the ledger head at
/// verification time; the ruling receipt extends the chain after the ruling.
pub fn rule_and_bind(
    ledger: &mut Ledger,
    predecessor: &PredecessorRecord,
    evidence: Option<&ContinuityEvidence>,
    stamp: &RulingStamp,
) -> Result<ContinuityRuling, receipt_ledger::PushError> {
    let ruling = verify_continuity(predecessor, evidence, ledger, stamp);
    ledger.push(ruling.receipt)?;
    Ok(ruling)
}

/// The actor label every continuity ruling receipt carries.
pub const ACTOR: &str = "continuity-cert";

/// The action-kind label every continuity ruling receipt carries.
pub const ACTION: &str = "verify-continuity";

/// Canonical ruling payload (version tag "CCPAY1"):
///
/// ```text
/// "CCPAY1"
/// verdict tag          u8 (0 continues | 1 drifts | 2 severed)
/// reason wire          u8
/// evidence present     0x00 | 0x01
/// [evidence bytes]     only when present (canonical CER1 record)
/// predecessor id       32 bytes
/// predecessor root     32 bytes
/// successor root       32 bytes (the ledger head at verification time)
/// ```
fn ruling_payload_digest(
    verdict: ContinuityVerdict,
    evidence: Option<&ContinuityEvidence>,
    predecessor: &PredecessorRecord,
    successor_ledger: &Ledger,
) -> Digest {
    struct Pay {
        out: Vec<u8>,
    }
    impl Sink for Pay {
        fn put(&mut self, bytes: &[u8]) {
            self.out.extend_from_slice(bytes);
        }
    }
    let mut p = Pay {
        out: Vec::with_capacity(264),
    };
    p.put(b"CCPAY1");
    p.put(&[verdict.tag(), verdict.reason_wire()]);
    match evidence {
        None => p.put(&[0]),
        Some(ev) => {
            p.put(&[1]);
            ev.encode(&mut p);
        }
    }
    p.put(predecessor.identity.public_id.as_bytes());
    p.put(&predecessor.chain_root);
    p.put(&successor_ledger.root());
    Sha256::digest_parts(&[&p.out])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_codes_are_stable() {
        assert_eq!(ContinuityVerdict::Continues.code(), "CONTINUES");
        assert_eq!(
            ContinuityVerdict::Drifts(Drifted::ConsentAbsent).code(),
            "DRIFTS/CONSENT-ABSENT"
        );
        assert_eq!(
            ContinuityVerdict::Drifts(Drifted::PredecessorEvidenceLost).code(),
            "DRIFTS/PREDECESSOR-EVIDENCE-LOST"
        );
        assert_eq!(
            ContinuityVerdict::Severed(Severed::NoEvidence).code(),
            "SEVERED/NO-EVIDENCE"
        );
        assert_eq!(
            ContinuityVerdict::Severed(Severed::IdentityMismatch).code(),
            "SEVERED/IDENTITY-MISMATCH"
        );
        assert_eq!(
            ContinuityVerdict::Severed(Severed::ForgedLinkage).code(),
            "SEVERED/FORGED-LINKAGE"
        );
    }

    #[test]
    fn verdict_tags_are_closed_three_values() {
        assert_eq!(ContinuityVerdict::Continues.tag(), 0);
        assert_eq!(ContinuityVerdict::Drifts(Drifted::ConsentAbsent).tag(), 1);
        assert_eq!(ContinuityVerdict::Severed(Severed::NoEvidence).tag(), 2);
        assert_eq!(ContinuityVerdict::Continues.reason_wire(), 0);
        assert_eq!(
            ContinuityVerdict::Severed(Severed::ForgedLinkage).reason_wire(),
            2
        );
    }

    #[test]
    fn honest_mapping_is_the_closed_vocabulary() {
        assert_eq!(ContinuityVerdict::Continues.to_honest(), Verdict::Accept);
        assert_eq!(
            ContinuityVerdict::Drifts(Drifted::ConsentAbsent).to_honest(),
            Verdict::refuse(Refusal::Evidence)
        );
        assert_eq!(
            ContinuityVerdict::Severed(Severed::NoEvidence).to_honest(),
            Verdict::refuse(Refusal::UncertifiedClaim)
        );
        assert_eq!(
            ContinuityVerdict::Severed(Severed::ForgedLinkage).to_honest(),
            Verdict::refuse(Refusal::Malformed)
        );
        assert_eq!(
            ContinuityVerdict::Severed(Severed::IdentityMismatch).to_honest(),
            Verdict::refuse(Refusal::Malformed)
        );
    }

    #[test]
    fn only_continues_maps_to_accept() {
        // The kill property at the mapping level: no Drifts or Severed
        // variant is ever an acceptance.
        let all = [
            ContinuityVerdict::Drifts(Drifted::ConsentAbsent),
            ContinuityVerdict::Drifts(Drifted::PredecessorEvidenceLost),
            ContinuityVerdict::Severed(Severed::NoEvidence),
            ContinuityVerdict::Severed(Severed::IdentityMismatch),
            ContinuityVerdict::Severed(Severed::ForgedLinkage),
            ContinuityVerdict::Severed(Severed::ForgedSignature),
        ];
        for v in all {
            assert!(!v.to_honest().accepted());
        }
    }
}
