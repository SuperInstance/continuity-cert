//! Multi-hop lineage: fold a chain of continuity hops.
//!
//! Each hop is verified on its own. Any Severed hop severs the whole
//! lineage. If no hop is Severed, any Drifts hop drifts the whole lineage.
//! A broken successor-to-predecessor link between otherwise non-severed
//! hops is [`Severed::ForgedLinkage`].

use receipt_ledger::Ledger;

use crate::evidence::ContinuityEvidence;
use crate::verify::{
    verify_continuity, ContinuityVerdict, PredecessorRecord, RulingStamp, Severed,
};

/// One succession hop in a lineage fold.
#[derive(Clone, Copy, Debug)]
pub struct LineageHop<'a> {
    /// Preserved predecessor record for this hop.
    pub predecessor: &'a PredecessorRecord,
    /// Continuity evidence for this hop, if presented.
    pub evidence: Option<&'a ContinuityEvidence>,
    /// Successor ledger for this hop.
    pub successor_ledger: &'a Ledger,
}

/// Folded lineage verdict plus the per-hop verdicts that produced it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageRuling {
    /// Aggregate verdict for the whole chain.
    pub verdict: ContinuityVerdict,
    /// Verdict of each hop, in order.
    pub hop_verdicts: Vec<ContinuityVerdict>,
}

/// Verify each hop with the legacy presence checker and fold the results.
pub fn verify_lineage(hops: &[LineageHop<'_>], stamp: &RulingStamp) -> LineageRuling {
    if hops.is_empty() {
        return LineageRuling {
            verdict: ContinuityVerdict::Severed(Severed::NoEvidence),
            hop_verdicts: Vec::new(),
        };
    }
    let hop_verdicts: Vec<ContinuityVerdict> = hops
        .iter()
        .map(|hop| {
            verify_continuity(hop.predecessor, hop.evidence, hop.successor_ledger, stamp).verdict
        })
        .collect();
    fold_hops(hops, hop_verdicts)
}

/// Fold already computed hop verdicts, then check inter-hop linkage.
pub fn fold_hops(hops: &[LineageHop<'_>], hop_verdicts: Vec<ContinuityVerdict>) -> LineageRuling {
    if let Some(verdict) = hop_verdicts
        .iter()
        .copied()
        .find(|v| matches!(v, ContinuityVerdict::Severed(_)))
    {
        return LineageRuling {
            verdict,
            hop_verdicts,
        };
    }
    if !links_hold(hops) {
        return LineageRuling {
            verdict: ContinuityVerdict::Severed(Severed::ForgedLinkage),
            hop_verdicts,
        };
    }
    if let Some(verdict) = hop_verdicts
        .iter()
        .copied()
        .find(|v| matches!(v, ContinuityVerdict::Drifts(_)))
    {
        return LineageRuling {
            verdict,
            hop_verdicts,
        };
    }
    LineageRuling {
        verdict: ContinuityVerdict::Continues,
        hop_verdicts,
    }
}

fn links_hold(hops: &[LineageHop<'_>]) -> bool {
    hops.windows(2).all(|pair| {
        let Some(ev) = pair[0].evidence else {
            return false;
        };
        ev.successor_id == pair[1].predecessor.identity.public_id
            && ev.successor_chain_root == pair[1].predecessor.chain_root
    })
}

/// Signed lineage fold. Each hop is checked with [`crate::verify_continuity_signed`].
#[cfg(feature = "sig")]
pub fn verify_lineage_signed(
    hops: &[LineageHop<'_>],
    attestations: &[crate::signed::SignedAttestations],
    stamp: &RulingStamp,
) -> LineageRuling {
    if hops.is_empty() || hops.len() != attestations.len() {
        return LineageRuling {
            verdict: ContinuityVerdict::Severed(Severed::NoEvidence),
            hop_verdicts: Vec::new(),
        };
    }
    let hop_verdicts: Vec<ContinuityVerdict> = hops
        .iter()
        .zip(attestations.iter())
        .map(|(hop, att)| {
            crate::signed::verify_continuity_signed(
                hop.predecessor,
                hop.evidence,
                hop.successor_ledger,
                stamp,
                att,
            )
            .verdict
        })
        .collect();
    fold_hops(hops, hop_verdicts)
}
