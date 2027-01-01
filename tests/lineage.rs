mod common;

use common::{fixture, payload, ts};
use continuity_cert::{
    verify_lineage, ContinuityVerdict, Identity, Ledger, LineageHop, PredecessorRecord, Receipt,
    RulingStamp, Severed, Verdict,
};

fn stamp() -> RulingStamp {
    RulingStamp {
        timestamp_logical: ts(),
        locus: None,
    }
}

#[test]
fn severed_hop_severs_the_whole_lineage() {
    let hop1 = fixture();
    let evidence1 = hop1.evidence(Some(payload(b"predecessor consents")));

    // Hop 2 continues the successor identity and root of hop 1, but presents
    // no evidence. That hop is Severed, so the lineage must be Severed.
    let pred2 = PredecessorRecord {
        identity: Identity {
            public_id: evidence1.successor_id,
            lineage_root: hop1.successor_root,
        },
        chain_root: hop1.successor_root,
        evidence_preserved: true,
    };
    let ledger2 = Ledger::with_genesis(&hop1.successor_root);
    let hops = [
        LineageHop {
            predecessor: &hop1.predecessor,
            evidence: Some(&evidence1),
            successor_ledger: &hop1.successor_ledger,
        },
        LineageHop {
            predecessor: &pred2,
            evidence: None,
            successor_ledger: &ledger2,
        },
    ];
    let ruling = verify_lineage(&hops, &stamp());
    println!(
        "lineage_severed_hop {}/1",
        if ruling.verdict == ContinuityVerdict::Severed(Severed::NoEvidence) {
            1
        } else {
            0
        }
    );
    assert_eq!(
        ruling.verdict,
        ContinuityVerdict::Severed(Severed::NoEvidence)
    );
    assert_ne!(ruling.verdict, ContinuityVerdict::Continues);
    assert_eq!(ruling.hop_verdicts.len(), 2);
    assert_eq!(ruling.hop_verdicts[0], ContinuityVerdict::Continues);
}

#[test]
fn two_continues_hops_fold_to_continues() {
    let hop1 = fixture();
    let evidence1 = hop1.evidence(Some(payload(b"predecessor consents")));
    let pred2_id = evidence1.successor_id;
    let mut ledger2 = Ledger::with_genesis(&hop1.successor_root);
    ledger2
        .push(Receipt::new(
            "agent",
            "act",
            payload(b"hop two"),
            Verdict::Accept,
            ts(),
            None,
        ))
        .unwrap();
    let root2 = ledger2.root();
    let pred2 = PredecessorRecord {
        identity: Identity {
            public_id: pred2_id,
            lineage_root: hop1.successor_root,
        },
        chain_root: hop1.successor_root,
        evidence_preserved: true,
    };
    let evidence2 = continuity_cert::ContinuityEvidence {
        predecessor_id: pred2_id,
        successor_id: Identity::from_key_material(b"hop-two successor", root2).public_id,
        change_kind: continuity_cert::ChangeKind::MemoryAccumulation,
        predecessor_chain_root: hop1.successor_root,
        successor_chain_root: root2,
        evolution_consent: Some(continuity_cert::Consent(payload(b"hop two consents"))),
        witness: continuity_cert::Witness(payload(b"hop two witness")),
    };
    let hops = [
        LineageHop {
            predecessor: &hop1.predecessor,
            evidence: Some(&evidence1),
            successor_ledger: &hop1.successor_ledger,
        },
        LineageHop {
            predecessor: &pred2,
            evidence: Some(&evidence2),
            successor_ledger: &ledger2,
        },
    ];
    let ruling = verify_lineage(&hops, &stamp());
    assert_eq!(ruling.verdict, ContinuityVerdict::Continues);
}

#[test]
fn empty_lineage_is_severed() {
    let ruling = verify_lineage(&[], &stamp());
    assert_eq!(
        ruling.verdict,
        ContinuityVerdict::Severed(Severed::NoEvidence)
    );
}
