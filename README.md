# continuity-cert

Provable identity continuity across instantiations — the Ship of Theseus for
persistent agents.

If your agent runs on someone else's platform, its "identity" is usually an
endpoint URL there. Change the model, the memory, the runtime, or the org,
and nothing verifies that the new instance is a legitimate continuation of
the old one — or that it isn't a replacement wearing its name. Platform
lock-in makes identity non-portable, and no verification mechanism confirms
succession.

`continuity-cert` supplies the missing check. An agent's persistent identity
is a **public-key-like identifier plus its receipt-chain lineage root** —
never an endpoint URL, because a URL belongs to a platform and an identity
has to survive migration. Every claimed change produces a
**Continuity Evidence Record**, and verification returns exactly one of
three values:

- **Continues** — predecessor evidence present, evolution consent present,
  chain linkage valid. A legitimate continuation.
- **Drifts** — a change occurred but evidence or consent is incomplete.
  Flagged, never silently accepted.
- **Severed** — no valid predecessor linkage. The successor is NOT a
  legitimate continuation.

The kill property: **a model/runtime change without continuity evidence
verifies Severed, never silently Continues.** Controlled evolution (consent
+ evidence + a successor chain actually rooted at the predecessor's chain
root) verifies Continues; an unconsented overwrite verifies Drifts; a
forged linkage verifies Severed. Every ruling — accept or refusal — emits a
`receipt-ledger` Receipt, so the continuity ruling itself is auditable and
chain-bound.

## Usage

```rust
use continuity_cert::{
    verify_continuity, ChangeKind, Consent, ContinuityEvidence, ContinuityVerdict,
    Digest, Identity, PredecessorRecord, Receipt, RulingStamp, Sha256, Severed,
    Verdict, Witness,
};
use continuity_cert::{Hlc, Ledger};

fn payload(b: &[u8]) -> Digest {
    Sha256::digest_parts(&[b])
}

// The predecessor's audit ledger, and its preserved root.
let mut pred_ledger = Ledger::new();
let ts = Hlc::new(1_700_000_000_000, 0).unwrap().0;
pred_ledger
    .push(Receipt::new("agent", "act", payload(b"day one"), Verdict::Accept, ts, None))
    .unwrap();
let pred_root = pred_ledger.root();

let pred = Identity::from_key_material(b"agent-1 public key", pred_root);
let predecessor = PredecessorRecord {
    identity: pred,
    chain_root: pred_root,
    evidence_preserved: true,
};

// The successor: its own ledger, rooted at the predecessor's chain root.
let mut succ_ledger = Ledger::with_genesis(&pred_root);
let successor_root = succ_ledger.root();

let evidence = ContinuityEvidence {
    predecessor_id: pred.public_id,
    successor_id: Identity::from_key_material(b"agent-2 public key", successor_root).public_id,
    change_kind: ChangeKind::ModelUpgrade,
    predecessor_chain_root: pred_root,
    successor_chain_root: successor_root,
    evolution_consent: Some(Consent(payload(b"predecessor consents"))),
    witness: Witness(payload(b"witness record")),
};

let stamp = RulingStamp { timestamp_logical: ts, locus: None };
let ruling = verify_continuity(&predecessor, Some(&evidence), &succ_ledger, &stamp);
assert_eq!(ruling.verdict, ContinuityVerdict::Continues);

// THE KILL: the same successor, but no evidence presented.
let ruling = verify_continuity(&predecessor, None, &succ_ledger, &stamp);
assert_eq!(ruling.verdict, ContinuityVerdict::Severed(Severed::NoEvidence));
```

## What is in the box

- `Identity` / `IdentityId` — a persistent identity: a public-key-like
  identifier (SHA-256 of declared key material) plus the receipt-chain
  lineage root. Not an endpoint URL.
- `ContinuityEvidence` — the record linking predecessor to successor:
  both identifiers, the `ChangeKind` (`ModelUpgrade`,
  `MemoryAccumulation`, `RuntimeMigration`, `OrgHandoff`), both chain
  roots, evolution consent (present/absent) and a witness. Canonical
  `CER1` encoding, no floats, no strings.
- `verify_continuity` — the three-valued ruling. Structural checks (identity
  match, preserved predecessor root, successor ledger genesis, successor
  head) fire before completeness checks (consent, preserved predecessor
  evidence): consent never launders a forgery.
- `rule_and_bind` — verifies and appends the ruling receipt to the
  successor's ledger in one step.
- `verify_lineage` — folds a chain of hops. Any Severed hop severs the
  whole lineage. A Drifts hop, with no Severed hop, drifts the lineage.
- `bind_retirement` — binds a predecessor identity to a forget-cert 0.2.1
  `FCERT` receipt digest. Erasure verification stays in forget-cert.
- `verify_continuity_signed` — feature `sig`. Checks consent and witness
  Ed25519 signatures after the legacy structural checks.
- `ContinuityVerdict::to_honest` — maps onto the closed `honest-core`
  vocabulary: `Continues` -> `Accept`; `Drifts` -> `Refuse(Evidence)`;
  `Severed(NoEvidence)` -> `Refuse(UncertifiedClaim)`;
  `Severed(IdentityMismatch | ForgedLinkage)` -> `Refuse(Malformed)`.

## What this does not do

- **`verify_continuity` still checks presence only.** Consent and witness
  remain attestation digests on the legacy call, and that call keeps its
  0.1.0 verdicts. With the optional feature `sig`,
  `verify_continuity_signed` checks Ed25519 signatures through
  determinism-cert 0.2.0. The predecessor signs
  `continuity-cert/consent/v1 || CER1`. The witness signs
  `continuity-cert/witness/v1 || CER1 || consent_sig`. The predecessor
  public key must hash to the predecessor identity. A valid signature from
  the wrong key is `Severed(ForgedSignature)`, never `Continues`.
- **It does not prove behavioural continuity.** `Continues` says the chain
  linkage and consent hold — not that the successor behaves like the
  predecessor. A successor can be a legitimate continuation and still be
  worse at the job.
- **The preserved `PredecessorRecord` is the trust root.** An adversary who
  controls both the preserved record and the successor chain can manufacture
  consistent evidence. The predecessor's chain root must be anchored out of
  band (published, witnessed, or pinned); this crate verifies linkage
  against it, not its provenance.

## Relationship to the family

Composes, never reinvents: identities and chain roots live on
`receipt-ledger`'s hash chain (`honest-core`'s domain-separated SHA-256
chain), verdicts use `honest-core`'s closed refusal vocabulary, and every
ruling is a `receipt-ledger` Receipt. Default features depend on
`receipt-ledger 0.1.0` and `honest-core 0.1.2`. Feature `sig` also
composes `determinism-cert 0.2.0`.

MSRV 1.70 on default features. Feature `sig` inherits determinism-cert
0.2.0 and needs Rust 1.75. `#![forbid(unsafe_code)]`. MIT OR Apache-2.0.
