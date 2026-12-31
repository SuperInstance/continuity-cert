# RESULTS — continuity-cert 0.1.0, stage 1 (provable identity continuity)

Date: 2026-12-30. publish=false. Built only in `.research-cache/rnd/continuity-cert/`.
The organ: LINEAGE (mortality/succession) of the constitutional stack — the Ship of Theseus:
when a persistent agent's model, memory, runtime or org changes, what proves instance N+1 is a
legitimate continuation of instance N?

## [measured] Test counts

| Gate | Result |
|---|---|
| `cargo test` (stable 1.99.1) | **32 passed / 0 failed** — 12 unit + 19 integration (6 files) + 1 doctest (8 binaries) |
| `cargo +1.70.0 test` | **32 passed / 0 failed** (8 binaries ok, 0 failures) |
| Cargo.lock aside/restore | **byte-identical** — sha256 `85c7c7697c237bcbec49124fe2ca60adc6b472dc38b066d1546c674b7b16925c` before and after the 1.70 run (lock v3, house convention) |
| `cargo clippy --all-targets -- -D warnings` | **clean** |
| `cargo fmt --check` | **clean** |
| Deps | `receipt-ledger 0.1.0` + `honest-core 0.1.2` only (+ their own family deps); zero new third-party deps |
| `#![forbid(unsafe_code)]`, MSRV 1.70 | set and verified |

## [measured] Three-valued verdict evidence

The three values stay distinct and map onto the closed `honest-core` vocabulary
(unit test `only_continues_maps_to_accept` asserts no Drifts/Severed variant is ever an acceptance):

| ContinuityVerdict | code | honest-core Verdict |
|---|---|---|
| `Continues` | `CONTINUES` | `Accept` |
| `Drifts(ConsentAbsent)` | `DRIFTS/CONSENT-ABSENT` | `Refuse(Evidence)` |
| `Drifts(PredecessorEvidenceLost)` | `DRIFTS/PREDECESSOR-EVIDENCE-LOST` | `Refuse(Evidence)` |
| `Severed(NoEvidence)` | `SEVERED/NO-EVIDENCE` | `Refuse(UncertifiedClaim)` |
| `Severed(IdentityMismatch)` | `SEVERED/IDENTITY-MISMATCH` | `Refuse(Malformed)` |
| `Severed(ForgedLinkage)` | `SEVERED/FORGED-LINKAGE` | `Refuse(Malformed)` |

Mapping rationale: `Drifts` is "not enough evidence" -> `Refusal::Evidence`;
`Severed(NoEvidence)` is a succession claim resting on no certificate at all ->
`Refusal::UncertifiedClaim`; forged records violate the declared linkage rule ->
`Refusal::Malformed`.

## [measured] The kill (pre-registered): change without evidence -> Severed, never Continues

**NOT TRIGGERED — the primitive is sound at stage 1.** `tests/kill_no_evidence.rs` (3/3 pass):

1. `change_without_evidence_is_severed_not_continues`: a model/runtime change with **no**
   evidence presented — against a perfectly structured successor chain (rooted at the
   predecessor's chain root, well-formed) — verifies `Severed(NoEvidence)`
   (`REFUSE-UNCERTIFIED-CLAIM`), never `Continues`, never `Accept`.
2. `kill_holds_for_every_change_kind_when_evidence_absent`: all four change kinds
   (ModelUpgrade, MemoryAccumulation, RuntimeMigration, OrgHandoff) verify Severed with no
   evidence; the same evidence, presented, verifies Continues — the difference is evidence
   presentation, not chain structure.
3. `severed_ruling_emits_a_receipt`: even the Severed refusal is receipted and chain-bound
   (auditable refusal).

Structural forgery is never laundered by consent (`tests/forged.rs`, 6/6 pass): forged
predecessor root, foreign predecessor identity, forged successor root, successor ledger not
rooted at the predecessor, fully-consented-but-forged records — all Severed. Structural
checks fire before completeness checks.

## [measured] Golden pins (fixed fixture: 2 predecessor receipts over DEFAULT_GENESIS;
successor ledger rooted at the predecessor root; model upgrade with consent; HLC 1700000000000:0)

- predecessor chain root: `290c98f4ae9197dddd183b6db317632055f742683ee34a08ca2d1ca7db1155f6`
- successor chain root: `3e28bde63c9b24494f9a08c9508234a7f855607524e87c361df88444b83c634e`
- evidence record digest (CER1): `c98824fc2b0b41b097e6e35e27a20e0b9013299d24b734234c4dda3ffbd39fb5`
- Continues ruling payload (CCPAY1): `29f702c1e04c445499fced090aef1418b5b0f420861a76576186ace91606b9e5`
- Severed/NoEvidence ruling payload: `492e5588596d35b395ab7c352c65cc5b25b14c0fed23cdf3d554256e46d8b995`
- bound successor ledger image sha256 (2 records + ruling): `e25198078d4a9a93808709d687665bd2b36e50a32fe25bf8b5087f1c7f95aab6`
- final chain head after the ruling receipt: `f3304265115f951cc014770c6735ed524205f4c9bc0c40cfe6b828974d02029e`
- Two-run determinism (`tests/determinism.rs`, 3/3 pass): evidence encodings, evidence digests,
  ruling payload digests, receipt encodings, bound ledger images and heads are byte-identical
  across independent runs — for Continues, Severed and Drifts alike.

## Threat model — what continuity proves and does not

**Proves (given an out-of-band anchored `PredecessorRecord`):**

1. The successor's audit ledger is cryptographically rooted at the preserved predecessor
   chain root (genesis check) and its claimed head is the ledger's actual head.
2. The evidence names the preserved predecessor identity (no name-swap).
3. Evolution consent was attested (presence) and the predecessor's own evidence was preserved.
4. The ruling itself is receipted: every verdict — Continues, Drifts, Severed — is an auditable,
   chain-bound `receipt-ledger` Receipt.
5. The three values are exhaustive and disjoint: no input verifies Continues without
   evidence + consent + valid linkage; unconsented change is Drifts; forged or absent linkage is
   Severed.

**Does not prove:**

1. **Consent/witness validity** — stage 1 checks presence of attestation digests, not
   signatures. A forged consent *digest* passes presence. (Stage 2.)
2. **Behavioural continuity** — `Continues` is about chain linkage and consent, not about the
   successor acting like the predecessor. A legitimate continuation can still degrade.
3. **Provenance of the preserved record** — the `PredecessorRecord` is the trust root; an
   adversary controlling both it and the successor chain can manufacture consistent evidence.
   Its chain root must be anchored out of band (published/witnessed/pinned).
4. **Forgetting/retirement** — linkage to verifiable forgetting (forget-cert) is not wired in
   here; retirement is stage 2+.

## What stage 2 needs

1. **Real signature verification** on consent and witness attestations (public-key crypto over
   the CER1/consent canonical bytes), bound to the identities' `public_id` key material.
2. **Out-of-band anchoring** of `PredecessorRecord`s (publish the predecessor root; verify the
   successor chain against an `honest_core::Anchor`, not just its own head).
3. **Transitive lineage**: multi-hop succession chains (N -> N+1 -> N+2) with per-hop rulings
   and a lineage-root aggregation.
4. **Retirement link**: wiring a severed/retired succession into forget-cert (verifiable
   forgetting of the predecessor's live credentials).
5. Possibly policy integration: a Drifts ruling as an input to policy-chain governance
   (quorum for unconsented evolution).
