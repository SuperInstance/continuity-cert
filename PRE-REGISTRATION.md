# PRE-REGISTRATION — continuity-cert 0.2.0

Frozen before the first 0.2.0 test. Kills below are not re-tuned after any run.
A kill that fails stays a failed kill. Negatives are deliverables.

## Start point

- Published crate: continuity-cert 0.1.0 from crates.io.
- Local published-source match: `.research-cache/rnd/continuity-cert` `src/`, `tests/`, and `README.md` match the 0.1.0 tarball. `Cargo.toml.orig` and `.cargo_vcs_info.json` are excluded.
- Worktree crate path: `breakthroughs/rnd/continuity-cert` on branch `grok/grok2-continuity-refine-20270101`.
- 0.1.0 baseline on this box, before any 0.2.0 edit: `cargo test --locked --offline` 32/32.

## Consult that changed the freeze

Claude Haiku 4.5 and Gemini 3.5 Flash were asked the wrong-key verdict, the signed-byte binding, the identity bind, and the Drifts fold. They disagreed on the wrong-key verdict.

- Claude recommended Drifts, arguing key rotation.
- Gemini recommended Severed, arguing Drifts would keep an attacker-signed lineage alive.

Frozen choice: **Severed**. In this crate a successor already carries a new identity. The predecessor consent must be signed by the predecessor key. A valid signature from any other key is a forged consent, not incomplete paperwork. Key rotation is the successor identity, not a substitute signer for the predecessor.

Gemini's full-CER1 signing beat Claude's partial digest signing. A signature over only the consent digest, successor id, and witness digest would not bind change kind or chain roots. Frozen messages:

- predecessor signs `continuity-cert/consent/v1 || CER1`
- witness signs `continuity-cert/witness/v1 || CER1 || consent_sig`

Both models agreed a Drifts hop contaminates a lineage that has no Severed hop. That fold is frozen.

## Scope frozen

1. Optional cargo feature `sig`. It composes published `determinism-cert` 0.2.0 with feature `sig` and calls `determinism_cert::ed25519::{sign, verify, public_key}`. No second Ed25519 implementation.
2. Default features do not depend on determinism-cert. `verify_continuity` keeps its exact 0.1.0 verdicts, CER1 bytes, and golden pins.
3. `verify_continuity_signed` is additive and compiled only with feature `sig`.
4. Multi-hop lineage fold is additive and available on default features. Each hop is verified. Any Severed hop severs the whole lineage.
5. Retirement hook is additive. It binds a predecessor identity to forget-cert 0.2.1 `FCERT` version 1 receipt bytes by digest. It does not reimplement erasure verification and does not add a forget-cert dependency.
6. Version 0.1.0 → 0.2.0. Default `rust-version` stays 1.70 because the sig arm is optional. Feature `sig` inherits determinism-cert 0.2.0 and is gated on 1.75. `#![forbid(unsafe_code)]`. LICENSE-MIT + LICENSE-APACHE.
7. Existing dependencies stay `receipt-ledger` 0.1.0 and `honest-core` 0.1.2 so the 0.1.0 goldens remain comparable.

## Signed-path rule (frozen)

`verify_continuity_signed` first runs the legacy checks.

- If the legacy verdict is `Severed`, the signed ruling keeps that Severed reason.
- If the legacy verdict is `Drifts(ConsentAbsent)`, the signed ruling stays `Drifts(ConsentAbsent)`.
- Otherwise consent is present. The signed path then requires all of:
  1. `SHA-256(predecessor_pk) == predecessor.identity.public_id == evidence.predecessor_id`
  2. consent signature verifies under `predecessor_pk` over `continuity-cert/consent/v1 || CER1`
  3. witness signature verifies under the caller-supplied `witness_pk` over `continuity-cert/witness/v1 || CER1 || consent_sig`
- Any failure of those three checks returns `Severed(ForgedSignature)`, never `Continues`.
- `Severed(ForgedSignature)` is a new additive reason, wire value 3, code `SEVERED/FORGED-SIGNATURE`, honest mapping `Refuse(Malformed)`. Legacy `verify_continuity` never returns it.

Witness-key custody stays with the caller. The crate checks the signature under the supplied witness key. Out-of-band witness-key anchoring stays `[design]`.

## Frozen keys

RFC 8032 TEST 1 secret key:

`9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`

RFC 8032 TEST 2 public key:

`3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c`

Signed fixtures set predecessor key material to the TEST 1 public key, so `IdentityId` is `SHA-256` of that public key. The witness key is derived from secret seed `[0x11; 32]`. The wrong consent key is TEST 2.

## Kills (frozen)

### K1 — no-evidence change is Severed for all 4 change kinds

- Procedure: the existing `tests/kill_no_evidence.rs` battery, unchanged.
- Pass rule: for each of ModelUpgrade, MemoryAccumulation, RuntimeMigration, OrgHandoff, `verify_continuity(..., None, ...)` returns `Severed(NoEvidence)`. Print `no_evidence_severed N/4`.
- Denominator frozen: **4**.

### K2 — six forged controls stay Severed

- Procedure: the existing `tests/forged.rs` six tests, unchanged.
- Pass rule: 6/6 still Severed. Print `forged_controls_severed 6/6`.

### K3 — valid consent signature from the wrong key never Continues

- Procedure: build a signed fixture whose predecessor identity is `SHA-256(TEST 1 public key)`. Sign the consent message with the TEST 2 secret key. Supply the TEST 2 public key and that valid signature, plus a valid witness signature under the witness key. Call `verify_continuity_signed`.
- Pass rule: the verdict is `Severed(ForgedSignature)` and is not `Continues`. A second planted case uses the correct predecessor signature and a witness signature under a different witness key; that case is also `Severed(ForgedSignature)`. Print `wrong_key_rejected N/2`.
- Denominator frozen: **2**.

### K4 — forged signatures rejected

- Planted cases, denominator frozen at **3**:
  1. valid consent signature with bit 0 flipped
  2. consent signature replaced by 64 zero bytes
  3. valid witness signature with bit 0 flipped
- Pass rule: each case returns `Severed(ForgedSignature)` and not `Continues`. Print `forged_signatures_rejected N/3`.

### K5 — a severed hop severs the whole lineage

- Procedure: two-hop lineage. Hop 1 is a well-formed Continues hop. Hop 2 presents no evidence. Call the legacy lineage fold.
- Pass rule: the lineage verdict is `Severed(NoEvidence)`, not `Continues`. Print `lineage_severed_hop N/1`.
- Supporting, not a kill: a two-hop chain of Continues hops folds to Continues; a Drifts hop with no Severed hop folds to Drifts.

### K6 — legacy goldens byte-identical to 0.1.0

- The existing `tests/golden.rs` pins stay:
  - predecessor root `290c98f4ae9197dddd183b6db317632055f742683ee34a08ca2d1ca7db1155f6`
  - successor root `3e28bde63c9b24494f9a08c9508234a7f855607524e87c361df88444b83c634e`
  - evidence digest `c98824fc2b0b41b097e6e35e27a20e0b9013299d24b734234c4dda3ffbd39fb5`
  - Continues payload `29f702c1e04c445499fced090aef1418b5b0f420861a76576186ace91606b9e5`
  - Severed payload `492e5588596d35b395ab7c352c65cc5b25b14c0fed23cdf3d554256e46d8b995`
  - bound ledger image `e25198078d4a9a93808709d687665bd2b36e50a32fe25bf8b5087f1c7f95aab6`
  - final head `f3304265115f951cc014770c6735ed524205f4c9bc0c40cfe6b828974d02029e`
- Pass rule: default-feature `verify_continuity` still matches every pin. Print `legacy_goldens N/7`.

## Supporting measurements (not kills)

- A correctly signed fixture returns `Continues` under `verify_continuity_signed`.
- The same fixture under legacy `verify_continuity` still returns `Continues` from consent presence alone.
- Retirement hook accepts a real forget-cert 0.2.1 `FCERT` receipt produced in a scratch example, and rejects bad magic. Print `retirement_hook N/2`.
- Empty lineage returns `Severed(NoEvidence)`.

## MSRV lock procedure (frozen)

Generate `Cargo.lock` with `cargo +1.70.0 generate-lockfile` so the lock stays format version 3. Default-feature gate MSRV is 1.70. Feature `sig` gate MSRV is 1.75.

If `cargo +1.70.0 test --locked` cannot read the lock:

1. Record SHA-256 of `Cargo.lock`.
2. Move `Cargo.lock` aside to `/home/proart/tmp/continuity-Cargo.lock.aside`.
3. Run `cargo +1.70.0 test`.
4. Restore `Cargo.lock` and confirm the SHA-256 is unchanged.

## Gate (frozen)

- `cargo test --locked` on stable, default features
- `cargo test --locked --features sig` on stable
- `cargo +1.70.0 test --locked` default features
- `cargo +1.75.0 test --locked --features sig`
- `cargo +1.101.0 clippy --all-targets -- -D warnings` default and `sig`
- `cargo fmt --check`

## Blast radius (frozen)

crates.io reverse-dependency query for continuity-cert returned total 1, and that row is `continuity-cert =0.1.0` itself. No other published consumer. Re-gate is the crate's own suite. Do not edit estate trees.

## Out of scope (stays [design])

- Out-of-band anchoring of `PredecessorRecord` and witness keys.
- Behavioural continuity.
- Lineage fork detection when one predecessor key signs two successors.
- Reimplementing forget-cert erasure verification.
- Publishing. Root gates and publishes.
