# RESULTS — continuity-cert 0.2.0

Measured on this box after PRE-REGISTRATION.md was frozen
(sha256 `0ff8c87a35b015426e3aa2a47f22f110484bec63fc40f2e3d0d22af113c9b1be`).
Kills were not re-tuned.

## Consult

Claude Haiku 4.5 and Gemini 3.5 Flash were asked the wrong-key verdict and
the signed-byte binding before the freeze. Claude recommended Drifts for a
valid wrong-key signature. Gemini recommended Severed and full-CER1
signing. The freeze took Severed and full-CER1 signing. Both models agreed
that a Drifts hop contaminates a lineage with no Severed hop.

## Gate

| Command | Result |
| --- | --- |
| `cargo test --locked` stable 1.99.1, default features | 39/39 |
| `cargo test --locked --features sig` stable | 42/42 |
| `cargo +1.70.0 test --locked` default | 39/39 |
| `cargo +1.75.0 test --locked --features sig` | 42/42 |
| `cargo +1.101.0 clippy --all-targets -- -D warnings` default and `sig` | clean |
| `cargo fmt --check` | clean |

`Cargo.lock` was generated with `cargo +1.70.0 generate-lockfile` and stayed
format version 3. The lock-aside procedure was not needed.

0.1.0 baseline on this box was 32/32. 0.2.0 adds lineage, retirement, kill
printers, and (with `sig`) the signed battery.

Family pins are exact: `receipt-ledger =0.1.0`, `honest-core =0.1.2`. An
earlier unlocked resolve selected honest-core 0.1.4; the goldens still
matched, and the suite was re-gated after the exact pins.

Clippy repair: `tests/kills_020.rs` no longer builds an unused evidence
record in the no-evidence printer. The four change kinds are still counted.

## Kills

| Kill | Measured |
| --- | --- |
| K1 no-evidence change, 4 kinds | `no_evidence_severed 4/4` |
| K2 six forged controls | `forged_controls_severed 6/6` |
| K3 valid signature from the wrong key | `wrong_key_rejected 2/2` |
| K4 forged signatures | `forged_signatures_rejected 3/3` |
| K5 severed hop severs the lineage | `lineage_severed_hop 1/1` |
| K6 legacy goldens vs 0.1.0 | `legacy_goldens 7/7` |

K3 detail: both planted cases returned `Severed(ForgedSignature)` and not
`Continues`. The first used a TEST 2 consent signature that verifies under
the TEST 2 public key. The second used a witness signature that verifies
under a different witness key while the trusted witness key stayed the
fixture key.

## Supporting measurements

- A correctly signed fixture returns `Continues` under
  `verify_continuity_signed`, and the same fixture still returns
  `Continues` under legacy `verify_continuity`. [measured]
- Retirement hook: `retirement_hook 2/2`. The accepted bytes are a real
  forget-cert 0.2.1 logical-erasure receipt from a scratch run. Bad magic
  is rejected. [measured]
- Empty lineage returns `Severed(NoEvidence)`. [measured]
- Two Continues hops fold to Continues. [measured]

## Blast radius

crates.io reverse dependencies for continuity-cert: total 1, and that row
is `continuity-cert =0.1.0` itself. No other published consumer. The
crate's own suite is the re-gate.

## What stayed [design]

- Out-of-band anchoring of `PredecessorRecord` and witness keys.
- Behavioural continuity.
- Lineage fork detection when one predecessor key signs two successors.
- Reimplementing forget-cert erasure verification.
- Publishing. Root gates and publishes.
