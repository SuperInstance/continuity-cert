# Changelog

## 0.2.0 — 2027-01-01

Signed consent and witness checks, multi-hop lineage, and a retirement hook.

- Optional feature `sig` adds `verify_continuity_signed`. Signatures are
  Ed25519 checks through published determinism-cert 0.2.0. Legacy
  `verify_continuity` keeps its 0.1.0 verdicts and CER1 goldens.
- A valid signature from the wrong key is `Severed(ForgedSignature)`, never
  `Continues`.
- `verify_lineage` folds a chain of hops. Any Severed hop severs the whole
  lineage.
- `bind_retirement` binds a predecessor identity to a forget-cert 0.2.1
  `FCERT` receipt digest. Erasure verification stays in forget-cert.
- Default MSRV stays 1.70. Feature `sig` needs 1.75.
