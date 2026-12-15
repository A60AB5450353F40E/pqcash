# Universal Post-Quantum Vault v7.0 — Interoperability Test Vectors

All files in this directory are frozen, language-independent JSON fixtures for verifying independent implementations (Rust, C++, Python, Go, etc.) against the normative `spec/` documents.

## Byte-Order Convention

- All fields suffixed with `Wire` (`txHashWire`, `categoryWire`) are encoded in **raw transaction wire / CashVM introspection byte order** (identical to `OP_OUTPOINTTXHASH` and `OP_UTXOTOKENCATEGORY`, i.e., reversed relative to big-endian block-explorer hex).
- All other hex fields (`lockingBytecode`, `commitment`, `preimage`, `digest`, `router`, `prevout`, `mmrBlob`, `pk`, `message`, `signature`, etc.) are raw byte sequences as serialized on the wire or stack.
- Integer fields `valueSatoshis` and `token.amount` are serialized as base-10 strings to avoid IEEE-754 precision loss above `2^53 - 1`.

## Files

| File | Provenance | Spec Reference | Contents |
| --- | --- | --- | --- |
| `nist-acvp-fips205-slhdsa-128s.json` | Official NIST `ACVP-Server` (verified in CashVM) | `spec/architecture.md` §6.2 | FIPS 205 pure-mode (`ctx = ""`) `SLH-DSA-SHA2-128s` `sigGen` and `sigVer` sample vectors |
| `sighash-pqv-v5.json` | JS reference (verified in CashVM) | `spec/sighash-v5.md` | Standalone `SHA256-S16` boundaries (`1014B`/`1015B`), full `PQV-SH v5.0` transactions with intermediate stream digests and 163B preimages, and CashTokens Mode 2 refusal policy cases |
| `mmr-multisig.json` | JS reference (verified in CashVM) | `spec/mmr-multisig.md` | Domain-separated MMR accumulators, mountain decompositions, per-leaf proofs, compiled `router_ms`/`prevout_ms` bytecodes, and leader/follower unlocks (`1-of-1` to `3-of-11` + weighted `3-of-5`) |
| `vault-profiles.json` | Libauth compiler + deterministic test keys | `spec/architecture.md` §§3–4 | Compiled Profiles A, B, and C with CHIP-2026-06 `0x08`-tagged real FIPS 205 public keys (`33B` / `66B`), branch commitments, `P2SH32`/`P2SH20` locks, follower unlocks, and `69B` outpoint-binding vectors |

## Regenerating and Verifying

```bash
npm run generate:vectors   # Regenerates sighash-pqv-v5.json, mmr-multisig.json, vault-profiles.json
npm run test:vectors       # Verifies all three fixtures against reference code AND live BCH_2026_05 CashVM
npm run test:nist          # Verifies official NIST FIPS 205 KATs directly in CashVM
```
