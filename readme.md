# Universal Post-Quantum Vault Architecture and SLH-DSA-SHA2-128s Verifier in Bitcoin Cash Script

    Author: bitcoincashautist, mainnet_pat
    Last Edit Date: 2026-12-13 (revision 4.1)

**Abstract.** Post-quantum (PQ) signatures on Bitcoin-derived networks are widely assumed to require a consensus hard fork. While native proposals such as `CHIP-2026-06: Post-Quantum and Hybrid Signatures` offer the cleanest long-term path, Bitcoin Cash's May 2025 and May 2026 virtual machine upgrades make a complete, high-fan-in post-quantum vault architecture executable in pure Script today, with no consensus change.

We specify a 3-layer vault architecture anchored by an immutable `57`-byte `P2SH` outer shell (`P2SH32` default for 128-bit classical and post-quantum commitment security, or zero-script-change `P2SH20` for sole-owner legacy address compatibility). The outer shell hides a pluggable `leader_router` behind a single 32-byte `SHA256` commitment while enabling `59`-byte (`100`-byte on wire) cross-input follower aggregation—smaller than both `P2PKH` (`~141B` wire) and Quantumroot (`112B` wire). Three standardized router profiles cover distinct custody models: **Profile A** (`169B`, `(Schnorr AND PQ_1) OR PQ_2`), **Profile B** (`153B`, `Schnorr OR PQ`), and **Profile C** (`89B`, `Pure PQ`). Rather than hardcoding transaction serialization at UTXO creation time, every PQ leg authenticates `spend_script || curr_txhash || LE5(curr_vout)` directly via FIPS 205 Pure SLH-DSA-SHA2-128s (no external pre-hashing, preserving randomized-hashing target-collision resistance and unconditionally binding every signature to a single UTXO outpoint against replay) before executing `spend_script`. At spend time, wallets choose between a constant `12`-byte `cs_cds_tail` gadget providing O(1) `SIGHASH_UTXOS` commitments with provable 128-bit QROM binding—even on Pure-PQ vaults using a throwaway ephemeral `secp256k1` keypair—scaling to **~880–900 SLH-DSA-128s inputs per 100 KB transaction**, or a `316`-byte zero-`OP_CHECKSIG` 3-stream `SHA256-S16` builder (`'HYB-AGG\x01'`) consolidating **~75–100+ pure-PQ inputs** even if standalone `secp256k1` is deprecated.

**Keywords:** Blockchain, Post-Quantum Cryptography, SLH-DSA, SPHINCS+, Hybrid Signatures, Schnorr, Cross-Input Aggregation, MAST, DSProofs, Bitcoin Cash Script.

[*(link to discussion)*](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745)

## Introduction and Design Principles

Bitcoin Cash secures funds with elliptic-curve signatures over secp256k1, whose discrete-logarithm assumption falls to Shor's algorithm on a sufficiently large fault-tolerant quantum computer[\[1\]](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf). Consensus proposals such as `CHIP-2026-06: Post-Quantum and Hybrid Signatures`[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) address this by overloading `OP_CHECKSIG` with a scheme registry and vendored C verifiers. Until such an upgrade activates—or for vaults and treasuries requiring immediate quantum resistance without consensus wait time—users need a mainnet-deployable construction that scales past single-input sweeps and survives future deprecation of standalone `secp256k1` opcodes.

Pure-Script PQ verification was long considered infeasible under Bitcoin Script limits: stateless hash-based schemes such as FIPS 205 SLH-DSA / SPHINCS+[\[3\]](https://csrc.nist.gov/pubs/fips/205/final) require roughly 2,100 SHA-256 invocations per spend, and a `~9.8 KB` per-input unlock caps naive consolidations at 10 inputs per 100 KB standard transaction. Bitcoin Cash's May 2025 and May 2026 VM upgrades (summarized in [Dependencies](#dependencies)) lifted those barriers, and our earlier `rev3.0` `317B` wrapper proved both hybrid and pure-PQ escape paths live on mainnet and in production via [PQVault](https://pqvault.cash)[\[16\]](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7).

Revision 4.1 generalizes that work into a clean **3-layer separation** guided by three principles:

1. **Layer 1 (`prevout_*`, `57B` immutable shell) — Aggregation and Policy Hiding:** Commits to a single 32-byte `leader_router_hash` and handles same-`scriptPubKey` followers inline in `59B` (`100B` on wire). Keys, PQ schemes, branch topology, and spend logic stay completely hidden at rest.
2. **Layer 2 (`router_*`, `89B`–`169B` pluggable authorization) — Keys and PQ Verifiers Only:** Commits strictly to the vault's key(s) and PQ `CheckDataSig` verifier hash(es). On every PQ leg, the router authenticates the raw `spend_script || curr_txhash || LE5(curr_vout)` payload before executing `spend_script`, then pushes a mandatory trailing `<1>` so `CLEANSTACK` guarantees every argument is consumed.
3. **Layer 3 (`spend_script`, chosen at spend time) — Offline-Upgradeable Transaction Binding:** Transaction commitments, sighash flags, VM-budget filler length `F`, and future opcodes (such as `OP_SIGHASH` or new consensus UTXO fields) are decided at spend time without moving dormant UTXOs.

**Raw-Message Hashing Invariant.** Unlike `secp256k1`, FIPS 205 Pure SLH-DSA hashes the message internally using randomized hashing $H_{\text{msg}}(R \parallel \text{PK.seed} \parallel \text{PK.root} \parallel \text{0x0000} \parallel \text{msg})$, which eliminates strict collision-resistance assumptions in favor of $2^{128}$-quantum target-collision (second-preimage) resistance. Accordingly, Revision 4.1 **never externally pre-hashes** messages or function bodies passed to `CheckDataSig`: both `OP_CHECKDATASIGVERIFY` (which hashes internally with SHA-256 for `secp256k1`) and `slhdsa_cds_body` (which runs randomized $H_{\text{msg}}$) receive the exact raw `spend_script || curr_txhash || LE5(curr_vout)` bytes. External 32-byte hashing is used *only* where required by BIP143/BCH transaction sighashes (`mid = SHA256(preimage)`, `M = SHA256(mid)`).

## Profile Selection, Landscape Comparison, and Dependencies

### Vault Profile Matrix

All three standardized profiles share the exact same `57B` outer shell (fixed prefix/suffix bytes in [Canonical Module Registry](#canonical-module-registry); bytecode pattern fingerprint `0x226a2d23...f8bd`) and `59B` (`100B`-wire) follower format, differing only in their MASTed `leader_router`:

| Profile | Policy | Router Size | At-Rest Key Privacy | Typical Leader Unlock | Max Inputs / 100 KB TX | Best Fit |
| --- | --- | --- | --- | --- | --- | --- |
| Profile A | (Schnorr AND PQ_1) OR PQ_2 | 169B | Both keys hashed (2 CDS hashes, PQ-agile) | 9,844B (F=800, cs_cds_tail) | ~900 (cs_cds_tail) / ~75-100+ (tx_builder) | Full hybrid hedge (disciplined key hygiene; survives secp or PQ_1 break) |
| Profile B | Schnorr OR PQ | 153B | Both keys hashed (P2PKH32; cross-branch private) | 315B (358B wire, classical) | ~995 (classical) / ~75-100+ (tx_builder) | Daily classical UX (cheaper than P2PKH at N >= 7); insulates against early PQ signer bugs; mempool-safe Q-Day escape & pure-SLH mode |
| Profile C | Pure PQ | 89B | Raw pq_pk inside MAST (0 secp keys at rest) | 9,589B (F=800, ephemeral cs_cds_tail) | ~900 (cs_cds_tail) / ~75-100+ (tx_builder) | Minimalist SLH-DSA vaults; zero secp256k1 keys; survives full secp256k1 deprecation |

*(Use cases requiring byte-for-byte `CHIP-2026-06 v0.2` single-signature `OP_CHECKSIG` wire parity, unmodified pre-quantum `dsproof-beta`, or inline `OP_CHECKSIG` composability inside custom contracts can continue using the mainnet-verified `rev3.0` `317B` wrapper summarized in [Appendix C](#appendix-c--legacy-inline-op_checksig-wrapper-rev30-317b).)*

### Comparison With CHIP-2026-06 and Quantumroot

| Property | This Spec v4.1 (BCH_2026_05) | CHIP-2026-06 v0.2 (Native)[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) | Quantumroot Preview (Schnorr + LM-OTS)[\[17\]](https://blog.bitjson.com/quantumroot/) |
| --- | --- | --- | --- |
| Consensus change required | None (deployable today) | Hard fork (tentative 2028) | None (deployable today) |
| PQ scheme & statefulness | FIPS 205 SLH-DSA-128s (100% stateless, pluggable) | Protocol scheme registry | RFC 8554 LM-OTS (strictly one-time, stateful) |
| Authority token / setup | None (single P2SH32 or P2SH20 address) | None (P2PKH / P2SH) | Requires minting & rotating CashToken authority UTXO |
| Spend-time security | Hybrid AND (A), Classical OR PQ (B), Pure PQ (C) | Native Hybrid AND or Pure PQ | Classical Schnorr OR Pure LM-OTS |
| Same-address follower unlock | 59B (100B wire; smaller than P2PKH) | ~7,992B per input (no aggregation) | 71B (112B wire) |
| Cross-address aggregation | No (single-address fan-in) | No | Yes (400+ unique addresses via CashToken, 177B/addr) |
| Max PQ inputs / 100 KB TX | ~900 (cs_cds_tail) / ~100 (zero-CS tx_builder) | ~12 (P2PKH) | 800+ same-address / 400+ unique addresses |
| Offline-upgradeable TX binding | Yes (signed spend_script) | Protocol-defined sighashes | Yes (signed verification script) |
| Survives secp256k1 deprecation | Yes (all profiles via tx_builder) | Yes (compound keys exempt) | Yes (Token Spend path) |
| Multisig & custom policies | 1-of-1 (A/B/C) + M-of-N / weighted MMR multisig (Appendix D) | Native OP_CHECKSIG / OP_CHECKDATASIG | 30+ signer quantum multisig & sweep-free upgrades |

Notice that v4.1 and Quantumroot are also complementary: locking a Quantumroot authority CashToken inside a v4.1 vault combines stateless, zero-reuse-risk PQ custody with Quantumroot's 400-address cross-address sweeps.

### Dependencies

Required on `BCH_2026_05`:

| Capability | Since | Role |
| --- | --- | --- |
| OP_CHECKDATASIGVERIFY[\[11\]](https://documentation.cash/protocol/forks/op_checkdatasig.html) | 2018 | Hybrid CDS leg (Profile A) and CS+CDS binding (cs_cds_tail) |
| BCH Schnorr signatures[\[12\]](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html) | 2019 | Unique nonce point R' via Jacobi symbol on R'.y (Theorem 1) |
| CHIP-2021-02: Native Introspection Opcodes[\[10\]](https://gitlab.com/GeneralProtocols/research/chips/-/blob/master/CHIP-2021-02-Add-Native-Introspection-Opcodes.md) | 2022 | Follower shell (OP_UTXOBYTECODE / OP_INPUTBYTECODE) and tx_builder |
| CHIP-2022-02: CashTokens (P2SH32)[\[13\]](https://cashtokens.org/docs/spec/chip) | 2023 | 128-bit PQ script-hash lock (P2SH20 optional for sole-owner legacy compat) |
| CHIP-2021-05: Targeted Virtual Machine Limits[\[4\]](https://github.com/bitjson/bch-vm-limits/) | 2025 | 10,000-byte element limit; length-scaled hash/opCost budgets |
| CHIP-2024-07: High-Precision Arithmetic[\[5\]](https://github.com/bitjson/bch-bigint/) | 2025 | 168-bit md and 144-bit WOTS+ nibble packing |
| CHIP-2021-05: Bounded Looping Operations[\[6\]](https://github.com/bitjson/bch-loops) | 2026 | SHA256-S16 streams, WOTS+ table synthesis, FORS (14), XMSS (7), Merkle walks |
| CHIP-2025-05: Function Definition and Invocation Operations[\[7\]](https://github.com/bitjson/bch-functions) | 2026 | MAST lazy loading (<1>..<7>) and SLH-DSA dispatch ('SLH'\|\|0x00..0x11) |
| CHIP-2025-05: Re-Enable Bitwise Operations[\[8\]](https://github.com/bitjson/bch-bitwise) | 2026 | OP_RSHIFTBIN and OP_LSHIFTNUM / OP_RSHIFTNUM (with 2018's OP_AND) |
| CHIP-2024-12: Pay to Script[\[9\]](https://github.com/bitjson/bch-p2s) | 2026 | Lifts 1,650-byte unlocking standardness cap to 10,000 bytes |

## Architecture: The 3-Layer Post-Quantum Vault

### Layer 1 — Immutable `57B` Outer Shell (`prevout_*`) and Follower Aggregation

Every v4.1 vault locks funds to the exact same `57`-byte `P2SH32` `redeemScript` (32 bytes of `leader_router_hash` + 25 bytes of opcodes, fitting in a 1-byte direct push; zero altstack usage):

```text
// prevout_a / prevout_b / prevout_c (57B, P2SH32 default or sole-owner P2SH20)
//   Follower (depth = 1): [leader_idx]
//   Leader   (depth > 1): [(<-1>), ...args..., <router trailer>, leader_router]
OP_DEPTH OP_1SUB OP_IF
  OP_DUP OP_SHA256 <leader_router_hash> OP_EQUALVERIFY
  <6> OP_DEFINE <6> OP_INVOKE
OP_ELSE
  OP_DUP OP_UTXOBYTECODE OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY
  OP_INPUTBYTECODE <1> OP_SPLIT OP_DROP <0x4f> OP_EQUAL
OP_ENDIF
```

- **Zero-change `P2SH20` option:** Unlike `rev3.0`, no 12-byte self-pinning preamble is needed (`prevout_*` never executes `OP_CHECKSIG` directly; `cs_cds_tail` binds to a constant 12B `scriptCode`, and `tx_builder` commits to `OP_UTXOBYTECODE` for every input). Integrators needing legacy `P2SH` (`3...`) deposit compatibility simply set `lockingType = "p2sh20"` with zero script changes. Multi-party vaults should default to `P2SH32` (128-bit classical and PQ security); using `P2SH20` in multi-party setups requires a commit-reveal setup ceremony (preventing a malicious co-signer from grinding a $2^{80}$ classical `HASH160` collision).
- **Why `0x4f` (`OP_1NEGATE` / `<-1>`) is an airtight 1-byte opt-in sentinel:**
    - Under `SIGPUSHONLY` and `MINIMALDATA`, byte 0 of `OP_INPUTBYTECODE` equals `0x4f` **if and only if** the first stack push is the exact 1-byte integer `<-1>` (`0x81`). Every data push of length `!= 1` (`0x01..0x4e`), `OP_0` (`0x00`), and `OP_1..OP_16` (`0x51..0x60`) can never start with `0x4f`.
    - On the follower branch (`depth == 1`), `OP_UTXOBYTECODE` requires `leader_idx` to be a valid minimal non-negative ScriptNum `< inCnt`, so no follower can ever start with `0x4f` (closing paired/circular follower bypasses).
    - On `depth == 0`, `OP_DEPTH OP_1SUB` yields `-1` (truthy), entering `OP_IF` and aborting immediately on `OP_DUP`.
- **Unlocking ABI:**
    - **Follower:** `[leader_idx, prevout_*]` -> **`59B`** unlock (**`100B`** on wire for `leader_idx <= 16`, `101B` for `17..127`, `102B` for `128..32,767`).
    - **Leader:** `[(<-1>), ...custom_args..., <fixed router trailer>, leader_router, prevout_*]`. Because all routers operate strictly on the top 3 stack items (`OP_DUP`, `OP_SWAP`, `OP_ROT`), `...custom_args...` is completely arity-agnostic.

### Layer 2 — Pluggable `leader_router` Profiles (Fn `<6>`)

Every `leader_router` appends the fixed 37-byte prevout reference (`curr_txhash (32B) || LE5(curr_vout) (5B)`) to raw `spend_script` and authenticates its signature over that exact payload *before* executing `<2> OP_INVOKE`. Outpoint pinning at Layer 2 unconditionally prevents replay of any buggy or loose `spend_script` across sibling UTXOs or future deposits at the same vault address (while keeping the 37-byte trailer bijective and domain-separated from 32-byte `rev3.0` sighashes). Finally, every router **ends with `<1>`**, forcing every `spend_script` to leave an empty stack `[]` and closing the dangling-`<-1>` footgun under BCH's `CLEANSTACK` rule (because `<-1>` is truthy, ending in bare `<2> OP_INVOKE` would otherwise allow an unconsumed or third-party-prepended `<-1>` to pass as the return value).

#### Profile A — Hybrid + Hidden PQ Escape (`router_a`, `169B`, zero altstack)

Policy: `(Schnorr AND PQ_1) OR PQ_2`. Both keys (`compound_pk_hash`, `esc_pk_hash`) and both verifier hashes (`main_cds_hash`, `esc_cds_hash`) stay hidden behind `router_a_hash` at rest, and `esc_pk` stays hidden behind `OP_HASH256` during normal hybrid spends.

```text
// Entry: [(<-1>), ...args..., spend_script, sig, pk, cds_body, sel]
OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF                 // Strict {0, 1} selector (closes non-MINIMALIF)
  <compound_pk_hash> <main_cds_hash>
OP_ELSE
  <esc_pk_hash> <esc_cds_hash>
OP_ENDIF
OP_ROT OP_DUP OP_SHA256 OP_ROT OP_EQUALVERIFY
<1> OP_DEFINE
OP_SWAP OP_DUP OP_HASH256 OP_ROT OP_EQUALVERIFY
OP_ROT OP_DUP <2> OP_DEFINE                         // Raw spend_script -> Fn <2>
OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT              // || curr_txhash (32B)
OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT // || LE5(curr_vout) (5B) — pins against replay
OP_SWAP <1> OP_INVOKE OP_VERIFY                     // Authenticate BEFORE executing spend_script
<2> OP_INVOKE
<1>                                                 // Enforces CLEANSTACK (spend_script must leave [])
```

#### Profile B — Classical Schnorr + Stateless PQ Escape (`router_b`, `153B`)

Policy: `Schnorr OR PQ`. Daily spends execute a compact `315B` (`358B` wire with `<-1>`; `314B` / `357B` without) classical BCH Schnorr unlock—beating `P2PKH` in transaction size at `N >= 7` same-address inputs and insulating keys against early PQ signer bugs—while keeping an independent stateless PQ escape hidden behind `esc_pk_hash`. Hashing `secp_pk` behind `OP_HASH256` (`secp_pk_hash`) ensures that spending via the PQ Escape branch (`sel = <0>`, whether for a Q-Day escape or pure-SLH operation) **never reveals `secp_pk`**, preventing mempool front-running via Shor's algorithm.

Because `OP_CHECKSIG` does not sign `scriptSig`, Profile B gates `<-1>` deterministically on the signed sighash byte `ht` via `<0xdf> OP_AND <0x41> OP_EQUAL` (which matches **only** `0x41` `SIGHASH_ALL | FORKID` and `0x61` `SIGHASH_ALL | FORKID | UTXOS`): `<-1>` is **mandatory** for `0x41`/`0x61` (non-malleable) and **forbidden** via `CLEANSTACK` for all partial or future sighash flags (preventing follower-attachment drain). Signing a Profile B input with `0x41` or `0x61` implicitly authorizes spending *every* other same-`scriptPubKey` UTXO present in the transaction's input list via followers (wallet/hardware-signer UIs must display all same-address inputs as authorized, and place at most one `<-1>` leader per `scriptPubKey` per TX).

```text
// Main   (sel <1>): [(<-1> iff ht in {0x41, 0x61}), secp_sig_ht, secp_pk, <1>]  (scriptCode = router_b)
// Escape (sel <0>): [(<-1>), ...args..., spend_script, esc_sig, esc_pk, esc_cds_body, <0>]
OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF
  OP_DUP OP_HASH256 <secp_pk_hash (32B)> OP_EQUALVERIFY
  OP_OVER OP_SIZE OP_1SUB OP_SPLIT OP_NIP OP_TOALTSTACK
  OP_CHECKSIGVERIFY
  OP_FROMALTSTACK <0xdf> OP_AND <0x41> OP_EQUAL OP_IF
    <-1> OP_EQUALVERIFY
  OP_ENDIF
OP_ELSE
  OP_DUP OP_SHA256 <esc_cds_hash> OP_EQUALVERIFY
  <1> OP_DEFINE
  OP_DUP OP_HASH256 <esc_pk_hash> OP_EQUALVERIFY
  OP_ROT OP_DUP <2> OP_DEFINE
  OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT
  OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT
  OP_SWAP <1> OP_INVOKE OP_VERIFY
  <2> OP_INVOKE
OP_ENDIF
<1>
```

#### Profile C — Single-Leg Pure PQ (`router_c`, `89B`, zero altstack)

Policy: `Pure PQ`. Contains zero `secp256k1` keys at rest (raw 32B `pq_pk` stays hidden inside the MASTed `router_c` until first spend; no branch selector push). Completely immune to future deprecation of `secp256k1` across both `OP_CHECKSIG` and `OP_CHECKDATASIG`.

```text
// Entry: [(<-1>), ...args..., spend_script, pq_sig, pq_cds_body]
OP_DUP OP_SHA256 <pq_cds_hash> OP_EQUALVERIFY
<1> OP_DEFINE
OP_SWAP OP_DUP <2> OP_DEFINE
OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT
OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT
<pq_pk (32B)>
<1> OP_INVOKE OP_VERIFY
<2> OP_INVOKE
<1>
```

### Layer 3 — Spend-Time `spend_script` Modes (Fn `<2>`)

Every signed-script leg (Profile A Hybrid/Escape, Profile B Escape, Profile C) selects its transaction commitment at spend time.

**Slot-0 ABI & Partial-Sighash Safety Rule:**
1. **Aggregating `spend_script`:** Places `<-1>` (`0x4f`) in slot 0, consumes it with `<-1> OP_EQUALVERIFY`, and **must** commit to all inputs and outputs (`ht = 0x61` or `tx_builder` with `tx_flags = 0x01`).
2. **Non-aggregating `spend_script` (mandatory for `ANYONECANPAY`, `SIGHASH_SINGLE`, `SIGHASH_NONE`, or loose covenants):** Must **never** allow slot 0 to equal `0x81` (`0x4f`), or a mempool attacker could attach other UTXOs at the same address as followers and drain them. Placing any argument of length `!= 1` (such as `64B` `secp_tx_sig` or `800B` `filler`) in slot 0 makes `0x4f` structurally impossible under `MINIMALDATA`.

#### Mode 1: `cs_cds_tail` (`12B`, Fn `<7>`) — O(1) `OP_SIGHASH` Gadget (~880–900 Inputs/TX)

Putting `OP_CHECKSIGVERIFY` directly inside `spend_script` alongside `<mid>` would create a circular hash dependency (under CHIP-2025-05, `OP_CHECKSIG` inside `OP_INVOKE` sets `scriptCode = activeBytecode`). Defining a **constant `12B` sub-function (`cs_cds_tail`, `SHA256 = 0x64d01357...d097`)** inside `spend_script` and invoking it as `<7>` breaks the circularity cleanly—`OP_CHECKSIGVERIFY` always signs the constant 12-byte `cs_cds_tail`:

```text
// cs_cds_tail (12B constant, Fn <7>): [secp_tx_sig (64B), mid (32B), ht (1B), secp_pk (33B)] -> []
<3> OP_PICK OP_SIZE <64> OP_NUMEQUALVERIFY     // Strict 64B BCH Schnorr (Lemma 1)
<2> OP_ROLL OP_CAT                             // secp_tx_sig || ht (65B)
OP_OVER OP_CHECKSIGVERIFY                      // Native C++ O(1) commitment to all inputs/prevouts/outputs/tokens
OP_CHECKDATASIGVERIFY                          // Binds same 64B sig to PQ-signed <mid> (Theorem 1)

// Aggregating spend_script (94B w/ F=800; args: [<-1>, secp_tx_sig (64B), filler]):
<0> <F> OP_NUM2BIN OP_EQUALVERIFY              // Spend-time adjustable non-malleable filler
<mid (32B)>                                    // SHA256(SighashPreimage(tx, scriptCode = cs_cds_tail, ht = 0x61))
<0x61>                                         // SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_UTXOS
<secp_pk (33B)>                                // Real secp_pk (Profile A) or fresh ephemeral P_eph (Profile C!)
<cs_cds_tail> <7> OP_DEFINE <7> OP_INVOKE
<-1> OP_EQUALVERIFY                            // Consumes opt-in aggregation marker -> []
```

*(For non-aggregating arbitrary-sighash spends—`SINGLE`, `NONE`, `ANYONECANPAY`, or future flags—replace `<0x61>` with `<ht>` and omit `<-1> OP_EQUALVERIFY`; `secp_tx_sig` occupies slot 0 with length `64 != 1`, structurally blocking `0x4f`.)*

**Why `cs_cds_tail` works for Pure-PQ Profile C with a throwaway ephemeral `secp256k1` keypair:** In [Appendix A](#appendix-a--cryptographic-soundness-proof-for-cs--cds-binding), Theorem 1 holds **even when the adversary knows the discrete logarithm $d = \log_G(P)$**! On Profile C, the wallet generates a fresh random `(d_eph, P_eph)` per spend, pins `P_eph`, `mid`, `ht`, and `cs_cds_tail` inside the SLH-DSA-signed `spend_script`, signs `SHA256(mid)` with `d_eph`, and discards `d_eph`. Even a quantum attacker who recovers `d_eph` cannot alter `spend_script`, and binding `secp_tx_sig'` to a different transaction sighash $m_1 \neq \text{SHA256}(\text{mid})$ requires $\Omega(2^{128})$ quantum queries—with $q = 1$ (zero multi-target degradation because `P_eph` is never reused). This gives Pure-PQ vaults **O(1) leader `opCost` (~900 inputs/TX)**, all BCH sighash flags, and **unambiguous CashTokens commitments** today, while preserving a zero-`OP_CHECKSIG` fallback via Mode 2 if `secp256k1` is ever disabled.

#### Mode 2: `tx_builder` (`316B`, `'HYB-AGG\x01'`) — Zero-`OP_CHECKSIG` Full-TX Fallback (~75–100+ Inputs/TX)

When zero `OP_CHECKSIG` execution is required (Profile A/B Q-Day escape or Profile C after `secp256k1` deprecation), `spend_script` embeds `tx_builder` (`SHA256 = 0x4ddaf47b...270f`):

```text
// Aggregating zero-OP_CHECKSIG spend_script (args: [<-1>, filler]):
<0> <F> OP_NUM2BIN OP_EQUALVERIFY
<-1> OP_EQUALVERIFY
<0x01>                                         // tx_flags = 0x01 (use exact 1B <0x00> and omit <-1> for single-input)
tx_builder
<hyb_agg_digest (32B)> OP_EQUALVERIFY
```

`tx_builder` (`[tx_flags (1B: 0x00 | 0x01)] -> [hyb_agg_digest (32B)]`) registers three rare-path helper functions (`<3>` `s16_flush` 11B, `<4>` `tok_in_prefix` 32B, `<5>` `tok_out_prefix` 30B) to avoid CHIP-2021-05's 100-`opCost` skipped-branch penalty in hot loops, and packs fixed-width records into three **SHA256-S16** streaming accumulators flushed at exact 16-block (`1,015B`) SHA-256 boundaries:

- **SHA256-S16 streaming rule:** Initialize `state = LE32(ivNum)` (`32B`) and `payload_len = 0` (excluding the 32B IV). After appending each record (all `<= 114B <= 982B`), if `len(state) > 1,014`, replace `state` with `SHA256(state[0..1014] || 0x00) || state[1014..]`. Finalize with `SHA256(state || LE8(payload_len) || 0x01)`. Distinct 32B IVs, `0x00`/`0x01` domain tags, and `LE8(payload_len)` make every stream injective and extension-free.
- **Integer encodings (`OP_NUM2BIN` sign-magnitude LE):** `LE4` for tx-local counts/indices (`inIdx`, `inCnt`, `outCnt`); `LE5` for 32-bit wire fields (`ver`, `locktime`, `vout`, `seq`—identical to unsigned 5B LE on `[0, 2^32 - 1]`, and `LE4(|nVersion|) || 0x80` for negative `int32` `nVersion`); `LE8` for satoshi values, FT amounts, and `payload_len`.
- **Stream 1 (`in_hash`, `IV = LE32(1)`, `i = inCnt - 1` down to `0`):** Fixed `42B` wire records: `txhash (32B) || LE5(vout) || LE5(seq)`.
- **Stream 2 (`prevout_hash`, `IV = LE32(2)`, `i = inCnt - 1` down to `0`) & Stream 3 (`out_hash`, `IV = LE32(3)`, `j = outCnt - 1` down to `0`):**
    - `41B` BCH-only (`cat == ""`): `LE8(val) || 0x00 || SHA256(bc)` (computed via `<9> OP_NUM2BIN`, exact for $0 \le \text{val} < 2^{63}$).
    - `114B` Token-bearing (`cat != ""`): `LE8(val) || 0x01 || LE8(tamt) || pad33(cat) || SHA256(comm) || SHA256(bc)`, where `pad33(cat) = (cat || 0x00)[0..33]` appends `0x00` to 32-byte FT/immutable categories while preserving 33-byte mutable (`0x01`) and minting (`0x02`) categories.
    - When `tx_flags == 0x01` and `bc == guard_bc` (same vault `scriptPubKey`), Stream 2 reuses the precomputed `guard_bc_hash` and enforces the **`< 64B` sole-leader uniqueness guard**: every other same-`scriptPubKey` input `i != OP_INPUTINDEX` must satisfy `len(OP_INPUTBYTECODE(i)) < 64`. Because every v4.1 follower is `59B`–`63B` (even up to `leader_idx = 2^31 - 1`) while every v4.1 leader across Profiles A, B, and C is `>= 314B`, at most one leader per vault address can coexist in the transaction (blocking dual-leader malleability and mixed Profile B classical + escape leaders).
- **Final digest (`hyb_agg_digest`, `32B` over a `164B` preimage):**

```text
SHA256(
  'HYB-AGG\x01' || tx_flags (1B) || LE5(ver) || LE5(locktime) ||
  LE4(inIdx) || LE4(inCnt) || LE4(outCnt) ||
  curr_txhash (32B) || LE5(curr_vout) ||
  in_hash (32B) || prevout_hash (32B) || out_hash (32B)
)
```

**CashTokens introspection refusal rule (applies to Mode 2 `tx_builder` spends only):** Under `CHIP-2022-02: CashTokens`[\[13\]](https://cashtokens.org/docs/spec/chip), an output carrying fungible tokens (`FT > 0`) with no NFT and an output carrying `FT > 0` plus an immutable NFT with an empty 0-byte commitment yield identical `(OUTPUTTOKENAMOUNT, OUTPUTTOKENCATEGORY, OUTPUTTOKENCOMMITMENT)` tuples (and likewise for UTXO introspection). Therefore, a Mode 2 signer **must** split any intended `FT + empty-commitment immutable NFT` across separate outputs (blocking silent NFT burns), and for every token category `C` having at least one FT-only output, **must** refuse the transaction if any of the following hold: (1) token genesis for `C` occurs (`vout == 0` and `txhash == C`), (2) any input supplies a minting NFT of `C`, (3) more empty-commitment immutable NFTs of `C` enter than leave ($I_{\text{in}}(\text{""}) > I_{\text{out}}(\text{""})$, covering burned empty-commitment immutable NFTs and any unsplit ambiguous input whose NFT is not preserved in an NFT-only output), or (4) inputs contain spare mutable-NFT capacity ($M_{\text{in}} - M_{\text{out}} > \sum_X \max(0, I_{\text{out}}(X) - I_{\text{in}}(X))$, or conservatively any $M_{\text{in}} > M_{\text{out}}$—blocking both burned mutable NFTs and mutable-downgrade + burned-immutable substitutions). Mode 1 (`cs_cds_tail`) has no such caveat because native `SIGHASH_UTXOS` commits to raw serialized token prefixes.

#### Future Offline-Upgradeable Modes

Because `spend_script` is chosen at spend time, dormant v4.1 vaults can adopt future consensus opcodes (e.g., `OP_SIGHASH`, new UTXO/TX fields, or compact covenants) offline without ever migrating funds.

## Cryptographic Plug-Ins, Canonical Registry, and Reference Artifacts

### Plug-In Contract and Reserved Function Registry

Any custom PQ `CheckDataSig` body plugged into `plugin_main_pq_cds_body` or `plugin_esc_pq_cds_body` must satisfy five invariants:

1. **Stack interface:** `(3 -> 1)` taking `[pq_sig, raw_msg, pq_pk]` and returning `[valid (bool)]`, leaving all deeper stack items untouched.
2. **Strict `NULLFAIL` (empty check first):** Check `len(pq_sig) == 0` *before* validating `pq_pk` length, returning `<0>` iff `len(pq_sig) == 0` and aborting on any non-empty invalid signature, key, or length mismatch.
3. **Length validation:** Validate `pq_sig` and `pq_pk` lengths internally on the non-empty branch.
4. **Altstack hygiene:** Restore the altstack to its exact pre-call state on every non-aborting return path.
5. **Namespace isolation:** Never define or collide with the vault's seven 1-byte reserved function IDs `<1>..<7>` (`0x01..0x07`); use a dedicated multi-byte namespace such as `'SLH' || byte`.

| Function ID | Name | Registration | Stack Input (Bottom to Top) | Stack Output | Role |
| --- | --- | --- | --- | --- | --- |
| 0x01 (<1>) | Branch CDS body | router_a / b / c | [sig, raw_msg, pk] | [valid (bool)] | Lazy-loaded verifier_body or PQ CDS plug-in |
| 0x02 (<2>) | spend_script | router_a / b / c | [(<-1>), ...args...] | [] | Signed spend-time verification script |
| 0x03 (<3>) | s16_flush | tx_builder | [state \|\| data] (>1,014B) | [sha(first_1014\|\|0x00)\|\|rem] | SHA256-S16 16-block flush helper |
| 0x04 (<4>) | tok_in_prefix | tx_builder | [i, cat] | [i, 82B token prevout prefix] | Token-bearing prevout record builder |
| 0x05 (<5>) | tok_out_prefix | tx_builder | [j, cat] | [j, 82B token output prefix] | Token-bearing output record builder |
| 0x06 (<6>) | leader_router | prevout_a / b / c | [(<-1>), ...args..., trailer] | [<1>] | MASTed profile authorization router |
| 0x07 (<7>) | cs_cds_tail | spend_script | [secp_tx_sig, mid, ht, secp_pk] | [] | Constant 12B scriptCode for O(1) CS+CDS |
| 0x534c4800..0x534c480f | wots_chain_0..15 | slhdsa_init | [prefix, x] | [x_15] | Dynamic WOTS+ hash chains (d = 0..15) |
| 0x534c4810 | fn_merkle | slhdsa_init | [adrs_prefix, auth, idx, node, h] | [root_node] | Shared FORS & XMSS Merkle path walker |
| 0x534c4811 | fn_wots_pk | slhdsa_init | [layer_tree, kp_be4, wots_sig, msg] | [wots_pk_16B] | WOTS+ checksum, 35-chain dispatch, WOTS_PK |

### Zero-`OP_CHECKSIG` Hybrid CDS Prefix (`hybrid_cds_prefix`, `41B`)

`hybrid_cds_prefix` (`SHA256 = 0x5da887c5...a643`) is a pure `(4 -> 3)` adapter `[compound_sig, raw_msg, compound_pk, pq_tag] -> [pq_sig, raw_msg, pq_pk]` (or `['', raw_msg, compound_pk]` when empty) with zero `OP_CHECKSIG` calls:

1. Parses `compound_pk = secp_pk (33B) || dispatch (1B) || pq_pk` and asserts `dispatch == pq_tag`.
2. Parses `compound_sig = 0x40 || secp_cds_sig (64B) || pq_sig (>= 1B)` (omitting `ht`; `OP_SIZE OP_VERIFY` rejects 0-byte `pq_sig` under strict `NULLFAIL`).
3. Executes `OP_CHECKDATASIGVERIFY` on `(secp_cds_sig, raw_msg, secp_pk)` (internally hashing `raw_msg` with SHA-256 for `secp256k1`) and forwards **raw `raw_msg`** unchanged to the Pure PQ CDS plug-in.

### FIPS 205 Pure SLH-DSA-SHA2-128s Plug-In (`slhdsa_init` + `slhdsa_cds_core`, `613B`)

Unchanged byte-for-byte from `rev3.0`, implementing FIPS 205 Pure SLH-DSA-SHA2-128s[\[3\]](https://csrc.nist.gov/pubs/fips/205/final) (Algorithm 24, `ctx = ""`, `n = 16`, `h = 63`, `d = 7`, `h' = 9`, `a = 12`, `k = 14`, `w = 16`, `m = 30`) with `slhdsa_pk = PK.seed (16B) || PK.root (16B)` and `slhdsa_sig = R (16B) || SIG_FORS (2,912B) || SIG_HT (4,928B)`:

- **`slhdsa_init` (`294B`, `(0 -> 0)` stack-neutral):** Dynamically synthesizes and registers the 18 `'SLH'`-namespaced helpers (`0x534c4800..0x534c4811`, embedding `wots_step_suffix` 7B, `fn_merkle` 66B, and `fn_wots_pk` 143B).
- **`slhdsa_cds_core` (`319B`, `(3 -> 1)` reusable):** Matches native `OP_CHECKDATASIG` arity `[slhdsa_sig, raw_msg (<= 9,950B), slhdsa_pk] -> [valid]` with strict `NULLFAIL`, randomized `H_msg`, 14-tree height-12 FORS, 7-layer height-9 XMSS hypertree, and exact altstack cleanup.

### Canonical Module Registry

Every parameter-free v4.1 module has a universal constant **SHA-256 of bytecode** across all vaults (cryptographically pinning every opcode and constant):

| Module | Size | SHA-256 of Bytecode | Role |
| --- | --- | --- | --- |
| cs_cds_tail | 12B | 0x64d013573f8e8b80992a4976d398f6e91119d128e22bad29d5b54b647b65d097 | Fn <7>: constant 12B scriptCode for O(1) CS+CDS |
| hybrid_cds_prefix | 41B | 0x5da887c5d173d7d373eac3d8d29cc1e968495ab299066b0723626c183350a643 | Zero-CS (4 -> 3) raw-msg hybrid CDS adapter |
| s16_flush | 11B | 0x10b4bfca83fc13da764f7784befb79d1d4259f16c79006a3464a49c6c1381b3c | Fn <3>: SHA256-S16 1,015B block flush helper |
| tok_in_prefix | 32B | 0x13d7c3c071f49869874958c06820c8e14e029c2d608fd879042405237d5c789f | Fn <4>: 114B token prevout prefix builder |
| tok_out_prefix | 30B | 0x5de41566341a9a71139533fa2510cbf08e6a896e370b0628eaad1b80f3e1a99e | Fn <5>: 114B token output prefix builder |
| tx_builder | 316B | 0x4ddaf47b537017ffb72b2a8087fd128d8fee055852a113bb3b3589581c8f270f | Zero-CS 3-stream SHA256-S16 'HYB-AGG\x01' (<64B guard) |
| slhdsa_init | 294B | 0x76894a2a1b554bc360ed5c1a100cd988e52538217196af13b5775f6fbe6f0ee7 | Stack-neutral (0 -> 0) registrar for 'SLH'\|\|0x00..0x11 |
| slhdsa_cds_core | 319B | 0xd4236ef48ad5dd6694202fe5dbbc0b330607b11dbc5e8915a7aef8bb46071663 | Reusable (3 -> 1) strict-NULLFAIL SLH-DSA core |
| slhdsa_cds_body | 613B | 0x8ecc835c00c712cdccd365813294507f90388f3a255c30a486b23dd2f44b5b37 | 1-shot (3 -> 1) plug-in: slhdsa_init \|\| slhdsa_cds_core |
| verifier_body | 655B | 0x31be7c7935d6a6d7d3fb859499b264b20d1622f4c2a0e508036b0496064bc7d3 | 1-shot (3 -> 1): <0x08> \|\| hybrid_cds_prefix \|\| slhdsa_cds_body |
| ms_witness_pin | 35B | 0x537c2062fd5126fcc542a73f331509d05505f23ee56e6a8d65677bbdffa5c08b | Layer 3 (2 -> 0) generalized multisig witness pin (Appendix D) |

*(Parameterized templates—`prevout_*` and `router_*`—embed per-vault hashes/keys and therefore have no single constant SHA-256 of bytecode. All `57B` outer shells share exact fixed prefix `0x748c6376a820` (`6B`) and suffix `0x885689568a6776c7c0c788ca517f75014f8768` (`19B`) around the 32-byte `leader_router_hash`; for node-RPC/indexer pattern recognition only, their normalized bytecode pattern fingerprint—which strips all push constants—is `0x226a2d234c3da3b2d0016c80d2c0e27ddbd0577da00e8735f412df7331f4f8bd`.)*

### Reference Templates and Production Deployments

- **Unified v4.1 Template (Profiles A, B, and C, SLH-DSA-SHA2-128s):**
    - Template: [templates/pq-vault-v4-slhdsa-128s.template.json](templates/pq-vault-v4-slhdsa-128s.template.json)
    - Canonical digest & structural verifier: [templates/pq-vault-v4-slhdsa-128s.template.check.mjs](templates/pq-vault-v4-slhdsa-128s.template.check.mjs)
    - `BCH_2026_05` VM verification & fan-in benchmark: [templates/pq-vault-v4-slhdsa-128s.template.test.mjs](templates/pq-vault-v4-slhdsa-128s.template.test.mjs)
    - Live `v4.1` BCH mainnet spend vectors (each consolidating 2 aggregated inputs — 1 BCH + 1 CashToken+dust — via a `59B` follower under the identical `57B` shell on zero-script-change `P2SH20`):
        - **Profile A (`pzckql5d...tykr6`):** [Hybrid Mode 1 `cs_cds_tail` (`192260fc...6664`)](https://bchexplorer.cash/tx/192260fc8e2460757bec0833d7019cb38e04233e9c008da6b8629db745326664) (`10,167B`, `9,844B` leader) · [Escape Mode 2 `tx_builder` (`726fd6c0...71b4`)](https://bchexplorer.cash/tx/726fd6c010a79284460e58df71272d5bc58301f7281fb91754f36d9df67b71b4) (`10,327B`, `10,000B` leader, `F = 896`)
        - **Profile B (`pqzl2uym...uxgt`):** [Classical Schnorr `0x61` (`59277f6e...2b57`)](https://bchexplorer.cash/tx/59277f6e5e1f16617a62fa8d7ce11a7682edea22dc98f2e04a9f6be74ef32b57) (`619B`, `315B` leader) · [Escape Mode 2 `tx_builder` (`2adeff27...6d2f`)](https://bchexplorer.cash/tx/2adeff27125602aade9f31a1dcfc3ec85c925256efccfe375fa05a0a74536d2f) (`10,304B`, `10,000B` leader, `F = 912`, `secp_pk` hidden)
        - **Profile C (`pz0eysmh...fyvd`):** [Pure-PQ Mode 1 eph `cs_cds_tail` (`62c91f73...faf8`)](https://bchexplorer.cash/tx/62c91f7319d2f34c16daea1784165d4a930d2c3b8dcff78644f7350a7591faf8) (`9,917B`, `9,589B` leader) · [Pure-PQ Mode 2 `tx_builder` (`d02e4919...315e`)](https://bchexplorer.cash/tx/d02e4919060edf2b3c892ad756c50360ba44e89902bf9ac0e528ae3e938e315e) (`10,328B`, `10,000B` leader, `F = 1,010`)
- **Production Deployment & Formal Verification (rev3.0):**
    - **[PQVault](https://pqvault.cash)** ([Overview](https://about.pqvault.cash) · [GitHub](https://github.com/mainnet-pat/pq-vault) · [Formal Verification](https://pqvault.cash/docs/formal-verification)[\[16\]](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7)) by `mainnet_pat`: Non-custodial, zero-key-storage (RAM-only Web Worker) mainnet wallet deploying the [`rev3.0`](https://github.com/A60AB5450353F40E/pqcash/releases/tag/rev3.0) `317B` wrapper (`P2SH20` and `P2SH32`, full BCH + CashTokens support). Formally verified end-to-end across Lean 4 (143 machine-checked theorems, 0 `sorry`, 0 custom axioms), Z3 SMT (38,347/38,347 BCHN `bch_2026_*` VMB/BigInt vectors and 56/56 contract proofs), and a BCHN C++20 differential oracle (212/212 vectors matching `@bitauth/libauth`). Both `rev3.0` spend paths are live on BCH mainnet ([Hybrid TX `aebd17ed...7732`](https://bchexplorer.cash/tx/aebd17ed98e54d0175371052c1798bf49a47f300d8d4ae5be00a6949c5987732) · [Escape TX `265b690d...4535`](https://bchexplorer.cash/tx/265b690d764ea3ce0a16fd1600335a160d45468b3359b1f982993cdf03e44535)).
- **Standalone MMR `M`-of-`N` Multisig Layer 2 Profile (`router_ms`, `169B` for `M <= 16`, [Appendix D](#appendix-d--scheme-agnostic-mmr-m-of-n-multisig-profile-router_ms)):**
    - Template: [templates/pq-vault-v4-mmr-multisig.template.json](templates/pq-vault-v4-mmr-multisig.template.json)
    - Verifier: [templates/pq-vault-v4-mmr-multisig.template.check.mjs](templates/pq-vault-v4-mmr-multisig.template.check.mjs)
    - VM test & `(M, N)` boundary benchmark: [templates/pq-vault-v4-mmr-multisig.template.test.mjs](templates/pq-vault-v4-mmr-multisig.template.test.mjs)

## Operational Boundaries, VM Budgets, and Fan-In Benchmarks

Under `BCH_2026_05` standard relay rules, each input with `L = len(unlockingBytecode) <= 10,000` receives `opCostLimit = (L + 41) * 800`, `hashLimit = floor((L + 41) / 2)`, and `sigChecksLimit = floor((L + 41) / 43)`. Across `7 * 35 = 245` WOTS+ chains, `slhdsa_cds_body` averages `~6,960,000` `opCost` and `4,316` hash iterations (`576` fixed + `3,740` avg WOTS+, standard deviation `~159` iters / `~127k` `opCost`), plus `+1`–`+6` `H_msg` blocks when signing raw `spend_script || curr_txhash || LE5(curr_vout)` longer than 32 bytes.

### Unlocking Size Breakdown (SLH-DSA-128s, Aggregating Mode)

| Input Type | Unlocking Size L | Wire Input Size | Spend-Time Filler F | Notes |
| --- | --- | --- | --- | --- |
| Follower (Profiles A, B, C) | 59B (leader_idx <= 16) | 100B (101B <= 127; 102B <= 32,767) | 0B | 22,186 opCost / 3 hash iters (vs 80,000 / 50 limits) |
| Profile B Classical Leader | 315B (314B w/o <-1>) | 358B (357B w/o <-1>) | 0B | 38,521 opCost; beats P2PKH at N >= 7 inputs |
| Profile A Hybrid Leader (cs_cds_tail) | 9,844B (9,841B single) | 9,887B | 800B | Constant O(1) cost; +596 hash / +814k opCost headroom |
| Profile C Pure-PQ Leader (cs_cds_tail) | 9,589B (9,586B single) | 9,632B | 800B (or 950B) | Constant O(1) cost; F=950 -> +552 hash headroom (>99.95%) |
| Profile A Escape Leader (tx_builder) | 10,000B exact | 10,043B | 896B (898B single) | Zero OP_CHECKSIG; max 8,032,800 opCost ceiling |
| Profile B Escape Leader (tx_builder) | 10,000B exact | 10,043B | 912B (914B single) | Zero OP_CHECKSIG; max 8,032,800 opCost ceiling |
| Profile C Pure-PQ Leader (tx_builder) | 10,000B exact | 10,043B | 1,010B (1,012B single) | Zero OP_CHECKSIG; max 8,032,800 opCost ceiling |

*(If pairing Profile A Hybrid with Mode 2 tx_builder, cap spend-time filler at F <= 755B to stay within L <= 10,000B.)*

### Table 1 — O(1) `cs_cds_tail` and Profile B Classical Fan-In (`BCH_2026_05` Standard Relay)

Measured in [templates/pq-vault-v4-slhdsa-128s.template.test.mjs](templates/pq-vault-v4-slhdsa-128s.template.test.mjs) (BCH-only `P2SH32` inputs, 1 `P2SH32` output, `F = 800`, `leader_idx = 0`; Profile A and C headroom columns are projected using the same `SLH_BASE` average as Table 2):

| Inputs (N) | A Unlock | A Est. TX Size | A opCost Headroom | A Hash Headroom | C Unlock | C opCost Headroom | C Hash Headroom | B Classical TX Size | B Classical opCost | Follower opCost / Hash |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 9,841B | 9,938B | +811,506 | +595 | 9,586B | +665,228 | +475 | 412B | 38,521 | 0 / 0 |
| 10 | 9,844B | 10,841B | +813,593 | +596 | 9,589B | +667,317 | +477 | 1,312B | 38,521 | 22,186 / 3 |
| 50 | 9,844B | 14,841B | +813,593 | +596 | 9,589B | +667,317 | +477 | 5,312B | 38,521 | 22,186 / 3 |
| 100 | 9,844B | 19,841B | +813,593 | +596 | 9,589B | +667,317 | +477 | 10,312B | 38,521 | 22,186 / 3 |
| 500 | 9,844B | 59,843B | +813,593 | +596 | 9,589B | +667,317 | +477 | 50,314B | 38,521 | 22,186 / 3 |
| 880 | 9,844B | 97,843B | +813,593 | +596 | 9,589B | +667,317 | +477 | 88,314B | 38,521 | 22,186 / 3 |

Because `OP_CHECKSIGVERIFY` runs natively in O(1) CashVM cost, **Profile A and Profile C both scale up to ~900 SLH-DSA-128s inputs in a single 100 KB transaction** with zero `opCost` or hash-iteration degradation (Profile A maintains `~3.73` sigma / >99.99% first-try pass rate at `F = 800`; Profile C reaches `~3.45` sigma / >99.95% by setting spend-time `F = 950`). **Profile B Classical** sweeps up to **~995 inputs** in 100 KB.

### Table 2 — O(N) Zero-`OP_CHECKSIG` `tx_builder` Fan-In (`L = 10,000B` Exact)

Measured for Profile A Escape (`F = 896`, `opCostLimit = 8,032,800`, `hashLimit = 5,020`, BCH-only `P2SH32` inputs, 1 `P2SH32` output; Profile B Escape and Profile C match within `< 2k` `opCost`):

| Inputs (N) | Est. TX Size | Wrapper opCost | Wrapper Hash Iters | Proj. SLH Avg opCost | opCost Headroom | Proj. SLH Avg Hash | Hash Headroom |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 10,097B | 52,353 | 35 | 7,012,353 | +1,020,447 | 4,351 | +669 |
| 10 | 10,997B | 137,135 | 47 | 7,097,135 | +935,665 | 4,363 | +657 |
| 23 | 12,297B | 276,577 | 63 | 7,236,577 | +796,223 | 4,379 | +641 |
| 24 | 12,397B | 289,460 | 66 | 7,249,460 | +783,340 | 4,382 | +638 |
| 50 | 14,997B | 552,000 | 101 | 7,512,000 | +520,800 | 4,417 | +603 |
| 75 | 17,497B | 807,201 | 134 | 7,767,201 | +265,599 | 4,450 | +570 |
| 90 | 18,997B | 959,571 | 154 | 7,919,571 | +113,229 | 4,470 | +550 |
| 95 | 19,497B | 1,014,702 | 161 | 7,974,702 | +58,098 | 4,477 | +543 |
| 100 | 19,997B | 1,062,323 | 169 | 8,022,323 | +10,477 | 4,485 | +535 |

Even under complete `secp256k1` deprecation, **75 pure-PQ inputs** consolidate in `~17.5 KB` with `+266k` `opCost` headroom (~98% first-try pass rate), and **100–110+ inputs** succeed in `~20 KB` with hedged `opt_rand` rerolls. *(Token-bearing inputs—which invoke `tok_in_prefix`, hash `comm`, and emit `114B` records flushing `SHA256-S16` ~2.8x more often—or many outputs add extra `opCost` per input/output and reduce Mode 2's ceiling proportionally; Mode 1 `cs_cds_tail` remains O(1) regardless of tokens or outputs.)*

## Security Analysis

The formal cryptographic proof of CS + CDS binding appears in [Appendix A](#appendix-a--cryptographic-soundness-proof-for-cs--cds-binding).

| Vector | Defense & Bound |
| --- | --- |
| Classical break of PQ_1 (Profile A Hybrid) | hybrid_cds_prefix OP_CHECKDATASIGVERIFY enforces secp256k1 Schnorr EUF-CMA over raw spend_script |
| Quantum break of secp256k1 (Profiles A & C) | FIPS 205 Pure SLH-DSA-128s over raw spend_script + Theorem 1 (128-bit QROM binding in cs_cds_tail) |
| External pre-hash collision attack on spend_script | Eliminated: Pure SLH-DSA hashes raw spend_script internally via randomized H_msg (2^128 quantum TCR) |
| Untrusted spend_script mutating stack before sig check | All routers verify sig via <1> OP_INVOKE OP_VERIFY strictly before executing <2> OP_INVOKE |
| Dangling or injected <-1> passing as truthy | All routers push trailing <1>; CLEANSTACK aborts unless spend_script leaves empty stack [] |
| Paired / self-delegating follower bypass | Follower checks byte 0 == 0x4f; OP_UTXOBYTECODE forbids negative leader_idx (no follower starts with 0x4f) |
| Unauthorized follower attachment on partial sighash | Profile B forbids <-1> when ht not in {0x41, 0x61}; signed spend_scripts put len != 1 arg in slot 0 |
| Dual-leader / mixed-leader follower malleability | Mode 2 tx_builder enforces <64B on all other same-scriptPubKey inputs; Mode 1 wallet puts <= 1 <-1> leader |
| Quantum ECDSA sign-flip forgery (R_1 = -R_2) | Strict 64B Schnorr enforcement in hybrid_cds_prefix (<0x40>) and cs_cds_tail (<64> OP_NUMEQUALVERIFY) |
| Branch-selector malleability (non-MINIMALIF) | OP_DUP OP_SIZE OP_EQUALVERIFY admits only "" (0) and 0x01 (1) |
| Swapping router, key, PQ CDS body, or filler | 32B P2SH32 / OP_HASH256 / OP_SHA256 commitments + exact filler OP_EQUALVERIFY inside signed spend_script |
| Quantum / key-holder TXID malleability | Holder of secp_sk (or ephemeral d_eph in Mode 1) can re-sign same M; transaction effects remain invariant |
| Replay of bugged or loose spend_script across UTXOs | All routers unconditionally append curr_txhash \|\| LE5(curr_vout) (37B) to signed message before <1> OP_INVOKE |

### Malleability Boundaries

- **Against classical third parties:** Every push in Profiles A, B, and C—including fillers, `spend_script`, router, and follower `[leader_idx, prevout_*]`—is cryptographically bound or hash-pinned (assuming Mode 2 signers enforce the CashTokens refusal rule and Mode 1 wallets place at most one `<-1>` leader per `scriptPubKey` per transaction).
- **TXID malleability under quantum exposure:** On Mode 1 (`cs_cds_tail`), a quantum adversary deriving `d` (or `d_eph`) from the revealed `secp_pk` while a transaction sits in the mempool can substitute a different valid 64B Schnorr signature `secp_tx_sig'` on the *exact same* digest `M = SHA256(mid)`, mutating TXID without altering any transaction input, output, or token. On Mode 2 (`tx_builder`, zero `secp256k1` on Escape / Profile C), even TXID is post-quantum non-malleable against third parties.

## Ecosystem Integration and Limitations

### CoinJoin, CashFusion, and Multi-Address Batching

- **Multi-address batching:** Multiple distinct v4.1 vault addresses (even mixing Profiles A, B, and C) can each aggregate their own UTXOs independently in the same transaction without interfering.
- **CoinJoin / CashFusion:** Receiving is a standard 35-byte `P2SH32` (or 23-byte `P2SH20`) output. Mode 1 (`cs_cds_tail`) scales O(1) in transaction size and supports every BCH sighash flag (`ALL`, `NONE`, `SINGLE`, `ANYONECANPAY`, `UTXOS`). Because SLH-DSA is completely stateless, aborted or retried interactive CoinJoin rounds carry zero key-reuse risk.

### Post-Quantum Migration Readiness (`CHIP-2026-12`)

Draft `CHIP-2026-12: Quantum-Resistant Bitcoin Cash: A Challenge-Based Transition Protocol`[\[14\]](https://gitlab.com/0353F40E/pqcm) explores deprecating standalone `secp256k1` opcodes after native PQ signatures activate. Every v4.1 profile survives such a transition without a consensus carve-out:

- **Profiles A & B:** Switch to the hidden Escape branch (`<0>`) with Mode 2 `tx_builder` (`0` `OP_CHECKSIG`, `0` `OP_CHECKDATASIG`), consolidating up to ~75–100+ UTXOs per transaction.
- **Profile C:** Simply switch `spend_script` from Mode 1 (`cs_cds_tail`) to Mode 2 (`tx_builder`) at spend time—no key rotation or escape branch needed.

### Double-Spend Proofs (DSP v2)

Because `prevout_*` does not run `OP_CHECKSIG` directly at top level, v4.1 uses a DSP v2 extension matching the exact fixed bytes of the `57B` shell (prefix `0x748c6376a820`, suffix `0x885689568a6776c7c0c788ca517f75014f8768`; never a push-stripped pattern fingerprint), canonical routers (`router_a`/`b`/`c`), and canonical `spend_script` templates (`cs_cds_tail` and `tx_builder`):

- **Universal O(1) PQ-leg leader proof (any `spend_script`):** Because Layer 2 appends `curr_txhash || LE5(curr_vout)` directly to the signed message, two valid branch-CDS authentications (full `verifier_body` on Profile A `sel = <1>`, or `esc_cds_body`/`pq_cds_body` on pure-PQ legs) over `(spend_script_1 || U)` and `(spend_script_2 || U)` for the same disputed outpoint `U` with differing PQ signatures (`pq_sig_1 != pq_sig_2`, or differing branch selectors `sel_1 != sel_2`) immediately constitute a valid O(1) leader DSP regardless of which `spend_script` (canonical or future custom) was signed—propagating alarms on any key-holder TXID-malleating re-sign while preventing both classical `PQ_1`-break forgeries and quantum `secp_tx_sig`-only bystander alarms.
- **Profile B Classical leader proof (`sel = <1>`):** Verify `OP_HASH256(secp_pk) == param_secp_pk_hash` inside `router_b` and validate the classical `OP_CHECKSIG` signature against `scriptCode = router_b` (either two conflicting `sel = <1>` BIP143 pushdata proofs, or one `sel = <1>` proof paired with a conflicting `sel = <0>` Escape branch-CDS proof).
- **Mode 1 (`cs_cds_tail`) O(N) follower proof (`curr_outpoint != U`):** Verify that disputed outpoint `U`'s locking bytecode matches the `P2SH32`/`P2SH20` lock of `prevout_*`; verify the leader's full branch-CDS authentication over `spend_script || curr_outpoint`; confirm `spend_script` matches the canonical aggregating `cs_cds_tail` template (`<-1> OP_EQUALVERIFY` and `ht in {0x41, 0x61}`); supply the `inCnt` 36-byte outpoints (`hashPrevouts`) and opaque `hashUtxos`/`hashSequence`/`hashOutputs` fields; verify `SHA256(preimage) == mid` and that `U` appears among the `inCnt` outpoints at an index `k != leader_idx`.
- **Mode 2 (`tx_builder`, `'HYB-AGG\x01'`) O(N) follower proof (`curr_outpoint != U`):** Supply all `inCnt` 42-byte Stream 1 records while keeping `prevout_hash` and `out_hash` opaque; verify that disputed outpoint `U`'s locking bytecode matches the `P2SH32`/`P2SH20` lock of `prevout_*` (preventing a CoinJoin co-participant's leader from being cited against an unrelated address); verify the leader's full branch-CDS authentication over `spend_script || curr_outpoint` and confirm `spend_script` commits to `<hyb_agg_digest> OP_EQUALVERIFY`; check header bounds (`1 <= inCnt < 2^31`, `1 <= outCnt < 2^31`, `0 <= inIdx < inCnt`); **enforce `tx_flags == 0x01`** (preventing same-TX forgery between coexisting `0x00` spends); reconstruct `in_hash` in reverse order (`inCnt - 1` down to `0`) via `SHA256-S16` (`IV = LE32(1)`) and verify `SHA256('HYB-AGG\x01' || ...) == hyb_agg_digest`; verify record `inIdx` matches `curr_txhash || LE5(curr_vout)`; and verify `U` appears at some index `k != inIdx`.

### Limitations

- **Single-address aggregation only:** Followers must share the exact same `scriptPubKey` as their leader (cross-address aggregation requires a CashToken delegation tier such as Quantumroot).
- **Standalone vault scope:** Not intended for embedding inside composite scripts (relies on `OP_DEPTH`, byte-0 `0x4f` inspection, and `<64B` follower sizing). For inline `OP_CHECKSIG` contract composability or byte-for-byte `CHIP-2026-06` `compound_sig` parity, use `rev3.0`'s `317B` wrapper ([Appendix C](#appendix-c--legacy-inline-op_checksig-wrapper-rev30-317b)).
- **Mode 2 CashTokens introspection caveat:** Applies only to zero-`OP_CHECKSIG` `tx_builder` spends; Mode 1 (`cs_cds_tail`) has full native CashTokens commitments.
- **Tail VM-limit retry (<0.05%) & signing latency (~0.6 s in C):** Wallets must evaluate leaders locally against `BCH_2026_05` limits and re-sign with fresh `opt_rand` on rare WOTS+ tail outliers.

## Conclusion

Revision 4.1 unifies hybrid custody, classical-daily-spend custody, pure-PQ custody, high-fan-in aggregation, and offline spend-time upgradeability under a single immutable `57`-byte `P2SH` outer shell. By combining `59`-byte (`100B`-wire) followers, raw-message FIPS 205 Pure SLH-DSA authentication over signed `spend_script`s, an O(1) `12`-byte `cs_cds_tail` gadget valid even with ephemeral `secp256k1` keys (~880–900 inputs/TX), and a zero-`OP_CHECKSIG` `SHA256-S16` fallback (~75–100+ inputs/TX), it delivers practical, stateless, deprecation-proof post-quantum vaults on Bitcoin Cash today with zero consensus changes.

## Appendix A — Cryptographic Soundness Proof for CS + CDS Binding

We prove the 128-bit QROM soundness of binding `OP_CHECKSIGVERIFY` (CS) and `OP_CHECKDATASIGVERIFY` (CDS) through a shared 64-byte BCH Schnorr signature in `cs_cds_tail` (as well as in `rev3.0`'s `hybrid_prefix`). Crucially, the quantum binding theorem requires **no secrecy** of the `secp256k1` private key $d$, establishing identical 128-bit PQ soundness for **both** Profile A (persistent `secp_pk`) and Profile C (throwaway ephemeral `P_eph`).

### Adversarial Model

Let $P = dG$ be a compressed `secp256k1` public key on curve $E(\mathbb{F}_p)$ (prime subgroup order $n$, field prime $p \equiv 3 \pmod 4$) pinned inside an authenticated `spend_script` alongside 32-byte `mid`, 1-byte `ht`, and constant `cs_cds_tail`. Consider:

- **Classical Adversary ($\mathcal{A}_{\text{class}}$):** On Profile A, a PPT adversary possessing a total break of `PQ_1` attempting to authorize a spend without `secp_sk`. Blocked directly by `hybrid_cds_prefix`'s `OP_CHECKDATASIGVERIFY` over raw `spend_script` (and `cs_cds_tail`'s `OP_CHECKSIGVERIFY`), reducing to `secp256k1` Schnorr EUF-CMA.
- **Quantum Adversary ($\mathcal{A}_{\text{quant}}$):** A QPT adversary knowing $d = \log_G(P)$ (either via Shor's algorithm on Profile A or even if $d_{\text{eph}}$ were published on Profile C) and observing valid PQ signatures on $q \ge 1$ authorized `spend_script`s committing to digests $M_1, \dots, M_q$, attempting to spend a transaction whose sighash $m_1 = \text{Sighash}(\text{tx}, \text{in}, \text{ht}, \text{cs\_cds\_tail})$ satisfies $m_1 \notin \{M_1, \dots, M_q\}$ without forging the PQ scheme.

### Lemma 1 (Strict BCH Schnorr Dispatch and Unique Nonce Point)

In any execution where `cs_cds_tail` completes without aborting, both `OP_CHECKSIGVERIFY` and `OP_CHECKDATASIGVERIFY` execute BCH Schnorr verification (never ECDSA) and reconstruct the identical curve point $R' \neq \mathcal{O}$.

**Proof.** `cs_cds_tail` enforces `len(secp_tx_sig) = 64` via `<3> OP_PICK OP_SIZE <64> OP_NUMEQUALVERIFY`, appends the 1-byte `ht` (`65B` total) for `OP_CHECKSIGVERIFY`, and passes the identical 64-byte `secp_tx_sig = (r, s)` alongside the same 33-byte `P` to `OP_CHECKDATASIGVERIFY`. Under Bitcoin Cash consensus rules[\[12\]](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html), 65-byte `OP_CHECKSIG` and 64-byte `OP_CHECKDATASIG` signatures are unconditionally parsed as BCH Schnorr.

BCH Schnorr verification validates $P \neq \mathcal{O}$, $0 \le r < p$, $0 \le s < n$; computes $e = \mathrm{SHA256}(r \parallel P \parallel m) \bmod n$ (big-endian unsigned); computes $R' = sG - eP$; and requires:

$$
R' \neq \mathcal{O}, \qquad R'.x = r, \qquad \left(\frac{R'.y}{p}\right) = +1
$$

where the fraction denotes the Jacobi/Legendre symbol modulo $p$. For any $r$, $y^2 \equiv r^3 + 7 \pmod p$ has at most two solutions $\pm y$. Since $p \equiv 3 \pmod 4$, $-1$ is a quadratic non-residue modulo $p$:

$$
\left(\frac{-y}{p}\right) = \left(\frac{-1}{p}\right)\left(\frac{y}{p}\right) = -\left(\frac{y}{p}\right)
$$

Hence at most one curve point $R'$ satisfies both $R'.x = r$ and $\mathrm{Jacobi}(R'.y, p) = +1$. Sharing $r$ forces both checks to reconstruct the exact same point $R'$. Q.E.D.

*(Why ECDSA fails here: ECDSA checks only $R'.x \equiv r \pmod n$ without pinning the sign of $R'.y$, allowing a quantum adversary knowing $d$ to set $R_1 = -R_2$ and forge one ECDSA signature valid for two distinct digests $m_1 \neq M$.)*

### Theorem 1 (Quantum Binding of Sighash $m_1$ to Pinned Digest $M$)

Let $m_1 = \mathrm{Sighash}(\text{tx}, \text{in}, \text{ht}, \text{cs\_cds\_tail})$ be the 256-bit sighash checked by `OP_CHECKSIGVERIFY`, and let $M = \mathrm{SHA256}(\text{mid})$ be the 256-bit digest checked by `OP_CHECKDATASIGVERIFY`. Any adversary—classical or quantum, **even knowing $d$**—that passes `cs_cds_tail` with $m_1 \neq M$ must produce $(r, m_1)$ satisfying:

$$
\mathrm{SHA256}(r \parallel P \parallel m_1) \equiv \mathrm{SHA256}(r \parallel P \parallel M) \pmod n
$$

**Proof.** By Lemma 1, passing both `OP_CHECKSIGVERIFY` ($m_1$) and `OP_CHECKDATASIGVERIFY` ($M = \mathrm{SHA256}(\text{mid})$) with the same $(r, s, P)$ reconstructs the identical point $R'$:

$$
sG - e_1 P = R' = sG - e_2 P \iff (e_1 - e_2) P = \mathcal{O} \iff e_1 \equiv e_2 \pmod n
$$

where $e_1 = \mathrm{SHA256}(r \parallel P \parallel m_1) \bmod n$ and $e_2 = \mathrm{SHA256}(r \parallel P \parallel M) \bmod n$, because `secp256k1` has prime order $n$ and $P \neq \mathcal{O}$. Because `mid`, `ht`, `P`, and `cs_cds_tail` are authenticated inside `spend_script` by the PQ signature before `cs_cds_tail` runs, $M$ and $P$ are fixed. Q.E.D.

### QROM Hardness Bounds Against $\mathcal{A}_{\text{quant}}$

Modeling SHA-256 as a quantum random oracle:

1. **Mod-$n$ wraparound is negligible:** Since $2^{256} - n \approx 2^{128.35}$, a random 256-bit digest falls in $[n, 2^{256})$ with probability $\approx 2^{-127.65}$, adding $\approx 2^{-382.65}$ per trial. Pre-searching $r$ to place $\mathrm{SHA256}(r \parallel P \parallel M)$ into the two-representative band speeds up the subsequent $m_1$ search by at most $2\times$ classically or $\sqrt{2}\times$ quantumly.
2. **No birthday or claw-finding shortcut:** Because the *same* $r$ prefixes both $\mathrm{SHA256}(r \parallel P \parallel m_1)$ and $\mathrm{SHA256}(r \parallel P \parallel M)$, evaluating $T$ values of $r$ with $q_t \le q$ target challenges and $K_t$ candidates satisfies:

$$
Q = \sum_{t=1}^{T}(q_t + K_t), \qquad \sum_{t=1}^{T} q_t K_t \le q \sum_{t=1}^{T} K_t \le Qq
$$

    testing strictly linear $Qq$ same-$r$ pairs (with at most a $2\times$ SHA-256 block-1 midstate constant).
3. **Single- and multi-target query bounds:** Across $q \ge 1$ observed signatures sharing the same $P$:

$$
\text{Classical: } \Omega(2^{256}/q), \qquad \text{Quantum: } \Omega(2^{128}/\sqrt{q})
$$

    With a fresh ephemeral $P_{\text{eph}}$ per spend (Profile C—or even optionally in Profile A's `cs_cds_tail`), **$q = 1$ strictly**, achieving the full $\Omega(2^{256})$ classical / $\Omega(2^{128})$ quantum Grover bound with zero multi-target degradation.

### Theorem 2 (End-to-End Unforgeability)

Spending any v4.1 `P2SH32` vault (leader or follower) on an unauthorized transaction implies at least one of:

1. **Hash-commitment break:** Breaking 256-bit preimage/second-preimage resistance of `P2SH32`, `router_*_hash`, `OP_HASH256` key commitments, or `OP_SHA256` verifier commitments ($\Omega(2^{128})$ quantum queries; sole-owner `P2SH20` retains practical $\sim 80$-bit quantum preimage security due to poor Grover parallelization).
2. **Profile A classical break ($\mathcal{A}_{\text{class}}$):** Forging BCH Schnorr under `secp_pk` on `spend_script` (holds even under a total break of `PQ_1`).
3. **Post-quantum forgery or binding break ($\mathcal{A}_{\text{quant}}$ on Profiles A/C or Profile B Escape):** Either forging FIPS 205 Pure SLH-DSA-SHA2-128s over raw `spend_script` (128-bit PQ EUF-CMA with randomized $H_{\text{msg}}$ target-collision resistance), breaking Theorem 1's SHA-256 binding in `cs_cds_tail` ($\Omega(2^{128}/\sqrt{q})$ quantum for $m_1 \neq M$), finding a BIP143 double-SHA-256 sighash second-preimage/collision for $m_1 = M$ ($\Omega(2^{128})$ quantum second-preimage / $\Omega(2^{85})$ BHT collision in interactive chosen-TX protocols), or finding a SHA-256 second-preimage/collision in `'HYB-AGG\x01'` ($\Omega(2^{128})$ / $\Omega(2^{85})$).
4. **Profile B classical spend ($\mathcal{A}_{\text{class}}$ only):** Forging BCH Schnorr under `secp_pk` (by design, Profile B trades spend-time PQ safety for classical daily UX and Q-Day escape readiness).

## Appendix B — Signer, Wallet, and Custom Plug-In Obligations

- **Key derivation & seed hygiene:** Derive `secp_sk`, primary PQ seed, and independent escape PQ seed from one master seed using distinct domain separators. Expand every 48-byte FIPS 205 `SLH-DSA-SHA2-128s` seed (`SK.seed(16) || SK.prf(16) || PK.seed(16)`) via a KDF/XOF (never zero-pad `PK.seed`).
- **Signing pipeline — Mode 1 (`cs_cds_tail`, Profiles A & C):**
    1. For aggregating spends (`N > 1` same-address inputs), designate **exactly one** `leader_idx` per `scriptPubKey`, set `ht = 0x61`, and place `<-1>` in slot 0. For single-input or partial-sighash spends, omit `<-1>` (leaving `64B` `secp_tx_sig` in slot 0).
    2. Compute BIP143/BCH `mid = SHA256(SighashPreimage(tx, leader_idx, scriptCode = cs_cds_tail, ht))` and sign `SHA256(mid)` with 64B BCH Schnorr (`secp_sk` on Profile A, or fresh random `d_eph` on Profile C, discarding `d_eph` immediately).
    3. Assemble `spend_script` (`filler_check || <mid> || <ht> || <secp_pk> || <cs_cds_tail> <7> OP_DEFINE <7> OP_INVOKE [|| <-1> OP_EQUALVERIFY]`).
    4. Form `signed_msg = spend_script || curr_txhash (32B) || LE5(curr_vout) (5B)` and sign the **raw `signed_msg` bytes** (no external pre-hash!): on Profile A, sign `SHA256(signed_msg)` with 64B BCH Schnorr (`secp_cds_sig`) and raw `signed_msg` with Pure SLH-DSA (`ctx = ""`), packing `0x40 || secp_cds_sig || slhdsa_sig`; on Profile C, sign raw `signed_msg` with Pure SLH-DSA directly.
    5. Unlock every other same-`scriptPubKey` input as `[pushNum(leader_idx), pushBytes(prevout_*)]`.
- **Signing pipeline — Mode 2 (`tx_builder`, Zero `OP_CHECKSIG`):**
    1. Enforce the transaction-wide CashTokens introspection refusal rule from [Mode 2](#mode-2-tx_builder-316b-hyb-aggx01--zero-op_checksig-full-tx-fallback-75100-inputstx).
    2. Choose `tx_flags = 0x01` (aggregating, slot-0 `<-1>`) or exact 1-byte `0x00` (single-input, no `<-1>`), compute `hyb_agg_digest`, and assemble `spend_script` (`filler_check || [<-1> OP_EQUALVERIFY] || <tx_flags> || tx_builder || <hyb_agg_digest> OP_EQUALVERIFY`). Set `F` to hit `L = 10,000B` exact (`896` Profile A Escape, `912` Profile B Escape, `1,010` Profile C) for maximum fan-in.
    3. Form `signed_msg = spend_script || curr_txhash (32B) || LE5(curr_vout) (5B)` and sign the **raw `signed_msg` bytes** with Pure SLH-DSA (`ctx = ""`).
- **Signing pipeline — Profile B Classical (`sel = <1>`):** Compute BCH sighash with `scriptCode = router_b`, produce `secp_sig || ht` (64B BCH Schnorr or DER ECDSA `|| ht`), push `secp_pk` (`33B`), and prepend `<-1>` **if and only if** `ht` is `0x41` or `0x61` (`(ht & 0xdf) == 0x41`). `router_b` Main accepts both 65B BCH Schnorr and DER ECDSA (`LOW_S` + `STRICTENC`), maintaining compatibility with legacy hardware wallets.
- **Local VM evaluation & tail retry:** Evaluate the completed leader input locally against `BCH_2026_05` standard relay limits before broadcast. On rare WOTS+ tail outliers (<0.05% in Mode 1, or high-fan-in `N >= 75` in Mode 2), re-sign the SLH-DSA leg with fresh `opt_rand` (hedged signing) without altering the transaction.
- **Watch-only & privacy:** Replace `param_esc_pk_hash` (and `param_secp_pk_hash` when exporting Profile B pure-SLH / escape vectors) with literal 32-byte pushes so unused branch public keys remain hidden.
- **Standalone multi-call composition:** Because 1-shot `slhdsa_cds_body` runs `slhdsa_init` before `slhdsa_cds_core`, custom contracts needing multiple SLH-DSA verifications per input (or cheap `""` soft-fail) should invoke `slhdsa_init` (`0x76894a2a...0ee7`) once and call `slhdsa_cds_core` (`0xd4236ef4...1663`) repeatedly.

## Appendix C — Legacy Inline `OP_CHECKSIG` Wrapper (`rev3.0`, `317B`)

Revision 3.0 ([GitLab `rev3.0`](https://gitlab.com/0353F40E/pqcash/-/tags/rev3.0) · [GitHub `rev3.0`](https://github.com/A60AB5450353F40E/pqcash/releases/tag/rev3.0)), deployed in production on BCH mainnet by [PQVault](https://pqvault.cash)[\[16\]](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7), remains the recommended specification for three specific use cases:

1. **Byte-for-byte `CHIP-2026-06 v0.2` single-signature wire parity** (`compound_sig = 0x40 || secp_sig (64B) || pq_sig || ht (1B)`, `2` sigChecks instead of `3`, single Schnorr signature).
2. **Unmodified pre-quantum `dsproof-beta` relay** (via its 12-byte `OP_ACTIVEBYTECODE` self-pinning preamble `[0]`, requiring 0 extra DSP wire bytes for non-`SIGHASH_UTXOS` conflicts).
3. **Inline `OP_CHECKSIG` contract composability** (embedding `hybrid_prefix` + `slhdsa_cds_body` directly inside multi-input covenants where `OP_CHECKSIGVERIFY` must sign the outer `redeemScript` as `scriptCode`).

`rev3.0` locks UTXOs to a `317B` `P2SH32`/`P2SH20` router (`9,765B` hybrid / `9,785B` escape with `F = 800`, capped at 10 inputs per 100 KB TX) using the unchanged `slhdsa_cds_body` (`613B`, `0x8ecc835c...5b37`) alongside `hybrid_prefix` (`56B`, `0x17ebc58c78af740a5226a809a2b882c8f021cfbd31e7dffd74283b5a4e0d002a`) and `escape_builder` (`118B`, `'HYB-MIG\x02'`, `0x6c7e005a07012b0720fe2e08c1a928c0f50fc493c1e20fdba286e17bb76931ba`). Full templates, `.check.mjs` verifiers, and mainnet vectors ([Hybrid TX `aebd17ed...7732`](https://bchexplorer.cash/tx/aebd17ed98e54d0175371052c1798bf49a47f300d8d4ae5be00a6949c5987732), [Escape TX `265b690d...4535`](https://bchexplorer.cash/tx/265b690d764ea3ce0a16fd1600335a160d45468b3359b1f982993cdf03e44535)) are preserved under the `rev3.0` release tag.

## Appendix D — Scheme-Agnostic MMR `M`-of-`N` Multisig Profile (`router_ms`)

Because Layer 1 (`prevout_*`, `57B`, fixed bytes in [Canonical Module Registry](#canonical-module-registry), bytecode pattern fingerprint `0x226a2d23...f8bd`) decouples aggregation from authorization, arbitrary `M`-of-`N`—and **weighted**—post-quantum multisig vaults plug directly into the **exact same `57B` `P2SH32`/`P2SH20` shell** with zero changes to Layer 1 or the `59B` (`100B`-wire) follower format.

Rather than verifying `M` PQ signatures inside the multisig input itself, `router_ms` (`169B` for `M <= 16`, `170B` for `17 <= M <= 127`; bytecode pattern fingerprint `0x2e47c3753f04dc6605022ddc1a4285437bd9b56a84e35459f121f382916883d2`, for pattern recognition only—does not pin push constants) delegates authentication to co-spent signer UTXOs in the same transaction. It commits to the `N` authorized co-signer `scriptPubKey`s via a flat `SHA256` over a **Merkle Mountain Range (MMR)** accumulator (`LE4(N_count) || peaks`) and verifies `M` proof-to-peak inclusion proofs.

### Why MMR Proof-to-Peak

- **Deterministic and CVE-2012-2459 immune:** An MMR decomposes `N` leaves into `popcount(N)` perfect binary trees ("mountains") ordered from tallest to smallest (one peak per set bit of `N`). Because the accumulator `(N_count, peaks)` maps 1-to-1 to the leaf sequence, proof-to-peak verification has zero duplicate-subtree ambiguity.
- **Explicit domain separation (CVE-2017-12842 immune):** Leaves are hashed as `leaf(bc) = SHA256(0x00 || bc)` and internal merges as `merge(L, R) = SHA256(0x01 || L || R)`—preventing 64-byte `P2S` scripts from colliding with internal nodes at zero extra SHA-256 block cost.
- **Zero-`OP_XOR` CashVM peak walk:** Shifting both `leaf_idx` and `N_count` right at each level stops at the exact mountain height where `(leaf_idx >> (h + 1)) == (N_count >> (h + 1))`, leaving `upper = N_count >> (h + 1)` on the stack so `peak_index = popcount(upper)`.
- **Heterogeneous & weighted co-signers:** Each leaf is an arbitrary locking bytecode (`P2SH32`, `P2SH20`, `P2S`, or `P2PKH`), allowing mixed **Profile A, B, and C** co-signers—or nested multisigs—and cross-vault authorization (one set of `M` co-signer inputs can unlock multiple multisig vaults in the same transaction). Unique leaves yield standard unweighted `M`-of-`N`; intentionally placing a co-signer's `scriptPubKey` at `w` leaf positions yields **weighted** `M`-of-`N` (a single co-signer input can satisfy all `w` proofs by repeating its `sib_idx`).

### Unlocking ABI and `router_ms` Structure (`169B`, Fn `<6>`)

Push `M` interleaved triplets in strictly ascending `leaf_idx` order (`0 <= idx_0 < idx_1 < ... < idx_{M-1} < N_count`, with `idx_0` closest to the top of the stack so each loop iteration pops in O(1)):

```text
// Multisig Leader (depth > 1):
//   [<-1>, sib_{M-1}, proof_{M-1}, idx_{M-1}, ..., sib_0, proof_0, idx_0, mmr_blob, router_ms, prevout_ms]
// Multisig Follower (depth = 1, 59B unlock / 100B wire):
//   [leader_idx, prevout_ms]
//
// Accumulator: mmr_blob = LE4(N_count) || peak_0 || ... || peak_{popcount(N)-1} (1 <= N_count < 2^31)
// Router commits to: param_mmr_hash = SHA256(mmr_blob) and param_threshold_m = M (1 <= M <= N)
```

Making `<-1>` mandatory in `router_ms` (`<-1> OP_EQUALVERIFY <1>`) eliminates single-input `<-1>` malleability while enabling `100B`-wire followers on every spend.

### Zero-Malleability Co-Signer Witness Pin (`ms_witness_pin`, `35B`)

Because `SIGHASH_ALL | SIGHASH_UTXOS` and `tx_builder` do not commit to sibling inputs' `unlockingBytecode`, `router_ms` alone locks transaction effects (inputs, outputs, values, and tokens) while leaving the multisig input's `unlockingBytecode` open to witness swaps (e.g., swapping leader and follower slots, promoting followers to duplicate leaders, or permuting `sib_idx`/subset choices when extra matching co-signer inputs exist).

`router_ms` is designed for spend-script-capable co-signers (Profiles A, B Escape, and C), which eliminate multisig witness malleability deterministically at spend time—with zero `OP_RETURN` outputs and full Mode 1 `cs_cds_tail` compatibility—by uniformly embedding the parameter-free `35B` `ms_witness_pin` module (`SHA256 = 0x537c2062...c08b`, zero altstack, zero Fn IDs, strictly stack-transparent `(2 -> 0)`) inside their `spend_script`:

```text
// Usage inside co-signer spend_script (Mode 1 cs_cds_tail or Mode 2 tx_builder):
//   <sha256(leader_ss)> <leader_idx> ms_witness_pin   (repeat per multisig vault in TX)
OP_DUP OP_INPUTBYTECODE OP_SHA256
OP_ROT OP_EQUALVERIFY
OP_DUP OP_UTXOBYTECODE OP_TXINPUTCOUNT
OP_BEGIN
  OP_1SUB
  OP_DUP <3> OP_PICK OP_NUMNOTEQUAL OP_IF
    OP_DUP OP_UTXOBYTECODE <2> OP_PICK OP_EQUAL OP_IF
      OP_DUP OP_INPUTBYTECODE OP_SIZE OP_NIP <64> OP_LESSTHAN OP_VERIFY
    OP_ENDIF
  OP_ENDIF
  OP_IFDUP OP_NOT
OP_UNTIL
OP_2DROP
```

- **How it locks every byte:** Pinning `SHA256(OP_INPUTBYTECODE(leader_idx))` fixes the leader's exact proofs, `sib_idx` values, and slot, while enforcing `len(OP_INPUTBYTECODE(i)) < 64` on every other input matching `OP_UTXOBYTECODE(leader_idx)` forces all other vault inputs onto the unique `MINIMALDATA` `depth == 1` follower push `[pushNum(leader_idx), prevout_ms]`.
- **Sizing, cost, and composability:** Adds `69B` (`leader_idx <= 16`) to `spend_script` (still fitting `L <= 10,000B` at default `F = 800` on Mode 1; trim spend-time `F` by `69B` on Mode 2 `tx_builder`). Checking `OP_UTXOBYTECODE` before `OP_INPUTBYTECODE` avoids reading `~9.8 KB` SLH-DSA co-signer scripts in the loop (`~2.5k` `opCost` / `0` hash iters per follower, supporting **~300–350 multisig followers** within an SLH-DSA co-signer's `cs_cds_tail` headroom). Multi-vault and nested multisig spends simply repeat `<h_v> <idx_v> ms_witness_pin` back-to-back. (Wallets spending a single `prevout_ms` input with zero followers can optionally omit the loop and emit `<leader_idx> OP_INPUTBYTECODE OP_SHA256 <h> OP_EQUALVERIFY` directly in O(1).)
- **Non-`spend_script` co-signers:** Technically only one co-signer needs to run `ms_witness_pin` for TX-wide non-malleability; having all spend-script-capable co-signers include it avoids trusting any peer's `spend_script`. If **all `M`** participating co-signers use bare `OP_CHECKSIG` with no `spend_script` (e.g., all Profile B Classical or legacy `P2PKH`), the multisig witness remains TXID/size-malleable while all transaction effects remain strictly bound by `SIGHASH_ALL | SIGHASH_UTXOS`.

### Security Obligations

1. **Mandatory full-TX co-signer sighash:** Every co-signer UTXO committed in the MMR **must** commit to all transaction inputs and outputs (`SIGHASH_ALL | SIGHASH_UTXOS`, `0x61`, or Mode 2 `tx_builder`). Never enroll a signing address that signs partial sighashes (`ANYONECANPAY`, `SINGLE`, `NONE`)—otherwise an attacker collecting `M` partial signatures could bundle them into an unauthorized sweep of the multisig vault.
2. **No self-inclusion or cyclic delegation:** Never include `prevout_ms` in its own MMR and never form delegation cycles across nested multisigs (e.g., Vault X enrolling Vault Y while Vault Y enrolls Vault X, which would allow mutual zero-signature unlocks).
3. **Deduplication for unweighted policies:** Vault creation software must deduplicate all `N` co-signer `scriptPubKey`s unless weighted voting is explicitly intended.

### VM Limit Boundary Benchmark (`BCH_2026_05` Standard Relay)

Measured in [templates/pq-vault-v4-mmr-multisig.template.test.mjs](templates/pq-vault-v4-mmr-multisig.template.test.mjs) across worst-case proofs in the tallest mountain (`0B` filler—every `32B` sibling self-funds `+16` hash budget and `+25.6k` `opCost` while consuming only `2` hashes and `~1.2k` `opCost`):

| Policy | Peaks | Router Size | Leader Unlock L | Leader opCost | opCost % of Limit | Leader Hash Iters | Hash % of Limit | Follower opCost / Hash |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2-of-3 | 2 | 169B | 369B | 41,234 | 12.6% | 14 | 6.8% | 4,412 / 3 |
| 3-of-5 | 2 | 169B | 500B | 72,415 | 16.7% | 23 | 8.5% | 4,674 / 3 |
| 5-of-9 | 2 | 169B | 799B | 140,050 | 20.8% | 43 | 10.2% | 5,272 / 3 |
| 7-of-10 | 2 | 169B | 999B | 193,046 | 23.2% | 57 | 11.0% | 5,672 / 3 |
| 10-of-15 | 4 | 169B | 1,298B | 265,750 | 24.8% | 75 | 11.2% | 6,270 / 3 |
| 20-of-31 | 5 | 170B | 2,917B | 625,428 | 26.4% | 181 | 12.2% | 9,508 / 3 |
| 30-of-63 | 6 | 170B | 5,377B | 1,120,530 | 25.9% | 340 | 12.6% | 14,428 / 3 |
| 30-of-1000 | 6 | 170B | 9,247B | 1,758,452 | 23.7% | 580 | 12.5% | 22,168 / 3 |

In a 100 KB standard transaction, `router_ms` supports up to **9–10 simultaneous SLH-DSA-128s co-signers** (Profiles A or C) or **30+ Profile B classical co-signers** (upgrading smoothly to PQ Q-Day escapes without moving vault UTXOs), alongside hundreds of `100B`-wire multisig followers.

## Revisions

**Revision 4.1**
- Introduced the 3-layer Universal Post-Quantum Vault Architecture anchored by an immutable `57B` `P2SH32`/`P2SH20` outer shell (bytecode pattern fingerprint `0x226a2d23...f8bd`, exact fixed prefix/suffix bytes pinned in [Canonical Module Registry](#canonical-module-registry)) with `59B` (`100B`-wire) cross-input follower aggregation (`0x4f` opt-in sentinel) and pluggable MASTed `leader_router` profiles: **Profile A** (`169B`, `(Schnorr AND PQ_1) OR PQ_2`), **Profile B** (`153B`, `Schnorr OR PQ` with `P2PKH32` `OP_HASH256` key privacy on both branches and `ht`-gated `<-1>`), **Profile C** (`89B`, `Pure PQ`), and **MMR Multisig** (`router_ms`, `169B` for `M <= 16`, bytecode pattern fingerprint `0x2e47c375...83d2`, [Appendix D](#appendix-d--scheme-agnostic-mmr-m-of-n-multisig-profile-router_ms)), all enforcing trailing `<1>` under `CLEANSTACK` and pinning every PQ signature to `spend_script || curr_txhash || LE5(curr_vout)` against cross-UTXO replay.
- Adopted raw-message Pure SLH-DSA authentication over outpoint-pinned spend-time `spend_script`s (dropping external pre-hashing in `leader_router` and `41B` `hybrid_cds_prefix` to preserve FIPS 205 randomized-$H_{\text{msg}}$ target-collision resistance).
- Added the `12B` `cs_cds_tail` O(1) `OP_SIGHASH` gadget (scaling to **~880–900 SLH-DSA-128s inputs per 100 KB TX**, including on Pure-PQ Profile C via fresh ephemeral `P_eph` with $q = 1$ under Theorem 1), the `316B` zero-`OP_CHECKSIG` 3-stream `SHA256-S16` `'HYB-AGG\x01'` `tx_builder` with `<64B` sole-leader guard (**~75–100+ pure-PQ inputs/TX**), and the `35B` `ms_witness_pin` (`0x537c2062...c08b`) co-signer spend-script module for deterministic zero-malleability multisig spends.
- Verified all 6 Profile A/B/C spend paths live on BCH mainnet (2-input BCH + CashTokens aggregated spends under the `57B` shell on `P2SH20`), consolidated the repository to unified v4.1 templates (`templates/pq-vault-v4-slhdsa-128s.template.{json,check.mjs,test.mjs}` and `templates/pq-vault-v4-mmr-multisig.template.{json,check.mjs,test.mjs}`), moved `rev3.0`'s `317B` wrapper to [Appendix C](#appendix-c--legacy-inline-op_checksig-wrapper-rev30-317b), and referenced [PQVault](https://pqvault.cash) (`rev3.0` mainnet deployment with Lean 4, Z3 SMT, and BCHN C++20 differential verification).

**Revision 3.0** (tags: [GitLab](https://gitlab.com/0353F40E/pqcash/-/tags/rev3.0), [GitHub](https://github.com/A60AB5450353F40E/pqcash/releases/tag/rev3.0))
- Introduced the universal, scheme-agnostic `317B` `P2SH32`/`P2SH20` wrapper with parameterized self-pinning, strict `{0, 1}` routing, `P2PKH32` key authentication, MAST lazy loading, hidden `118B` `'HYB-MIG\x02'` zero-`OP_CHECKSIG` escape, `56B` `hybrid_prefix`, and factored `slhdsa_init` (`294B`) + `slhdsa_cds_core` (`319B`), verified live on mainnet ([Hybrid TX `aebd17ed...7732`](https://bchexplorer.cash/tx/aebd17ed98e54d0175371052c1798bf49a47f300d8d4ae5be00a6949c5987732) · [Escape TX `265b690d...4535`](https://bchexplorer.cash/tx/265b690d764ea3ce0a16fd1600335a160d45468b3359b1f982993cdf03e44535)).

**Revision 2.0**
- Factored `verifier_body` (`676B`) into `hybrid_prefix` (`61B`) + standalone-reusable `slhdsa_cds_body` (`615B`), with mainnet vector [`v2` TX `db797e72...4da9`](https://bchexplorer.cash/tx/db797e723472476bbc642efdba088bb3d2039f4f84f9aba79d67e363f2474da9).

**Revision 1.2 / 1.1 / 1**
- Initial public specification of the `P2SH32` hybrid `Schnorr-secp256k1 + SLH-DSA-SHA2-128s` verifier ([`v1` mainnet TX `d6566a2f...e341`](https://bchexplorer.cash/tx/d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341)), non-malleable VM budget padding, and formal CS + CDS QROM soundness proof.

## License

[MIT No Attribution](https://opensource.org/license/mit-0/).

## Acknowledgments

This work builds directly on `mainnet_pat`'s pioneering first mainnet SPHINCS+ verifier for Bitcoin Cash and production [PQVault](https://pqvault.cash) formal verification effort, on `CHIP-2026-06: Post-Quantum and Hybrid Signatures`'s compound wire format, and on `bitjson`'s CashVM introspection aggregation and signed-script insights in [Quantumroot](https://blog.bitjson.com/quantumroot/). Thanks to the Bitcoin Cash VM upgrade authors for targeted VM limits, BigInt arithmetic, bounded loops, functions, bitwise operations, and P2S standardness, without which pure-Script post-quantum vaults would remain impossible.

## References

1. Google Quantum AI: [Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf) (2026)
2. mainnet_pat, bitcoincashautist: [CHIP-2026-06: Post-Quantum and Hybrid Signatures](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) (2026)
3. NIST: [FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) (2024)
4. Dreyzehner, J.: [CHIP-2021-05: Targeted Virtual Machine Limits](https://github.com/bitjson/bch-vm-limits/) (2025)
5. Dreyzehner, J.: [CHIP-2024-07: High-Precision Arithmetic for Bitcoin Cash](https://github.com/bitjson/bch-bigint/) (2025)
6. Dreyzehner, J.: [CHIP-2021-05: Bounded Looping Operations](https://github.com/bitjson/bch-loops) (2026)
7. Dreyzehner, J.: [CHIP-2025-05: Function Definition and Invocation Operations](https://github.com/bitjson/bch-functions) (2026)
8. Dreyzehner, J.: [CHIP-2025-05: Re-Enable Bitwise Operations](https://github.com/bitjson/bch-bitwise) (2026)
9. Dreyzehner, J.: [CHIP-2024-12: Pay to Script](https://github.com/bitjson/bch-p2s) (2026)
10. General Protocols: [CHIP-2021-02: Native Introspection Opcodes](https://gitlab.com/GeneralProtocols/research/chips/-/blob/master/CHIP-2021-02-Add-Native-Introspection-Opcodes.md) (2022)
11. Bitcoin Cash Specification: [HF-20180820: OP_CHECKDATASIG and OP_CHECKDATASIGVERIFY](https://documentation.cash/protocol/forks/op_checkdatasig.html) (2018)
12. Bitcoin Cash Specification: [2019-05-15 Schnorr Signature Specification](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html) (2019)
13. Dreyzehner, J.: [CHIP-2022-02: CashTokens (incl. P2SH32)](https://cashtokens.org/docs/spec/chip) (2023)
14. bitcoincashautist: [CHIP-2026-12: Quantum-Resistant Bitcoin Cash: A Challenge-Based Transition Protocol](https://gitlab.com/0353F40E/pqcm) (2026)
15. Zander, T., imaginary_username: [Double Spend Proofs (`dsproof-beta`)](https://upgradespecs.bitcoincashnode.org/dsproof/) (2020)
16. mainnet_pat: [PQVault — Production Hybrid PQ Wallet and Formal Verification Guide](https://pqvault.cash/docs/formal-verification) ([Release Announcement](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7)) (2026)
17. Dreyzehner, J.: [Quantumroot: Quantum-Secure Vaults for Bitcoin Cash](https://blog.bitjson.com/quantumroot/) (2025)
