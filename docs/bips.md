# Supported BIPs

| BIP | Title | Implementation |
|-----|-------|---------------|
| 11 | M-of-N Standard Transactions | Script interpreter (OP_CHECKMULTISIG) |
| 13 | Address Format for P2SH | Address encoding/decoding |
| 14 | Protocol Version and User Agent | P2P version handshake (`/Forseti:x.y.z/` subversion; `/eCash Forseti:x.y.z/` on `--network=ecash` only) |
| 16 | Pay to Script Hash | Script interpreter (P2SH evaluation) |
| 22 | getblocktemplate (Fundamentals) | RPC (getblocktemplate/submitblock; partial — no longpoll, greedy feerate selection) |
| 23 | getblocktemplate (Pooled Mining) | RPC (mode=proposal, coinbaseaux/target/mutable fields) |
| 30 | Duplicate Transactions | Consensus validation (reject duplicate coinbase txids) |
| 31 | Pong Message | P2P (ping nonce → pong reply, liveness/RTT) |
| 32 | Hierarchical Deterministic Wallets | `descriptor/` (CKDpub, xpub-only watch-only derivation) |
| 35 | mempool P2P Message | P2P (reply with inv of mempool txids, gated by `--peerbloomfilters`) |
| 34 | Block v2 (Height in Coinbase) | Consensus validation |
| 65 | OP_CHECKLOCKTIMEVERIFY | Script interpreter |
| 66 | Strict DER Signatures | Script interpreter (DERSIG flag) |
| 68 | Relative Lock-time (Sequence Numbers) | Consensus validation (sequence locks in connect_block) |
| 94 | Testnet4 | Chain params, difficulty retarget fix |
| 111 | NODE_BLOOM Service Bit | P2P (NODE_BLOOM flag, `--peerbloomfilters`, disconnect on unsupported) |
| 112 | CHECKSEQUENCEVERIFY | Script interpreter |
| 113 | Median Time Past for Lock-time | Consensus validation (MTP calculation) |
| 125 | Replace-by-Fee | Mempool (opt-in + fullrbf, fee checks, eviction limits) |
| 130 | sendheaders | P2P (header-based block announcements) |
| 133 | feefilter | P2P (per-peer minimum fee rate for tx relay) |
| 137 | Signatures of Messages | RPC (signmessagewithprivkey, verifymessage) |
| 141 | Segregated Witness (Consensus) | Script interpreter, consensus validation |
| 143 | Segwit Sighash (v0) | Sighash computation + caching |
| 144 | Segregated Witness (Peer Services) | P2P (NODE_WITNESS service bit) |
| 145 | getblocktemplate Updates for Segwit | RPC (segwit rule required; witness commitment in template) |
| 146 | Signature Encoding Malleability | Script interpreter (Low_S, Null_Fail — policy flags, standardness) |
| 147 | Dealing with Dummy Stack Element (NULLDUMMY) | Script interpreter + **consensus** (enforced from SegWit height) |
| 152 | Compact Block Relay | P2P (send + receive, SipHash short IDs, reconstruction) |
| 155 | addrv2 | P2P (addr relay, address manager, v1↔v2 conversion) |
| 159 | NODE_NETWORK_LIMITED | P2P (service bit for nodes serving recent 288 blocks) |
| 157 | Client Side Block Filtering | P2P: serves getcfilters/getcfheaders/getcfcheckpt and advertises NODE_COMPACT_FILTERS once the index is complete from genesis to tip (answers verified byte-identical to Bitcoin Core peers on signet) |
| 158 | Compact Block Filters (Basic) | GCS construction, serialized filters + filter hashes + headers (official test vectors pass), filter DB with startup catch-up so the index can be enabled on an existing datadir |
| 173 | Bech32 Addresses (v0) | Address encoding/decoding (P2WPKH, P2WSH) |
| 174 | Partially Signed Bitcoin Transactions | `psbt/` + RPC: decodepsbt/createpsbt/converttopsbt/combinepsbt/joinpsbts/finalizepsbt/analyzepsbt/utxoupdatepsbt (non-wallet subset — no signing/funding) |
| 300 | Hashrate Escrows (Drivechain) | `drivechain/` package: a port of the CUSF enforcer — M1-M6 messages, sidechain and bundle state, treasury (CTIP) tracking — opt-in via `--drivechain` |
| 301 | Blind Merged Mining | `drivechain/` package: BMM accept (M7) / request (M8) matching — opt-in via `--drivechain` |
| 324 | Version 2 P2P Encrypted Transport | P2P (ElligatorSwift ECDH, FSChaCha20Poly1305, v1 fallback) |
| 325 | Signet | Chain params, signet challenge validation |
| 339 | wtxid-based Transaction Relay | P2P (wtxid inv, wtxid→txid index, relay) |
| 340 | Schnorr Signatures | Crypto (secp256k1 schnorrsig verification) |
| 341 | Taproot (SegWit v1) | Script interpreter, sighash computation + caching |
| 342 | Tapscript | Script interpreter (OP_CHECKSIGADD, leaf versioning) |
| 350 | Bech32m Addresses (v1+) | Address encoding/decoding (P2TR) |
| 380 | Output Script Descriptors (General) | `descriptor/` (checksum, parser, key expressions) |
| 381 | Non-Segwit Descriptors | `descriptor/` (pkh, sh) |
| 382 | Segwit Descriptors | `descriptor/` (wpkh, wsh) |
| 383 | Multisig Descriptors | `descriptor/` (multi, sortedmulti) |
| 385 | raw() and addr() Descriptors | `descriptor/` (raw, addr) |
| 386 | tr() Descriptors | `descriptor/` (Taproot key-path + script tree) |

## Not implemented / partial

BIPs that are merged and in use on the network but **not** (fully) supported here:

- **BIP37 (Connection Bloom Filtering)** — *stubbed only*. `NODE_BLOOM` is advertised
  under `--peerbloomfilters` and the `filterload`/`filteradd`/`filterclear` commands
  are recognized (peers that send them without the service bit are disconnected per
  BIP111), but no bloom matching or `merkleblock` serving is implemented. Deprecated
  and off by default in Bitcoin Core.
- **BIP174 (PSBT)** — the **non-wallet** RPCs are implemented (see the table above):
  decode/create/converttopsbt/combine/join/finalize/analyze/utxoupdate. The
  **wallet-side** operations (`walletprocesspsbt`, `walletcreatefundedpsbt`,
  `descriptorprocesspsbt`) are absent — Forseti has no wallet. `finalizepsbt`
  assembles standard script types (single-sig, multisig, P2TR key-path); exotic
  scripts are left unfinalized. `utxoupdatepsbt` populates witness UTXOs from the
  node's UTXO set; non-witness inputs need the full prev tx (txindex).
- **BIP370 (PSBTv2)** — not implemented; the codec is PSBT v0 only.
- **BIP384 (`combo()` descriptor)** — explicitly unsupported by the descriptor parser.
- **BIP9 (versionbits)** — the state machine is implemented for reporting
  (`getdeploymentinfo`, `getblocktemplate` rules/version, regtest block versions).
  Consensus itself activates soft forks at hardcoded per-network heights (see
  `consensus/params.odin`), which is equivalent on the settled chain.

## BIP300/301 (Drivechain) notes

Support is opt-in via `--drivechain=off|track|enforce` (default `off` —
byte-for-byte the non-drivechain behavior). The implementation is a port of
the [CUSF enforcer](https://github.com/LayerTwo-Labs/bip300301_enforcer/)
(commit `b743632aed`, 2026-12-22) — the software that actually defines these
rules on the networks that run drivechains; where it and the BIP text differ,
it wins.

- **`track`** follows the chain's drivechain state — sidechain proposals and
  activations (M1/M2), withdrawal bundles and their ACK counts (M3/M4),
  treasury UTXOs through deposits and withdrawals (M5/M6) — and rejects
  nothing. A block that breaks a rule is logged and its drivechain messages
  are ignored.
- **`enforce`** rejects every block the enforcer would reject: more than one
  M1/M3/M4 (or two M2/M7 for one slot) in a coinbase, an M3 for an inactive
  slot or an already-pending bundle, an M4 that does not carry one vote per
  active sidechain or names a bundle that does not exist, a treasury spent
  without a new treasury output, a withdrawal that is not a pending bundle
  with enough ACKs, a deposit without its address output or left
  unconsolidated at the end of the block, and a BMM request (M8) without a
  matching coinbase accept (M7) for this block's parent. **Warning:** this is
  CUSF-style voluntary enforcement — on a network whose miners do not follow
  these rules, a violating block forks this node off.

Per network, as the enforcer resolves them:

| Network | Active from | Treasury opcode | Sidechain activation | Withdrawal bundle |
|---|---|---|---|---|
| Bitcoin mainnet | never (the flag has no effect) | — | — | — |
| eCash mainnet (`--network=ecash`) | block 973,728 | `0xb7` (OP_NOP8) | more than 1,815 ACKs within 2,016 blocks | more than 6,048 ACKs within 12,096 blocks |
| everything else, incl. `ecash-signet` | genesis | `0xb4` (OP_NOP5) | more than 5 ACKs within 10 blocks | more than 5 ACKs within 10 blocks |

Message formats (coinbase messages are outputs that are exactly
`OP_RETURN <one push>`; a tagged script of the wrong shape is an ordinary
script):

| Message | Push data |
|---|---|
| M1 propose sidechain | `d5e0c4af` slot(1) description(rest) — proposal id = (slot, sha256d(description)) |
| M2 ack sidechain | `d6e1c5df` slot(1) sha256d(description)(32) |
| M3 propose bundle | `d45aa943` slot(1) m6id(32) |
| M4 ack bundles | `d77d1776` encoding(1) … — `00` repeat previous, `01` one byte per active sidechain (`ff` abstain, `fe` alarm), `02` two bytes LE each (`ffff`/`fffe`), `03` leading by 50 |
| M7 BMM accept | `d1617368` slot(1) sidechain block hash(32) |
| M8 BMM request | output 0 of a transaction: `OP_RETURN PUSH68 00bf00` slot(1) hash(32) previous mainchain block(32) |
| Treasury output | script exactly `<opcode> 01 <slot> 51`, for an active slot |

The blinded withdrawal id (m6id) is the txid of the M6 with its inputs removed
and output 0 replaced by a zero-value `OP_RETURN <8-byte big-endian fee>`.

Verified on the public eCash Signet (5,413 blocks; 8 sidechain proposals, 48
acks, 151 treasury outputs, ~31,000 BMM pairs): no block rejected in enforce
mode, and every sidechain's description, vote count, proposal and activation
height, treasury outpoint, value and sequence number equal the public
enforcer's answers. That chain has no withdrawals yet, so M3/M4/M6 handling
is covered by unit tests only.

The state persists in the chainstate LevelDB atomically with the UTXO flush
tip; per-block undo snapshots (written only when a block changes the state)
make reorgs exact. When the flag is turned on for an existing datadir — or the
stored state is from an older format — the state is rebuilt at startup by
replaying the blocks on disk from the activation height (a pruned node cannot
do that and starts empty, with an error in the log). Read the state via the
`listsidechains`, `getsidechaininfo` and `listwithdrawalstatus` RPCs.

**eCash (ECX):** on eCash mainnet the base chain itself makes a 4-byte script
starting with `0xb7` anyone-can-spend (`--network=ecash` implements that);
the rules that make such an output a sidechain treasury are this overlay.
See `docs/plans/ecash-network.md`.
