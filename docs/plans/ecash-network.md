# eCash (ECX) network support — `--network=ecash`

> **STATUS (2026-12-29): consensus rules implemented; header chain verified
> live; block validation past the fork NOT yet verified against the real
> chain** (that needs a full ~700 GB sync). An earlier version of this document
> (2026-07) described a different, provisional fork (shared network magic,
> fork height 957600, replay protection by tx version, opcode 0xb4). The live
> chain is not that. Everything below is read from the reference client.

```
./forseti --network=ecash --datadir=~/ecash-data
```

## What eCash is

A hard fork of Bitcoin. It shares Bitcoin's genesis block, its entire history
up to the fork height, and its address formats (`bc1…`, `1…`, `3…`), then
follows its own consensus rules on its own peer-to-peer network.

Reference: `github.com/ecash-com/bitcoin`, branch `master` — "eCash Satoshi"
v1.4.0, 16 commits on top of Bitcoin Core v32.1 (`f0de87f040`). Rules were
taken from that diff; file names below refer to it.

## Network identity

| | eCash | Bitcoin mainnet |
|---|---|---|
| Magic bytes | `ec a5 dc b7` | `f9 be b4 d9` |
| P2P port | 8533 | 8333 |
| RPC port | 8532 | 8332 |
| DNS seeds | seed.ecash.ninja, seed.bip300.xyz, seed.ecash.drivecha.in, seed.ecash.zuexeuz.net, seed.ecash.eu.com | — |
| Genesis, address prefixes, `bech32` hrp | same as Bitcoin | |

Different magic means eCash and Bitcoin nodes never peer with each other.
`getblockchaininfo.chain` reports `"main"`, as the reference client does.

Because the genesis block is shared, a datadir cannot be told apart by its
contents. Forseti writes `<datadir>/network` on first start and refuses to
start on a datadir recorded for another network.

## Consensus rules (`Chain_Params.ecash_*`, all inert on Bitcoin networks)

| Rule | From height | Reference | Forseti |
|---|---|---|---|
| **Difficulty reset** — the fork block must carry `nBits = 0x1901a6e1` | 973,728 (exactly) | `pow.cpp`, `validation.cpp` | `get_next_work_required` |
| **288-block damped retarget** — every 288 blocks, `target × (6T + actual) / 7T`, `actual` clamped to `[T/4, 4T]`, `T = 288 × 600 s`; the window shares the previous window's last block and never reaches before the fork | 973,729 – 987,839 | `pow.cpp` | `calculate_next_work_required_ecash` |
| **ASERT (aserti3-2d)** — per-block difficulty, half-life 2 days, anchor = block 987,839, time measured from the anchor's parent | 987,840 | `pow.cpp` `CalculateASERTTarget` | `calculate_asert_target` |
| **Coinbase maturity 4,032** for coinbases created at or after this height (earlier ones stay at 100) | 987,840 | `consensus/params.h` | `consensus.coinbase_maturity` |
| **Replay-protection locktime** — a transaction with `nLockTime = 499,999,998` is always final (on Bitcoin it can never be mined); `OP_CHECKLOCKTIMEVERIFY` fails in such a transaction | all heights | `tx_verify.cpp`, `interpreter.cpp` | `is_tx_final(…, ecash_rules)`, script flag `.Ecash` |
| **OP_DRIVECHAIN = `0xb7`** (Bitcoin's OP_NOP8) — a script that is exactly 4 bytes and starts with `0xb7` succeeds immediately; anywhere else the opcode is a no-op | all heights | `interpreter.cpp` | script flag `.Ecash` |
| **Repurpose transactions** — 232 listed txids are valid without their input scripts being checked | all heights | `repo_txns.h`, `validation.cpp` `CheckInputScripts` | `consensus/ecash_repurpose.odin` |

Notes:

- The last three are not height-gated in the reference; they are applied to
  every block of the eCash chain, so Forseti gates them on the network only.
- **Repurpose transactions** are how the fork reassigns specific existing coins
  to new owners without the original keys. All other rules still apply to them
  (inputs must exist and be mature, amounts must balance). Forseti reproduces
  the list because a node cannot follow the eCash chain without accepting the
  blocks that contain those transactions. The list is never consulted on a
  Bitcoin network.
- The base rule only makes a 4-byte `0xb7…` script anyone-can-spend. What
  turns such an output into a sidechain treasury (M1–M6, BIP301) is the CUSF
  enforcer's overlay, which Forseti ports as `--drivechain=track|enforce`. On
  this network it activates at the fork block (973,728) with opcode `0xb7`
  and eCash's thresholds (bundle: more than 6,048 ACKs within 12,096 blocks).
  See `docs/bips.md`.

## eCash Signet — `--network=ecash-signet`

```
./forseti --network=ecash-signet --datadir=~/ecash-signet
```

The project's public test network ("eCash Signet" at `drivechain.dev/config`).
**It does not use eCash mainnet's rules.** It is a custom Bitcoin signet whose
nodes run stock Bitcoin Core (30.2 at the time of writing); BIP300/301 is
enforced on top by a separate CUSF enforcer.

| | eCash Signet | eCash mainnet |
|---|---|---|
| Consensus | Bitcoin signet rules (BIP325) | the fork rules above |
| Challenge | `001442016c7be29dcc0f977f93e70fb5acccbb90bd2c` | — |
| Magic | `85 56 20 c3` (plain BIP325 derivation) | `ec a5 dc b7` |
| P2P / RPC port | 38333 / 38332 | 8533 / 8532 |
| Seed | `node.signet.drivechain.info` | five DNS seeds |
| **Replay-protection locktime** | **none** — `nLockTime = 499,999,998` is an ordinary height lock that can never be mined | `499,999,998` is always final |
| `0xb7` in a script | OP_NOP8 (Bitcoin) | OP_DRIVECHAIN |

The replay locktime differs between every eCash network, so never carry it
from one to another:

| Network | Value |
|---|---|
| eCash mainnet (`master`, `mainnet-bridge`) | 499,999,998 (`LOCKTIME_THRESHOLD - 2`) |
| alphanet / betanet (pre-launch test forks, not supported by Forseti) | 499,999,999 (`LOCKTIME_THRESHOLD - 1`) |
| eCash Signet | none (nothing to replay against — it is not a fork) |

Verified live: a fresh node synced and fully validated the whole chain (5,410
blocks, 42,105 transactions, every script, every block signature) with no
rejects; block hashes match the project's explorer.

**Drivechain: `--drivechain=track|enforce` works here.** The enforcer runs
this network with opcode `0xb4` (OP_NOP5 — the nodes are Bitcoin Core),
activation at genesis and short windows (more than 5 ACKs within 10 blocks).
Forseti's state was compared with the public enforcer
(`enforcer.signet.drivechain.info`) at block 5,413: eight active sidechains
(slots 2, 4, 9, 13, 24, 98, 99, 255), each with identical description, vote
count, proposal/activation height and treasury outpoint, value and sequence
number; no block rejected in enforce mode. The chain has no withdrawals yet
(no M3/M4/M6), so that half is unit-tested only. Two `0xb7` outputs for slot 9
exist on this chain (blocks 5,245 and 5,307): under this network's opcode they
are ordinary outputs, not treasury deposits.

```
./forseti --network=ecash-signet --datadir=~/ecash-signet --drivechain=enforce
curl --user __cookie__:$(cut -d: -f2 ~/ecash-signet/.cookie) \
     -d '{"method":"listsidechains","params":[]}' http://127.0.0.1:38332/
```

### Private networks

- `--signetchallenge=<hex>` (with `signet` or `ecash-signet`) selects a custom
  signet; the magic is derived from the challenge, there are no seeds
  (`--connect` the nodes to each other), and the datadir records the
  challenge.
- With the challenge `51` (OP_TRUE) no block signature is needed, and the
  `generatetoaddress` / `generatetodescriptor` / `generateblock` RPCs work, so
  two commands give a private network:

  ```
  ./forseti --network=signet --signetchallenge=51 --datadir=a
  ./forseti --network=signet --signetchallenge=51 --datadir=b --rpcport=38342 --port=38343 --connect=127.0.0.1:38333
  ```

## Verification

- **ASERT**: the reference's own unit vectors (`pow_tests.cpp`
  `asert_compact_targets`, which include the published aserti3-2d run06 rows)
  — `test_ecash_asert_vectors`.
- **Damped retarget / params / maturity**: `test_ecash_params_and_damped_retarget`.
- **Chain-level difficulty** over a synthetic header chain (fork reset, window
  endpoints, ASERT anchor per branch): `test_ecash_next_work_required`.
- **Script and transaction rules**, each also asserted inert without the flag:
  `test_ecash_script_rules`, `test_ecash_tx_rules`.
- **Live**: a fresh `--network=ecash` node found peers through the seeds
  (eCash Satoshi 1.2.0–1.4.0) and accepted every header from genesis to the
  tip, 988,831 at the time — through the fork block, 49 damped retargets and
  ~990 ASERT blocks — with zero rejected headers. That height matched what
  v1.4.0 peers advertised.

## Done since the first version (all gated on `--network=ecash`)

- **Relay policy**: a 4-byte OP_DRIVECHAIN script is a standard output and a
  standard input, as the reference's `TxoutType::DRIVECHAIN` makes it
  (`mempool.is_ecash_drivechain_script`; dust and zero-value rules still
  apply), and the RPCs name its type `drivechain`. OP_RETURN and fee defaults
  are the reference's (`_resolve_relay_defaults`).
- **Mining**: `getblocktemplate` is refused unless the caller lists the
  `bip300301` rule (the reference's message; `--deprecatedrpc=getblocktemplate`
  lifts it) and the template's rules carry `!bip300301`.
- **Sync progress / ETA** use the reference's `chainTxData`.
- **Minimum chain work** is the reference's `nMinimumChainWork`.

## Not done / not verified

- **Block validation past the fork against the real chain.** Coinbase maturity,
  the locktime rule, OP_DRIVECHAIN and the repurpose set are unit-tested only.
  Needs a full sync to 973,728+.
- **Assumevalid** stays at Bitcoin's height (938,343, below the fork), so every
  post-fork script is verified.
- **Bootstrapping from an existing Bitcoin datadir** (history up to the fork is
  identical) is not supported; the network marker refuses it.
- The reference's other branches (`mainnet-bridge`: a BTC→ECX P2P bridge) are
  not part of `master` and not implemented.

## Keeping up with the reference

Activation heights and the repurpose list are data from the reference at
v1.4.0. Before relying on a node, compare against the current
`kernel/chainparams.cpp`, `pow.cpp` and `repo_txns.h`:

```
gh api 'repos/ecash-com/bitcoin/compare/<core-base>...master' -H 'Accept: application/vnd.github.diff'
```
