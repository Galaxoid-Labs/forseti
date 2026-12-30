# RPC Interface

The node exposes a JSON-RPC 1.0 interface over HTTP with authentication. By default, a `.cookie` file is generated in the data directory (matching Bitcoin Core's cookie auth). You can also set explicit credentials with `--rpcuser` and `--rpcpassword`.

```bash
# Using curl with cookie auth (default)
curl -s -u "$(cat /tmp/forseti-data/.cookie)" \
     --data '{"method":"getblockchaininfo","params":[],"id":1}' \
     http://127.0.0.1:18443/

# Using curl with explicit credentials
curl -s -u myuser:mypassword \
     --data '{"method":"getblockchaininfo","params":[],"id":1}' \
     http://127.0.0.1:18443/

# Using bitcoin-cli (reads cookie file automatically)
bitcoin-cli -rpcport=18443 getblockchaininfo
```

## Bitcoin Core RPC Coverage (91 / 95 non-wallet RPCs, v30)

The 4 not covered: `loadtxoutset` (starting from an assumeutxo snapshot needs a second, background-validated chainstate), `submitpackage` (package relay), `descriptorprocesspsbt` (needs a signing/private-key descriptor engine; ours is watch-only), and `fundrawtransaction` (wallet).

Plus four forseti-specific methods: `getnodestatus` (feeds the GUI/TUI
dashboards) and the drivechain views `listsidechains`, `getsidechaininfo`,
and `listwithdrawalstatus` (see below).

**Output is checked against Bitcoin Core itself.** A Core v30.6 node was
synced from Forseti (signet, 160,000 blocks) and every read-only RPC was
called on both: 389 calls — 65 blocks at every verbosity, `getblockstats`,
headers, every script type through `decodescript`/`validateaddress`, the
UTXO-set hashes, and the error cases. On top of that, randomized inputs were
run through both nodes: 100,000 scripts through `decodescript` (miniscript
descriptors, assembly, types), 26,000 valid and damaged addresses through
`validateaddress` (messages and the positions of the wrong characters), 927
calls with missing, extra or wrongly typed arguments, and `getdeploymentinfo`
at every height of a 450-block regtest chain that takes a version-bits
deployment from `defined` to `active`. All fields, number formats, error
codes and error messages agree. What still differs:

- State: the two nodes hold different mempools and may know a different
  number of headers.
- Help text. `help <method>` — and the reply to a call with the wrong number
  of arguments, which is that text with code `-1` — is Forseti's own, shorter
  wording. The first line (the usage) is the same.
- Relay policy on Bitcoin networks. `getmempoolinfo`/`getnetworkinfo` show
  Forseti's deliberately conservative defaults (1 sat/vB minimum fee, one
  OP_RETURN of at most 83 bytes) where Core v30 shows its own. On
  `--network=ecash` the defaults are Core's. See usage.md.
- `verificationprogress` on mainnet is estimated from a more recent
  transaction-count anchor than Core v30 ships, so mid-sync values differ
  slightly (as they do between Core releases); the formula is Core's, and the
  test networks use Core's anchors.

Argument checking is Core's: a call with too few or too many arguments is
answered with the help text (`-1`), and an argument of the wrong JSON type
with `-3` and Core's message (`Wrong type passed: { "Position 1 (height)":
"JSON value of type string is not of expected type number" }`), before the
method runs. Forseti's own methods are not checked this way.

Amounts print with 8 decimals and other numbers (difficulty, hash rate,
progress, ping time) with up to 16 significant digits (`1`, `0.05`), as Core
prints them. Bad argument values are `-8`
(`RPC_INVALID_PARAMETER`) with Core's wording — `blockhash must be of length
64 (not 2, for 'zz')` — and `warnings` fields are arrays.

**Response format** follows Core v28+: a request carrying `"jsonrpc":"2.0"`
gets a strict JSON-RPC 2.0 reply (`"jsonrpc":"2.0"` plus exactly one of
`result` / `error`); any other request gets the legacy shape with both
members (`"error":null` on success). `getnetworkinfo` reports `version`
300000 — the Core release whose RPC surface is mirrored.

**REST** (`--rest=1`, Core's `-rest`; unauthenticated, on the RPC port):
`GET /rest/chaininfo.json`, `/rest/mempool/info.json`,
`/rest/headers/<hash>.<ext>?count=N` (and the legacy
`/rest/headers/<count>/<hash>.<ext>`), `/rest/blockhashbyheight/<height>.<ext>`,
`/rest/block/<hash>.<ext>`, `/rest/block/notxdetails/<hash>.<ext>`, with
`<ext>` = `bin`, `hex` or `json`. Not served: `tx`, `getutxos`,
`blockfilter`, `blockfilterheaders`, `mempool/contents`, `deploymentinfo`.
With REST off every `/rest/` path answers 404, as on Core.

The tables below show every non-wallet RPC from Bitcoin Core. Wallet RPCs are intentionally excluded.

**Blockchain (33/37):**

| Method | Status | Notes |
|--------|--------|-------|
| `dumptxoutset` | Yes | Writes the UTXO set as a Core snapshot file (format version 2): `"latest"`, or `"rollback"` to the network's highest assumeutxo height or to `options.rollback` (height or hash; also as the named argument `rollback=`). Rollback works as in Core — invalidate the block above the target, dump, reconsider — under the node lock, so the node does nothing else meanwhile. Checked against Core v30.6 on signet: the files for heights 160,000, 159,990, 159,000 and 158,000 are byte-identical, and so are the replies and errors |
| `getbestblockhash` | Yes | |
| `getblock` | Yes | Verbosity 0, 1, 2 |
| `getblockchaininfo` | Yes | |
| `getblockcount` | Yes | |
| `getblockfilter` | Yes | BIP 157 compact block filter (basic) |
| `getblockfrompeer` | Yes | Enqueues a getdata(block) to a peer via the P2P control queue |
| `getblockhash` | Yes | |
| `getblockheader` | Yes | Served from the block index, so it answers for blocks whose body is not on disk (headers-first sync, pruned). Blocks indexed before the merkle root was stored need their body |
| `getblockstats` | Yes | All of Core's statistics (fees, feerates, percentiles by weight, segwit totals, UTXO deltas) and the `stats` filter; needs the block's undo data |
| `getchainstates` | Yes | Always one fully validated chainstate (no assumeutxo snapshots) |
| `getchaintips` | Yes | |
| `getchaintxstats` | Yes | |
| `getdeploymentinfo` | Yes | Core's format: buried deployments by height (active for the next block), version-bits deployments with their BIP9 state from Core's state machine — taproot (`bip9`; `always active` on signet/testnet4/regtest, its real signalling history on mainnet/testnet3) and regtest's `testdummy`, with `since`, `statistics` and the `signalling` string. Any block in the index can be named |
| `getdescriptoractivity` | Yes | Receives from block outputs, spends from undo data; optional mempool |
| `getdifficulty` | Yes | |
| `getmempoolancestors` | Yes | Verbose and non-verbose modes |
| `getmempooldescendants` | Yes | Verbose and non-verbose modes |
| `getmempoolentry` | Yes | |
| `getmempoolinfo` | Yes | |
| `getrawmempool` | Yes | `verbose`, or `mempool_sequence` for `{txids, mempool_sequence}` |
| `gettxout` | Yes | |
| `gettxoutproof` | Yes | Partial merkle tree proof |
| `gettxoutsetinfo` | Yes | Like Core, the default (`hash_type` `hash_serialized_3`) flushes and scans the whole UTXO set: `txouts`, `transactions`, `bogosize`, `total_amount`, `hash_serialized_3` (Core's snapshot hash). `"muhash"` computes MuHash3072 from the same scan (about 3 µs per coin). `"none"` scans too (no hash; `bogosize` and `transactions` come only from a scan). With `--coinstatsindex`, `"muhash"` and `"none"` are answered from the index instead (unless `use_index` is false): instantly, for the tip or any block given as `hash_or_height` (height or hash, including blocks reorged out), with Core's extra fields `total_unspendable_amount` and `block_info` (`prevout_spent`, `coinbase`, `new_outputs_ex_coinbase`, `unspendable`, `unspendables` by cause) and without `transactions`/`disk_size`. As in Core, the index counts the genesis coinbase as unspendable. Without the index a specific block is refused. `hash_serialized_3` checked against Core's published snapshot hash for signet height 160,000; MuHash against Core's test vectors |
| `gettxspendingprevout` | Yes | Mempool scan for the tx spending each outpoint |
| `importmempool` | Yes | Reads a `mempool.dat` in Core's format (version 1 or 2 — Forseti writes version 2) and offers every transaction to the mempool. Options `use_current_time` (default true) and `apply_fee_delta_priority` (default false) as in Core; `apply_unbroadcast_set` is accepted and has no effect (there is no unbroadcast set). Checked both ways against Core v30.6: each node imported the other's file |
| `loadtxoutset` | — | Not implemented (needs a second, background-validated chainstate). A snapshot written by `dumptxoutset` loads in Bitcoin Core |
| `preciousblock` | Yes | Routed through the P2P control queue |
| `invalidateblock` / `reconsiderblock` | Yes | Core's hidden chain-control RPCs (not counted in the coverage figure): mark a block and its descendants invalid and roll back to its parent / remove the mark. How an external validator vetoes a block |
| `pruneblockchain` | Yes | Requires `--prune` mode |
| `savemempool` | Yes | Writes `<datadir>/mempool.dat` in Core's format (version 2, XOR-obfuscated, parents before children, with prioritisation deltas) and returns `{"filename": …}` |
| `scanblocks` | Yes | BIP158 filter scan (requires `--blockfilterindex`); descriptor expansion |
| `scantxoutset` | Yes | Synchronous scan of DB + cache; descriptor expansion with default range 1000 |
| `verifychain` | Yes | Levels 0-2 (data reads, context-free validity, undo data); 3/4 run the level-2 checks |
| `verifytxoutproof` | Yes | Merkle proof verification |
| `waitforblock` | Yes | Blocks until the tip is the given hash (timeout ms) |
| `waitforblockheight` | Yes | Blocks until the tip reaches a height (timeout ms) |
| `waitfornewblock` | Yes | Blocks until any new tip (timeout ms) |

**Control (6/6):**

| Method | Status | Notes |
|--------|--------|-------|
| `getmemoryinfo` | Yes | Reports UTXO cache usage |
| `getrpcinfo` | Yes | |
| `help` | Yes | Per-method and full listing |
| `logging` | Yes | Read-only category report |
| `stop` | Yes | Graceful shutdown |
| `uptime` | Yes | |

**Generating (3/3):**

| Method | Status | Notes |
|--------|--------|-------|
| `generateblock` | Yes | Regtest; raw txs and mempool txids (descriptor outputs not supported) |
| `generatetoaddress` | Yes | Regtest only; mines mempool txs + coinbase |
| `generatetodescriptor` | Yes | Non-ranged descriptors |

**Mining (7/7):**

| Method | Status | Notes |
|--------|--------|-------|
| `getblocktemplate` | Yes | segwit rule required; `rules` as Core lists them (`csv`, `!segwit`, `!signet`, active version-bits deployments), `vbavailable` and `version` from Core's ComputeBlockVersion; feerate-ordered selection with in-mempool parents; weight and sigop budgets enforced, per-tx `sigops`/`weight` as Core; mode=proposal; no longpoll |
| `getmininginfo` | Yes | |
| `getnetworkhashps` | Yes | |
| `getprioritisedtransactions` | Yes | Dumps the mempool fee-delta map (in_mempool, modified_fee) |
| `prioritisetransaction` | Yes | Fee delta applied in template selection; a transaction prioritised below zero is never put in a template |
| `submitblock` | Yes | Routed through the P2P control queue (chain single-writer); announces to peers + ZMQ |
| `submitheader` | Yes | |

**Network (14/14):**

| Method | Status | Notes |
|--------|--------|-------|
| `addnode` | Yes | add / remove / onetry |
| `clearbanned` | Yes | |
| `disconnectnode` | Yes | By address or nodeid |
| `getaddednodeinfo` | Yes | |
| `getaddrmaninfo` | Yes | Per-network counts (flat table — all reported as `new`, `tried`=0) |
| `getconnectioncount` | Yes | |
| `getnettotals` | Yes | |
| `getnetworkinfo` | Yes | |
| `getnodeaddresses` | Yes | IPv4 from the address manager |
| `getpeerinfo` | Yes | 18 fields |
| `listbanned` | Yes | Address-level bans |
| `ping` | Yes | |
| `setban` | Yes | Address-level (subnets: /32 only) |
| `setnetworkactive` | Yes | Disconnects all peers when false |

**Raw Transactions (16/19):**

| Method | Status | Notes |
|--------|--------|-------|
| `analyzepsbt` | Yes | Per-input status, next role, fee (BIP174) |
| `combinepsbt` | Yes | Combiner role — union of maps for a shared unsigned tx |
| `combinerawtransaction` | Yes | |
| `converttopsbt` | Yes | Strips scriptSigs/witness |
| `createpsbt` | Yes | Returns base64 PSBT |
| `createrawtransaction` | Yes | |
| `decodepsbt` | Yes | Base64 PSBT → JSON, computes fee when UTXOs present |
| `decoderawtransaction` | Yes | |
| `decodescript` | Yes | `desc`, `p2sh` address and `segwit` object under Core's wrapping rules. The P2WSH descriptor is miniscript when the script is a sane miniscript (`wsh(and_v(v:pk(…),older(144)))`), a port of Core's decoder and sanity checks; `asm` follows Core's ScriptToAsmStr (small pushes as numbers) |
| `descriptorprocesspsbt` | — | Requires signing with descriptor private keys; the descriptor engine is watch-only (no xprv/WIF), so blocked |
| `finalizepsbt` | Yes | Standard scripts (single-sig/multisig/P2TR key-path); extracts network tx when complete |
| `fundrawtransaction` | — | Requires wallet UTXO selection |
| `getrawtransaction` | Yes | Mempool + full history with `--txindex`, or any transaction when its `blockhash` is given (no index needed). Verbosity 2 adds `fee` and each input's `prevout` |
| `joinpsbts` | Yes | Unions distinct PSBTs' inputs/outputs |
| `sendrawtransaction` | Yes | |
| `signrawtransactionwithkey` | Yes | P2PKH, P2WPKH, P2SH-P2WPKH |
| `submitpackage` | — | Package relay / package mempool acceptance (not implemented) |
| `testmempoolaccept` | Yes | |
| `utxoupdatepsbt` | Yes | Adds witness UTXOs from the node's UTXO set |

**Util (8/8):**

| Method | Status | Notes |
|--------|--------|-------|
| `createmultisig` | Yes | legacy / p2sh-segwit / bech32 |
| `deriveaddresses` | Yes | pkh/wpkh/sh(wpkh)/tr (BIP86)/multi/sortedmulti/wsh/addr; xpub + wildcard ranges |
| `estimatesmartfee` | Yes | Confirmation-tracking estimator (Core CBlockPolicyEstimator port, 3 decay horizons, `fee_estimates.dat` persistence); falls back to the mempool floor until it has observed enough history |
| `getdescriptorinfo` | Yes | Checksum + canonical form; watch-only (xprv/WIF rejected) |
| `getindexinfo` | Yes | Reports block filter index, txindex and coinstatsindex |
| `getzmqnotifications` | Yes | The configured `--zmqpub*` publishers |
| `signmessagewithprivkey` | Yes | |
| `validateaddress` | Yes | Port of Core's DecodeDestination: the same error for every kind of bad address, `error_locations` with the positions of up to two wrong Bech32 characters, and the address echoed in canonical form |
| `verifymessage` | Yes | |

## Drivechain RPCs (forseti-specific)

Available when the node runs with `--drivechain=track` or `enforce` (BIP 300/301);
they error with "Drivechain support is disabled" otherwise.

| Method | Description |
|--------|-------------|
| `listsidechains` | Active sidechain slots (D1) with CTIP escrow info, plus pending M1 proposals under vote |
| `getsidechaininfo <nsidechain>` | One active sidechain: title, description, hashes, activation height, CTIP (txid/vout/amount) |
| `listwithdrawalstatus ( nsidechain )` | Withdrawal bundles (D2): blinded hash, ACK score (`nworkscore`), blocks remaining, approved flag |

