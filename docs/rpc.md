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

## Bitcoin Core RPC Coverage (89 / 95 non-wallet RPCs, v30)

The 6 not covered: `dumptxoutset`/`loadtxoutset`/`importmempool` (assumeutxo snapshot machinery), `submitpackage` (package relay), `descriptorprocesspsbt` (needs a signing/private-key descriptor engine; ours is watch-only), and `fundrawtransaction` (wallet).

Plus four forseti-specific methods: `getnodestatus` (feeds the GUI/TUI
dashboards) and the drivechain views `listsidechains`, `getsidechaininfo`,
and `listwithdrawalstatus` (see below).

**Output is checked against Bitcoin Core itself.** A Core v30.6 node was
synced from Forseti (signet, 160,000 blocks) and every read-only RPC was
called on both: 389 calls — 65 blocks at every verbosity, `getblockstats`,
headers, every script type through `decodescript`/`validateaddress`, the
UTXO-set hashes, and the error cases. All fields, number formats, error codes
and error messages agree except where the two nodes hold different state
(mempool, header count) and for the items listed here:

- `validateaddress` on a bad Bech32 string returns Core's message but an empty
  `error_locations` (Core locates the wrong characters).
- `decodescript` describes the P2WSH form of a multisig as `wsh(multi(…))`
  like Core, but other scripts as `addr(…)` where Core can write miniscript
  (`wsh(0)`).
- `getdeploymentinfo` reports taproot as `buried`; Core as `bip9`.
- `getblockchaininfo` keeps the `softforks` object Core removed in v23.
- A call with too many arguments is answered, not refused.
- `getmempoolinfo` fee floors and `maxdatacarriersize` show Forseti's more
  conservative relay defaults (see usage.md).

Amounts print with 8 decimals and other numbers (difficulty, hash rate,
progress) with 16 significant digits. Bad argument values are `-8`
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
| `dumptxoutset` | — | assumeutxo snapshot machinery (not implemented) |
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
| `getdeploymentinfo` | Yes | Buried-style (hardcoded activation heights, no versionbits) |
| `getdescriptoractivity` | Yes | Receives from block outputs, spends from undo data; optional mempool |
| `getdifficulty` | Yes | |
| `getmempoolancestors` | Yes | Verbose and non-verbose modes |
| `getmempooldescendants` | Yes | Verbose and non-verbose modes |
| `getmempoolentry` | Yes | |
| `getmempoolinfo` | Yes | |
| `getrawmempool` | Yes | `verbose`, or `mempool_sequence` for `{txids, mempool_sequence}` |
| `gettxout` | Yes | |
| `gettxoutproof` | Yes | Partial merkle tree proof |
| `gettxoutsetinfo` | Yes | Like Core, the default (`hash_type` `hash_serialized_3`) flushes and scans the whole UTXO set: `txouts`, `transactions`, `bogosize`, `total_amount`, `hash_serialized_3` (Core's snapshot hash). `"muhash"` computes MuHash3072 from the same scan (about 3 µs per coin). `"none"` is instant on datadirs with rolling UTXO stats (no `transactions`/`bogosize` then). With `--coinstatsindex`, `"muhash"` and `"none"` are answered from the index instead (unless `use_index` is false): instantly, for the tip or any block given as `hash_or_height` (height or hash, including blocks reorged out), with Core's extra fields `total_unspendable_amount` and `block_info` (`prevout_spent`, `coinbase`, `new_outputs_ex_coinbase`, `unspendable`, `unspendables` by cause) and without `transactions`/`disk_size`. As in Core, the index counts the genesis coinbase as unspendable. Without the index a specific block is refused. `hash_serialized_3` checked against Core's published snapshot hash for signet height 160,000; MuHash against Core's test vectors |
| `gettxspendingprevout` | Yes | Mempool scan for the tx spending each outpoint |
| `importmempool` | — | assumeutxo/snapshot-adjacent (not implemented) |
| `loadtxoutset` | — | assumeutxo (not implemented) |
| `preciousblock` | Yes | Routed through the P2P control queue |
| `invalidateblock` / `reconsiderblock` | Yes | Core's hidden chain-control RPCs (not counted in the coverage figure): mark a block and its descendants invalid and roll back to its parent / remove the mark. How an external validator vetoes a block |
| `pruneblockchain` | Yes | Requires `--prune` mode |
| `savemempool` | Yes | |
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
| `getblocktemplate` | Yes | segwit rule required; feerate-ordered selection with in-mempool parents; mode=proposal; per-tx sigops reported as 0; no longpoll |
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
| `decodescript` | Yes | `desc`, `p2sh` address and `segwit` object under Core's wrapping rules |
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
| `validateaddress` | Yes | Invalid addresses return `error` / `error_locations` like Core |
| `verifymessage` | Yes | |

## Drivechain RPCs (forseti-specific)

Available when the node runs with `--drivechain=track` or `enforce` (BIP 300/301);
they error with "Drivechain support is disabled" otherwise.

| Method | Description |
|--------|-------------|
| `listsidechains` | Active sidechain slots (D1) with CTIP escrow info, plus pending M1 proposals under vote |
| `getsidechaininfo <nsidechain>` | One active sidechain: title, description, hashes, activation height, CTIP (txid/vout/amount) |
| `listwithdrawalstatus ( nsidechain )` | Withdrawal bundles (D2): blinded hash, ACK score (`nworkscore`), blocks remaining, approved flag |

