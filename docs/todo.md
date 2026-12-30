# What's left

The single list of open work. Everything here is either unverified, not
built, or a known rough edge. When an item is done, delete it (the detail
belongs in the commit and in the relevant doc).

## Needs verifying on real networks

- **eCash mainnet, past the fork.** `--network=ecash` has synced the header
  chain to the tip with no rejects, but no block past the fork height
  (973,728) has been validated against the real chain. Coinbase maturity
  4032, the replay locktime, OP_DRIVECHAIN and the 232 repurposed
  transactions are unit-tested only. Needs a full sync (~700 GB) on a
  server. Before trusting it, re-diff the reference node — see "Keeping up
  with the reference" in [plans/ecash-network.md](plans/ecash-network.md).
- **Drivechain withdrawals.** The eCash Signet has no M3/M4/M6 messages yet,
  so withdrawal bundles are unit-tested only; deposits, proposals and
  treasuries match the public enforcer.
- **CUSF enforcer wallet against Forseti.** The enforcer runs against
  Forseti in validator, mempool and block-template modes, and its wallet
  syncs from Forseti's Esplora. Funding that wallet and making a deposit and
  a withdrawal has not been done (needs coins).
- **Compact block filters with a real light wallet.** The index and the P2P
  messages match Bitcoin Core byte for byte on signet; no Neutrino or BDK
  kyoto client has been pointed at it. Mainnet build time and index size
  are unmeasured.
- **BIP324 v2 transport on Linux.** One report of the v2 transport pinning a
  core during initial sync on Linux (io_uring). Later fixes may have removed
  it; unconfirmed. Workaround: `--v2transport=0`.
- **Windows.** The port (`build.ps1`, `deps/build.ps1`, the Windows job in
  the release workflow) type-checks and compiles for Windows from macOS, but
  has not been built, tested or run on a Windows machine. First thing to
  check: a dry run of the release workflow (`gh workflow run release.yml`).
  Unknowns: the C/C++ library build under MSVC/clang-cl, the event loop
  (IOCP) under real load, file handling in the test suites, and the
  PDCurses-backed wizard and `forseti-gui --tui` (colors, line drawing, keys,
  resize) in a real console.
- **The deployed nodes run old binaries.** The two long-running mainnet
  nodes predate the December audit fixes and need redeploying.

## Not built

- **Bitcoin Core RPCs (4 of 95):** `loadtxoutset` (starting from a snapshot
  needs a second, background-validated chainstate — `dumptxoutset` is
  done), `submitpackage` (package acceptance / 1-parent-1-child relay),
  `descriptorprocesspsbt` (needs private-key descriptors and signing),
  `fundrawtransaction` (wallet).
- **No wallet.** No keys, no coin selection, no wallet PSBT calls. Use the
  built-in Esplora API or electrs with an external wallet.
- **`help` text** is Forseti's own short wording, not Core's full text.
- **BIP37 bloom filters** are recognised but not served. **BIP370 (PSBT v2)**
  and the `combo()` descriptor are not implemented.
- **`getblocktemplate`:** no long polling (a `longpollid` is returned but the
  call never waits), and transactions are selected by their own fee rate,
  not by ancestor package.
- **`-reindex`** (rebuild the block index and chainstate from the block
  files). `--repairutxo` covers the UTXO part only.
- **eCash:** starting from an existing Bitcoin datadir (history is identical
  up to the fork) is refused; the reference's `mainnet-bridge` branch
  (BTC→ECX P2P bridge) is not implemented.
- **Drivechain as a full enforcer replacement.** Forseti enforces the rules;
  it does not provide the enforcer's wallet, sidechain gRPC API or
  block-template construction for BMM. Parked as a possible feature.
- **Docker packaging:** a slim image and a compose file (node + address
  index + Esplora + TLS). Open questions: default network, configuration by
  mounted conf or environment variables.
- **LevelDB compression** (Snappy is off; would reduce disk use on mainnet).

## Left as they are on purpose

- A block that fails validation when connected does not ban the peer that
  sent it. Only provably invalid headers and block bodies that do not match
  their header do; a false positive would isolate the node.
- `getcfilters` has no rate limit of its own (Bitcoin Core has none); the
  per-peer send queue cap bounds it.
- A long RPC scan (`scantxoutset`, `gettxoutsetinfo`, `dumptxoutset`) holds
  the node lock and pauses P2P for its duration, as in Core.
- Relay defaults on Bitcoin networks are more conservative than Core v30's
  (one OP_RETURN of at most 83 bytes, 1 sat/vB minimum). On
  `--network=ecash` they are the eCash node's.
- Soft forks activate by height; version bits are tracked for reporting
  (`getdeploymentinfo`, `getblocktemplate`) only.

## Housekeeping

- The largest files (`chain/chainstate.odin`, `p2p/conn_manager.odin`,
  `rpc/handlers.odin`) are overdue for splitting, and a few helpers are
  duplicated across packages (hex decoding, byte comparison, script push
  walking).
- The PROFILE log line can show more than 100% at the tip (prefetch time is
  outside the denominator). Cosmetic.
