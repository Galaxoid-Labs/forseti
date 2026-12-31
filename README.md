<p align="center">
  <img src="assets/forseti_icon.png" width="128" alt="forseti">
</p>

# Forseti

A Bitcoin full node written from scratch in [Odin](https://odin-lang.org/):
consensus validation, P2P networking, mempool, storage, RPC and dashboards.
Its only dependencies are C/C++ libraries Bitcoin Core itself uses
(libsecp256k1, LevelDB, Core's SHA-256), plus RocksDB for the optional
address index.

It has synced Bitcoin mainnet from genesis with the tip hash and UTXO totals
cross-checked against the public network, and syncs signet, testnet4 and
testnet3. RPC output and the UTXO set are checked by diffing against a real
Bitcoin Core node ([how](docs/integrations.md#checking-forseti-against-bitcoin-core)).
485 tests across 13 packages.

What is unfinished or unverified is listed in [docs/todo.md](docs/todo.md).

## Highlights

**Node**

- **Full consensus validation** — script interpreter from P2PKH through
  Taproot, all deployed soft forks, parallel script verification, parallel
  prevout prefetch, assumevalid. Passes Bitcoin Core's script and
  transaction test vectors
- **Headers-first sync** with multi-peer block download, compact blocks
  (BIP152), and encrypted v2 transport (BIP324) with automatic v1 fallback
- **Mempool** with Core's standardness rules, full RBF (BIP125),
  ancestor/descendant limits, fee estimation, and Core's `mempool.dat`
  format (files move between the two nodes)
- **Crash-safe** — block files are synced before the chainstate, flushes are
  chunked with the tip marker last, and recovery rolls back from undo data
  and replays, including after a crash mid-reorg. A second instance on the
  same data directory is refused
- **Pruning** (`--prune`), background UTXO flushes, sync ETA
- **Tor-ready** — `--proxy` routes all outbound P2P through SOCKS5 with
  proxy-side name resolution; `.onion` peers via `--connect`

**Interfaces**

- **Bitcoin Core-compatible RPC** — 91 of Core v30's 95 non-wallet methods
  (including the BIP174 PSBT family and `dumptxoutset`, whose snapshot file
  is byte-identical to Core's), named parameters, cookie auth,
  `bitcoin.conf`-style config and Core's flag names. Optional REST
  (`--rest`). There is no wallet
- **Built-in wallet backend** — an [Esplora-compatible REST API](docs/integrations.md#built-in-esplora-rest-api-recommended-no-sidecar)
  (`--esplora`) served by the node, backed by an address index built during
  sync (`--index-addresses`). Point [BDK](https://docs.rs/bdk_esplora) or any
  `esplora-client` wallet straight at it; no electrs or Esplora sidecar
- **[electrs](https://github.com/romanz/electrs)** runs against it unmodified
- **ZMQ notifications** — Core's `zmqpub*` interface over a native ZMTP 3.0
  implementation (no libzmq)
- **Compact block filters** (BIP157/158, `--blockfilterindex`) for
  privacy-preserving light clients
- **Optional indexes** — `--txindex`, `--coinstatsindex` (`gettxoutsetinfo`
  for any height, including MuHash)

**Other networks**

- **eCash (ECX)** — `--network=ecash` follows the eCash hard fork of Bitcoin:
  its own peer network, the fork difficulty reset, ASERT, and the rest of
  that chain's rules. The header chain is verified live to the tip; block
  validation past the fork has **not** yet been run against the real chain.
  `--network=ecash-signet` follows the public eCash Signet and is fully
  validated. See [docs/plans/ecash-network.md](docs/plans/ecash-network.md)
- **Drivechain (BIP300/301)** — opt-in `--drivechain=track|enforce`, a port
  of the CUSF enforcer's rules (sidechain proposals, withdrawal bundles,
  treasury validation, blind merged mining). Its state matches the public
  enforcer on the eCash Signet, and the enforcer itself runs against Forseti
  as its Bitcoin node

**Running it**

- **Dashboards** — a GUI window (raylib), an SSH-friendly terminal UI
  (ncurses), and a standalone remote client (`forseti-gui`)
- **Setup wizard** (`--wizard`) that writes a `forseti.conf`
- **Headless or as a daemon** (`--daemon`), logging to `<datadir>/debug.log`
  like `bitcoind -daemon`

## Quick Start

Prebuilt binaries (macOS arm64, Linux x64/arm64, Windows x64) are on the
[releases page](../../releases). Or build from source:

```bash
git clone --recursive https://github.com/Galaxoid-Labs/forseti.git
cd forseti && make

./forseti --network=signet --datadir=~/forseti-signet --gui   # small network, syncs fast
./forseti --network=mainnet --datadir=~/forseti --dbcache=4096 --prune=2000 --gui
```

`--gui` opens the dashboard window; use `--tui` for the terminal one, or
neither to log to the console. Give each network its own `--datadir` — the
default is `~/.forseti` (`%LOCALAPPDATA%\Forseti` on Windows), which is
also where `--wizard` writes `forseti.conf`. Stop the node with
Ctrl-C or the `stop` RPC and let it finish flushing:

```bash
bitcoin-cli -rpcport=38332 -rpccookiefile=$HOME/forseti-signet/.cookie stop
```

Requires the Odin compiler, LLVM 15+, `make`, plus `cmake` and zstd
(`libzstd-dev` / `brew install zstd`) for the address-index engine — full
details in [docs/build.md](docs/build.md). On Windows, build with
`.\build.ps1` (Visual Studio + `clang-cl`; no `--daemon` or in-node
`--tui` there) — see [docs/build.md](docs/build.md#windows).

### Setup wizard

Not sure what to configure? The wizard is a `menuconfig`-style terminal flow
that asks the few decisions that vary per user (network, data directory, full
or pruned, cache size, RPC auth, and a screen of optional indexes and
services). It creates the data directory, writes a `forseti.conf`, prints the
commands to start the node in each mode, and exits without touching the
network.

```bash
./forseti --wizard
```

### Configuration file

Instead of passing everything on the command line, drop a `forseti.conf` in
your data directory — the node reads `<datadir>/forseti.conf` at startup. The
format is INI-style, mirroring Bitcoin Core's `bitcoin.conf` (`#` comments,
`key=value`, optional `[network]` sections). CLI flags override the file.

```bash
# ~/forseti/forseti.conf
network=mainnet
dbcache=1024
prune=2000
rpcuser=alice
rpcpassword=hunter2
```

```bash
./forseti --datadir=~/forseti --gui        # everything else comes from the conf
```

A fully-commented [`contrib/forseti.conf.sample`](contrib/forseti.conf.sample)
lists every supported key with its default. Copy it and uncomment what you
need:

```bash
cp contrib/forseti.conf.sample ~/forseti/forseti.conf
```

## Performance

Full mainnet initial block download (genesis → chain tip), measured:

| Machine | Config | Time |
|---------|--------|------|
| NVIDIA DGX Spark (GB10 Grace-Blackwell, 20-core Arm64, 128 GB) | `--dbcache=16384`, assumevalid on | **~5.5 hours** |
| same machine | `--dbcache=16384`, assumevalid on, `--index-addresses --esplora` | **~12–13 hours** |

On a fast CPU with hardware SHA-256, IBD is **I/O-bound** — UTXO reads dominate over script verification — so a fast NVMe and a large `--dbcache` help most. Building the address index (`--index-addresses`) during the same pass roughly doubles wall-clock — the random scripthash writes are compaction-heavy — but it's **one pass**: the node finishes sync with the Esplora wallet backend already built, no separate multi-hour indexer run. See [docs/hardware.md](docs/hardware.md) for backend details and recommendations.

> [!IMPORTANT]
> **Two limits to set before a large sync — especially with `--index-addresses`:**
> - **Open files** — the address index is thousands of RocksDB files and exhausts the default `ulimit -n` of 1024 (*"Too many open files"*). Raise it to `1048576`: `/etc/security/limits.conf` (shell, then re-login) or `LimitNOFILE=1048576` (systemd). forseti raises the soft limit to the hard limit at startup, but the **hard** limit must allow it.
> - **`--dbcache` vs RAM** — dbcache is not a hard ceiling: the coins cache peaks at ~1.5× it during flushes, so keep dbcache **≲ RAM/4** (e.g. `8000` on 32 GB) or the node can be OOM-killed. The `--wizard` and startup logs warn if it's set too high.
>
> See [docs/deployment.md](docs/deployment.md) for a ready-to-use systemd unit with both set.

## Documentation

| Doc | Contents |
|-----|----------|
| [docs/build.md](docs/build.md) | Dependencies, compiling, running the tests |
| [docs/usage.md](docs/usage.md) | Syncing each network, monitoring, every CLI flag, config file, ports |
| [docs/rpc.md](docs/rpc.md) | RPC usage and the full Bitcoin Core coverage matrix |
| [docs/integrations.md](docs/integrations.md) | **Built-in Esplora REST API** (BDK, no sidecar), plus external electrs (BDK/Sparrow), Esplora, mempool.space, ZMQ, + a regtest test playbook |
| [docs/deployment.md](docs/deployment.md) | Running a mainnet server with a **public** Esplora endpoint — conf, systemd, firewall, reverse proxy |
| [docs/dashboards.md](docs/dashboards.md) | GUI window, terminal TUI, remote client |
| [docs/architecture.md](docs/architecture.md) | Project layout, storage design, threading, sync internals |
| [docs/bips.md](docs/bips.md) | The 50 implemented BIPs, and the ones that are not |
| [docs/hardware.md](docs/hardware.md) | What to run it on (SHA-256 backends, IBD times) |
| [docs/full-validation-test.md](docs/full-validation-test.md) | Full-consensus sync from genesis (`--assumevalid=0`) — the strongest correctness test |
| [docs/plans/ecash-network.md](docs/plans/ecash-network.md) | The eCash network: its rules, what is verified, how to keep up with the reference node |
| [docs/todo.md](docs/todo.md) | **What's left** — unverified, not built, and deliberate differences from Bitcoin Core |
| [docs/history.md](docs/history.md) | The build phases, in order |

## License

MIT
