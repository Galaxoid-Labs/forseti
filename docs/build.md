# Building

Prebuilt binaries for macOS arm64, Linux x64/arm64 and Windows x64 are
attached to [GitHub Releases](../../../releases) — built by
`.github/workflows/release.yml` (`-o:speed`; the full test suite and an
end-to-end regtest smoke test, `contrib/smoke-test.sh`, as gates; SHA256SUMS
included). There is no macOS x64 build: Odin publishes no prebuilt toolchain
for it. Tagging `v*`
publishes a release; the workflow can also be dispatched manually as a dry run.

## Dependencies

**Build tools:**
- [Odin compiler](https://odin-lang.org/) (latest dev build recommended)
- LLVM 15+ (required by `core:nbio` for atomic pointer operations — Ubuntu 24.04+ or install via [apt.llvm.org](https://apt.llvm.org))
- C/C++ compiler — Homebrew LLVM recommended on macOS (`brew install llvm`); Apple clang on macOS 26+ forces a deployment target mismatch that causes linker warnings
- `make`
- `autoconf`, `automake`, `libtool` (for building libsecp256k1)
- `cmake` (for building RocksDB — the `--index-addresses` engine): `apt install cmake` / `dnf install cmake` / `brew install cmake`
- **zstd** dev headers + lib (RocksDB's compression backend): `apt install libzstd-dev` / `dnf install libzstd-devel` / `brew install zstd`
- **ncurses** (for the `--tui` terminal dashboard) — ships with macOS; on Linux install the dev package for the linker symlink: `apt install libncurses-dev` / `dnf install ncurses-devel`
- **GUI (`--gui` / `forseti-gui`)** — raylib ships inside the Odin toolchain (`vendor:raylib`), nothing to install on macOS; on Linux the prebuilt raylib links against system X11/GL: `apt install libgl1-mesa-dev libx11-dev libxrandr-dev libxinerama-dev libxcursor-dev libxi-dev`. Headless builds/servers can skip this: the node runs fully without either dashboard, and `--tui` needs only ncurses. **Linux raygui:** Odin dev-2026-11 and later ship no raygui library for Linux; `make deps` builds it (`deps/raygui-linux.sh`, raygui 5.0 against raylib 6.2) into `deps/lib/`. On older Odin releases the arm64 raylib/raygui are built by `deps/raylib-arm64.sh` instead.

**C/C++ libraries (built automatically):**
- [libsecp256k1](https://github.com/bitcoin-core/secp256k1) v0.7.1 — git submodule, built with schnorrsig + recovery + extrakeys + ellswift modules
- [LevelDB](https://github.com/google/leveldb) 1.23 — git submodule, compiled as static library with C++17 (chainstate, block index, txindex, filter index)
- [RocksDB](https://github.com/facebook/rocksdb) v9.9.3 — the engine for the optional `--index-addresses` scripthash index only; cloned + built static (PORTABLE, Zstd-only) by `deps/build.sh` on first run. Needs `cmake` + zstd (above). Slow to compile (~minutes); skipped once `deps/lib/librocksdb.a` exists
- RIPEMD-160 — vendored C implementation in `deps/ripemd160/`
- SHA-256 — vendored from [Bitcoin Core](https://github.com/bitcoin/bitcoin) (`deps/sha256/`), multi-backend with runtime CPU detection: SHA-NI, AVX2 8-way, SSE4.1 4-way, ARMv8 crypto, generic scalar

## Compiling

```bash
# Clone with submodules
git clone --recursive https://github.com/Galaxoid-Labs/forseti.git
cd forseti

# If you already cloned without --recursive:
git submodule update --init --recursive

# Build everything (deps + binary)
make

# Or step by step:
make deps    # Build C/C++ libraries
make build   # Build the node binary
make debug   # Build with debug symbols
make gui     # Build the standalone dashboard client (forseti-gui)
```

The binary is output as `forseti` in the project root.

## Windows

> **Status:** built and tested by the release workflow on a GitHub Windows
> runner (Visual Studio 18): every test package passes and the smoke test
> starts the node on regtest, mines, restarts and stops it. The interactive
> parts (`--wizard`, `forseti-gui --tui`, `--gui`) and a real sync have not
> been tried on Windows yet — see [todo.md](todo.md).

Windows x64 builds with PowerShell scripts instead of the Makefile.

**Needs:**
- [Odin](https://odin-lang.org/) on `PATH`
- Visual Studio 2022 or later with the "Desktop development with C++"
  workload (compiler, `cmake`, `ninja`)
- `clang-cl` — LLVM on `PATH`, or the "C++ Clang tools for Windows"
  component of Visual Studio. The SHA-256 backends use GCC-style inline
  assembly, which the Microsoft compiler does not accept
- `git`

```powershell
git clone --recursive https://github.com/Galaxoid-Labs/forseti.git
cd forseti

.\build.ps1          # C/C++ libraries + forseti.exe
.\build.ps1 gui      # forseti-gui.exe
.\build.ps1 all      # both
.\build.ps1 test     # every test package
```

If PowerShell refuses to run the script, start it as
`powershell -ExecutionPolicy Bypass -File build.ps1`.

`deps\build.ps1` finds Visual Studio by itself (no developer prompt needed),
builds every library against the static C runtime into `deps\lib\`, and
clones Zstd, RocksDB and PDCurses on first run. RocksDB takes several
minutes; it is skipped once `deps\lib\rocksdb.lib` exists.

It also **replaces `vendor\raylib\windows\raylib.lib` inside your Odin
installation** (the original is kept next to it as `raylib.lib.orig`): the
one Odin ships uses the DLL C runtime, which cannot be mixed with the static
runtime the other libraries use, so raylib 6.2 is rebuilt against the static
one. The binaries are linked with `lld-link` (ships with Odin) and need no
Visual C++ redistributable.

Git must check the repository out with LF line endings for the test vectors
(`.gitattributes` takes care of it).

**What is different on Windows:**
- The default data directory is `%LOCALAPPDATA%\Forseti`.
- `--wizard` and `forseti-gui --tui` use PDCurses (cloned and built by
  `deps\build.ps1`) in place of ncurses.
- No `--tui` inside the node itself: the node's log cannot be moved off the
  console once it is running. Use `--gui`, or run
  `forseti-gui --tui --connect=...` in a second window.
- No `--daemon` (no `fork`). Run it under a service manager, or
  `start /b forseti.exe ... > debug.log 2>&1`.
- The `.cookie` file has no mode bits; it inherits the data directory's
  access list.

The platform-specific code is in `platform_posix.odin` /
`platform_windows.odin` (daemon, data-directory lock, cookie file, random
bytes), `rpc/poll_*.odin`, `crypto/rand_*.odin`, `tui/wizard_*.odin` and
`ncurses/pdcurses_windows.odin` (the same curses names bound to PDCurses).


## Testing

```bash
make test         # all 485 tests across 13 packages
```

| Package | Tests | | Package | Tests |
|---|---|---|---|---|
| crypto | 47 | | mempool | 48 |
| wire | 48 | | rpc | 83 |
| script | 60 | | zmq | 3 |
| consensus | 36 | | drivechain | 12 |
| storage | 25 | | psbt | 9 |
| chain | 61 | | descriptor | 5 |
| p2p | 48 | | | |

Script tests have a known flaky secp256k1 thread-safety issue under parallel
test threads — use `odin test script -define:ODIN_TEST_THREADS=1` if they crash.
