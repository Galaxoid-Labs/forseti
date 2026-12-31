# Windows counterpart of deps/build.sh: builds the static libraries the node
# links against into deps\lib\ (ripemd160, leveldb, sha256, secp256k1,
# pdcurses, zstd, rocksdb), all against the static C runtime (/MT), which is what Odin links.
#
# Needs: Visual Studio 2022+ with the C++ workload (cl, lib, cmake, ninja),
# LLVM's clang-cl on PATH or from the Visual Studio installer (the SHA-256
# backends use GCC-style inline assembly, which cl does not compile), and git.
#
#   powershell -ExecutionPolicy Bypass -File deps\build.ps1

$ErrorActionPreference = 'Stop'
$Deps  = $PSScriptRoot
$Lib   = Join-Path $Deps 'lib'
$Build = Join-Path $Deps 'build-windows'
New-Item -ItemType Directory -Force -Path $Lib, $Build | Out-Null

# Run a native command and stop on a non-zero exit code.
function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Exe failed with exit code $LASTEXITCODE"
    }
}

# Load the x64 Visual Studio build environment unless we are already in one.
function Import-VsEnvironment {
    if ($env:VSCMD_ARG_TGT_ARCH -eq 'x64') { return }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $vswhere)) {
        throw 'Visual Studio not found (vswhere.exe missing). Install Visual Studio with the C++ workload.'
    }
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw 'No Visual Studio installation with the C++ tools was found.' }
    $vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
    cmd /c "`"$vcvars`" >nul 2>&1 && set" | ForEach-Object {
        if ($_ -match '^([^=]+)=(.*)$') {
            Set-Item -Path "env:$($Matches[1])" -Value $Matches[2]
        }
    }
    if (-not (Get-Command cl -ErrorAction SilentlyContinue)) {
        throw "Could not load the Visual Studio build environment from $vcvars"
    }
    # Prefer the clang-cl that ships with Visual Studio: the MSVC standard
    # library refuses a clang older than the one it was released with, and a
    # separately installed LLVM on PATH is often older.
    $vsLlvm = Join-Path $vs 'VC\Tools\Llvm\x64\bin'
    if (Test-Path (Join-Path $vsLlvm 'clang-cl.exe')) { $env:PATH = "$vsLlvm;$env:PATH" }
}

# Copy the first library under $Dir whose name matches one of $Names.
function Copy-BuiltLibrary {
    param([string]$Dir, [string[]]$Names, [string]$Destination)
    $found = Get-ChildItem -Path $Dir -Recurse -File -Include $Names | Select-Object -First 1
    if (-not $found) { throw "No $($Names -join ' / ') under $Dir" }
    Copy-Item $found.FullName (Join-Path $Lib $Destination) -Force
    Write-Host "Built $Destination"
}

Import-VsEnvironment
foreach ($tool in 'cl', 'lib', 'cmake', 'ninja', 'clang-cl', 'git') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "$tool was not found on PATH (see the requirements at the top of this script)."
    }
}

# Shared CMake settings: Ninja, Release, static runtime.
$CMakeCommon = @(
    '-G', 'Ninja',
    '-DCMAKE_BUILD_TYPE=Release',
    '-DCMAKE_POLICY_DEFAULT_CMP0091=NEW',
    '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded',
    '-DBUILD_SHARED_LIBS=OFF'
)

Write-Host '=== Building RIPEMD-160 ==='
$obj = Join-Path $Build 'ripemd160.obj'
Invoke-Native cl @('/nologo', '/c', '/O2', '/MT', "/Fo$obj", (Join-Path $Deps 'ripemd160\ripemd160.c'))
Invoke-Native lib @('/nologo', "/OUT:$(Join-Path $Lib 'ripemd160.lib')", $obj)
Write-Host 'Built ripemd160.lib'

Write-Host '=== Building LevelDB ==='
$dir = Join-Path $Build 'leveldb'
Invoke-Native cmake ($CMakeCommon + @(
    '-S', (Join-Path $Deps 'leveldb'), '-B', $dir,
    '-DCMAKE_C_COMPILER=cl', '-DCMAKE_CXX_COMPILER=cl',
    '-DLEVELDB_BUILD_TESTS=OFF', '-DLEVELDB_BUILD_BENCHMARKS=OFF', '-DLEVELDB_INSTALL=OFF'
))
Invoke-Native cmake @('--build', $dir, '--target', 'leveldb')
Copy-BuiltLibrary $dir @('leveldb.lib') 'leveldb.lib'

Write-Host '=== Building SHA-256 (Bitcoin Core multi-backend) ==='
# All x86 backends are compiled in; CPUID picks one at runtime.
$sha     = Join-Path $Deps 'sha256'
$shaOut  = Join-Path $Build 'sha256'
New-Item -ItemType Directory -Force -Path $shaOut | Out-Null
$shaBase = @('/nologo', '/c', '/O2', '/MT', '/EHsc', '/std:c++20', '/DNDEBUG',
              # A standalone LLVM may trail the MSVC STL's minimum clang; these
              # files use only <cstdint>/<cstring>-level headers, so allow it.
              '/D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH',
              "/I$sha\include", "/I$sha")
$shaUnits = @(
    @{ File = 'sha256.cpp';           Flags = @('/DENABLE_SSE41', '/DENABLE_AVX2', '/DENABLE_X86_SHANI') },
    @{ File = 'sha256_sse4.cpp';      Flags = @() },
    @{ File = 'sha256_sse41.cpp';     Flags = @('/DENABLE_SSE41', '-msse4.1') },
    @{ File = 'sha256_avx2.cpp';      Flags = @('/DENABLE_AVX2', '-mavx2') },
    @{ File = 'sha256_x86_shani.cpp'; Flags = @('/DENABLE_SSE41', '/DENABLE_X86_SHANI', '-msse4.1', '-msha') },
    @{ File = 'sha256_c.cpp';         Flags = @() }
)
$shaObjs = @()
foreach ($unit in $shaUnits) {
    $obj = Join-Path $shaOut ([IO.Path]::ChangeExtension($unit.File, '.obj'))
    Invoke-Native clang-cl ($shaBase + $unit.Flags + @("/Fo$obj", (Join-Path $sha $unit.File)))
    $shaObjs += $obj
}
Invoke-Native lib (@('/nologo', "/OUT:$(Join-Path $Lib 'sha256.lib')") + $shaObjs)
Write-Host 'Built sha256.lib'

Write-Host '=== Building libsecp256k1 ==='
# clang-cl: it has 128-bit integers, so the fast 64-bit field/scalar code is used.
$dir = Join-Path $Build 'secp256k1'
Invoke-Native cmake ($CMakeCommon + @(
    '-S', (Join-Path $Deps 'libsecp256k1'), '-B', $dir,
    '-DCMAKE_C_COMPILER=clang-cl',
    '-DSECP256K1_ENABLE_MODULE_RECOVERY=ON',
    '-DSECP256K1_ENABLE_MODULE_SCHNORRSIG=ON',
    '-DSECP256K1_ENABLE_MODULE_EXTRAKEYS=ON',
    '-DSECP256K1_ENABLE_MODULE_ELLSWIFT=ON',
    '-DSECP256K1_BUILD_TESTS=OFF', '-DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF',
    '-DSECP256K1_BUILD_BENCHMARK=OFF', '-DSECP256K1_BUILD_EXAMPLES=OFF',
    '-DSECP256K1_INSTALL=OFF'
))
Invoke-Native cmake @('--build', $dir)
Copy-BuiltLibrary $dir @('libsecp256k1.lib', 'secp256k1.lib') 'secp256k1.lib'

Write-Host '=== Building PDCurses (terminal dashboard + setup wizard) ==='
# Console port, wide characters, UTF-8 strings. Public domain.
$PdcTag = '3.9'
$pdcSrc = Join-Path $Deps 'pdcurses'
if (Test-Path (Join-Path $Lib 'pdcurses.lib')) {
    Write-Host 'pdcurses.lib already present - skipping'
} else {
    if (-not (Test-Path $pdcSrc)) {
        Invoke-Native git @('clone', '--depth', '1', '--branch', $PdcTag, 'https://github.com/wmcbrine/PDCurses.git', $pdcSrc)
    }
    $pdcOut = Join-Path $Build 'pdcurses'
    New-Item -ItemType Directory -Force -Path $pdcOut | Out-Null
    $pdcObjs = @()
    $pdcFiles = @(Get-ChildItem (Join-Path $pdcSrc 'pdcurses\*.c')) + @(Get-ChildItem (Join-Path $pdcSrc 'wincon\*.c'))
    foreach ($file in $pdcFiles) {
        $obj = Join-Path $pdcOut ($file.BaseName + '.obj')
        Invoke-Native cl @('/nologo', '/c', '/O2', '/MT', '/DPDC_WIDE', '/DPDC_FORCE_UTF8', "/I$pdcSrc", "/Fo$obj", $file.FullName)
        $pdcObjs += $obj
    }
    Invoke-Native lib (@('/nologo', "/OUT:$(Join-Path $Lib 'pdcurses.lib')") + $pdcObjs)
    Write-Host 'Built pdcurses.lib'
}

# RocksDB is the engine for the optional --index-addresses index only. It is
# slow to compile, so it is skipped when rocksdb.lib is already there — delete
# deps\lib\rocksdb.lib to force a rebuild. Zstd is its one compression backend.
$ZstdTag    = 'v1.5.7'
$RocksDbTag = 'v9.9.3'
$zstdSrc    = Join-Path $Deps 'zstd'
$rocksSrc   = Join-Path $Deps 'rocksdb'
if ((Test-Path (Join-Path $Lib 'rocksdb.lib')) -and (Test-Path (Join-Path $Lib 'zstd.lib'))) {
    Write-Host 'rocksdb.lib and zstd.lib already present - skipping (delete them to force a rebuild)'
} else {
    Write-Host "=== Building Zstd $ZstdTag ==="
    if (-not (Test-Path $zstdSrc)) {
        Invoke-Native git @('clone', '--depth', '1', '--branch', $ZstdTag, 'https://github.com/facebook/zstd.git', $zstdSrc)
    }
    $dir = Join-Path $Build 'zstd'
    Invoke-Native cmake ($CMakeCommon + @(
        '-S', (Join-Path $zstdSrc 'build\cmake'), '-B', $dir,
        '-DCMAKE_C_COMPILER=cl', '-DCMAKE_CXX_COMPILER=cl',
        '-DZSTD_BUILD_STATIC=ON', '-DZSTD_BUILD_SHARED=OFF',
        '-DZSTD_BUILD_PROGRAMS=OFF', '-DZSTD_BUILD_TESTS=OFF',
        '-DZSTD_USE_STATIC_RUNTIME=ON'
    ))
    Invoke-Native cmake @('--build', $dir, '--target', 'libzstd_static')
    Copy-BuiltLibrary $dir @('zstd_static.lib', 'zstd.lib') 'zstd.lib'

    Write-Host "=== Building RocksDB $RocksDbTag (addrindex engine, static, Zstd-only) ==="
    if (-not (Test-Path $rocksSrc)) {
        Invoke-Native git @('clone', '--depth', '1', '--branch', $RocksDbTag, 'https://github.com/facebook/rocksdb.git', $rocksSrc)
    }
    # RocksDB's Windows build reads the Zstd location from the environment
    # (thirdparty.inc), not from CMake's package search.
    $env:ZSTD_INCLUDE     = Join-Path $zstdSrc 'lib'
    $env:ZSTD_LIB_RELEASE = Join-Path $Lib 'zstd.lib'
    $env:ZSTD_LIB_DEBUG   = Join-Path $Lib 'zstd.lib'
    $dir = Join-Path $Build 'rocksdb'
    Invoke-Native cmake ($CMakeCommon + @(
        '-S', $rocksSrc, '-B', $dir,
        '-DCMAKE_C_COMPILER=cl', '-DCMAKE_CXX_COMPILER=cl',
        '-DPORTABLE=1',
        '-DROCKSDB_BUILD_SHARED=OFF',
        '-DWITH_MD_LIBRARY=OFF',
        '-DWITH_ZSTD=ON', '-DWITH_LZ4=OFF', '-DWITH_SNAPPY=OFF', '-DWITH_GFLAGS=OFF',
        '-DWITH_TESTS=OFF', '-DWITH_TOOLS=OFF', '-DWITH_CORE_TOOLS=OFF',
        '-DWITH_BENCHMARK=OFF', '-DWITH_BENCHMARK_TOOLS=OFF',
        '-DFAIL_ON_WARNINGS=OFF'
    ))
    Invoke-Native cmake @('--build', $dir, '--target', 'rocksdb')
    Copy-BuiltLibrary $dir @('rocksdb.lib') 'rocksdb.lib'
}

# --- raylib (the --gui dashboard) -------------------------------------------
# Odin's vendor raylib.lib is built against the DLL C runtime (MSVCRT); linked
# with everything else here (static runtime) the CRT is defined twice. Build
# the same raylib version with /MT and put it where the binding looks for it
# (vendor\raylib\windows\raylib.lib; the original is kept as raylib.lib.orig).
function Get-DefaultLibs {
    param([string]$Path)
    & dumpbin /nologo /directives $Path |
        Select-String -Pattern '/DEFAULTLIB:"?([A-Za-z0-9_]+)' -AllMatches |
        ForEach-Object { $_.Matches } | ForEach-Object { $_.Groups[1].Value.ToUpper() } |
        Sort-Object -Unique
}

$RaylibTag = '6.2'   # vendor/raylib/raylib.odin VERSION
$vendorRay = Join-Path (& odin root) 'vendor\raylib\windows'
$vendorLib = Join-Path $vendorRay 'raylib.lib'
if ((Test-Path $vendorLib) -and ((Get-DefaultLibs $vendorLib) -contains 'MSVCRT')) {
    Write-Host "=== Building raylib $RaylibTag (static C runtime) ==="
    $raySrc = Join-Path $Deps 'raylib'
    if (-not (Test-Path $raySrc)) {
        Invoke-Native git @('clone', '--depth', '1', '--branch', $RaylibTag, 'https://github.com/raysan5/raylib.git', $raySrc)
    }
    $dir = Join-Path $Build 'raylib'
    Invoke-Native cmake ($CMakeCommon + @(
        '-S', $raySrc, '-B', $dir,
        '-DCMAKE_C_COMPILER=cl', '-DCMAKE_CXX_COMPILER=cl',
        '-DBUILD_EXAMPLES=OFF', '-DBUILD_GAMES=OFF'
    ))
    Invoke-Native cmake @('--build', $dir, '--target', 'raylib')
    if (-not (Test-Path "$vendorLib.orig")) { Copy-Item $vendorLib "$vendorLib.orig" }
    $built = Get-ChildItem $dir -Recurse -Filter raylib.lib | Select-Object -First 1
    if (-not $built) { throw 'raylib.lib was not produced' }
    Copy-Item $built.FullName $vendorLib -Force
    Write-Host "Installed static-runtime raylib.lib into $vendorRay"
}

# Every library must ask for the static C runtime (LIBCMT), the one Odin links.
Write-Host '=== C runtime requested by each library ==='
$crtLibs = @(Get-ChildItem $Lib -Filter *.lib) +
           @(Get-ChildItem $vendorRay -Filter *.lib -ErrorAction SilentlyContinue |
             Where-Object { $_.Name -notlike '*dll.lib' })
foreach ($l in $crtLibs) {
    $dirs = Get-DefaultLibs $l.FullName
    Write-Host ("{0,-16} {1}" -f $l.Name, ($dirs -join ' '))
    if ($dirs -contains 'MSVCRT') { throw "$($l.Name) is built against the DLL C runtime" }
}

Write-Host '=== All dependencies built ==='

Get-ChildItem $Lib | Format-Table Name, Length
