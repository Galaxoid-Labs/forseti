# Windows build script (the Makefile's counterpart).
#
#   .\build.ps1            deps + forseti.exe
#   .\build.ps1 gui        forseti-gui.exe (the dashboard client)
#   .\build.ps1 test       run every test package
#   .\build.ps1 all        deps + both binaries
#   .\build.ps1 deps       only the C/C++ libraries (deps\build.ps1)
#
# Needs Odin on PATH plus what deps\build.ps1 lists.
param(
    [ValidateSet('build', 'gui', 'test', 'all', 'deps')]
    [string]$Task = 'build'
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Invoke-Odin {
    param([string[]]$Arguments)
    & odin @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "odin $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

# Link an executable. Odin's raylib binding passes /NODEFAULTLIB:libcmt (its
# stock raylib.lib wants the DLL C runtime), which removes the static runtime
# from the whole link. Everything here, including the raylib that
# deps\build.ps1 rebuilds, uses the static runtime, so name it explicitly.
function Build-Exe {
    param([string]$Package, [string]$Out)
    # -linker:lld (lld-link ships with Odin): the default radlink rejects the
    # duplicate C++ COMDATs (std::exception's deleting destructor in a
    # clang-cl object and in libvcruntime) that link.exe and lld-link fold.
    Invoke-Odin @('build', $Package, "-out:$Out", '-o:speed', '-linker:lld',
                  '-extra-linker-flags:libcmt.lib libvcruntime.lib')
}

function Build-Deps {
    & git submodule update --init --recursive
    if ($LASTEXITCODE -ne 0) { throw 'git submodule update failed' }
    & (Join-Path $PSScriptRoot 'deps\build.ps1')
}

switch ($Task) {
    'deps'  { Build-Deps }
    'build' { Build-Deps; Build-Exe '.' 'forseti.exe' }
    'gui'   { Build-Deps; Build-Exe 'guiapp' 'forseti-gui.exe' }
    'all'   {
        Build-Deps
        Build-Exe '.' 'forseti.exe'
        Build-Exe 'guiapp' 'forseti-gui.exe'
    }
    'test'  {
        Build-Deps
        $out = Join-Path $PSScriptRoot 'deps\build-windows\tests'
        New-Item -ItemType Directory -Force -Path $out | Out-Null
        # Run every package, then fail: one run shows every failure.
        $failed = @()
        foreach ($pkg in 'crypto', 'wire', 'script', 'consensus', 'storage', 'chain', 'p2p',
                         'mempool', 'rpc', 'zmq', 'drivechain', 'descriptor', 'psbt', 'tui') {
            Write-Host "=== odin test $pkg ==="
            & odin test $pkg "-out:$out\$pkg.exe" '-define:ODIN_TEST_THREADS=1' '-linker:lld'
            if ($LASTEXITCODE -ne 0) { $failed += $pkg }
        }
        if ($failed.Count -gt 0) { throw "test packages failed: $($failed -join ', ')" }
    }
}
