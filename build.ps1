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

# Everything is linked against the static C runtime. A library that also names
# the DLL runtime (MSVCRT/UCRT) would define the CRT twice, so those are dropped.
$LinkFlags = '-extra-linker-flags:/NODEFAULTLIB:msvcrt /NODEFAULTLIB:msvcprt /NODEFAULTLIB:ucrt /NODEFAULTLIB:vcruntime'

function Build-Deps {
    & git submodule update --init --recursive
    if ($LASTEXITCODE -ne 0) { throw 'git submodule update failed' }
    & (Join-Path $PSScriptRoot 'deps\build.ps1')
}

switch ($Task) {
    'deps'  { Build-Deps }
    'build' { Build-Deps; Invoke-Odin @('build', '.', '-out:forseti.exe', '-o:speed', $LinkFlags) }
    'gui'   { Build-Deps; Invoke-Odin @('build', 'guiapp', '-out:forseti-gui.exe', '-o:speed', $LinkFlags) }
    'all'   {
        Build-Deps
        Invoke-Odin @('build', '.', '-out:forseti.exe', '-o:speed', $LinkFlags)
        Invoke-Odin @('build', 'guiapp', '-out:forseti-gui.exe', '-o:speed', $LinkFlags)
    }
    'test'  {
        Build-Deps
        $out = Join-Path $PSScriptRoot 'deps\build-windows\tests'
        New-Item -ItemType Directory -Force -Path $out | Out-Null
        foreach ($pkg in 'crypto', 'wire', 'script', 'consensus', 'storage', 'chain', 'p2p',
                         'mempool', 'rpc', 'zmq', 'drivechain', 'descriptor', 'psbt', 'tui') {
            Write-Host "=== odin test $pkg ==="
            Invoke-Odin @('test', $pkg, "-out:$out\$pkg.exe", '-define:ODIN_TEST_THREADS=1', $LinkFlags)
        }
    }
}
