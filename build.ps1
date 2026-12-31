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

# Link an executable. Odin's default Windows linker is radlink; if that fails,
# show what it was given and fall back to lld-link (ships with Odin).
function Build-Exe {
    param([string]$Package, [string]$Out)
    & odin build $Package "-out:$Out" -o:speed
    if ($LASTEXITCODE -eq 0) { return }
    Write-Host "=== default linker failed for $Out (exit $LASTEXITCODE); diagnostics ==="
    Write-Host "VCToolsInstallDir = $env:VCToolsInstallDir"
    Write-Host "LIB = $env:LIB"
    foreach ($d in ($env:LIB -split ';' | Where-Object { $_ })) {
        foreach ($n in 'libcmt.lib', 'libvcruntime.lib', 'libcpmt.lib', 'libucrt.lib') {
            if (Test-Path (Join-Path $d $n)) { Write-Host "  found $n in $d" }
        }
    }
    & odin build $Package "-out:$Out" -o:speed -show-system-calls 2>&1 |
        Select-String -Pattern 'radlink|lld-link|link\.exe' | Select-Object -First 3 |
        ForEach-Object { Write-Host $_.Line.Substring(0, [Math]::Min(6000, $_.Line.Length)) }
    Write-Host '=== retrying with -linker:lld ==='
    Invoke-Odin @('build', $Package, "-out:$Out", '-o:speed', '-linker:lld')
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
        foreach ($pkg in 'crypto', 'wire', 'script', 'consensus', 'storage', 'chain', 'p2p',
                         'mempool', 'rpc', 'zmq', 'drivechain', 'descriptor', 'psbt', 'tui') {
            Write-Host "=== odin test $pkg ==="
            Invoke-Odin @('test', $pkg, "-out:$out\$pkg.exe", '-define:ODIN_TEST_THREADS=1')
        }
    }
}
