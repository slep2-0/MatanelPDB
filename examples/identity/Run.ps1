# SPDX-License-Identifier: Apache-2.0
# Use an x64 Visual Studio Developer PowerShell. Both builds stay outside the checkout.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
# The two crossed pairs intentionally return 1. Check each process exit code below.
$PSNativeCommandUseErrorActionPreference = $false
$compiler = (Get-Command cl.exe -CommandType Application).Source
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$src = Join-Path $repo 'src'
$include = Join-Path $repo 'include'
$example = Join-Path $PSScriptRoot 'Match.cpp'
$units = 'pe\PeImage.cpp', 'pe\Rsds.cpp', 'msf\msf.cpp', 'pdb\PdbInfo.cpp', 'pdb\Tpi.cpp'
$files = foreach ($unit in $units) { Join-Path $src $unit }
$root = Join-Path ([IO.Path]::GetTempPath()) ('MatanelPDB-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
Write-Output "Samples in $root"

foreach ($build in 1, 2) {
    $folder = [IO.Directory]::CreateDirectory((Join-Path $root "$build")).FullName
    Push-Location -LiteralPath $folder
    try {
        $options = @('/nologo', '/std:c++17', '/O2', '/EHsc', '/MD', '/Z7', '/W4',
            "/I$src", "/I$include", "/DBUILD_ID=$build", '/Fe:sample.exe')
        $log = & $compiler @options $example @files /link /DEBUG:FULL /INCREMENTAL:NO /PDB:sample.pdb /PDBALTPATH:sample.pdb
        if ($LASTEXITCODE -ne 0) { throw ($log -join [Environment]::NewLine) }
        $log | Where-Object { $_ -match 'warning ' } | ForEach-Object { Write-Warning $_ }
    }
    finally {
        Pop-Location
    }
}

function Test-MatanelPdbPair([int]$ExeBuild, [int]$PdbBuild, [int]$ExpectedExit) {
    $report = & (Join-Path $root "$ExeBuild\sample.exe") (Join-Path $root "$PdbBuild\sample.pdb")
    $actual = $LASTEXITCODE
    Write-Output "EXE $ExeBuild with PDB $PdbBuild"
    $report
    if ($actual -ne $ExpectedExit) {
        throw "Exit $actual for EXE $ExeBuild with PDB $PdbBuild. Expected $ExpectedExit."
    }
}

# Exit code 1 is the expected identity mismatch. A parsing or I/O error returns 2.
Test-MatanelPdbPair 1 1 0
Test-MatanelPdbPair 1 2 1
Test-MatanelPdbPair 2 1 1
Test-MatanelPdbPair 2 2 0
Write-Output 'All four combinations passed.'
