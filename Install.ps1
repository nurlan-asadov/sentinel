param([switch]$Build, [switch]$NoLaunch)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
if (-not (Test-Path -LiteralPath '.venv\Scripts\python.exe')) {
    & py -3.12 -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw 'Install Python 3.12 x64 from python.org, including the Python launcher.' }
}
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
& $python -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw 'pip upgrade failed' }
$req = if ($Build) { 'requirements-dev.txt' } else { 'requirements.txt' }
& $python -m pip install -r $req
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed' }
if ($Build) {
    & $python -m pytest -q
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed; build cancelled' }
    & $python -m PyInstaller --noconfirm Sentinel.spec
    if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
}
if (-not $NoLaunch) { & $python -m sentinel }
