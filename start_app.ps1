$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    Write-Error -ErrorAction Continue 'Virtual environment missing. Run setup.ps1 first.'
    exit 1
}
& $python -m scripts.app_launcher start
exit $LASTEXITCODE
