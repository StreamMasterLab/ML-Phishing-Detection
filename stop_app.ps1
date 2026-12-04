$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    Write-Error -ErrorAction Continue 'Virtual environment missing. Stop the original server using Ctrl+C.'
    exit 1
}
& $python -m scripts.app_launcher stop
exit $LASTEXITCODE
