$ProjectRoot = Split-Path -Parent $PSScriptRoot

Set-Location $ProjectRoot

$Python = Join-Path $ProjectRoot ".venv\Scripts\python.exe"

& $Python -m scripts.update_threat_feeds --openphish

exit $LASTEXITCODE