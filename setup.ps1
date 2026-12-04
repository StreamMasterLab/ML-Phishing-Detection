param([switch]$RefreshThreatFeed)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
try {
    foreach ($file in @('requirements.txt', 'models/v2_1/best_model.joblib', 'models/v2_1/model_metadata.json', 'extension/manifest.json', 'backend/main.py')) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            throw "Missing required file: $file. Copy trusted model artifacts from your existing project if missing."
        }
    }
    $python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
        $basePython = (Get-Command python.exe -CommandType Application -ErrorAction Stop).Source
        & $basePython -m venv .venv
        if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed.' }
    }
    & $python -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed.' }
    & $python -m pip check
    if ($LASTEXITCODE -ne 0) { throw 'Dependency compatibility check failed.' }
    & $python -c "from scripts.app_launcher import verify_artifacts, MODEL; verify_artifacts(MODEL); from src.predict import PhishingPredictor; PhishingPredictor(MODEL); print('V2.1 model and environment verified')"
    if ($LASTEXITCODE -ne 0) { throw 'Model compatibility check failed.' }
    if ($RefreshThreatFeed) {
        & $python -m scripts.update_threat_feeds --openphish
        if ($LASTEXITCODE -ne 0) { throw 'Threat update failed.' }
        & $python -c "from src.threat_intelligence import ThreatIntelligence; t=ThreatIntelligence(); print(t.get_feed_status()); assert t.is_feed_fresh('OpenPhish'), 'No fresh OpenPhish feed'"
        if ($LASTEXITCODE -ne 0) { throw 'Threat feed freshness check failed.' }
    }
    Write-Host 'Setup complete. Load the extension manually at chrome://extensions/ and run start_app.bat.'
    Write-Host 'Existing Windows scheduled tasks were not changed.'
    exit 0
} catch {
    Write-Error -ErrorAction Continue $_
    exit 1
}
