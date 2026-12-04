# Machine Learning for Early Detection of Phishing Websites

A Windows-based MCA project and research prototype for early phishing detection using machine learning, threat intelligence, contextual URL analysis and explainable AI. A Chrome extension checks supported navigation requests through a local FastAPI backend and presents security warnings when appropriate.

**Development versions:** Chrome extension 1.9.0 · Backend 2.1.1 · ML model 2.1 · Feature version 2.0 (37 features).

> This is a research prototype, not a guarantee of website safety. ML scores are not calibrated probabilities of phishing. Do not use it as your only security protection.

## Features

- Automatic URL analysis for supported HTTP/HTTPS browser navigation.
- Random Forest classifier using 37 URL-derived features.
- OpenPhish exact-URL threat intelligence with SQLite storage and feed freshness checks.
- Contextual security signals, including embedded user information, mixed-script hostnames, IP-based URLs and external redirect parameters.
- Hybrid decision policy that distinguishes ML-only warnings from corroborated evidence and fresh threat matches.
- SHAP explanations of suspicious ML predictions.
- Chrome Manifest V3 network rules and tab-specific navigation authorization.
- Bounded in-memory caching of static analysis and explanations (60 seconds, 256 entries per cache); final threat decisions are evaluated again on each request.
- Local protection dashboard, backend health monitoring and threat-rule synchronization.
- Windows setup and start/stop launchers.

## Architecture

```mermaid
flowchart TD
    A[Supported browser navigation] --> B[Chrome navigation gate / threat rules]
    B -->|Known rule match| C[Threat blocking page]
    B -->|URL analysis| D[Local FastAPI backend]
    D --> E[Live SQLite threat lookup]
    D --> F[URL features and Random Forest]
    D --> G[Contextual URL analysis]
    E --> H[Hybrid decision engine]
    F --> H
    G --> H
    H --> I[Decision and available explanations]
    I --> J[Extension checks authorization before allowing navigation]
    J -->|Allowed| K[Destination]
    J -->|Warning or verification failure| L[Withhold navigation]
    M[OpenPhish updater] --> E
    E -->|Threat rule snapshot| B
```

| Layer | Technologies |
| --- | --- |
| Browser | Chrome, Manifest V3, JavaScript, HTML, CSS, declarativeNetRequest |
| Backend | Python, FastAPI, Uvicorn, Pydantic |
| Machine learning | scikit-learn, pandas, NumPy, joblib |
| Explainability | SHAP |
| URL analysis | urllib.parse, tldextract, ipaddress, Unicode analysis |
| Threat intelligence | OpenPhish, SQLite |
| Development and testing | Git, GitHub, pytest, Node.js (JavaScript tests only), Windows PowerShell |

## Required Model Package — Read Before Installation

**The `main` branch contains the latest application source code, but it does not contain the trained V2.1 model files.** Cloning the repository or downloading the GitHub source ZIP is not enough to start the default backend.

### How to obtain the model

Contact the project maintainers to request the following files for academic, research or demonstration use. Sharing is subject to applicable model and dataset redistribution rights.

| File | Description |
| --- | --- |
| `phishing_model_v2_1.zip` | Trained Random Forest V2.1 model and matching metadata (approximately 16.17 MB) |
| `SHA256SUMS.txt` | SHA-256 checksum of the model ZIP for integrity verification |

The package is available separately from the source code; there is currently no public model release. Existing users who already have the matching trusted V2.1 artifacts do not need to obtain the same package again.

After obtaining both files, follow the model installation and checksum verification instructions below. Only load trusted Joblib model files from the maintainers: deserialization can execute code.

## Installation (Windows)

### 1. Obtain the project

Clone the `main` branch for the latest integrated application source, or use your existing project directory:

```powershell
git clone --branch main https://github.com/StreamMasterLab/ML-Phishing-Detection.git Phishing_Detection
cd Phishing_Detection
```

If you already have a clone, commit or save your local changes first, then run `git switch main` and `git pull --ff-only origin main`. Reload the unpacked Chrome extension after updating. Source updates do not automatically install or update the trained model.

Requirements: Windows, Google Chrome, Python compatible with `requirements.txt` and the saved model metadata, and internet access for installing dependencies and updating the threat feed. Git is needed for cloning; Node.js is optional for development tests.

### 2. Install and verify the required model

Obtain `phishing_model_v2_1.zip` and `SHA256SUMS.txt` directly from the project maintainers, as described in **Required Model Package** above. Save them in the same folder (the example uses Downloads). Run the following block from the cloned project root. It compares the ZIP against the supplied SHA-256 checksum before extracting anything:

```powershell
$package = Join-Path $env:USERPROFILE "Downloads\phishing_model_v2_1.zip"
$checksum = Join-Path $env:USERPROFILE "Downloads\SHA256SUMS.txt"

if (!(Test-Path -LiteralPath $package -PathType Leaf)) {
    throw "Missing model ZIP. Contact the project maintainers."
}
if (!(Test-Path -LiteralPath $checksum -PathType Leaf)) {
    throw "Missing checksum file. Obtain it from the maintainers."
}

$entry = @(Get-Content -LiteralPath $checksum | Where-Object {
    $_ -match '^([0-9a-fA-F]{64})\s+\*?phishing_model_v2_1\.zip\s*$'
})
if ($entry.Count -ne 1) {
    throw "Expected exactly one checksum for phishing_model_v2_1.zip."
}
$expected = ($entry[0].Trim() -split '\s+')[0]
$actual = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash
if ($actual -ne $expected) {
    throw "SHA-256 mismatch. Do not extract or load this package."
}

Write-Host "Model package checksum verified."
New-Item -ItemType Directory -Path .\models\v2_1 -Force | Out-Null
Expand-Archive -LiteralPath $package -DestinationPath .\models\v2_1 -Force

foreach ($file in @('best_model.joblib', 'model_metadata.json')) {
    if (!(Test-Path -LiteralPath (Join-Path '.\models\v2_1' $file) -PathType Leaf)) {
        throw "Missing required model file: $file"
    }
}
Write-Host "Required model files are present."
```

The required structure is:

```text
models/
  v2_1/
    best_model.joblib
    model_metadata.json
```

If the files are saved elsewhere, adjust the two input paths. If you already have the matching trusted V2.1 model and metadata in this directory, you can skip extraction. Back up any existing model files before replacing them.

A matching checksum establishes file integrity relative to the supplied checksum, not model safety or authenticity by itself. Obtain the package and checksum from a trusted maintainer. Preserve the model and matching metadata together; do not edit metadata to bypass compatibility checks. Proceed to dependency installation only after the required files are present.

### 3. Set up dependencies

The existing Windows development environment has been used successfully. Fresh installation is not yet fully validated. The current `setup.ps1` may fail when multiple Python executables are found on PATH, so the following manual setup is a documented alternative, not a verified clean-machine installation.

Open PowerShell in the project root. If another project's virtual environment is active, deactivate it first. Identify a compatible installed Python executable (use `py -0p` if the Windows Python launcher is installed, or `Get-Command python.exe -All` to inspect available executables).

```powershell
# Replace this example path with your actual compatible Python executable.
$basePython = 'C:\path\to\python.exe'
& $basePython -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -c "from scripts.app_launcher import verify_artifacts, MODEL; verify_artifacts(MODEL); from src.predict import PhishingPredictor; PhishingPredictor(MODEL); print('V2.1 model and environment verified')"
```

Run each command in order and resolve any error before continuing. The predictor checks the installed library versions against the model metadata. Do not edit metadata to bypass those checks.

Initialize the local threat database and download the current feed (recommended):

```powershell
.\.venv\Scripts\python.exe -m scripts.update_threat_feeds --openphish
```

Check the updater output for success. This step requires internet access. The setup does not automatically install the Chrome extension or configure a Windows scheduled task.

### 4. Start the backend

Double-click `start_app.bat`, or run:

```powershell
.\start_app.bat
```

Keep the launcher window open. Wait for the application startup to complete and check <http://127.0.0.1:8000/health>. The server is bound to loopback, not exposed as a public service.

### 5. Load the Chrome extension

1. Open `chrome://extensions/` in Chrome.
2. Enable Developer mode and select **Load unpacked**.
3. Select the project's `extension` directory.
4. Confirm extension version 1.9.0.
5. Open the extension popup, check the backend status and select **Refresh Threat Protection**.

The initial unpacked extension installation is manual. Review the requested permissions before enabling it; broad HTTP/HTTPS host permissions and tab access support navigation analysis.

### 6. Stop the backend

Double-click `stop_app.bat` or run this in another terminal:

```powershell
.\stop_app.bat
```

This requests graceful shutdown of the managed launcher instance only. For a manually started Uvicorn instance, use Ctrl+C in its terminal. Avoid starting both servers on port 8000.

## Using the application

Open the extension popup to inspect protection status or analyze a URL manually. For supported intercepted navigation, the extension requests an analysis before granting permission to continue. Known threat-rule matches may be blocked directly in Chrome. If a warning or verification error appears, do not treat it as an approval to visit the destination.

| Backend decision | Meaning |
| --- | --- |
| `ALLOW` | No warning evidence found by the available checks; safety is not guaranteed. |
| `WARN` | ML, contextual or stale threat evidence warrants caution. |
| `BLOCK_CANDIDATE` | Exact match in a fresh threat feed; distinct from an ML-only prediction. |
| `INVALID_URL` | The URL is invalid or unsupported. |
| `UNABLE_TO_VERIFY` | Analysis could not be completed. |

The backend's automatic-blocking flag remains false. This is distinct from the extension's DNR threat blocking and navigation withholding mechanisms. The project does not enable automatic confirmed-threat classification solely from ML scores.

## Threat intelligence maintenance

For a manual OpenPhish update, run:

```powershell
.\.venv\Scripts\python.exe -m scripts.update_threat_feeds --openphish
Invoke-RestMethod 'http://127.0.0.1:8000/threat-status' | ConvertTo-Json -Depth 5
```

The updater validates and replaces records for the source. Chrome attempts to synchronize threat rules every 30 minutes and on startup; the rules depend on feed freshness and successful synchronization. The default freshness window is 24 hours. The browser rule snapshot is limited to 1,000 threat URLs. This is not a comprehensive threat feed or an assurance that unlisted URLs are benign.

On the original development computer, the task `MCA_Phishing_Threat_Update` was configured in Windows Task Scheduler for 06:00 and 18:00 local time. Task registration is machine-specific. On another computer, configure a task under the intended user account with:

- Program: the project's `.venv\Scripts\python.exe` (absolute path).
- Arguments: `-m scripts.update_threat_feeds --openphish`.
- Start in: the absolute project root.
- Triggers: daily at 06:00 and 18:00, or another appropriate interval consistent with the source's update policy.
- Settings: start when available and do not start an additional instance if one is already running.

Verify the task's result **and** the actual feed timestamp in `/threat-status`. A successful scheduler exit alone does not guarantee a successful feed refresh.

## API reference

Base URL: `http://127.0.0.1:8000`

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/health` | Model, database and warmup status |
| GET | `/model-info` | Model version, features, threshold and evaluation metadata |
| POST | `/predict` | Hybrid URL analysis and explanations |
| GET | `/threat-status` | Feed freshness and database statistics |
| GET | `/threat-rules` | Fresh threat-rule snapshot for the extension |
| GET | `/cache-status` | Static analysis and explanation cache statistics |
| GET | `/warmup-status` | Model and explanation readiness |
| GET | `/docs` | Interactive FastAPI documentation |

Example (PowerShell):

```powershell
$body = @{ url = 'https://example.com/' } | ConvertTo-Json
Invoke-RestMethod -Uri 'http://127.0.0.1:8000/predict' -Method Post -ContentType 'application/json' -Body $body | ConvertTo-Json -Depth 8
```

## Development and testing

For manual backend startup in development mode (do not run alongside the launcher):

```powershell
$env:MODEL_VERSION = '2.1'
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

Run Python tests:

```powershell
$env:MODEL_VERSION = '2.1'
.\.venv\Scripts\python.exe -m pytest -q
```

Run the JavaScript rule and authorization tests if Node.js is installed:

```powershell
node tests/test_navigation_authorization.cjs
node tests/test_navigation_rules.cjs
node tests/test_threat_browser_rules.cjs
```

Validate the local browser-test fixture without visiting live phishing URLs:

```powershell
.\.venv\Scripts\python.exe tests/browser/run_blocking_validation.py --self-test
```

For the real browser blocking test, stop the normal backend and exit normal Chrome. Start `tests/browser/run_blocking_validation.py` without `--self-test`, use a separate temporary Chrome profile with the extension loaded, and follow the fixture's printed instructions. Verify both visible blocking pages and destination request counts at `http://127.0.0.1:8080/results`. Close the test browser and stop the fixture before restoring normal operation. Never use the temporary test feed as your everyday protection.

### Recorded development results

- Model V2.1: 37 features; experimental candidate threshold approximately 0.49768.
- Original test dataset: 16,558 records; accuracy 96.68%, precision 89.05%, recall 79.56%, F1 84.04%, false-positive rate 1.21%. These are classifier results, not browser blocking metrics.
- Modern holdout: 118 records with provisional labels; recall 89.66%, false-positive rate 3.33%. The holdout was previously examined and is not an independent final validation set.
- One repeated-URL latency test: first analysis 3,991.566 ms, average of the next four cached analyses 2.238 ms. This measures backend processing of the same URL, not general website load times.
- Latest confirmed full Python suite before launcher addition: 81 passed, 15 dependency deprecation warnings. The launcher adds five unit tests; the expected full count is 86, but a complete final test log has not been confirmed.
- Ten browser functionality checks were reported as passed by the developer. Controlled threat destinations previously recorded zero requests; complete browser verification and clean-machine installation remain separate release checks.

The model's label mapping is not independently verified. Results use the working label convention in the datasets. Do not claim production accuracy or universal protection based on these experiments.

## Project layout

```text
Phishing_Detection/
  backend/             FastAPI app, configuration and schemas
  src/                 Feature extraction, ML, explanations, policy, threat intelligence
  extension/           Chrome MV3 extension
  scripts/             Threat updater, dataset utilities, application launcher
  tests/               Backend, rule and browser validation tests
  models/              Model artifacts and metadata
  data/                Local datasets and threat database
  reports/             Local evaluation reports
  requirements.txt
  setup.ps1
  start_app.ps1
  stop_app.ps1
  start_app.bat
  stop_app.bat
```

## Troubleshooting

| Symptom | Action |
| --- | --- |
| Port 8000 unavailable | Run `netstat -ano` and identify the listener for port 8000. Stop your old test or development server, not unrelated processes. |
| Model missing or incompatible | Restore the matching trusted V2.1 model and metadata; follow the dependency setup instructions. |
| Setup reports several Python paths in one command | Use the manual installation instructions with a single explicit Python executable. |
| Backend offline | Start the launcher and verify `/health`. |
| Feed expired or synchronization failed | Run the updater, check `/threat-status`, then refresh extension protection. |
| Legitimate page flagged | Review the evidence. An ML warning alone is not proof of phishing; false positives remain possible. |
| Extension changed but old UI appears | Reload the extension from `chrome://extensions/`. |

## Security, privacy and limitations

- Supported navigation interception is not universal. POST submissions, certain service-worker or cached navigation paths, unsupported schemes and excluded local destinations can fall outside the broad GET interception mechanism.
- URL analysis is primarily static; it does not inspect every destination's rendered content, credentials form, TLS trust or actual redirect chain before analysis. HTTPS alone does not establish legitimacy.
- The Chrome extension sends analyzed URLs to the loopback backend. URLs can contain sensitive path and query information. Keep the backend local, avoid sharing raw URL logs or reports, and do not expose the service publicly without a separate security review.
- The local cache stores static analysis and explanations, not final threat decisions. A short cache lifetime does not make predictions infallible.
- Threat-feed coverage and freshness are limited. Feed failures, stale data and missing threat entries can reduce protection.
- False positives and false negatives remain; the evaluated advisory-policy alternatives were not adopted because they downgraded phishing warnings.
- Windows scheduled updates require the appropriate user context, network access and the computer to be available. This project has not yet been verified as an unattended or enterprise-managed deployment.
- Keep private datasets, local threat databases, runtime files, credentials and generated reports out of Git. Distribute trusted model artifacts separately with their matching metadata and applicable data/model licensing information.

## Release status

MCA research prototype for local demonstration. The latest application source has been merged into `main`; `research/model-v2` is retained as the development history. The local Windows launcher successfully loaded Model V2.1, completed warm-up, served the health and threat-rule endpoints, and shut down gracefully. Ten browser functionality checks were reported as passed. Public release and fresh installation validation are deferred. The verified V2.1 ZIP package and checksum are prepared for separate private sharing by the maintainers, subject to redistribution rights; they are not included in this repository. The known multi-Python setup issue remains unresolved in the committed script; the manual setup above is an alternative that still needs clean-installation testing. Confirm contributor credits and applicable dataset/model licensing before distributing the model. The project is not a production-ready security product.
