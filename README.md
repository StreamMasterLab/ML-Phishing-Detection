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

## Installation (Windows)

### 1. Obtain the project

Use your existing project directory, or clone the development branch if you have repository access:

```powershell
git clone --branch research/model-v2 https://github.com/StreamMasterLab/ML-Phishing-Detection.git Phishing_Detection
cd Phishing_Detection
```

Requirements: Windows, Google Chrome, Python compatible with `requirements.txt` and the saved model metadata, and internet access for installing dependencies and updating the threat feed. Git is needed for cloning; Node.js is optional for development tests.

### 2. Supply the trusted model artifacts

The default V2.1 model requires both files:

```text
models/
  v2_1/
    best_model.joblib
    model_metadata.json
```

These files must be obtained from the trusted project owner or your existing trained model directory. They are not assumed to be included in a Git clone. Do not load untrusted joblib files, because deserialization can execute code. Preserve the matching model and metadata together; do not change version metadata merely to bypass compatibility checks.

### 3. Set up dependencies

From the project root, run:

```powershell
powershell -ExecutionPolicy RemoteSigned -File .\setup.ps1
```

To also initialize or refresh the threat feed during setup:

```powershell
powershell -ExecutionPolicy RemoteSigned -File .\setup.ps1 -RefreshThreatFeed
```

The setup creates `.venv` if necessary, installs `requirements.txt`, checks dependency compatibility, and verifies the V2.1 model. It does not automatically install the Chrome extension or configure a Windows scheduled task.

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
- Latest confirmed full Python suite before launcher addition: 81 passed, 15 dependency deprecation warnings. The launcher adds five unit tests; the complete updated suite must be rerun before release.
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
| Model missing or incompatible | Restore the matching trusted V2.1 model and metadata; run setup. |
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

MCA research prototype under development on `research/model-v2`. Before publishing a release, verify the complete Windows launcher workflow, a clean installation with trusted V2.1 artifacts, automated tests, browser blocking and recovery, and scheduled feed updates. Confirm contributor credits and licensing with the project team before public distribution.
