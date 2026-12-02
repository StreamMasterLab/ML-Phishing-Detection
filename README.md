# Machine Learning for Early Detection of Phishing Websites

## 1. Project Overview

Machine Learning for Early Detection of Phishing Websites is an MCA research and development project designed to identify suspicious and potentially malicious URLs using Machine Learning, Explainable Artificial Intelligence (XAI), Threat Intelligence, and automated browser protection.

The system analyzes URLs using a trained Random Forest model and an updated threat intelligence database. It integrates with Google Chrome through a browser extension to analyze supported navigation requests before the destination website loads.

When a suspicious URL is detected, the system withholds supported navigation and displays a security warning with an explanation of the detected risk factors.

The application is developed as a functional research prototype.

---

## 2. Project Objectives

- Detect potentially suspicious and phishing URLs.
- Perform URL analysis without requiring destination page content.
- Compare multiple machine learning classification algorithms.
- Identify suspicious URL patterns using numerical features.
- Integrate updated phishing threat intelligence.
- Explain machine learning predictions using SHAP.
- Automate URL analysis through a Chrome extension.
- Prevent suspicious navigation within the supported browser scope.
- Display meaningful security warnings to users.
- Evaluate detection accuracy and prediction latency.

---

## 3. Key Features

### Machine Learning-Based Detection

- URL classification using trained machine learning models.
- Extraction of 22 numerical URL features.
- Random Forest-based risk prediction.
- Configurable model decision threshold.
- Detection of suspicious lexical URL patterns.
- Pre-trained model availability.

### Explainable Artificial Intelligence

- SHAP-based prediction explanations.
- Identification of influential URL features.
- Display of individual feature contributions.
- Human-readable security explanations.

### Threat Intelligence

- OpenPhish threat feed integration.
- SQLite-based threat intelligence database.
- Exact URL matching against known phishing URLs.
- Threat feed freshness verification.
- Automatic browser threat rule synchronization.
- Removal of expired threat rules.

### Hybrid Detection Engine

- Combines machine learning and threat intelligence.
- Generates security decisions using multiple detection mechanisms.
- Provides model scores and security explanations.
- Handles unavailable or failed security analysis.

### Chrome Browser Extension

- Manual URL analysis.
- Current-tab URL analysis.
- Automatic interception of supported hyperlink clicks.
- Declarative Net Request (DNR) integration.
- Pre-navigation security gate.
- Temporary navigation authorization.
- Suspicious website warning interface.
- Known phishing URL blocking.
- Automatic threat protection synchronization.
- Backend connectivity monitoring.

---

## 4. Technologies Used

| Technology | Purpose |
|------------|---------|
| Python 3.13.5 | Core application development |
| Pandas | Dataset processing |
| NumPy | Numerical computation |
| Scikit-learn | Machine learning implementation |
| SciPy | Scientific computation |
| Matplotlib | Data visualization |
| Seaborn | Exploratory data analysis |
| SHAP | Explainable AI |
| Joblib | Model serialization |
| TLDExtract | Domain and URL feature extraction |
| FastAPI | REST API development |
| Uvicorn | Backend application server |
| Pydantic | API request and response validation |
| SQLite | Threat intelligence database |
| Requests | Threat feed retrieval |
| JavaScript | Chrome extension development |
| HTML5 | User interface structure |
| CSS3 | User interface styling |
| Chrome Manifest V3 | Browser extension architecture |
| Chrome DNR API | Browser navigation control |
| OpenPhish | Phishing threat intelligence |
| Pytest | Application testing |
| Jupyter Notebook | ML experimentation |
| VS Code | Development environment |
| Git | Version control |
| GitHub | Source code hosting |

---

## 5. System Architecture

```mermaid
flowchart TD
    A[User Enters or Clicks URL] --> B[Chrome Extension]
    B --> C[Navigation Interception]
    C --> D[FastAPI Backend]
    D --> E[URL Validation]
    E --> F[Feature Extraction]
    E --> G[Threat Intelligence Database]
    F --> H[Random Forest Model]
    H --> I[Hybrid Decision Engine]
    G --> I
    I --> J{Security Decision}
    J -->|ALLOW| K[Authorized Navigation]
    J -->|WARN| L[SHAP Explanation When Available]
    J -->|BLOCK_CANDIDATE| M[Security Warning]
    J -->|UNABLE_TO_VERIFY| N[Navigation Withheld]
    L --> M
```

Known phishing URLs installed as browser DNR rules can also be intercepted directly by Chrome without waiting for an individual machine learning prediction.

---

## 6. Dataset Information

| Property | Description |
|----------|-------------|
| Dataset file | Dataset.csv |
| Original records | 116,600 |
| Original columns | 26 |
| Duplicate records identified | 1,369 |
| Records after duplicate removal | 115,231 |
| Numerical model features | 22 |
| Classification type | Binary classification |
| Assumed label 0 | Legitimate URL |
| Assumed label 1 | Phishing URL |

The dataset is processed through data cleaning, exploratory data analysis, feature engineering, and domain-aware splitting.

The original dataset does not provide collection timestamps in its inspected columns. The assumed label definitions require independent verification.

The training dataset is not required for normal application installation or startup because the repository includes the pre-trained model.

---

## 7. URL Features

The machine learning model uses the following 22 numerical URL features:

| No. | Feature | Description |
|-----|---------|-------------|
| 1 | url_len | Total URL length |
| 2 | dom_len | Domain or hostname length |
| 3 | is_ip | IP address indicator |
| 4 | tld_len | Public suffix length |
| 5 | subdom_cnt | Number of subdomains |
| 6 | letter_cnt | Number of alphabetic characters |
| 7 | digit_cnt | Number of numerical characters |
| 8 | special_cnt | Number of special characters |
| 9 | eq_cnt | Number of equal signs |
| 10 | qm_cnt | Number of question marks |
| 11 | amp_cnt | Number of ampersands |
| 12 | dot_cnt | Number of dots |
| 13 | dash_cnt | Number of hyphens |
| 14 | under_cnt | Number of underscores |
| 15 | letter_ratio | Alphabetic character proportion |
| 16 | digit_ratio | Numerical character proportion |
| 17 | spec_ratio | Special character proportion |
| 18 | is_https | HTTPS usage indicator |
| 19 | slash_cnt | Number of slashes |
| 20 | entropy | Shannon entropy of URL characters |
| 21 | path_len | URL path length |
| 22 | query_len | URL query length |

Individual URL features are not definitive evidence of phishing. The model evaluates their combined patterns.

---

## 8. Machine Learning Algorithms

The following classification algorithms were implemented and evaluated:

### Logistic Regression

Used as a baseline classification model to evaluate linear relationships between URL features and class labels.

### Decision Tree

Used to identify nonlinear relationships and feature-based classification rules.

### Random Forest

Used as an ensemble classification model to improve predictive performance and reduce the limitations of individual decision trees.

### Selected Model

Random Forest was selected as the final prediction model.

The trained model is serialized using Joblib and loaded by the backend during application startup.

### Pre-trained Model Availability

The repository includes the following required model artifacts:

| File | Purpose |
|------|---------|
| `models/best_model.joblib` | Pre-trained Random Forest model |
| `models/model_metadata.json` | Model configuration, feature information, dependency versions, thresholds, and evaluation metrics |

The trained model is approximately 43.64 MB.

**Users do not need to download the training dataset, execute Jupyter notebooks, or retrain the machine learning model to run the application.**

Jupyter notebooks are provided for academic research, experimentation, model evaluation, and optional future retraining.

Only load serialized model files from trusted sources.

---

## 9. Model Performance

The following results were recorded on the held-out test dataset.

| Evaluation Metric | Result |
|-------------------|--------|
| Accuracy | 95.75% |
| Precision | 83.58% |
| Recall | 76.37% |
| F1 Score | 79.82% |
| Specificity | 98.15% |
| ROC-AUC | 97.93% |
| Average Precision | 89.58% |
| False Positive Rate | 1.85% |
| False Negative Rate | 23.63% |
| Candidate Decision Threshold | 0.63 |

### Confusion Matrix

| Actual / Predicted | Negative | Positive |
|--------------------|----------|----------|
| Negative | 14,465 | 273 |
| Positive | 430 | 1,390 |

### Prediction Pipeline Latency

| Metric | Recorded Result |
|--------|-----------------|
| Mean | 56.897 ms |
| Median | 42.592 ms |
| 95th Percentile | 141.338 ms |
| Maximum | 468.285 ms |

These results represent the recorded offline evaluation. They do not guarantee equivalent performance on current real-world phishing websites.

The candidate threshold is experimental and has not been approved as a production automatic-blocking threshold.

---

## 10. Hybrid Security Decision Engine

The hybrid decision engine combines machine learning predictions with threat intelligence matching.

| Decision | Description |
|----------|-------------|
| ALLOW | No sufficient risk identified by the current engine |
| WARN | Suspicious ML score or stale threat intelligence match |
| BLOCK_CANDIDATE | Fresh known-threat match |
| UNABLE_TO_VERIFY | Security analysis could not be completed |

For supported browser navigation, the experimental extension withholds non-ALLOW decisions.

Fresh known-threat URLs can also be installed as direct browser-level DNR redirect rules.

An ALLOW decision does not guarantee that a website is safe.

---

## 11. Project Directory Structure

```text
ML-Phishing-Detection/
│
├── data/
│   ├── raw/
│   │   └── Dataset.csv
│   ├── processed/
│   └── external/
│       └── threat_database/
│           └── threats.db
│
├── notebooks/
│   ├── 01_data_understanding.ipynb
│   ├── 02_data_preprocessing.ipynb
│   ├── 03_eda.ipynb
│   ├── 04_feature_engineering.ipynb
│   ├── 05_model_training.ipynb
│   ├── 06_model_evaluation.ipynb
│   └── 07_explainable_ai.ipynb
│
├── src/
│   ├── __init__.py
│   ├── preprocessing.py
│   ├── feature_extraction.py
│   ├── train_model.py
│   ├── predict.py
│   ├── threat_intelligence.py
│   ├── explainability.py
│   ├── decision_engine.py
│   ├── threat_rules.py
│   └── warmup.py
│
├── models/
│   ├── best_model.joblib
│   └── model_metadata.json
│
├── backend/
│   ├── __init__.py
│   ├── main.py
│   ├── schemas.py
│   └── config.py
│
├── extension/
│   ├── manifest.json
│   ├── background.js
│   ├── content.js
│   ├── popup.html
│   ├── popup.js
│   ├── checking.html
│   ├── checking.js
│   ├── blocked.html
│   ├── blocked.js
│   ├── style.css
│   ├── rules.json
│   ├── threat_rules.js
│   ├── threat_blocked.html
│   ├── threat_blocked.css
│   ├── threat_blocked.js
│   ├── navigation_gate.html
│   ├── navigation_gate.css
│   ├── navigation_gate.js
│   ├── navigation_authorization.js
│   ├── navigation_rules.js
│   ├── url_validator.js
│   └── icons/
│
├── scripts/
│   ├── __init__.py
│   ├── update_threat_feeds.py
│   ├── update_threats.ps1
│   ├── test_hybrid_engine.py
│   ├── benchmark_performance.py
│   └── analyze_performance.py
│
├── tests/
│   ├── test_features.py
│   ├── test_model.py
│   ├── test_api.py
│   ├── test_threat_intelligence.py
│   ├── test_threat_feeds.py
│   ├── test_decision_engine.py
│   ├── test_threat_rules.py
│   └── browser/
│
├── reports/
│   ├── figures/
│   ├── metrics/
│   │   └── threat_feed_summary.json
│   └── research_paper/
│
├── logs/
│   └── threat_updates.log
│
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

The directory tree summarizes the principal project files.

Local datasets, generated threat databases, logs, virtual environments, and additional model artifacts may not be included in a fresh GitHub clone.

The required pre-trained model and associated metadata are included in the repository.

### Application Logging

The `logs/` directory stores threat intelligence update history, including:

- Threat feed download timestamps.
- HTTP response status codes.
- Downloaded URL counts.
- Successful database updates.
- Failed update attempts.
- Error messages and debugging information.

The `threat_updates.log` file provides historical information for application monitoring, troubleshooting, and research documentation.

Generated log files are excluded from GitHub through `.gitignore`.

The `reports/metrics/threat_feed_summary.json` file is updated when the threat intelligence update script is executed.

---

## 12. System Requirements

- Windows 10 or Windows 11.
- Python 3.13.5 (tested and recommended).
- Git.
- Google Chrome with Manifest V3 support.
- Visual Studio Code or another code editor (optional).
- Internet connection for dependency installation and threat feed updates.
- Available local port 8000.

Anaconda is not mandatory. A compatible standard Python installation can be used, although the verified Python interpreter was obtained from an Anaconda installation.

The application has been successfully tested on Windows using Python 3.13.5 and an independent virtual environment.

All direct dependency versions are pinned in `requirements.txt`.

### Important Dependency Versions

| Library | Version |
|---------|---------|
| Scikit-learn | 1.6.1 |
| TLDExtract | 5.1.2 |
| SHAP | 0.54.1 |
| NumPy | 2.1.3 |
| Pandas | 2.2.3 |
| Joblib | 1.4.2 |
| SciPy | 1.15.3 |

Other Python versions and operating systems have not been independently verified.

---

## 13. Installation and Initial Setup

The following instructions allow a new user to install the application directly from GitHub without training the machine learning model.

### Step 1: Clone the Repository

Open PowerShell and execute:

```powershell
git clone https://github.com/StreamMasterLab/ML-Phishing-Detection.git
```

Enter the downloaded project directory:

```powershell
cd ML-Phishing-Detection
```

### Step 2: Verify Python

```powershell
python --version
```

Recommended version:

```text
Python 3.13.5
```

Ensure that the Python command points to the compatible Python installation before creating the virtual environment.

If another Python version is displayed, configure the correct Python executable before proceeding.

### Step 3: Create a Virtual Environment

```powershell
python -m venv .venv
```

Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell prevents script execution, execute:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

Then activate the virtual environment again.

### Step 4: Install Dependencies

```powershell
python -m pip install -r requirements.txt
```

All direct dependency versions are pinned to the versions used in the tested development environment.

Verify the installed dependencies:

```powershell
python -m pip check
```

Expected output:

```text
No broken requirements found.
```

### Step 5: Verify Pre-trained Model Files

```powershell
Get-ChildItem models -File
```

The following files should be available:

```text
best_model.joblib
model_metadata.json
```

Both files are already included in the GitHub repository.

### Step 6: Model Training Requirements

#### Option A: Use the Pre-trained Model (Recommended)

The application can be started directly using the included model files.

The following operations are not required:

- Downloading the training dataset.
- Executing Jupyter notebooks.
- Dataset preprocessing.
- Feature engineering for training.
- Machine learning model training.
- Generating model metadata again.

Proceed directly to Section 14.

#### Option B: Optional Model Retraining

This option is intended only for researchers who want to reproduce or modify the machine learning training process.

Obtain the appropriate dataset and place it inside:

```text
data/raw/Dataset.csv
```

Open the `notebooks/` directory and execute the notebooks in numerical order from 01 to 07 to reproduce the complete machine learning research workflow.

Ensure that all required model artifacts and metadata are generated successfully before starting the backend.

Use the same compatible Python environment for notebook execution and backend development.

---

## 14. How to Start the Application

Follow these steps whenever the application needs to be started.

### Step 1: Open PowerShell

Open the terminal inside the cloned project directory.

Ensure that the initial installation described in Section 13 has been completed.

Activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Ensure that the virtual environment was created using Python 3.13.5 and contains the pinned dependencies specified in `requirements.txt`.

Verify the environment if necessary:

```powershell
python --version
```

```powershell
python -c "import sklearn; print(sklearn.__version__)"
```

Expected versions:

| Component | Expected Version |
|-----------|------------------|
| Python | 3.13.5 |
| Scikit-learn | 1.6.1 |

If an incompatible version is installed, configure a compatible virtual environment before starting the application.

Refer to Section 22 for environment compatibility troubleshooting.

### Step 2: Update Threat Intelligence

```powershell
python -m scripts.update_threat_feeds --openphish
```

This command retrieves the available OpenPhish feed and updates the local SQLite threat intelligence database.

Threat intelligence should be refreshed regularly.

The configured threat feed freshness period is 24 hours.

Threat intelligence update history is recorded in:

```text
logs/threat_updates.log
```

Verify that the feed update completes successfully before relying on fresh threat intelligence protection.

### Step 3: Start FastAPI Backend

```powershell
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

During startup, the backend loads the pre-trained Random Forest model, initializes the hybrid detection engine, and performs model and SHAP warmup.

Expected startup output:

```text
INFO: Started server process
INFO: Waiting for application startup.
INFO: Application startup complete.
INFO: Uvicorn running on http://127.0.0.1:8000
```

Keep the terminal running while using the application.

### Step 4: Verify Backend Connectivity

Open the following address:

```text
http://127.0.0.1:8000/health
```

FastAPI interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

### Step 5: Install or Enable Chrome Extension

1. Open Google Chrome.
2. Navigate to `chrome://extensions/`.
3. Enable Developer mode.
4. Click Load unpacked if the extension is not installed.
5. Select the `extension` directory inside the cloned project.

```text
ML-Phishing-Detection/extension/
```

6. Enable AI Phishing Detection.
7. Reload the extension if necessary.
8. Pin the extension to the Chrome toolbar.

### Step 6: Synchronize Threat Protection

1. Open the extension popup.
2. Verify that the backend is connected.
3. Click the threat protection refresh button.
4. Verify the threat protection status and installed rule count.

The application is now ready for supported URL analysis and experimental browser protection.

---

## 15. Daily Startup Commands

After completing the initial installation, users do not need to reinstall the dependencies.

Open PowerShell inside the project directory and execute:

```powershell
.\.venv\Scripts\Activate.ps1

python -m scripts.update_threat_feeds --openphish

python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

After starting the backend, enable the Chrome extension and refresh threat protection.

The following operations are not required during normal startup:

- Dataset downloading.
- Dataset preprocessing.
- Feature engineering for model training.
- Jupyter Notebook execution.
- Machine learning model training.
- Reinstallation of existing dependencies.
- Starting the local browser testing server.

---

## 16. API Endpoints

Base URL:

```text
http://127.0.0.1:8000
```

| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | / | Application information |
| GET | /health | Backend health status |
| POST | /predict | URL security analysis |
| GET | /model-info | Model information |
| GET | /threat-status | Threat database status |
| GET | /threat-rules | Fresh browser threat rules |
| GET | /warmup-status | Model warmup information |
| GET | /docs | Interactive API documentation |

### Example Prediction Request

```json
{
    "url": "https://example.com/"
}
```

### Example PowerShell API Request

```powershell
$Body = @{
    url = "https://example.com/"
} | ConvertTo-Json

Invoke-RestMethod `
    -Uri "http://127.0.0.1:8000/predict" `
    -Method Post `
    -ContentType "application/json" `
    -Body $Body
```

The API returns information including:

- Security decision.
- Machine learning score.
- Candidate decision threshold.
- Selected model.
- Threat intelligence match.
- Threat intelligence sources.
- Security explanations.
- Detection latency.
- Total processing latency.

---

## 17. Application Demonstration

### Test 1: Legitimate Website

```text
https://www.google.com/
```

Expected behavior:

- URL interception within the configured DNR scope.
- Automatic security analysis.
- Navigation continues if approved by the security engine.

### Test 2: Synthetic Suspicious URL

```text
https://secure-login.example.test/account/verify?id=123456
```

Previously observed result:

| Property | Result |
|----------|--------|
| Model score | 86.94% |
| Candidate threshold | 63% |
| Decision | WARN |
| Known threat match | False |
| Navigation | Withheld in the tested browser flow |

SHAP explanations identified influential features including:

- Digit proportion.
- Number of digits.
- HTTPS usage as a model feature.

HTTPS usage alone does not indicate that a website is malicious.

The example uses a reserved synthetic domain and is not a real phishing website.

### Test 3: Manual URL Analysis

1. Open the Chrome extension popup.
2. Enter a URL.
3. Click Analyze.
4. Review the security decision, score, and explanations.

Do not visit real phishing websites to demonstrate the application.

---

## 18. Browser Protection Coverage

The current navigation gate contains configured DNR rules for the following public hostnames:

- www.google.com
- www.python.org
- github.com
- www.wikipedia.org
- en.wikipedia.org
- www.microsoft.com
- stackoverflow.com
- example.com

Additional rules cover:

- Controlled synthetic test URLs.
- The configured local safe testing page.
- Fresh known phishing URLs installed from threat intelligence.

The content script provides a fallback mechanism for supported ordinary hyperlink clicks outside the configured navigation gate scope.

The public hostname list defines interception coverage, not a list of websites that are automatically trusted.

Universal browser navigation interception is not implemented.

---

## 19. Optional Local Browser Testing

The local testing server is only required when testing the HTML pages inside `tests/browser`.

Open a separate PowerShell terminal inside the project directory:

```powershell
.\.venv\Scripts\Activate.ps1

python -m http.server 8080 --bind 127.0.0.1 --directory tests/browser
```

Example local test page:

```text
http://127.0.0.1:8080/safe_test.html
```

This server is not required for normal application startup.

---

## 20. Application Testing

Activate the virtual environment before running the following commands.

Run the available automated tests:

```powershell
python -m pytest tests/ -v
```

Individual API tests:

```powershell
python -m pytest tests/test_api.py -v
```

Threat intelligence tests:

```powershell
python -m pytest tests/test_threat_intelligence.py -v
```

Some research-oriented tests may require additional local data or generated artifacts.

### Performance Benchmark

Start the backend before executing:

```powershell
python -m scripts.benchmark_performance
```

Analyze recorded benchmark results:

```powershell
python -m scripts.analyze_performance
```

Selected API, threat intelligence, and browser tests were successfully performed during development.

### Independent Installation Verification

The application was independently installed and tested using a fresh GitHub repository clone on Windows with Python 3.13.5.

The verification included:

| Verification Component | Status |
|------------------------|--------|
| Fresh GitHub repository clone | Successful |
| Pre-trained model download | Successful |
| Model metadata availability | Successful |
| Independent virtual environment creation | Successful |
| Dependency installation | Successful |
| Random Forest model loading | Successful |
| FastAPI backend startup | Successful |
| SHAP warmup | Successful |
| Backend health verification | Successful |
| Threat intelligence synchronization | Reported working |
| Chrome extension integration | Reported working |
| Supported browser navigation protection | Reported working |

The application was tested without:

- Downloading the training dataset.
- Executing Jupyter notebooks.
- Retraining the machine learning model.
- Copying files from the original development project.

This confirms that direct installation using the pre-trained model works in the tested Windows environment.

The final expanded browser integration test suite was skipped. Therefore, complete end-to-end validation is not claimed.

---

## 21. How to Stop the Application

1. Disable the AI Phishing Detection Chrome extension.
2. Open the FastAPI terminal.
3. Press Ctrl + C to stop the backend.
4. Stop the local testing server if it is running.
5. Deactivate the virtual environment if required.

```powershell
deactivate
```

Disabling the experimental extension prevents its navigation gate from interfering with supported browsing when the backend is unavailable.

---

## 22. Troubleshooting

### Backend Not Connected

- Verify that FastAPI is running.
- Check port 8000.
- Open the `/health` endpoint.
- Reload the Chrome extension.

### Model Loading Error

- Verify that both saved model files exist.
- Use the correct Python environment.
- Verify Scikit-learn and TLDExtract version compatibility.
- Ensure that the pinned dependencies are installed.
- Do not retrain the model unnecessarily.

Required model files:

```text
models/best_model.joblib
models/model_metadata.json
```

### Scikit-learn Version Mismatch

The pre-trained model requires Scikit-learn 1.6.1.

An incompatible Scikit-learn version can prevent the backend from starting.

Verify the installed version:

```powershell
python -c "import sklearn; print(sklearn.__version__)"
```

Expected output:

```text
1.6.1
```

If an incompatible version is installed, recreate the virtual environment using Python 3.13.5 and install the pinned dependencies from `requirements.txt`.

### Recreating an Incompatible Virtual Environment

This procedure is only required when an existing virtual environment is incompatible or damaged.

Stop the backend and deactivate the existing virtual environment:

```powershell
deactivate
```

Ensure that the terminal is inside the project directory.

Rename the incompatible virtual environment to preserve it temporarily:

```powershell
Rename-Item .\.venv .venv_backup
```

Ensure that `.venv_backup` does not already exist before executing this command.

Verify that the Python executable points to Python 3.13.5:

```powershell
python --version
```

If a different version is displayed, select the correct Python installation before continuing.

Create a new virtual environment:

```powershell
python -m venv .venv
```

Activate the new environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the required dependencies:

```powershell
python -m pip install -r requirements.txt
```

Verify the environment:

```powershell
python --version
python -c "import sklearn; print(sklearn.__version__)"
python -m pip check
```

Expected results:

| Component | Expected Result |
|-----------|-----------------|
| Python | 3.13.5 |
| Scikit-learn | 1.6.1 |
| Dependency validation | No broken requirements found |

Start the backend and verify its health endpoint before removing the backup environment.

After confirming that the application works correctly, the backup environment can be deleted:

```powershell
Remove-Item -Recurse -Force .\.venv_backup
```

The virtual environment is excluded from GitHub through `.gitignore`.

Do not upload the backup environment to GitHub.

Recreating the virtual environment does not require model retraining or application code modification.

Do not modify the model metadata or bypass the environment compatibility checks.

### Dependency Installation Error

Verify the Python version:

```powershell
python --version
```

Use the recommended Python 3.13.5 environment.

Verify the installed dependencies:

```powershell
python -m pip check
```

Avoid upgrading model-dependent libraries without checking compatibility.

### Threat Protection Inactive

Update the threat intelligence database:

```powershell
python -m scripts.update_threat_feeds --openphish
```

Open the extension popup and refresh threat protection.

If the update fails, inspect the threat intelligence log:

```powershell
Get-Content .\logs\threat_updates.log -Tail 30
```

Check internet connectivity, HTTP response codes, and the reported error messages.

### Extension Not Working

- Verify that the extension is enabled.
- Check the extension error section.
- Reload the extension.
- Refresh previously opened website tabs.
- Verify backend connectivity.
- Ensure that multiple copies of the extension are not active simultaneously.

### Website Remains on the Security Gate

- Check whether the backend is available.
- Review the displayed security decision.
- Check for temporary authorization or redirect issues.
- Disable the experimental extension if necessary.

### Python Command Not Working

Ensure Python is installed and available in the system PATH.

From the cloned project directory, activate the virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Verify the Python version:

```powershell
python --version
```

---

## 23. Research Contribution

The project investigates a hybrid phishing detection approach combining:

1. Machine learning-based lexical URL analysis.
2. Domain-aware dataset splitting.
3. Multiple classification algorithm comparisons.
4. SHAP-based prediction explanations.
5. Updated phishing threat intelligence.
6. Automated browser navigation interception.
7. Pre-navigation security decision-making.
8. Detection and processing latency evaluation.
9. Reproducible application installation.

The research focuses on integrating predictive detection, known-threat matching, explainability, and browser-level security controls into a single experimental system.

These integrations represent the implemented research approach.

A claim of original scientific novelty requires literature comparison and further experimental validation.

---

## 24. Current Limitations

- The machine learning model depends primarily on lexical URL features.
- Website content, visual similarity, and page behavior are not analyzed.
- Dataset collection dates are unavailable in the inspected data.
- Original dataset label definitions require verification.
- The model can produce false positives and false negatives.
- Detection of new real-world phishing campaigns has not been independently validated.
- Automatic navigation interception does not cover every website or browser navigation method.
- Redirect chains and concurrent navigation require additional validation.
- Temporary navigation authorization is experimental.
- Threat intelligence effectiveness depends on feed availability and freshness.
- The FastAPI backend must be available for ML-based analysis.
- The extension requires broad HTTP and HTTPS host permissions.
- The local backend does not implement production-grade authentication.
- Full URLs submitted for analysis may contain sensitive query parameters.
- Final expanded browser integration testing was skipped.
- Cross-platform compatibility has not been independently verified.
- The application is not a production-ready security product.

---

## 25. Future Scope

Potential future research directions include:

- Validation using recent phishing datasets.
- Temporal generalization evaluation.
- Improved detection of previously unseen phishing campaigns.
- Content-based and visual phishing detection.
- Broader browser navigation coverage.
- Improved navigation loop and concurrency handling.
- Additional threat intelligence sources.
- Model calibration and threshold validation.
- Concept drift detection.
- Production-grade API security.
- Cross-browser extension support.
- Comprehensive real-world performance evaluation.

These items are documented as future scope and are not part of the current completed implementation.

---

## 26. Development Status

| Development Phase | Status |
|-------------------|--------|
| Project Setup | Completed |
| Dataset Preparation | Completed |
| Feature Engineering | Completed |
| Machine Learning Training | Completed |
| Model Evaluation | Completed |
| Explainable AI | Implemented |
| Threat Intelligence | Implemented |
| Hybrid Detection Engine | Implemented |
| FastAPI Backend | Implemented |
| Chrome Extension | Implemented |
| Advanced Browser Protection | Implemented within limited scope |
| Threat Intelligence Logging | Implemented |
| Pre-trained Model Availability | Completed |
| Dependency Version Configuration | Completed |
| GitHub Repository Setup | Completed |
| Independent Installation | Successfully tested on Windows |
| Final Expanded Integration Testing | Skipped |
| Final Research Validation | Pending |
| Research Paper | Pending |

Total major development phases: 11

Total consolidated development steps: 35

Final implementation checkpoint:

G.4.4 - Part F.5: Content Script Synchronization

The current development phase has been completed, resulting in a functional research prototype.

Further enhancements and experimental validation are documented under Future Scope.

The application is available for direct installation using the included pre-trained model.

---

## 27. References

### Repository

https://github.com/StreamMasterLab/ML-Phishing-Detection

### Technical Documentation

- Scikit-learn Documentation:  
  https://scikit-learn.org/

- SHAP Documentation:  
  https://shap.readthedocs.io/

- FastAPI Documentation:  
  https://fastapi.tiangolo.com/

- Chrome Extension Documentation:  
  https://developer.chrome.com/docs/extensions/

- Chrome Declarative Net Request API:  
  https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest

- OpenPhish:  
  https://openphish.com/

- SQLite:  
  https://www.sqlite.org/

- Python:  
  https://www.python.org/

---

## 28. Disclaimer

This project is developed for academic research and educational purposes.

The application demonstrates an experimental approach to phishing URL detection and browser navigation protection.

It does not guarantee complete protection against phishing, malware, or other cybersecurity threats.

Users should not rely on this application as their only security mechanism.

---

## 29. Conclusion

Machine Learning for Early Detection of Phishing Websites demonstrates the integration of machine learning, explainable AI, threat intelligence, and automated browser security.

The selected Random Forest model achieved 95.75% accuracy on the recorded held-out test dataset.

The application successfully demonstrated suspicious URL recognition, security explanations, and navigation withholding in selected controlled browser tests.

The threat intelligence logging mechanism provides historical information about feed updates, successful database operations, and update failures.

Independent installation testing confirmed that the application can be installed and started using the included pre-trained model without downloading the training dataset, executing Jupyter notebooks, or retraining the model.

The completed implementation serves as a functional MCA research prototype with documented limitations and opportunities for future research.