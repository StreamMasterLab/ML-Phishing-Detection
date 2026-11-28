
# Machine Learning for Early Detection of Phishing Websites

## 1. Project Overview

Machine Learning for Early Detection of Phishing Websites is an MCA
research and development project designed to identify suspicious
and potentially malicious URLs using Machine Learning, Explainable
Artificial Intelligence (XAI), Threat Intelligence, and automated
browser protection.

The system analyzes URLs using a trained Random Forest model and
an updated threat intelligence database. It integrates with Google
Chrome through a browser extension to analyze supported navigation
requests before the destination website loads.

When a suspicious URL is detected, the system withholds supported
navigation and displays a security warning with an explanation
of the detected risk factors.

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
| Python | Core application development |
| Pandas | Dataset processing |
| NumPy | Numerical computation |
| Scikit-learn | Machine learning implementation |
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
    J -->|WARN| L[SHAP Explanation]
    J -->|BLOCK_CANDIDATE| M[Security Warning]
    J -->|UNABLE_TO_VERIFY| N[Navigation Withheld]
    L --> M
```

Known phishing URLs installed as browser DNR rules can also
be intercepted directly by Chrome without waiting for an
individual machine learning prediction.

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

The dataset is processed through data cleaning, exploratory
data analysis, feature engineering, and domain-aware splitting.

The original dataset does not provide collection timestamps
in its inspected columns. The assumed label definitions require
independent verification.

---

## 7. URL Features

The machine learning model uses the following 22 numerical
URL features:

| No. | Feature | Description |
|-----|---------|-------------|
| 1 | url_len | Total URL length |
| 2 | dom_len | Domain or hostname length |
| 3 | is_ip | IP address indicator |
| 4 | tld_len | Top-level domain length |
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

Individual URL features are not definitive evidence of phishing.
The model evaluates their combined patterns.

---

## 8. Machine Learning Algorithms

The following classification algorithms were implemented
and evaluated:

### Logistic Regression

Used as a baseline classification model to evaluate linear
relationships between URL features and class labels.

### Decision Tree

Used to identify nonlinear relationships and feature-based
classification rules.

### Random Forest

Used as an ensemble classification model to improve predictive
performance and reduce the limitations of individual decision trees.

### Selected Model

Random Forest was selected as the final prediction model.

The trained model is serialized using Joblib and loaded
by the backend during application startup.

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

These results represent the recorded offline evaluation.
They do not guarantee equivalent performance on current
real-world phishing websites.

The candidate threshold is experimental and has not been
approved as a production automatic-blocking threshold.

---

## 10. Hybrid Security Decision Engine

The hybrid decision engine combines machine learning predictions
with threat intelligence matching.

| Decision | Description |
|----------|-------------|
| ALLOW | No sufficient risk identified by the current engine |
| WARN | Suspicious ML score or stale threat intelligence match |
| BLOCK_CANDIDATE | Fresh known-threat match |
| UNABLE_TO_VERIFY | Security analysis could not be completed |

For supported browser navigation, the experimental extension
withholds non-ALLOW decisions.

Fresh known-threat URLs can also be installed as direct
browser-level DNR redirect rules.

An ALLOW decision does not guarantee that a website is safe.

---

## 11. Project Directory Structure

```text
Phishing_Detection/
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
│   └── best_model.joblib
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
│   └── research_paper/
│
├── logs/
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

The directory tree summarizes the principal project files.
Additional generated model artifacts, reports, and test files
may also be present.

---

## 12. System Requirements

- Windows 10 or Windows 11
- Python environment compatible with the saved model
- Anaconda Python environment
- Google Chrome with Manifest V3 support
- Visual Studio Code
- Internet connection for threat feed updates
- Available local port 8000
- Trained model and associated metadata files

The current development environment uses Anaconda Python 3.13.5.

Scikit-learn and TLDExtract versions must match the versions
recorded in the saved model metadata.

---

## 13. Installation and Initial Setup

### Step 1: Open the Project

Open the project folder in Visual Studio Code.

```powershell
cd "D:\AI_ML_Project\Phishing_Detection"
```

### Step 2: Configure Python

For the current development machine:

```powershell
$Python = "C:\Users\ANUBHAB GHOSH\anaconda3\python.exe"
```

Verify the Python installation:

```powershell
& $Python --version
```

For another computer, replace this path with the appropriate
Python executable.

### Step 3: Install Dependencies

For a new compatible Python environment:

```powershell
& $Python -m pip install -r requirements.txt
```

Ensure that model-dependent library versions match the saved
model metadata.

Skip this step if all required dependencies are already installed
and the application is working.


### Step 4: Verify or Generate Model Files

The application requires a trained machine learning model
and its associated metadata inside the `models/` directory.

#### Option A: Use the Pre-trained Model (Recommended)

If compatible trained model files are included in the
repository, users can directly start the application.

Running Jupyter notebooks or retraining the model is
not required.

#### Option B: Train the Model from Scratch

If the trained model files are unavailable, ensure that
`Dataset.csv` is available inside `data/raw/`.

Open the `notebooks/` directory and execute the notebooks
in numerical order from 01 to 07 to reproduce the complete
machine learning development workflow.

Ensure that all required model artifacts and metadata
are generated successfully before starting the backend.

Use the same Python environment for notebook execution
and backend development to avoid compatibility issues.


---

## 14. How to Start the Application

Follow these steps whenever the application needs to be started.

### Step 1: Open PowerShell

Open the VS Code terminal inside the project directory.

```powershell
cd "D:\AI_ML_Project\Phishing_Detection"
```

Configure the Python executable:

```powershell
$Python = "C:\Users\ANUBHAB GHOSH\anaconda3\python.exe"
```

### Step 2: Update Threat Intelligence

```powershell
& $Python -m scripts.update_threat_feeds --openphish
```

This command retrieves the available OpenPhish feed and updates
the local SQLite threat intelligence database.

Threat intelligence should be refreshed regularly.

The configured threat feed freshness period is 24 hours.

### Step 3: Start FastAPI Backend

```powershell
& $Python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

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
2. Navigate to chrome://extensions/.
3. Enable Developer mode.
4. Click Load unpacked if the extension is not installed.
5. Select the extension directory:

```text
D:\AI_ML_Project\Phishing_Detection\extension
```

6. Enable AI Phishing Detection.
7. Reload the extension if necessary.
8. Pin the extension to the Chrome toolbar.

### Step 6: Synchronize Threat Protection

1. Open the extension popup.
2. Verify that the backend is connected.
3. Click Refresh Threat Protection.
4. Verify the threat protection status and installed rule count.

The application is now ready for supported URL analysis
and experimental browser protection.

---

## 15. Daily Startup Commands

For an already configured development environment, only the
following terminal commands are normally required:

```powershell
cd "D:\AI_ML_Project\Phishing_Detection"

$Python = "C:\Users\ANUBHAB GHOSH\anaconda3\python.exe"

& $Python -m scripts.update_threat_feeds --openphish

& $Python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

After starting the backend, enable the Chrome extension
and refresh threat protection.

The following operations are not required during normal startup:

- Dataset preprocessing
- Feature engineering
- Jupyter Notebook execution
- Machine learning model training
- Reinstallation of existing dependencies
- Starting the local browser testing server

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

- Security decision
- Machine learning score
- Candidate decision threshold
- Selected model
- Threat intelligence match
- Threat intelligence sources
- Security explanations
- Detection latency
- Total processing latency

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

- Digit proportion
- Number of digits
- HTTPS usage as a model feature

HTTPS usage alone does not indicate that a website is malicious.

The example uses a reserved synthetic domain and is not
a real phishing website.

### Test 3: Manual URL Analysis

1. Open the Chrome extension popup.
2. Enter a URL.
3. Click Analyze.
4. Review the security decision, score, and explanations.

Do not visit real phishing websites to demonstrate the application.

---

## 18. Browser Protection Coverage

The current navigation gate contains configured DNR rules
for the following public hostnames:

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

The content script provides a fallback mechanism for supported
ordinary hyperlink clicks outside the configured navigation
gate scope.

The public hostname list defines interception coverage,
not a list of websites that are automatically trusted.

Universal browser navigation interception is not implemented.

---

## 19. Optional Local Browser Testing

The local testing server is only required when testing
the HTML pages inside tests/browser.

Open a separate PowerShell terminal:

```powershell
$Python = "C:\Users\ANUBHAB GHOSH\anaconda3\python.exe"

& $Python -m http.server 8080 --bind 127.0.0.1 --directory tests/browser
```

Example local test page:

```text
http://127.0.0.1:8080/safe_test.html
```

This server is not required for normal application startup.

---

## 20. Application Testing

Run the available automated tests:

```powershell
& $Python -m pytest tests/ -v
```

Individual API tests:

```powershell
& $Python -m pytest tests/test_api.py -v
```

Threat intelligence tests:

```powershell
& $Python -m pytest tests/test_threat_intelligence.py -v
```

### Performance Benchmark

Start the backend before executing:

```powershell
& $Python -m scripts.benchmark_performance
```

Analyze recorded benchmark results:

```powershell
& $Python -m scripts.analyze_performance
```

Selected API, threat intelligence, and browser tests were
successfully performed during development.

The final expanded browser integration test suite was skipped.
Therefore, complete end-to-end validation is not claimed.

---

## 21. How to Stop the Application

1. Disable the AI Phishing Detection Chrome extension.
2. Open the FastAPI terminal.
3. Press Ctrl + C to stop the backend.
4. Stop the local testing server if it is running.
5. Save all project files.

Disabling the experimental extension prevents its navigation
gate from interfering with supported browsing when the
backend is unavailable.

---

## 22. Troubleshooting

### Backend Not Connected

- Verify that FastAPI is running.
- Check port 8000.
- Open the /health endpoint.
- Reload the Chrome extension.

### Model Loading Error

- Verify that the saved model files exist.
- Use the correct Python environment.
- Verify Scikit-learn and TLDExtract version compatibility.
- Do not retrain the model unnecessarily.

### Threat Protection Inactive

Update the threat intelligence database:

```powershell
& $Python -m scripts.update_threat_feeds --openphish
```

Open the extension popup and refresh threat protection.

### Extension Not Working

- Verify that the extension is enabled.
- Check the extension error section.
- Reload the extension.
- Refresh previously opened website tabs.
- Verify backend connectivity.

### Website Remains on the Security Gate

- Check whether the backend is available.
- Review the displayed security decision.
- Check for temporary authorization or redirect issues.
- Disable the experimental extension if necessary.

### Python Command Not Working

Configure the correct Python executable in the current terminal:

```powershell
$Python = "C:\Users\ANUBHAB GHOSH\anaconda3\python.exe"
```

---

## 23. Research Contribution

The project investigates a hybrid phishing detection approach
combining:

1. Machine learning-based lexical URL analysis.
2. Domain-aware dataset splitting.
3. Multiple classification algorithm comparisons.
4. SHAP-based prediction explanations.
5. Updated phishing threat intelligence.
6. Automated browser navigation interception.
7. Pre-navigation security decision-making.
8. Detection and processing latency evaluation.

The research focuses on integrating predictive detection,
known-threat matching, explainability, and browser-level
security controls into a single experimental system.

These integrations represent the implemented research approach.
A claim of original scientific novelty requires literature
comparison and further experimental validation.

---

## 24. Current Limitations

- The machine learning model depends primarily on lexical
  URL features.
- Website content, visual similarity, and page behavior are
  not analyzed.
- Dataset collection dates are unavailable in the inspected data.
- Original dataset label definitions require verification.
- The model can produce false positives and false negatives.
- Detection of new real-world phishing campaigns has not
  been independently validated.
- Automatic navigation interception does not cover every
  website or browser navigation method.
- Redirect chains and concurrent navigation require
  additional validation.
- Temporary navigation authorization is experimental.
- Threat intelligence effectiveness depends on feed availability
  and freshness.
- The FastAPI backend must be available for ML-based analysis.
- The extension requires broad HTTP and HTTPS host permissions.
- The local backend does not implement production-grade
  authentication.
- Full URLs submitted for analysis may contain sensitive
  query parameters.
- Final expanded browser integration testing was skipped.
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

These items are documented as future scope and are not
part of the current completed implementation.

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
| Final Integration Testing | Skipped |
| Final Research Validation | Pending |
| Research Paper | Pending |

Total major development phases: 11

Total consolidated development steps: 35

Final implementation checkpoint:

G.4.4 - Part F.5: Content Script Synchronization

Further application development has been discontinued
at the current functional prototype stage.

---

## 27. References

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

This project is developed for academic research and educational
purposes.

The application demonstrates an experimental approach to
phishing URL detection and browser navigation protection.

It does not guarantee complete protection against phishing,
malware, or other cybersecurity threats.

Users should not rely on this application as their only
security mechanism.

---

## 29. Conclusion

Machine Learning for Early Detection of Phishing Websites
demonstrates the integration of machine learning, explainable
AI, threat intelligence, and automated browser security.

The selected Random Forest model achieved 95.75% accuracy
on the recorded held-out test dataset.

The application successfully demonstrated suspicious URL
recognition, security explanations, and navigation withholding
in selected controlled browser tests.

The completed implementation serves as a functional MCA
research prototype with documented limitations and opportunities
for future research.
