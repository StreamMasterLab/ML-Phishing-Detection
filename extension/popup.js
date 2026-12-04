const backendStatus = document.getElementById(
    "backend-status"
);

const urlInput = document.getElementById(
    "url-input"
);

const analyzeButton = document.getElementById(
    "analyze-btn"
);

const currentTabButton = document.getElementById(
    "current-tab-btn"
);

const resultSection = document.getElementById(
    "result"
);

const errorMessage = document.getElementById(
    "error-message"
);


async function checkBackend() {

    try {

        const response = await chrome.runtime.sendMessage({

            type: "CHECK_BACKEND"
        });

        if (
            !response?.success ||
            response.data.status !== "healthy"
        ) {

            throw new Error("Backend unavailable");
        }

        backendStatus.textContent =
            `Backend connected - ${SecurityPresentation.model(response.data)}`;

        backendStatus.className =
            "status connected";

    } catch (error) {

        backendStatus.textContent =
            "Backend unavailable. Start FastAPI.";

        backendStatus.className =
            "status disconnected";
    }
}


async function getCurrentWebsite() {

    try {

        const [tab] = await chrome.tabs.query({

            active: true,

            currentWindow: true
        });

        if (
            !tab?.url ||
            !/^https?:\/\//i.test(tab.url)
        ) {

            throw new Error(
                "Current website is not supported."
            );
        }

        urlInput.value = tab.url;

        errorMessage.textContent = "";

    } catch (error) {

        errorMessage.textContent = error.message;
    }
}


function displayResult(data) {

    resultSection.hidden = false;

    resultSection.className = "";

    const decisionElement = document.getElementById(
        "decision"
    );

    switch (data.decision) {

        case "ALLOW":

            decisionElement.textContent =
                "No Warning Evidence";

            resultSection.classList.add("allow");

            break;


        case "WARN":

            decisionElement.textContent =
                data.evidence_type === "ml_only" ? "Uncertain ML Warning" : "Security Warning";

            resultSection.classList.add("warn");

            break;


        case "BLOCK_CANDIDATE":

            decisionElement.textContent =
                "Known Threat — Block Candidate";

            resultSection.classList.add("block");

            break;


        default:

            decisionElement.textContent =
                "Unable to Verify";

            resultSection.classList.add("warn");
    }


    document.getElementById("message").textContent =
        data.message;


    document.getElementById("ml-score").textContent =
        Number.isFinite(data.ml_score)
            ? `${(data.ml_score * 100).toFixed(2)}%`
            : "Unavailable";


    document.getElementById("threat-status").textContent =
        data.fresh_threat_match === true
            ? "Fresh match"
            : data.known_threat === true
                ? "Stale match"
                : data.known_threat === false
                    ? "No match"
                    : "Unavailable";


    document.getElementById("latency").textContent =
        Number.isFinite(data.total_latency_ms)
            ? `${data.total_latency_ms.toFixed(2)} ms`
            : "Unavailable";


    SecurityPresentation.render(data, "reasons");
}


async function analyzeURL() {

    const url = urlInput.value.trim();

    errorMessage.textContent = "";

    resultSection.hidden = true;

    if (!url) {

        errorMessage.textContent =
            "Please enter a website URL.";

        return;
    }


    analyzeButton.disabled = true;

    analyzeButton.textContent = "Analyzing...";


    try {

        const response = await chrome.runtime.sendMessage({

            type: "ANALYZE_URL",

            url: url
        });

        if (!response?.success) {

            throw new Error(
                response?.error || "Analysis failed"
            );
        }

        displayResult(response.data);

    } catch (error) {

        errorMessage.textContent =
            `Unable to verify URL: ${error.message}`;

    } finally {

        analyzeButton.disabled = false;

        analyzeButton.textContent = "Analyze URL";
    }
}


currentTabButton.addEventListener(
    "click",
    getCurrentWebsite
);

analyzeButton.addEventListener(
    "click",
    analyzeURL
);

checkBackend();

const syncRulesButton = document.getElementById(
    "sync-rules-btn"
);


function formatDate(value) {

    if (!value) {
        return "--";
    }

    const date = new Date(value);

    return Number.isNaN(date.getTime())
        ? "--"
        : date.toLocaleString();
}


function displayProtectionStatus(data) {

    const statusElement = document.getElementById(
        "protection-status"
    );

    const labels = {

        active: "Threat rules active",

        expired: "Threat rules expired",

        sync_failed: "Synchronization failed",

        no_fresh_feed: "No fresh threat feed",

        no_supported_rules: "No supported rules",

        not_initialized: "Not initialized"
    };

    statusElement.textContent =
        labels[data.status] || "Status unavailable";

    statusElement.className = "status " + (
        data.status === "active" ? "connected" :
        ["expired", "sync_failed", "no_fresh_feed", "no_supported_rules"].includes(data.status)
            ? "degraded" : "disconnected"
    );


    document.getElementById("rule-count")
        .textContent = Number.isInteger(data.installedRules) ? data.installedRules : "—";


    document.getElementById("last-sync")
        .textContent = formatDate(data.lastSync);


    document.getElementById("feed-expiry")
        .textContent = formatDate(data.expiresAt);

    document.getElementById("feed-sources").textContent =
        Array.isArray(data.freshSources) && data.freshSources.length
            ? data.freshSources.join(", ") : "—";
}


function showProtectionUnavailable(message) {
    const status = document.getElementById("protection-status");
    status.textContent = message;
    status.className = "status disconnected";
    for (const id of ["rule-count", "last-sync", "feed-expiry", "feed-sources"]) {
        document.getElementById(id).textContent = "—";
    }
}

async function loadProtectionStatus() {

    syncRulesButton.disabled = true;
    try {

        const response =
            await chrome.runtime.sendMessage({

                type: "GET_PROTECTION_STATUS"
            });

        if (!response?.success) {

            throw new Error(
                "Protection status unavailable"
            );
        }

        displayProtectionStatus(response.data);

    } catch {

        showProtectionUnavailable("Status unavailable");
    } finally {
        syncRulesButton.disabled = false;
    }
}


async function refreshThreatProtection() {

    syncRulesButton.disabled = true;

    syncRulesButton.textContent =
        "Synchronizing...";

    try {

        const response =
            await chrome.runtime.sendMessage({

                type: "SYNC_THREAT_RULES"
            });

        if (!response?.success) {

            throw new Error(
                "Synchronization failed"
            );
        }

        displayProtectionStatus(response.data);

    } catch {

        showProtectionUnavailable("Synchronization failed");

    } finally {

        syncRulesButton.disabled = false;

        syncRulesButton.textContent =
            "Refresh Threat Protection";
    }
}


syncRulesButton.addEventListener(

    "click",

    refreshThreatProtection
);


loadProtectionStatus();