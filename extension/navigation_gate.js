
"use strict";

// ==========================================
// CONFIGURATION
// ==========================================

const API_URL = "http://127.0.0.1:8000/predict";

const REQUEST_TIMEOUT = 30000;

const VALID_DECISIONS = new Set([
    "ALLOW",
    "WARN",
    "BLOCK_CANDIDATE",
    "UNABLE_TO_VERIFY",
    "INVALID_URL"
]);

let analysisPending = false;


// ==========================================
// DOM ELEMENTS
// ==========================================

const title = document.getElementById("status-title");
const message = document.getElementById("status-message");
const spinner = document.getElementById("spinner");
const destination = document.getElementById("destination");
const score = document.getElementById("ml-score");
const decision = document.getElementById("decision");
const latency = document.getElementById("latency");
const reasons = document.getElementById("reasons");
const returnButton = document.getElementById("return-btn");


// ==========================================
// CAPTURE AND VALIDATE DESTINATION
// ==========================================

function getDestinationURL() {

    const rawURL =
        window.location.hash.slice(1);

    if (!rawURL) {

        throw new Error(
            "Destination URL is missing"
        );
    }

    const url =
        URLValidator.validate(rawURL);


    // ======================================
    // EXPANDED DESTINATION VALIDATION
    // ======================================

    if (
        !URLValidator.isSupportedNavigationURL(url)
    ) {

        throw new Error(
            "Unsupported navigation destination"
        );
    }

    return url;
}


// ==========================================
// VALIDATE BACKEND RESPONSE
// ==========================================

function validatePrediction(result) {

    if (

        !result ||

        typeof result !== "object" ||

        !VALID_DECISIONS.has(result.decision)

    ) {

        throw new Error(
            "Invalid security engine response"
        );
    }

    if (result.decision === "ALLOW") {

        if (

            result.known_threat !== false ||

            !Number.isFinite(result.ml_score) ||

            !Number.isFinite(result.ml_threshold) ||

            result.ml_score < 0 ||

            result.ml_score > 1 ||

            result.ml_threshold <= 0 ||

            result.ml_threshold > 1 ||

            result.ml_score >= result.ml_threshold

        ) {

            throw new Error(
                "Inconsistent navigation approval"
            );
        }
    }

    return result;
}


// ==========================================
// ADD SECURITY REASON
// ==========================================

function addReason(reason) {

    const item =
        document.createElement("li");

    item.textContent = reason;

    reasons.appendChild(item);
}


// ==========================================
// DISPLAY SECURITY EXPLANATIONS
// ==========================================

// ==========================================
// DISPLAY PREDICTION RESULT
// ==========================================

function displayResult(result) {

    spinner.style.display = "none";

    score.className = "";

    decision.className = "";

    score.textContent =

        Number.isFinite(result.ml_score) &&

        result.ml_score >= 0 &&

        result.ml_score <= 1

            ? (result.ml_score * 100).toFixed(2) + "%"

            : "Unavailable";

    decision.textContent =
        result.decision;

    latency.textContent =

        Number.isFinite(result.total_latency_ms) &&

        result.total_latency_ms >= 0

            ? result.total_latency_ms.toFixed(2) + " ms"

            : "Unavailable";

    SecurityPresentation.render(result, "reasons");


    // ======================================
    // ALLOW
    // ======================================

    if (result.decision === "ALLOW") {

        title.textContent =
            "No Warning Evidence";

        title.className = "safe";

        score.className = "safe";

        decision.className = "safe";

        message.textContent =

            "The security engine did not identify " +

            "sufficient risk. Checking navigation eligibility.";


    // ======================================
    // WARN
    // ======================================

    } else if (result.decision === "WARN") {

        title.textContent =
            result.evidence_type === "ml_only" ? "Uncertain ML Warning" : "Security Warning";

        title.className = "danger";

        score.className = "danger";

        decision.className = "warning";

        message.textContent =

            "Our security engine identified potential " +

            "risks. Navigation has been withheld.";


    // ======================================
    // KNOWN THREAT
    // ======================================

    } else if (

        result.decision === "BLOCK_CANDIDATE"

    ) {

        title.textContent =
            "Known Security Threat Detected";

        title.className = "danger";

        score.className = "danger";

        decision.className = "danger";

        message.textContent =

            "The destination matched a known threat. " +

            "Navigation has been withheld.";


    // ======================================
    // UNABLE TO VERIFY
    // ======================================

    } else {

        title.textContent =
            "Unable to Verify Website";

        title.className = "warning";

        score.className = "warning";

        decision.className = "warning";

        message.textContent =

            "The destination could not be verified. " +

            "Navigation remains paused.";
    }
}


// ==========================================
// ERROR HANDLING
// ==========================================

function displayError(errorMessage) {

    spinner.style.display = "none";

    title.textContent =
        "Security Analysis Unavailable";

    title.className = "warning";

    decision.textContent =
        "UNABLE_TO_VERIFY";

    decision.className = "warning";

    score.textContent = "Unavailable";

    score.className = "warning";

    latency.textContent = "Unavailable";

    message.textContent =
        "Navigation remains paused.";

    reasons.replaceChildren();

    addReason(errorMessage);
}


// ==========================================
// REQUEST BACKEND PREDICTION
// ==========================================

async function requestPrediction(url) {

    const controller =
        new AbortController();

    const timeout = setTimeout(

        () => controller.abort(),

        REQUEST_TIMEOUT
    );

    try {

        const response =
            await fetch(API_URL, {

                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    url: url
                }),

                signal: controller.signal,

                redirect: "error",

                credentials: "omit",

                cache: "no-store"
            });

        if (!response.ok) {

            throw new Error(
                `Backend returned HTTP ${response.status}`
            );
        }

        const result =
            await response.json();

        return validatePrediction(result);

    } finally {

        clearTimeout(timeout);
    }
}


// ==========================================
// AUTHORIZE APPROVED NAVIGATION
// ==========================================

async function authorizeNavigation(url) {

    title.textContent =
        "Verifying Navigation Permission";

    title.className = "safe";

    message.textContent =

        "Performing independent security verification. " +

        "Please wait...";

    const response =
        await chrome.runtime.sendMessage({

            type: "AUTHORIZE_NAVIGATION",

            url: url
        });

    if (

        !response?.success ||

        response.data?.authorized !== true

    ) {

        throw new Error(

            response?.error ||

            "Navigation authorization failed"
        );
    }
}


// ==========================================
// AUTOMATIC DYNAMIC URL ANALYSIS
// ==========================================

async function analyzeNavigation() {

    // Prevent duplicate analysis

    if (analysisPending) {

        return;
    }

    analysisPending = true;

    let stage = "validation";

    try {

        // Capture destination

        const requestedURL =
            getDestinationURL();

        destination.textContent =
            new URL(requestedURL).hostname;


        // Request security prediction

        stage = "prediction";

        const result =
            await requestPrediction(requestedURL);


        // Display prediction and explanations

        displayResult(result);


        // ==================================
        // PREVENT NON-ALLOW NAVIGATION
        // ==================================

        if (result.decision !== "ALLOW") {

            return;
        }


        // ==================================
        // EXPANDED AUTHORIZATION ELIGIBILITY
        // ==================================

        if (

            !URLValidator.isEligibleForAuthorization(
                requestedURL
            )

        ) {

            message.textContent =

                "No sufficient risk was detected. " +

                "However, this destination is not " +

                "eligible for navigation authorization.";

            return;
        }


        // ==================================
        // INDEPENDENT AUTHORIZATION
        // ==================================

        stage = "authorization";

        await authorizeNavigation(requestedURL);

    } catch (error) {

        console.error(

            "Navigation failed:",

            error.message
        );

        if (stage === "validation") {

            displayError(error.message);

        } else if (stage === "authorization") {

            // Keep the completed prediction visible. Authorization is
            // a separate operation and its failure must not grant access.
            spinner.style.display = "none";
            title.textContent = "Navigation Permission Unavailable";
            title.className = "warning";
            decision.textContent = "UNABLE_TO_VERIFY";
            decision.className = "warning";
            message.textContent = "Navigation remains paused.";

            const details = String(error.message || "");
            const diagnostic = details.match(/^AUTH_[A-Z_]+:/)?.[0];
            const knownErrors = new Map([
                ["Navigation was not approved by the security engine", "AUTH_BACKEND_NOT_APPROVED"],
                ["Unauthorized navigation request", "AUTH_SENDER_MISMATCH"],
                ["Invalid browser context", "AUTH_INVALID_CONTEXT"],
                ["Destination is not eligible for authorization", "AUTH_INELIGIBLE_URL"],
                ["Authorization already in progress for this tab", "AUTH_PENDING"],
                ["A navigation permission is already active for this tab", "AUTH_ACTIVE_PERMISSION"],
                ["No navigation permission slots available", "AUTH_NO_SLOTS"],
                ["Unsupported navigation URL pattern", "AUTH_REGEX_UNSUPPORTED"]
            ]);
            const code = diagnostic ? diagnostic.slice(0, -1) :
                (knownErrors.get(details) || "AUTH_UNKNOWN");
            addReason("Navigation permission could not be granted. " +
                "The destination remains unauthorized. Error: " + code);

        } else if (error.name === "AbortError") {

            displayError(
                "Security analysis timed out."
            );

        } else {

            displayError(

                "The backend is unavailable or " +

                "the security analysis failed."
            );
        }

    } finally {

        analysisPending = false;
    }
}


// ==========================================
// RETURN TO SAFETY
// ==========================================

returnButton.addEventListener("click", () => {

    window.location.replace("about:blank");
});


// ==========================================
// START AUTOMATIC ANALYSIS
// ==========================================

analyzeNavigation();
