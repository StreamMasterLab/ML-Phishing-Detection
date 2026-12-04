importScripts("url_validator.js");
importScripts("threat_rules.js");
importScripts("navigation_authorization.js");
importScripts("navigation_rules.js");
// ==========================================
// CONFIGURATION
// ==========================================

const API_BASE_URL = "http://127.0.0.1:8000";
const REQUEST_TIMEOUT = 15000;
const SESSION_TTL = 5 * 60 * 1000;

const SYNC_ALARM = "threat_rule_sync";
const EXPIRY_ALARM = "threat_rule_expiry";
const STATUS_KEY = "threatProtectionStatus";

let synchronizationQueue = Promise.resolve();


// ==========================================
// URL VALIDATION
// ==========================================

function validateURL(url) {

    if (
        typeof url !== "string" ||
        url.length > 8192
    ) {
        throw new Error("Invalid URL");
    }

    const parsed = new URL(url);

    if (
        !["http:", "https:"].includes(parsed.protocol)
    ) {
        throw new Error("Unsupported URL scheme");
    }

    if (parsed.username || parsed.password) {
        throw new Error(
            "URLs containing credentials are unsupported"
        );
    }

    return parsed.href;
}


// ==========================================
// BACKEND API COMMUNICATION
// ==========================================

async function apiRequest(endpoint, options = {}) {

    const controller = new AbortController();

    const timeout = setTimeout(
        () => controller.abort(),
        REQUEST_TIMEOUT
    );

    try {

        const response = await fetch(
            `${API_BASE_URL}${endpoint}`,
            {
                ...options,
                signal: controller.signal,
                redirect: "error",
                cache: "no-store",
                credentials: "omit"
            }
        );

        if (!response.ok) {
            throw new Error(
                `Backend returned HTTP ${response.status}`
            );
        }

        return await response.json();

    } finally {

        clearTimeout(timeout);
    }
}


async function analyzeURL(url) {

    const destination = validateURL(url);

    return await apiRequest("/predict", {

        method: "POST",

        headers: {
            "Content-Type": "application/json"
        },

        body: JSON.stringify({
            url: destination
        })
    });
}


// ==========================================
// NAVIGATION SESSION MANAGEMENT
// ==========================================

async function cleanupSessions() {

    const sessions =
        await chrome.storage.session.get(null);

    const expired = Object.keys(sessions).filter(
        key =>
            key.startsWith("navigation_") &&
            (
                Date.now() -
                sessions[key].createdAt
            ) > SESSION_TTL
    );

    if (expired.length) {

        await chrome.storage.session.remove(expired);
    }
}


async function interceptNavigation(url, sender) {

    const destination = validateURL(url);

    if (
        !Number.isInteger(sender.tab?.id) ||
        sender.frameId !== 0
    ) {
        throw new Error("Unsupported browser context");
    }

    await cleanupSessions();

    const requestId = crypto.randomUUID();

    const key = `navigation_${requestId}`;

    await chrome.storage.session.set({

        [key]: {
            url: destination,
            tabId: sender.tab.id,
            createdAt: Date.now(),
            result: null
        }
    });

    const checkingPage = chrome.runtime.getURL(
        `checking.html?id=${requestId}`
    );

    await chrome.tabs.update(
        sender.tab.id,
        {
            url: checkingPage
        }
    );

    return {
        requestId
    };
}


async function getSession(requestId, sender) {

    if (
        typeof requestId !== "string" ||
        !/^[a-f0-9-]{36}$/i.test(requestId)
    ) {
        throw new Error("Invalid navigation request");
    }

    const key = `navigation_${requestId}`;

    const stored =
        await chrome.storage.session.get(key);

    const session = stored[key];

    if (!session) {
        throw new Error("Navigation request expired");
    }

    if (
        session.tabId !== sender.tab?.id ||
        Date.now() - session.createdAt > SESSION_TTL
    ) {
        throw new Error("Invalid or expired session");
    }

    return {
        key,
        session
    };
}


function isExtensionPage(sender, page) {

    if (!sender.url) {
        return false;
    }

    const expected = chrome.runtime.getURL(page);

    return sender.url.split("?")[0] === expected;
}


// ==========================================
// AUTOMATIC ML NAVIGATION CHECKING
// ==========================================

async function checkNavigation(requestId, sender) {

    if (!isExtensionPage(sender, "checking.html")) {
        throw new Error("Unauthorized request");
    }

    const { key, session } =
        await getSession(requestId, sender);

    let result;

    try {

        result = await analyzeURL(session.url);

    } catch {

        result = {

            decision: "UNABLE_TO_VERIFY",

            message:
                "The security analysis could not be completed.",

            reasons: [],

            automatic_blocking: false
        };
    }

    session.result = result;

    await chrome.storage.session.set({
        [key]: session
    });

    return {

        hostname: new URL(session.url).hostname,

        result
    };
}


async function continueNavigation(requestId, sender) {

    if (!isExtensionPage(sender, "checking.html")) {
        throw new Error("Unauthorized request");
    }

    const { key, session } =
        await getSession(requestId, sender);

    if (session.result?.decision !== "ALLOW") {
        throw new Error("Navigation not authorized");
    }

    const destination = validateURL(session.url);

    await chrome.storage.session.remove(key);

    await chrome.tabs.update(
        session.tabId,
        {
            url: destination
        }
    );

    return {
        continued: true
    };
}


async function getWarning(requestId, sender) {

    if (!isExtensionPage(sender, "blocked.html")) {
        throw new Error("Unauthorized request");
    }

    const { session } =
        await getSession(requestId, sender);

    return {

        hostname: new URL(session.url).hostname,

        result: session.result
    };
}


// ==========================================
// THREAT SYNCHRONIZATION QUEUE
// ==========================================

function queueThreatOperation(operation) {

    const next = synchronizationQueue.then(
        operation,
        operation
    );

    synchronizationQueue = next.catch(() => { });

    return next;
}


// ==========================================
// PROTECTION STATUS MANAGEMENT
// ==========================================

async function saveProtectionStatus(status) {

    await chrome.storage.local.set({
        [STATUS_KEY]: status
    });
}


async function getProtectionStatus() {

    const stored = await chrome.storage.local.get(
        STATUS_KEY
    );

    return stored[STATUS_KEY] || {

        status: "not_initialized",

        installedRules: 0,

        expiresAt: null,

        lastSync: null
    };
}


// ==========================================
// EXPIRED THREAT RULE MANAGEMENT
// ==========================================

async function expireThreatRulesIfNeeded() {

    const status = await getProtectionStatus();

    if (
        !Number.isFinite(status.expiresAt) ||
        Date.now() >= status.expiresAt
    ) {

        await ThreatRules.synchronize([]);

        await saveProtectionStatus({

            ...status,

            status: "expired",

            installedRules: 0,

            expiresAt: null
        });

        await chrome.alarms.clear(EXPIRY_ALARM);

        return true;
    }

    return false;
}


// ==========================================
// AUTOMATIC THREAT RULE SYNCHRONIZATION
// ==========================================

async function performThreatSynchronization() {

    await expireThreatRulesIfNeeded();

    try {

        const response = await apiRequest(
            "/threat-rules"
        );

        if (
            response.status !== "success" ||
            !Array.isArray(response.urls)
        ) {

            throw new Error(
                "Invalid threat rule response"
            );
        }

        const expiresAt =
            typeof response.expires_at === "number"
                ? response.expires_at * 1000
                : null;

        if (
            !Number.isFinite(expiresAt) ||
            expiresAt <= Date.now() ||
            response.urls.length === 0
        ) {

            await ThreatRules.synchronize([]);

            await chrome.alarms.clear(EXPIRY_ALARM);

            const status = {

                status: "no_fresh_feed",

                installedRules: 0,

                expiresAt: null,

                lastSync: new Date().toISOString()
            };

            await saveProtectionStatus(status);

            return status;
        }

        const result = await ThreatRules.synchronize(
            response.urls
        );

        if (expiresAt <= Date.now()) {

            await ThreatRules.synchronize([]);

            throw new Error(
                "Feed expired during synchronization"
            );
        }

        await chrome.alarms.create(
            EXPIRY_ALARM,
            {
                when: expiresAt
            }
        );

        const status = {

            status: result.installedRules > 0
                ? "active"
                : "no_supported_rules",

            installedRules: result.installedRules,

            skippedURLs: result.skippedURLs,

            freshSources: response.fresh_sources,

            expiresAt: expiresAt,

            lastSync: new Date().toISOString()
        };

        await saveProtectionStatus(status);

        console.log(
            "Threat synchronization completed",
            status
        );

        return status;

    } catch (error) {

        await expireThreatRulesIfNeeded();

        const previous = await getProtectionStatus();

        const status = {

            ...previous,

            status: "sync_failed",

            lastAttempt: new Date().toISOString()
        };

        await saveProtectionStatus(status);

        console.error(
            "Threat synchronization failed",
            error.message
        );

        return status;
    }
}


// ==========================================
// SYNCHRONIZATION ENTRY POINT
// ==========================================

function synchronizeThreatRules() {

    return queueThreatOperation(
        performThreatSynchronization
    );
}


// ==========================================
// EXTENSION MESSAGE HANDLER
// ==========================================

async function handleMessage(message, sender) {

    switch (message.type) {

        case "CHECK_BACKEND":

            return await apiRequest("/health");


        case "ANALYZE_URL":

            if (!isExtensionPage(sender, "popup.html")) {
                throw new Error("Unauthorized request");
            }

            return await analyzeURL(message.url);


        case "GET_NAVIGATION_COVERAGE":

            if (!Number.isInteger(sender.tab?.id) || sender.frameId !== 0) {
                throw new Error("Unsupported browser context");
            }

            return await NavigationRules.initialize();


        case "INTERCEPT_NAVIGATION":

            return await interceptNavigation(
                message.url,
                sender
            );


        case "CHECK_NAVIGATION":

            return await checkNavigation(
                message.requestId,
                sender
            );


        case "CONTINUE_NAVIGATION":

            return await continueNavigation(
                message.requestId,
                sender
            );


        case "GET_WARNING":

            return await getWarning(
                message.requestId,
                sender
            );


        case "SYNC_THREAT_RULES":

            if (!isExtensionPage(sender, "popup.html")) {
                throw new Error("Unauthorized request");
            }

            return await synchronizeThreatRules();


        case "GET_PROTECTION_STATUS":

            if (!isExtensionPage(sender, "popup.html")) {
                throw new Error("Unauthorized request");
            }

            return await queueThreatOperation(
                async () => {

                    await expireThreatRulesIfNeeded();

                    return await getProtectionStatus();
                }
            );
        case "AUTHORIZE_NAVIGATION":

            if (!isExtensionPage(
                sender,
                "navigation_gate.html"
            ) && !sender.url?.startsWith(
                chrome.runtime.getURL(
                    "navigation_gate.html"
                ) + "#"
            )) {

                throw new Error("Unauthorized request");
            }

            return await NavigationAuthorization.authorize(
                message.url,
                sender
            );

        default:

            throw new Error("Unknown message type");
    }
}


// ==========================================
// CHROME MESSAGE LISTENER
// ==========================================

chrome.runtime.onMessage.addListener(

    (message, sender, sendResponse) => {

        if (sender.id !== chrome.runtime.id) {
            return false;
        }

        handleMessage(message, sender)

            .then(data => {

                sendResponse({

                    success: true,

                    data
                });
            })

            .catch(error => {

                sendResponse({

                    success: false,

                    error: error.message
                });
            });

        return true;
    }
);


// ==========================================
// AUTOMATIC THREAT PROTECTION
// ==========================================

async function initializeThreatAutomation() {

    const existingAlarm = await chrome.alarms.get(
        SYNC_ALARM
    );

    if (!existingAlarm) {

        await chrome.alarms.create(
            SYNC_ALARM,
            {
                periodInMinutes: 30
            }
        );
    }

    await synchronizeThreatRules();
}


// ==========================================
// EXTENSION INSTALLATION EVENT
// ==========================================

chrome.runtime.onInstalled.addListener(() => {

    initializeThreatAutomation().catch(
        console.error
    );
});


// ==========================================
// BROWSER STARTUP EVENT
// ==========================================

chrome.runtime.onStartup.addListener(() => {

    initializeThreatAutomation().catch(
        console.error
    );
});


// ==========================================
// AUTOMATIC ALARM LISTENER
// ==========================================

chrome.alarms.onAlarm.addListener(alarm => {

    if (alarm.name === SYNC_ALARM) {

        synchronizeThreatRules().catch(
            console.error
        );
    }

    if (alarm.name === EXPIRY_ALARM) {

        queueThreatOperation(
            expireThreatRulesIfNeeded
        ).catch(console.error);
    }
});


// ==========================================
// AUTOMATIC NAVIGATION RULE MANAGEMENT
// ==========================================

async function initializeNavigationProtection() {

    try {

        const status =
            await NavigationRules.initialize();

        console.log(
            "Automatic navigation protection ready",
            status
        );

    } catch (error) {

        console.error(

            "Navigation protection initialization failed:",

            error.message
        );
    }
}


// Extension installation or update

chrome.runtime.onInstalled.addListener(() => {

    initializeNavigationProtection();
});


// Chrome startup

chrome.runtime.onStartup.addListener(() => {

    initializeNavigationProtection();
});


// Service worker initialization

initializeNavigationProtection();


// ==========================================
// INITIALIZE PROTECTION
// ==========================================

initializeThreatAutomation().catch(
    console.error
);
