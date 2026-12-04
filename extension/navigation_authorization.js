"use strict";

const NavigationAuthorization = (() => {
    const LEGACY_RULE_ID = 9200;
    const RULE_START = 20000;
    const RULE_END = 20999;
    const LEGACY_ALARM = "navigation_permission_expiry";
    const ALARM_PREFIX = LEGACY_ALARM + "_";
    const PERMISSION_DURATION = 30000;

    const pendingTabs = new Set();
    const activeAlarms = new Map();
    let sequence = 0;
    let operationQueue = Promise.resolve();

    function queueOperation(operation) {
        const next = operationQueue.then(operation, operation);
        operationQueue = next.catch(() => {});
        return next;
    }

    function isManagedRule(rule) {
        return rule.id === LEGACY_RULE_ID ||
            (rule.id >= RULE_START && rule.id <= RULE_END);
    }

    async function removeRule(ruleId) {
        // Remove the permission before clearing its expiry alarm.
        await chrome.declarativeNetRequest.updateSessionRules({
            removeRuleIds: [ruleId]
        });
        const alarmName = activeAlarms.get(ruleId);
        activeAlarms.delete(ruleId);
        if (alarmName) await chrome.alarms.clear(alarmName);
    }

    async function removeAllPermissions() {
        const rules = await chrome.declarativeNetRequest.getSessionRules();
        const ids = rules.filter(isManagedRule).map(rule => rule.id);
        if (ids.length) {
            await chrome.declarativeNetRequest.updateSessionRules({
                removeRuleIds: ids
            });
        }
        activeAlarms.clear();
        const alarms = await chrome.alarms.getAll();
        for (const alarm of alarms) {
            if (alarm.name === LEGACY_ALARM || alarm.name.startsWith(ALARM_PREFIX)) {
                await chrome.alarms.clear(alarm.name);
            }
        }
    }

    async function verifyGate(tabId, expectedGate) {
        let tab;
        try {
            tab = await chrome.tabs.get(tabId);
        } catch {
            throw new Error("AUTH_TAB_READ_FAILED: Browser tab could not be read");
        }
        if (typeof tab.url !== "string") {
            throw new Error("AUTH_TAB_URL_UNAVAILABLE: Browser tab URL is unavailable");
        }
        if (tab.url !== expectedGate ||
            (tab.pendingUrl && tab.pendingUrl !== expectedGate)) {
            throw new Error("AUTH_CONTEXT_CHANGED: Navigation context has changed");
        }
    }

    function exactRequestRegex(url) {
        const requestURL = new URL(url);
        requestURL.hash = "";
        return "^" + requestURL.href.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "$";
    }

    async function authorize(rawURL, sender) {
        await initializationPromise;
        const url = URLValidator.validate(rawURL);
        if (!URLValidator.isSupportedNavigationURL(url) ||
            !URLValidator.isEligibleForAuthorization(url)) {
            throw new Error("Destination is not eligible for authorization");
        }
        const tabId = sender.tab?.id;
        if (!Number.isInteger(tabId) || tabId < 0 || sender.frameId !== 0) {
            throw new Error("Invalid browser context");
        }
        const expectedGate = chrome.runtime.getURL("navigation_gate.html") + "#" + url;
        if (sender.url !== expectedGate) {
            throw new Error("Unauthorized navigation request");
        }
        if (pendingTabs.has(tabId)) {
            throw new Error("Authorization already in progress for this tab");
        }
        pendingTabs.add(tabId);
        try {
            await verifyGate(tabId, expectedGate);
            // A redirect may return to a gate before the prior destination
            // reaches "complete". Revoke old exact permissions before
            // evaluating the new destination; never reuse their approval.
            await queueOperation(async () => {
                await verifyGate(tabId, expectedGate);
                const rules = await chrome.declarativeNetRequest.getSessionRules();
                const previous = rules.filter(rule => isManagedRule(rule) &&
                    rule.condition?.tabIds?.includes(tabId));
                const repeated = previous.some(rule =>
                    rule.condition.regexFilter === exactRequestRegex(url));
                for (const rule of previous) await removeRule(rule.id);
                if (repeated) {
                    throw new Error("AUTH_NAVIGATION_LOOP: Previously authorized URL returned to the navigation gate");
                }
            });
            const result = await analyzeURL(url);
            if (!result || result.decision !== "ALLOW" ||
                result.known_threat !== false ||
                !Number.isFinite(result.ml_score) ||
                !Number.isFinite(result.ml_threshold) ||
                result.ml_score < 0 || result.ml_score > 1 ||
                result.ml_threshold <= 0 || result.ml_threshold > 1 ||
                result.ml_score >= result.ml_threshold) {
                throw new Error("Navigation was not approved by the security engine");
            }
            return await queueOperation(async () => {
                const rules = await chrome.declarativeNetRequest.getSessionRules();
                if (rules.some(rule => isManagedRule(rule) &&
                    rule.condition?.tabIds?.includes(tabId))) {
                    throw new Error("A navigation permission is already active for this tab");
                }
                const used = new Set(rules.map(rule => rule.id));
                let ruleId = RULE_START;
                while (ruleId <= RULE_END && used.has(ruleId)) ruleId++;
                if (ruleId > RULE_END) throw new Error("No navigation permission slots available");

                const regex = exactRequestRegex(url);
                const support = await chrome.declarativeNetRequest.isRegexSupported({
                    regex, isCaseSensitive: true
                });
                if (!support.isSupported) throw new Error("Unsupported navigation URL pattern");
                await verifyGate(tabId, expectedGate);

                // A unique alarm name prevents an old expiry event from
                // deleting a newer permission which reused the same rule ID.
                const alarmName = `${ALARM_PREFIX}${ruleId}_${Date.now()}_${++sequence}`;
                activeAlarms.set(ruleId, alarmName);
                let stage = "AUTH_ALARM_FAILED";
                try {
                    await chrome.alarms.create(alarmName, {
                        when: Date.now() + PERMISSION_DURATION
                    });
                    stage = "AUTH_RULE_INSTALL_FAILED";
                    await chrome.declarativeNetRequest.updateSessionRules({
                        addRules: [{
                            id: ruleId,
                            priority: 100,
                            action: { type: "allow" },
                            condition: {
                                regexFilter: regex,
                                isUrlFilterCaseSensitive: true,
                                resourceTypes: ["main_frame"],
                                requestMethods: ["get"],
                                tabIds: [tabId]
                            }
                        }]
                    });
                    stage = "AUTH_CONTEXT_CHECK_FAILED";
                    await verifyGate(tabId, expectedGate);
                    stage = "AUTH_TAB_UPDATE_FAILED";
                    await chrome.tabs.update(tabId, { url });
                    return { authorized: true, tabId, ruleId };
                } catch (error) {
                    try {
                        await removeRule(ruleId);
                    } catch {
                        throw new Error("AUTH_CLEANUP_FAILED: Permission cleanup failed");
                    }
                    if (stage === "AUTH_CONTEXT_CHECK_FAILED") throw error;
                    throw new Error(stage + ": " + error.message);
                }
            });
        } finally {
            pendingTabs.delete(tabId);
        }
    }

    async function cleanupForTab(tabId, onlyCompleted = false) {
        await initializationPromise;
        return queueOperation(async () => {
            if (onlyCompleted) {
                let current;
                try { current = await chrome.tabs.get(tabId); }
                catch { current = null; }
                if (current && (current.status !== "complete" ||
                    current.pendingUrl ||
                    typeof current.url !== "string" ||
                    current.url.startsWith(chrome.runtime.getURL("navigation_gate.html")))) {
                    return;
                }
            }
            const rules = await chrome.declarativeNetRequest.getSessionRules();
            for (const rule of rules) {
                if (isManagedRule(rule) && rule.condition?.tabIds?.includes(tabId)) {
                    await removeRule(rule.id);
                }
            }
        });
    }

    chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
        if (changeInfo.status === "complete" &&
            !tab.url?.startsWith(chrome.runtime.getURL("navigation_gate.html"))) {
            cleanupForTab(tabId, true).catch(console.error);
        }
    });
    chrome.tabs.onRemoved.addListener(tabId => {
        cleanupForTab(tabId).catch(console.error);
    });
    chrome.alarms.onAlarm.addListener(alarm => {
        if (!alarm.name.startsWith(ALARM_PREFIX)) return;
        initializationPromise.then(() => queueOperation(async () => {
            for (const [ruleId, alarmName] of activeAlarms) {
                if (alarm.name === alarmName) {
                    await removeRule(ruleId);
                    break;
                }
            }
        })).catch(console.error);
    });

    // Fail closed on service worker restart: revoke any leftover permissions.
    const initializationPromise = removeAllPermissions();
    initializationPromise.catch(console.error);

    return {
        authorize,
        removePermission: () => initializationPromise.then(() => queueOperation(removeAllPermissions)),
        initialize: () => initializationPromise
    };
})();
