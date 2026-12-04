"use strict";

const NavigationRules = (() => {
    const GENERAL_RULE_ID = 9100;
    const LOCAL_TEST_RULE_ID = 9103;
    const NAVIGATION_PRIORITY = 10;
    // Include all previous controlled-scope rule IDs in the migration.
    const MANAGED_RULE_IDS = Array.from({length: 12}, (_, i) => 9100 + i);
    const EXCLUDED_REQUEST_DOMAINS = ["localhost", "127.0.0.1"];
    let initializationPromise = null;

    function createRedirectRule(id, regex, excludedDomains = []) {
        const condition = {
            regexFilter: regex,
            isUrlFilterCaseSensitive: true,
            resourceTypes: ["main_frame"],
            requestMethods: ["get"]
        };
        if (excludedDomains.length) {
            condition.excludedRequestDomains = [...excludedDomains];
        }
        return {
            id,
            priority: NAVIGATION_PRIORITY,
            action: {
                type: "redirect",
                redirect: {
                    regexSubstitution: chrome.runtime.getURL("navigation_gate.html") + "#\\1"
                }
            },
            condition
        };
    }

    function createRules() {
        return [
            createRedirectRule(GENERAL_RULE_ID, "^(https?://.*)$", EXCLUDED_REQUEST_DOMAINS),
            // Keep the explicit local regression page; the other local
            // endpoints (including the backend) are outside the broad rule.
            createRedirectRule(LOCAL_TEST_RULE_ID, "^(http://127\\.0\\.0\\.1:8080/safe_test\\.html)$")
        ];
    }

    function sameList(a, b) {
        return Array.isArray(a) && Array.isArray(b) &&
            a.length === b.length && a.every(value => b.includes(value));
    }

    function matchesExpected(actual, expected) {
        if (!actual || actual.priority !== expected.priority ||
            actual.action?.type !== "redirect" ||
            actual.action?.redirect?.regexSubstitution !== expected.action.redirect.regexSubstitution) {
            return false;
        }
        const a = actual.condition || {};
        const e = expected.condition;
        return a.regexFilter === e.regexFilter &&
            a.isUrlFilterCaseSensitive === true &&
            sameList(a.resourceTypes, e.resourceTypes) &&
            sameList(a.requestMethods, e.requestMethods) &&
            sameList(a.excludedRequestDomains || [], e.excludedRequestDomains || []) &&
            // Unexpected extra conditions could silently narrow coverage.
            Object.keys(a).every(key => Object.hasOwn(e, key));
    }

    async function getStatus() {
        const expected = createRules();
        const all = await chrome.declarativeNetRequest.getDynamicRules();
        const installed = all.filter(rule => MANAGED_RULE_IDS.includes(rule.id));
        const missingRuleIds = expected.filter(rule =>
            !installed.some(actual => actual.id === rule.id && matchesExpected(actual, rule))
        ).map(rule => rule.id);
        const obsoleteRuleIds = installed.filter(rule =>
            !expected.some(item => item.id === rule.id)
        ).map(rule => rule.id);
        const verified = missingRuleIds.length === 0 && obsoleteRuleIds.length === 0;
        return {
            status: verified ? "active" : "incomplete",
            installedRules: installed.length,
            expectedRules: expected.length,
            ruleIds: installed.map(rule => rule.id),
            missingRuleIds,
            obsoleteRuleIds,
            priority: NAVIGATION_PRIORITY,
            supportedMethods: ["GET"],
            supportedProtocols: ["HTTP", "HTTPS"],
            excludedRequestDomains: [...EXCLUDED_REQUEST_DOMAINS],
            pathInterceptionEnabled: verified,
            queryInterceptionEnabled: verified,
            expandedInterceptionEnabled: verified,
            generalInterceptionEnabled: verified,
            scope: "general_http_https_get_except_local_hosts",
            verified
        };
    }

    async function installRules() {
        const rules = createRules();
        for (const rule of rules) {
            const support = await chrome.declarativeNetRequest.isRegexSupported({
                regex: rule.condition.regexFilter,
                isCaseSensitive: true,
                requireCapturing: true
            });
            if (!support.isSupported) {
                throw new Error(`Unsupported navigation regex ${rule.id}: ${support.reason || "unknown"}`);
            }
        }
        // One atomic operation; no changes to threat rules or session permissions.
        await chrome.declarativeNetRequest.updateDynamicRules({
            removeRuleIds: MANAGED_RULE_IDS,
            addRules: rules
        });
        const status = await getStatus();
        if (!status.verified) throw new Error("General navigation rule verification failed");
        return status;
    }

    function initialize() {
        if (!initializationPromise) {
            initializationPromise = (async () => {
                const status = await getStatus();
                return status.verified ? status : installRules();
            })().finally(() => { initializationPromise = null; });
        }
        return initializationPromise;
    }

    return { initialize, getStatus };
})();
