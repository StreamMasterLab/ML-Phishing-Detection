
"use strict";

const NavigationAuthorization = (() => {

    // ======================================
    // CONFIGURATION
    // ======================================

    const RULE_ID = 9200;

    const EXPIRY_ALARM =
        "navigation_permission_expiry";

    const PERMISSION_DURATION = 30000;

    let authorizationPending = false;


    // ======================================
    // SERIALIZE PERMISSION OPERATIONS
    // ======================================

    let operationQueue = Promise.resolve();

    function queueOperation(operation) {

        const next = operationQueue.then(
            operation,
            operation
        );

        operationQueue = next.catch(() => {});

        return next;
    }


    // ======================================
    // REMOVE TEMPORARY PERMISSION
    // ======================================

    async function removePermission() {

        await chrome.declarativeNetRequest
            .updateSessionRules({

                removeRuleIds: [RULE_ID]
            });

        await chrome.alarms.clear(
            EXPIRY_ALARM
        );
    }


    // ======================================
    // INITIALIZATION CLEANUP
    // ======================================

    async function initialize() {

        await removePermission();

        // Remove previous multi-tab permissions

        const rules =
            await chrome.declarativeNetRequest
                .getSessionRules();

        const oldRuleIds = rules
            .filter(rule =>
                rule.id >= 20000 &&
                rule.id <= 20999
            )
            .map(rule => rule.id);

        if (oldRuleIds.length > 0) {

            await chrome.declarativeNetRequest
                .updateSessionRules({

                    removeRuleIds: oldRuleIds
                });
        }


        // Remove previous navigation alarms

        const alarms =
            await chrome.alarms.getAll();

        for (const alarm of alarms) {

            if (
                alarm.name.startsWith(
                    "navigation_permission_expiry_"
                )
            ) {

                await chrome.alarms.clear(
                    alarm.name
                );
            }
        }

        console.log(
            "Navigation authorization initialized"
        );
    }


    // ======================================
    // AUTHORIZE NAVIGATION
    // ======================================

    async function authorize(rawURL, sender) {

        await initializationPromise;

        if (authorizationPending) {

            throw new Error(
                "Authorization already in progress"
            );
        }

        authorizationPending = true;

        try {

            // Centralized URL validation

            const url =
                URLValidator.validate(rawURL);


            // Validate supported destinations

            if (
                !URLValidator
                    .isSupportedNavigationURL(url)
            ) {

                throw new Error(
                    "Unsupported navigation destination"
                );
            }


            // ==================================
            // EXPANDED AUTHORIZATION SCOPE
            // ==================================

            if (
                !URLValidator
                    .isEligibleForAuthorization(url)
            ) {

                throw new Error(
                    "Destination is not eligible for authorization"
                );
            }


            // Validate browser context

            const tabId = sender.tab?.id;

            if (
                !Number.isInteger(tabId) ||
                sender.frameId !== 0
            ) {

                throw new Error(
                    "Invalid browser context"
                );
            }


            // Verify navigation gate

            const expectedGate =
                chrome.runtime.getURL(
                    "navigation_gate.html"
                ) + "#" + url;

            if (sender.url !== expectedGate) {

                throw new Error(
                    "Unauthorized navigation request"
                );
            }


            // ==================================
            // INDEPENDENT SECURITY VERIFICATION
            // ==================================

            const result = await analyzeURL(url);

            if (

                !result ||

                result.decision !== "ALLOW" ||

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
                    "Navigation was not approved by the security engine"
                );
            }


            // ==================================
            // CREATE TEMPORARY PERMISSION
            // ==================================

            return await queueOperation(async () => {

                let permissionInstalled = false;

                let alarmCreated = false;


                // Check existing permissions

                const existingRules =
                    await chrome.declarativeNetRequest
                        .getSessionRules();

                if (
                    existingRules.some(
                        rule => rule.id === RULE_ID
                    )
                ) {

                    throw new Error(
                        "Another navigation permission is active"
                    );
                }


                // Verify the tab has not changed

                const tab =
                    await chrome.tabs.get(tabId);

                if (
                    tab.url !== expectedGate ||
                    (
                        tab.pendingUrl &&
                        tab.pendingUrl !== expectedGate
                    )
                ) {

                    throw new Error(
                        "Navigation context has changed"
                    );
                }


                // HTTP requests do not include fragments

                const requestURL = new URL(url);

                requestURL.hash = "";


                // Exact URL matching

                const escapedURL =
                    requestURL.href.replace(
                        /[.*+?^${}()|[\]\\]/g,
                        "\\$&"
                    );

                const regex =
                    "^" + escapedURL + "$";


                // Verify regex compatibility

                const regexSupport =
                    await chrome.declarativeNetRequest
                        .isRegexSupported({

                            regex: regex,

                            isCaseSensitive: true
                        });

                if (!regexSupport.isSupported) {

                    throw new Error(
                        "Unsupported navigation URL pattern"
                    );
                }


                try {

                    // Create permission expiry alarm

                    await chrome.alarms.create(

                        EXPIRY_ALARM,

                        {
                            when:
                                Date.now() +
                                PERMISSION_DURATION
                        }
                    );

                    alarmCreated = true;


                    // Install tab-specific session rule

                    await chrome.declarativeNetRequest
                        .updateSessionRules({

                            removeRuleIds: [RULE_ID],

                            addRules: [

                                {
                                    id: RULE_ID,

                                    priority: 100,

                                    action: {

                                        type: "allow"
                                    },

                                    condition: {

                                        regexFilter:
                                            regex,

                                        isUrlFilterCaseSensitive:
                                            true,

                                        resourceTypes: [
                                            "main_frame"
                                        ],

                                        requestMethods: [
                                            "get"
                                        ],

                                        tabIds: [
                                            tabId
                                        ]
                                    }
                                }
                            ]
                        });

                    permissionInstalled = true;


                    // Recheck navigation context

                    const currentTab =
                        await chrome.tabs.get(tabId);

                    if (
                        currentTab.url !== expectedGate ||
                        (
                            currentTab.pendingUrl &&
                            currentTab.pendingUrl !==
                                expectedGate
                        )
                    ) {

                        throw new Error(
                            "Navigation context has changed"
                        );
                    }


                    // Continue approved navigation

                    await chrome.tabs.update(

                        tabId,

                        {
                            url: url
                        }
                    );

                    console.log(

                        "Navigation authorized",

                        {
                            tabId: tabId,

                            ruleId: RULE_ID
                        }
                    );

                    return {

                        authorized: true,

                        tabId: tabId,

                        ruleId: RULE_ID
                    };

                } catch (error) {

                    // Remove permission on failure

                    if (permissionInstalled) {

                        await removePermission();

                    } else if (alarmCreated) {

                        await chrome.alarms.clear(
                            EXPIRY_ALARM
                        );
                    }

                    throw error;
                }
            });

        } finally {

            authorizationPending = false;
        }
    }


    // ======================================
    // CLEANUP AFTER NAVIGATION
    // ======================================

    async function cleanupForTab(tabId) {

        await initializationPromise;

        return queueOperation(async () => {

            const rules =
                await chrome.declarativeNetRequest
                    .getSessionRules();

            const permission = rules.find(

                rule =>
                    rule.id === RULE_ID &&
                    rule.condition.tabIds
                        ?.includes(tabId)
            );

            if (permission) {

                await removePermission();

                console.log(
                    "Temporary navigation permission removed"
                );
            }
        });
    }


    // ======================================
    // TAB NAVIGATION COMPLETED
    // ======================================

    chrome.tabs.onUpdated.addListener(

        (tabId, changeInfo, tab) => {

            if (
                changeInfo.status === "complete" &&
                !tab.url?.startsWith(

                    chrome.runtime.getURL(
                        "navigation_gate.html"
                    )
                )
            ) {

                cleanupForTab(tabId)
                    .catch(console.error);
            }
        }
    );


    // ======================================
    // TAB CLOSED
    // ======================================

    chrome.tabs.onRemoved.addListener(

        tabId => {

            cleanupForTab(tabId)
                .catch(console.error);
        }
    );


    // ======================================
    // PERMISSION TIMEOUT
    // ======================================

    chrome.alarms.onAlarm.addListener(

        alarm => {

            if (alarm.name === EXPIRY_ALARM) {

                queueOperation(async () => {

                    await initializationPromise;

                    const currentAlarm =
                        await chrome.alarms.get(
                            EXPIRY_ALARM
                        );

                    // Ignore older expiry events

                    if (
                        currentAlarm &&
                        currentAlarm.scheduledTime >
                            Date.now()
                    ) {

                        return;
                    }

                    await removePermission();

                    console.log(
                        "Temporary navigation permission expired"
                    );

                }).catch(console.error);
            }
        }
    );


    // ======================================
    // INITIALIZE AUTHORIZATION MODULE
    // ======================================

    const initializationPromise =
        initialize();

    initializationPromise.catch(
        console.error
    );


    // ======================================
    // PUBLIC METHODS
    // ======================================

    return {

        authorize,

        removePermission: () =>
            queueOperation(removePermission),

        initialize: () =>
            initializationPromise
    };

})();
