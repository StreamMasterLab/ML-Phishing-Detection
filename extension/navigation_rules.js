
"use strict";

const NavigationRules = (() => {

    // ==========================================
    // CONFIGURATION
    // ==========================================

    const SYNTHETIC_RULE_ID = 9102;

    const LOCAL_RULE_ID = 9103;

    const PUBLIC_RULE_START = 9104;

    const NAVIGATION_PRIORITY = 10;

    const PUBLIC_TEST_HOSTS = [

        "www.google.com",

        "www.python.org",

        "github.com",

        "www.wikipedia.org",

        "en.wikipedia.org",

        "www.microsoft.com",

        "stackoverflow.com",

        "example.com"
    ];


    const MANAGED_RULE_IDS = [

        SYNTHETIC_RULE_ID,

        LOCAL_RULE_ID,

        ...PUBLIC_TEST_HOSTS.map(

            (_, index) =>
                PUBLIC_RULE_START + index
        )
    ];


    const OBSOLETE_RULE_IDS = [
        9100,
        9101
    ];


    let initializationPromise = null;


    // ==========================================
    // ESCAPE REGULAR EXPRESSION
    // ==========================================

    function escapeRegex(value) {

        return value.replace(

            /[.*+?^${}()|[\]\\]/g,

            "\\$&"
        );
    }


    // ==========================================
    // CREATE REDIRECT RULE
    // ==========================================

    function createRedirectRule(
        ruleId,
        regex
    ) {

        const gateURL =
            chrome.runtime.getURL(
                "navigation_gate.html"
            );

        return {

            id: ruleId,

            priority: NAVIGATION_PRIORITY,

            action: {

                type: "redirect",

                redirect: {

                    regexSubstitution:
                        gateURL + "#\\1"
                }
            },

            condition: {

                regexFilter: regex,

                isUrlFilterCaseSensitive: true,

                resourceTypes: [
                    "main_frame"
                ],

                requestMethods: [
                    "get"
                ]
            }
        };
    }


    // ==========================================
    // CREATE INDIVIDUAL PUBLIC WEBSITE RULES
    // ==========================================

    function createPublicWebsiteRules() {

        return PUBLIC_TEST_HOSTS.map(

            (hostname, index) => {

                const escapedHost =
                    escapeRegex(hostname);

                const regex =

                    "^(https?://" +

                    escapedHost +

                    "/.*)$";

                return createRedirectRule(

                    PUBLIC_RULE_START + index,

                    regex
                );
            }
        );
    }


    // ==========================================
    // CREATE ALL NAVIGATION RULES
    // ==========================================

    function createRules() {

        return [

            // Synthetic website protection

            createRedirectRule(

                SYNTHETIC_RULE_ID,

                "^(https://[a-z0-9-]+\\.example\\.test/.*)$"
            ),


            // Controlled local website protection

            createRedirectRule(

                LOCAL_RULE_ID,

                "^(http://127\\.0\\.0\\.1:8080/safe_test\\.html)$"
            ),


            // Individual public website rules

            ...createPublicWebsiteRules()
        ];
    }


    // ==========================================
    // VALIDATE NAVIGATION RULES
    // ==========================================

    async function validateRules(rules) {

        const usedRuleIds = new Set();

        for (const rule of rules) {

            // Prevent duplicate IDs

            if (usedRuleIds.has(rule.id)) {

                throw new Error(

                    `Duplicate rule ID: ${rule.id}`
                );
            }

            usedRuleIds.add(rule.id);


            // Verify rule priority

            if (
                rule.priority !== NAVIGATION_PRIORITY
            ) {

                throw new Error(

                    `Invalid priority in rule ${rule.id}`
                );
            }


            // Verify Chrome regex compatibility

            const result =
                await chrome.declarativeNetRequest
                    .isRegexSupported({

                        regex:
                            rule.condition.regexFilter,

                        isCaseSensitive: true,

                        requireCapturing: true
                    });

            if (!result.isSupported) {

                throw new Error(

                    `Unsupported regex in rule ${rule.id}: ` +

                    (result.reason || "Unknown reason")
                );
            }
        }
    }


    // ==========================================
    // VERIFY INSTALLED RULES
    // ==========================================

    async function verifyInstalledRules(
        expectedRules
    ) {

        const installedRules =
            await chrome.declarativeNetRequest
                .getDynamicRules();

        for (const expected of expectedRules) {

            const installed =
                installedRules.find(

                    rule =>
                        rule.id === expected.id
                );

            if (!installed) {

                throw new Error(

                    `Navigation rule ${expected.id} is missing`
                );
            }

            if (

                installed.priority !==
                    expected.priority ||

                installed.action.type !==
                    "redirect" ||

                installed.action.redirect
                    ?.regexSubstitution !==
                    expected.action.redirect
                        .regexSubstitution ||

                installed.condition.regexFilter !==
                    expected.condition.regexFilter ||

                installed.condition
                    .isUrlFilterCaseSensitive !== true ||

                installed.condition
                    .resourceTypes?.length !== 1 ||

                !installed.condition
                    .resourceTypes.includes("main_frame") ||

                installed.condition
                    .requestMethods?.length !== 1 ||

                !installed.condition
                    .requestMethods.includes("get")

            ) {

                throw new Error(

                    `Navigation rule ${expected.id} is inconsistent`
                );
            }
        }

        return true;
    }


    // ==========================================
    // INSTALL NAVIGATION RULES
    // ==========================================

    async function installRules() {

        const rules = createRules();


        // Validate before installation

        await validateRules(rules);


        // Replace managed rules atomically

        await chrome.declarativeNetRequest
            .updateDynamicRules({

                removeRuleIds: [

                    ...MANAGED_RULE_IDS,

                    ...OBSOLETE_RULE_IDS
                ],

                addRules: rules
            });


        // Verify installation

        await verifyInstalledRules(rules);


        // Retrieve current status

        const status = await getStatus();

        console.log(

            "Expanded navigation rules initialized successfully",

            status
        );

        return status;
    }


    // ==========================================
    // GET NAVIGATION RULE STATUS
    // ==========================================

    async function getStatus() {

        const rules =
            await chrome.declarativeNetRequest
                .getDynamicRules();

        const managedRules = rules.filter(

            rule =>
                MANAGED_RULE_IDS.includes(rule.id)
        );

        const missingRuleIds =
            MANAGED_RULE_IDS.filter(

                id =>
                    !managedRules.some(

                        rule => rule.id === id
                    )
            );

        let verified = false;

        if (missingRuleIds.length === 0) {

            try {

                await verifyInstalledRules(
                    createRules()
                );

                verified = true;

            } catch (error) {

                console.error(

                    "Navigation verification failed:",

                    error.message
                );
            }
        }

        return {

            status:
                verified
                    ? "active"
                    : "incomplete",

            installedRules:
                managedRules.length,

            expectedRules:
                MANAGED_RULE_IDS.length,

            ruleIds:
                managedRules.map(
                    rule => rule.id
                ),

            missingRuleIds:
                missingRuleIds,

            priority:
                NAVIGATION_PRIORITY,

            supportedMethods: [
                "GET"
            ],

            supportedProtocols: [
                "HTTP",
                "HTTPS"
            ],

            publicTestHosts: [
                ...PUBLIC_TEST_HOSTS
            ],

            publicHostCount:
                PUBLIC_TEST_HOSTS.length,

            pathInterceptionEnabled:
                verified,

            queryInterceptionEnabled:
                verified,

            expandedInterceptionEnabled:
                verified,

            generalInterceptionEnabled:
                false,

            scope:
                "expanded_controlled_public_domains",

            verified:
                verified
        };
    }


    // ==========================================
    // PREVENT CONCURRENT INITIALIZATION
    // ==========================================

    function initialize() {

        if (!initializationPromise) {

            initializationPromise =
                installRules().finally(() => {

                    initializationPromise = null;
                });
        }

        return initializationPromise;
    }


    // ==========================================
    // PUBLIC METHODS
    // ==========================================

    return {

        initialize,

        getStatus
    };

})();
