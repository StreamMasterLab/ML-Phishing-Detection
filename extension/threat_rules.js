
const ThreatRules = (() => {

    const MAX_RULES = 1000;

    const RULE_ID_START = 10000;


    // ======================================
    // ESCAPE REGULAR EXPRESSION CHARACTERS
    // ======================================

    function escapeRegex(value) {

        return value.replace(
            /[.*+?^${}()|[\]\\]/g,
            "\\$&"
        );
    }


    // ======================================
    // CREATE DYNAMIC THREAT RULES
    // ======================================

    async function createRules(urls) {

        const rules = [];

        const seen = new Set();

        for (const rawURL of urls) {

            if (rules.length >= MAX_RULES) {
                break;
            }

            try {

                const parsed = new URL(rawURL);

                if (
                    !["http:", "https:"]
                        .includes(parsed.protocol)
                ) {
                    continue;
                }

                if (
                    parsed.username ||
                    parsed.password
                ) {
                    continue;
                }

                parsed.hash = "";

                const url = parsed.href;

                if (seen.has(url)) {
                    continue;
                }

                const regex =
                    "^" + escapeRegex(url) + "$";

                const support =
                    await chrome.declarativeNetRequest
                        .isRegexSupported({

                            regex: regex,

                            isCaseSensitive: true
                        });

                if (!support.isSupported) {
                    continue;
                }

                seen.add(url);

                rules.push({

                    id: RULE_ID_START + rules.length,

                    priority: 1000,

                    action: {

                        type: "redirect",

                        redirect: {

                            extensionPath:
                                "/threat_blocked.html"
                        }
                    },

                    condition: {

                        regexFilter: regex,

                        isUrlFilterCaseSensitive: true,

                        resourceTypes: [
                            "main_frame"
                        ]
                    }
                });

            } catch {

                continue;
            }
        }

        return rules;
    }


    // ======================================
    // SYNCHRONIZE DYNAMIC RULES
    // ======================================

    async function synchronize(urls) {

        if (!Array.isArray(urls)) {

            throw new Error(
                "Invalid threat rule response"
            );
        }

        const newRules =
            await createRules(urls);

        const existingRules =
            await chrome.declarativeNetRequest
                .getDynamicRules();

        const oldRuleIds = existingRules

            .filter(rule =>

                rule.id >= RULE_ID_START &&

                rule.id <
                    RULE_ID_START + MAX_RULES
            )

            .map(rule => rule.id);

        await chrome.declarativeNetRequest
            .updateDynamicRules({

                removeRuleIds: oldRuleIds,

                addRules: newRules
            });

        return {

            installedRules: newRules.length,

            removedRules: oldRuleIds.length,

            skippedURLs:
                urls.length - newRules.length,

            synchronizedAt:
                new Date().toISOString()
        };
    }


    // ======================================
    // PUBLIC FUNCTIONS
    // ======================================

    return {

        createRules,

        synchronize
    };

})();
