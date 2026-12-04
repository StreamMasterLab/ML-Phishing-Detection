
(() => {

    "use strict";

    // ==========================================
    // CONFIGURATION
    // ==========================================

    let navigationPending = false;

    // Only delegate broader coverage after the background verifies the
    // installed DNR rules. Keep the existing click fallback on failure.
    let generalInterceptionEnabled = false;
    chrome.runtime.sendMessage({type: "GET_NAVIGATION_COVERAGE"})
        .then(response => {
            generalInterceptionEnabled = response?.success === true &&
                response.data?.verified === true &&
                response.data?.generalInterceptionEnabled === true;
        })
        .catch(() => {});


    const PUBLIC_TEST_HOSTS = new Set([

        "www.google.com",

        "www.python.org",

        "github.com",

        "www.wikipedia.org",

        "en.wikipedia.org",

        "www.microsoft.com",

        "stackoverflow.com",

        "example.com"
    ]);

    const LOCAL_TEST_URL =
        "http://127.0.0.1:8080/safe_test.html";

    const SUPPORTED_PROTOCOLS = [
        "http:",
        "https:"
    ];


    // ==========================================
    // CHECK DNR NAVIGATION COVERAGE
    // ==========================================

    function isHandledByDNR(rawURL) {

        try {

            const destination =
                new URL(rawURL);


            // Fragments are not part of HTTP requests

            destination.hash = "";

            const url = destination.href;


            // ==================================
            // CONTROLLED LOCAL TEST WEBSITE
            // ==================================

            if (url === LOCAL_TEST_URL) {

                return true;
            }


            if (generalInterceptionEnabled &&
                SUPPORTED_PROTOCOLS.includes(destination.protocol)) {
                const hostname = destination.hostname.toLowerCase().replace(/\.$/, "");
                return hostname !== "localhost" &&
                    !hostname.endsWith(".localhost") &&
                    hostname !== "127.0.0.1";
            }

            // ==================================
            // EXPANDED PUBLIC WEBSITE COVERAGE
            // ==================================

            if (

                SUPPORTED_PROTOCOLS.includes(
                    destination.protocol
                ) &&

                !destination.port &&

                !destination.username &&

                !destination.password &&

                PUBLIC_TEST_HOSTS.has(
                    destination.hostname
                )

            ) {

                return true;
            }


            // ==================================
            // SYNTHETIC TEST WEBSITES
            // ==================================

            if (

                destination.protocol === "https:" &&

                !destination.port &&

                !destination.username &&

                !destination.password &&

                /^[a-z0-9-]+\.example\.test$/.test(
                    destination.hostname
                )

            ) {

                return true;
            }


            // Destination is outside DNR scope

            return false;

        } catch {

            return false;
        }
    }


    // ==========================================
    // EXTRACT DESTINATION URL
    // ==========================================

    function getDestination(event) {

        const anchor = event.composedPath().find(

            element =>
                element instanceof HTMLAnchorElement
        );


        // Verify anchor element

        if (

            !anchor ||

            !anchor.hasAttribute("href")

        ) {

            return null;
        }


        // Ignore download links

        if (anchor.hasAttribute("download")) {

            return null;
        }


        // Ignore unsupported browsing targets

        const target =

            anchor.getAttribute("target") ||

            document.querySelector("base[target]")
                ?.getAttribute("target");


        if (

            target &&

            target.toLowerCase() !== "_self"

        ) {

            return null;
        }


        // Parse destination URL

        let destination;

        try {

            destination = new URL(

                anchor.href,

                window.location.href
            );

        } catch {

            return null;
        }


        // Support HTTP and HTTPS only

        if (

            !SUPPORTED_PROTOCOLS.includes(
                destination.protocol
            )

        ) {

            return null;
        }


        // Ignore navigation within the same document

        const current =
            new URL(window.location.href);

        if (

            destination.origin === current.origin &&

            destination.pathname === current.pathname &&

            destination.search === current.search

        ) {

            return null;
        }


        return destination.href;
    }


    // ==========================================
    // AUTOMATIC LINK INTERCEPTION
    // ==========================================

    document.addEventListener(

        "click",

        async event => {


            // ==================================
            // VALIDATE CLICK EVENT
            // ==================================

            if (

                !event.isTrusted ||

                event.defaultPrevented ||

                event.button !== 0 ||

                event.ctrlKey ||

                event.shiftKey ||

                event.altKey ||

                event.metaKey

            ) {

                return;
            }


            // Extract destination

            const destination =
                getDestination(event);

            if (!destination) {

                return;
            }


            // ==================================
            // DNR PRIMARY INTERCEPTION
            // ==================================

            if (isHandledByDNR(destination)) {

                // Destination is covered by the
                // configured Chrome DNR rules.
                //
                // Avoid duplicate content-script
                // interception.

                return;
            }


            // ==================================
            // CONTENT SCRIPT FALLBACK
            // ==================================

            event.preventDefault();

            event.stopImmediatePropagation();


            // Prevent overlapping navigation requests

            if (navigationPending) {

                return;
            }

            navigationPending = true;


            try {

                const response =
                    await chrome.runtime.sendMessage({

                        type: "INTERCEPT_NAVIGATION",

                        url: destination
                    });


                // Verify background response

                if (!response?.success) {

                    throw new Error(

                        response?.error ||

                        "Security check unavailable"
                    );
                }

            } catch {

                // Keep navigation stopped on failure

                alert(

                    "Security verification unavailable. " +

                    "Navigation was stopped."
                );

            } finally {

                navigationPending = false;
            }
        },

        true
    );

})();
