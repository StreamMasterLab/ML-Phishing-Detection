
"use strict";

const URLValidator = (() => {

    // ==========================================
    // CONFIGURATION
    // ==========================================

    const MAX_URL_LENGTH = 8192;

    const LOCAL_TEST_URL =
        "http://127.0.0.1:8080/safe_test.html";

    const PUBLIC_TEST_URLS = new Set([
        "https://www.google.com/",
        "https://www.python.org/",
        "https://github.com/"
    ]);

    const ALLOWED_PROTOCOLS = [
        "http:",
        "https:"
    ];

    const INTERNAL_SUFFIXES = [
        ".localhost",
        ".local",
        ".internal",
        ".lan",
        ".home",
        ".home.arpa",
        ".corp",
        ".onion",
        ".invalid",
        ".example",
        ".test"
    ];


    // ==========================================
    // VALIDATE DESTINATION
    // ==========================================

    function validate(rawURL) {

        if (typeof rawURL !== "string") {

            throw new Error(
                "Invalid URL input"
            );
        }

        if (
            !rawURL ||
            rawURL.length > MAX_URL_LENGTH
        ) {

            throw new Error(
                "Invalid URL length"
            );
        }

        if (
            /[\s\u0000-\u001F\u007F]/.test(rawURL) ||
            rawURL.includes("\\")
        ) {

            throw new Error(
                "Invalid URL characters"
            );
        }

        let parsed;

        try {

            parsed = new URL(rawURL);

        } catch {

            throw new Error(
                "Malformed URL"
            );
        }

        if (
            !ALLOWED_PROTOCOLS.includes(
                parsed.protocol
            )
        ) {

            throw new Error(
                "Unsupported URL protocol"
            );
        }

        if (!parsed.hostname) {

            throw new Error(
                "Missing hostname"
            );
        }

        if (
            parsed.username ||
            parsed.password
        ) {

            throw new Error(
                "URLs containing credentials are unsupported"
            );
        }

        if (
            parsed.href.length > MAX_URL_LENGTH
        ) {

            throw new Error(
                "Normalized URL is too long"
            );
        }

        return parsed.href;
    }


    // ==========================================
    // EXTRACT DESTINATION INFORMATION
    // ==========================================

    function getDetails(rawURL) {

        const url = validate(rawURL);

        const parsed = new URL(url);

        return {

            url: url,

            protocol: parsed.protocol,

            hostname: parsed.hostname,

            port: parsed.port,

            pathname: parsed.pathname,

            query: parsed.search,

            fragment: parsed.hash,

            isHTTPS:
                parsed.protocol === "https:"
        };
    }


    // ==========================================
    // CHECK IPV4 ADDRESS
    // ==========================================

    function isIPv4Address(hostname) {

        const parts = hostname.split(".");

        return (

            parts.length === 4 &&

            parts.every(part =>

                /^\d{1,3}$/.test(part) &&

                Number(part) >= 0 &&

                Number(part) <= 255
            )
        );
    }


    // ==========================================
    // CHECK NON-PUBLIC IPV4 ADDRESS
    // ==========================================

    function isNonPublicIPv4(hostname) {

        if (!isIPv4Address(hostname)) {

            return false;
        }

        const [a, b, c] =
            hostname.split(".").map(Number);

        return (

            // Unspecified and private networks
            a === 0 ||

            a === 10 ||

            // Carrier-grade NAT
            (a === 100 && b >= 64 && b <= 127) ||

            // Loopback
            a === 127 ||

            // Link-local
            (a === 169 && b === 254) ||

            // Private network
            (a === 172 && b >= 16 && b <= 31) ||

            // Special-purpose addresses
            (a === 192 && b === 0 && c === 0) ||

            // Documentation addresses
            (a === 192 && b === 0 && c === 2) ||

            // Private network
            (a === 192 && b === 168) ||

            // Benchmarking networks
            (a === 198 && (b === 18 || b === 19)) ||

            // Documentation addresses
            (a === 198 && b === 51 && c === 100) ||

            (a === 203 && b === 0 && c === 113) ||

            // Multicast and reserved addresses
            a >= 224
        );
    }


    // ==========================================
    // CHECK EXCLUDED HOSTNAMES
    // ==========================================

    function isExcludedHostname(rawHostname) {

        const hostname = rawHostname
            .toLowerCase()
            .replace(/\.+$/, "");

        if (!hostname) {

            return true;
        }

        // Exclude localhost and internal hostnames

        if (

            hostname === "localhost" ||

            !hostname.includes(".")

        ) {

            return true;
        }


        // Exclude IPv6 literal addresses
        // during the current development phase

        if (

            hostname.includes(":") ||

            hostname.startsWith("[")

        ) {

            return true;
        }


        // Exclude internal and reserved suffixes

        if (

            INTERNAL_SUFFIXES.some(

                suffix =>
                    hostname.endsWith(suffix)
            )

        ) {

            return true;
        }


        // Exclude non-public IPv4 addresses

        if (isNonPublicIPv4(hostname)) {

            return true;
        }

        return false;
    }


    // ==========================================
    // CHECK CONTROLLED TEST SCOPE
    // ==========================================

    function isControlledTestURL(rawURL) {

        const url = validate(rawURL);

        const parsed = new URL(url);

        const isSynthetic =

            parsed.protocol === "https:" &&

            /^[a-z0-9-]+\.example\.test$/.test(
                parsed.hostname
            ) &&

            !parsed.port;

        const isLocal =
            url === LOCAL_TEST_URL;

        return isSynthetic || isLocal;
    }


    // ==========================================
    // CHECK PUBLIC TEST WEBSITE
    // ==========================================

    function isPublicTestURL(rawURL) {

        const url = validate(rawURL);

        return PUBLIC_TEST_URLS.has(url);
    }


    // ==========================================
    // CHECK CURRENT AUTHORIZATION SCOPE
    // ==========================================

    function isAuthorizedTestURL(rawURL) {

        const url = validate(rawURL);

        return (

            url === LOCAL_TEST_URL ||

            isPublicTestURL(url)
        );
    }


    // ==========================================
    // CHECK SUPPORTED NAVIGATION
    // ==========================================

    function isSupportedNavigationURL(rawURL) {

        try {

            const url = validate(rawURL);

            const parsed = new URL(url);


            // Preserve controlled testing

            if (isControlledTestURL(url)) {

                return true;
            }


            // Exclude local and internal destinations

            if (
                isExcludedHostname(
                    parsed.hostname
                )
            ) {

                return false;
            }

            return true;

        } catch {

            return false;
        }
    }


    // ==========================================
    // CHECK EXPANDED AUTHORIZATION ELIGIBILITY
    // ==========================================

    function isEligibleForAuthorization(rawURL) {

        try {

            const url = validate(rawURL);

            if (!isSupportedNavigationURL(url)) {

                return false;
            }


            // Preserve the local safe test page

            if (url === LOCAL_TEST_URL) {

                return true;
            }


            // Synthetic websites must never be opened

            if (isControlledTestURL(url)) {

                return false;
            }

            return true;

        } catch {

            return false;
        }
    }


    // ==========================================
    // PUBLIC METHODS
    // ==========================================

    return {

        validate,

        getDetails,

        isIPv4Address,

        isNonPublicIPv4,

        isExcludedHostname,

        isControlledTestURL,

        isPublicTestURL,

        isAuthorizedTestURL,

        isSupportedNavigationURL,

        isEligibleForAuthorization
    };

})();
