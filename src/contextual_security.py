
import ipaddress
import re
import unicodedata

from urllib.parse import (
    urlsplit,
    parse_qsl
)

from src.feature_extraction import (
    normalize_url,
    get_domain_group
)

# ==========================================
# CONTEXTUAL SECURITY CONFIGURATION
# ==========================================

MAX_URL_LENGTH = 8192

SUBDOMAIN_REVIEW_THRESHOLD = 4

REDIRECT_PARAMETERS = {

    "url",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "return",
    "return_url",
    "return_to",
    "next",
    "continue",
    "destination",
    "target",
    "dest"
}

# ==========================================
# CONTEXTUAL SECURITY ANALYZER
# ==========================================

class ContextualSecurityAnalyzer:

    @staticmethod
    def is_ip_address(hostname):

        try:

            ipaddress.ip_address(hostname)

            return True

        except ValueError:

            return False

    # ======================================
    # INTERNATIONALIZED HOSTNAME
    # ======================================

    @staticmethod
    def decode_hostname(hostname):

        decoded_labels = []

        for label in hostname.split("."):

            if label.startswith("xn--"):

                try:

                    label = label.encode(
                        "ascii"
                    ).decode("idna")

                except UnicodeError:

                    pass

            decoded_labels.append(label)

        return ".".join(decoded_labels)

    # ======================================
    # CHARACTER SCRIPT ANALYSIS
    # ======================================

    @staticmethod
    def get_character_scripts(text):

        scripts = set()

        supported_scripts = (

            "LATIN",
            "CYRILLIC",
            "GREEK",
            "ARABIC",
            "HEBREW",
            "DEVANAGARI",
            "BENGALI",
            "HIRAGANA",
            "KATAKANA",
            "HANGUL"
        )

        for character in text:

            if not character.isalpha():

                continue

            name = unicodedata.name(
                character,
                ""
            )

            for script in supported_scripts:

                if name.startswith(script + " "):

                    scripts.add(script)

                    break

            if name.startswith(
                "CJK UNIFIED IDEOGRAPH"
            ):

                scripts.add("HAN")

        return scripts

    def has_mixed_script_label(self, hostname):

        decoded = self.decode_hostname(
            hostname
        )

        for label in decoded.split("."):

            scripts = self.get_character_scripts(
                label
            )

            # Focus on common Latin, Cyrillic
            # and Greek character mixing.

            relevant = scripts.intersection({

                "LATIN",
                "CYRILLIC",
                "GREEK"
            })

            if len(relevant) > 1:

                return True

        return False

    # ======================================
    # SUBDOMAIN ANALYSIS
    # ======================================

    @staticmethod
    def count_subdomains(
        hostname,
        registered_domain
    ):

        if hostname == registered_domain:

            return 0

        suffix = "." + registered_domain

        if hostname.endswith(suffix):

            prefix = hostname[
                :-len(suffix)
            ]

            return len([

                label

                for label in prefix.split(".")

                if label
            ])

        return 0

    # ======================================
    # REDIRECT PARAMETER ANALYSIS
    # ======================================

    @staticmethod
    def find_external_redirects(
        query_parameters,
        current_domain
    ):

        redirects = []

        for key, value in query_parameters:

            if key.lower() not in REDIRECT_PARAMETERS:

                continue

            value = value.strip()

            if value.startswith("//"):

                value = "https:" + value

            try:

                parsed = urlsplit(value)

                if parsed.scheme.lower() not in {

                    "http",
                    "https"
                }:

                    continue

                if not parsed.hostname:

                    continue

                destination = get_domain_group(
                    value
                )

                if destination != current_domain:

                    redirects.append({

                        "parameter": key,

                        "destination_domain":
                            destination
                    })

            except (ValueError, TypeError):

                continue

        return redirects

    # ======================================
    # MAIN URL ANALYSIS
    # ======================================

    def analyze(self, url):

        if not isinstance(url, str):

            raise ValueError(
                "URL must be a string"
            )

        if len(url) > MAX_URL_LENGTH:

            raise ValueError(
                "URL exceeds maximum length"
            )

        url = normalize_url(url)

        parsed = urlsplit(url)

        hostname = parsed.hostname.lower().rstrip(".")

        registered_domain = get_domain_group(url)

        path = parsed.path

        query = parsed.query

        path_segments = [

            segment

            for segment in path.split("/")

            if segment
        ]

        query_parameters = parse_qsl(

            query,

            keep_blank_values=True,

            max_num_fields=4096
        )

        security_signals = []

        contextual_observations = []

        is_ip = self.is_ip_address(
            hostname
        )

        has_punycode = any(

            label.startswith("xn--")

            for label in hostname.split(".")
        )

        has_userinfo = (

            parsed.username is not None

            or parsed.password is not None
        )

        mixed_scripts = (
            self.has_mixed_script_label(
                hostname
            )
        )

        is_https = (
            parsed.scheme.lower() == "https"
        )

        expected_port = (
            443 if is_https else 80
        )

        non_standard_port = (

            parsed.port is not None

            and parsed.port != expected_port
        )

        subdomain_count = (

            0 if is_ip

            else self.count_subdomains(

                hostname,

                registered_domain
            )
        )

        numeric_path_segments = sum(

            segment.isdigit()

            for segment in path_segments
        )

        hostname_digits = sum(

            character.isdigit()

            for character in hostname
        )

        path_digits = sum(

            character.isdigit()

            for character in path
        )

        query_digits = sum(

            character.isdigit()

            for character in query
        )

        encoded_characters = len(

            re.findall(
                r"%[0-9a-fA-F]{2}",
                url
            )
        )

        external_redirects = (

            self.find_external_redirects(

                query_parameters,

                registered_domain
            )
        )

        # ==================================
        # SECURITY SIGNALS
        # ==================================

        if has_userinfo:

            security_signals.append({

                "code": "URL_USERINFO",

                "severity": "high",

                "description":
                    "URL contains embedded user information "
                    "that may obscure the actual destination."
            })

        if mixed_scripts:

            security_signals.append({

                "code": "MIXED_SCRIPT_HOSTNAME",

                "severity": "high",

                "description":
                    "A hostname label mixes Latin, Cyrillic "
                    "or Greek characters."
            })

        if is_ip:

            security_signals.append({

                "code": "IP_ADDRESS_HOSTNAME",

                "severity": "medium",

                "description":
                    "URL uses an IP address instead "
                    "of a domain name."
            })

        if has_punycode:

            security_signals.append({

                "code": "PUNYCODE_HOSTNAME",

                "severity": "medium",

                "description":
                    "Hostname contains an encoded "
                    "internationalized domain label."
            })

        if non_standard_port:

            security_signals.append({

                "code": "NON_STANDARD_PORT",

                "severity": "medium",

                "description":
                    "URL uses a non-standard "
                    "connection port."
            })

        if subdomain_count >= SUBDOMAIN_REVIEW_THRESHOLD:

            security_signals.append({

                "code": "EXCESSIVE_SUBDOMAINS",

                "severity": "medium",

                "description":
                    "Hostname contains multiple "
                    "levels of subdomains."
            })

        if external_redirects:

            security_signals.append({

                "code": "EXTERNAL_REDIRECT_PARAMETER",

                "severity": "medium",

                "description":
                    "A URL parameter contains an "
                    "external destination."

            })

        if not is_https:

            security_signals.append({

                "code": "UNENCRYPTED_HTTP",

                "severity": "low",

                "description":
                    "URL uses HTTP instead of HTTPS."
            })

        # ==================================
        # CONTEXTUAL OBSERVATIONS
        # ==================================

        if numeric_path_segments > 0:

            contextual_observations.append({

                "code": "NUMERIC_PATH_SEGMENTS",

                "description":
                    "Numeric path segments may represent "
                    "normal resource identifiers."
            })

        if query_parameters:

            contextual_observations.append({

                "code": "QUERY_PARAMETERS",

                "description":
                    "Query parameters can represent "
                    "search terms, filters or application data."
            })

        if (

            hostname_digits == 0

            and (path_digits > 0 or query_digits > 0)
        ):

            contextual_observations.append({

                "code": "DIGITS_OUTSIDE_HOSTNAME",

                "description":
                    "Digits occur in the URL path or query "
                    "rather than the hostname."
            })

        if encoded_characters > 0:

            contextual_observations.append({

                "code": "PERCENT_ENCODING",

                "description":
                    "URL contains percent-encoded characters."
            })

        # ==================================
        # SIGNAL SUMMARY
        # ==================================

        high_count = sum(

            signal["severity"] == "high"

            for signal in security_signals
        )

        medium_count = sum(

            signal["severity"] == "medium"

            for signal in security_signals
        )

        low_count = sum(

            signal["severity"] == "low"

            for signal in security_signals
        )

        return {

            "hostname": hostname,

            "registered_domain":
                registered_domain,

            "is_https": is_https,

            "is_ip_address": is_ip,

            "has_punycode": has_punycode,

            "has_userinfo": has_userinfo,

            "has_mixed_scripts": mixed_scripts,

            "non_standard_port":
                non_standard_port,

            "subdomain_count":
                subdomain_count,

            "hostname_digits":
                hostname_digits,

            "path_digits":
                path_digits,

            "query_digits":
                query_digits,

            "numeric_path_segments":
                numeric_path_segments,

            "query_parameter_count":
                len(query_parameters),

            "encoded_character_count":
                encoded_characters,

            "external_redirects":
                external_redirects,

            "security_signals":
                security_signals,

            "contextual_observations":
                contextual_observations,

            "high_signal_count":
                high_count,

            "medium_signal_count":
                medium_count,

            "low_signal_count":
                low_count,

            "has_security_signals":
                bool(security_signals),

            "analysis_type":
                "static_url_context",

            "website_accessed": False
        }