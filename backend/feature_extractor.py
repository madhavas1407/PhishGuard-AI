from urllib.parse import urlparse
import ipaddress


def extract_features(url):

    url = str(url).strip()

    # Add a scheme if missing
    if "://" not in url:
        url = "http://" + url

    # Safely parse URL
    try:
        parsed = urlparse(url)
    except ValueError:
        # Recover from malformed IPv6 brackets
        cleaned_url = url.replace("[", "").replace("]", "")

        try:
            parsed = urlparse(cleaned_url)
        except ValueError:
            parsed = urlparse("")

    # Safely extract hostname
    try:
        hostname = parsed.hostname or ""
    except ValueError:
        hostname = ""

    # Check IP address
    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    # Suspicious keywords
    keywords = [
        "login", "verify", "account",
        "update", "secure", "password",
        "banking", "signin"
    ]

    features = {

        "url_length": len(url),

        "hostname_length": len(hostname),

        "number_of_dots": url.count("."),

        "number_of_hyphens": url.count("-"),

        "number_of_digits": sum(c.isdigit() for c in url),

        "has_https": int(parsed.scheme == "https"),

        "has_at_symbol": int("@" in url),

        "has_ip_address": has_ip,

        "number_of_subdomains": max(
            0, len(hostname.split(".")) - 2
        ),

        "has_punycode": int(
            "xn--" in hostname.lower()
        ),

        "has_suspicious_keyword": int(
            any(word in url.lower() for word in keywords)
        ),

        "path_length": len(parsed.path),

        "query_length": len(parsed.query)
    }

    return features