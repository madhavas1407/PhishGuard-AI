from urllib.parse import urlparse, unquote
import ipaddress


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "update",
    "secure",
    "password",
    "banking",
    "signin",
    "confirm",
    "wallet",
    "payment",
    "authenticate",
    "credential",
    "recover",
    "suspended"
]

URL_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "ow.ly",
    "rebrand.ly"
]

SUSPICIOUS_EXTENSIONS = [
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".msi",
    ".apk",
    ".zip",
    ".rar"
]


def analyze_url(url: str):

    url = str(url).strip()

    if not url:
        raise ValueError("URL cannot be empty")

    # Add scheme if missing
    if "://" not in url:
        url = "https://" + url

    # Parse URL safely
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""

    except ValueError:
        raise ValueError("Invalid URL format")

    if not hostname:
        raise ValueError("Invalid URL: hostname not found")

    score = 0
    reasons = []
    recommendations = []
    indicators = {}

    # 1. HTTPS Check
    https_enabled = parsed.scheme.lower() == "https"

    indicators["https_enabled"] = https_enabled

    if not https_enabled:
        score += 15
        reasons.append("Website does not use HTTPS")

        recommendations.append(
            "Avoid entering sensitive information "
            "on non-HTTPS websites."
        )

    # 2. IP Address Detection
    try:
        ipaddress.ip_address(hostname)
        indicators["ip_address"] = True

        score += 25
        reasons.append(
            "URL uses an IP address instead of a domain"
        )

        recommendations.append(
            "Verify the website identity carefully."
        )

    except ValueError:
        indicators["ip_address"] = False

    # 3. @ Symbol Detection
    indicators["at_symbol"] = "@" in url

    if indicators["at_symbol"]:
        score += 20

        reasons.append(
            "URL contains an @ symbol"
        )

        recommendations.append(
            "Check the actual destination hostname."
        )

    # 4. URL Length Check
    indicators["long_url"] = len(url) > 75

    if indicators["long_url"]:
        score += 10

        reasons.append(
            "URL is unusually long"
        )

    # 5. Suspicious Keyword Detection
    found_keywords = [
        word
        for word in SUSPICIOUS_KEYWORDS
        if word in url.lower()
    ]

    indicators["suspicious_keywords"] = found_keywords

    if found_keywords:
        score += 10

        reasons.append(
            "Suspicious keywords found: "
            + ", ".join(found_keywords)
        )

        recommendations.append(
            "Be careful with links requesting passwords "
            "or account information."
        )

    # 6. Subdomain Analysis
    subdomain_count = max(
        0,
        len(hostname.split(".")) - 2
    )

    indicators["subdomain_count"] = subdomain_count

    if subdomain_count > 1:
        score += 15

        reasons.append(
            "URL contains multiple subdomains"
        )

    # 7. Punycode Detection
    punycode_detected = "xn--" in hostname.lower()

    indicators["punycode"] = punycode_detected

    if punycode_detected:
        score += 20

        reasons.append(
            "Domain contains Punycode encoding"
        )

        recommendations.append(
            "Check the domain for lookalike characters."
        )

    # 8. URL Shortener Detection
    hostname_lower = hostname.lower()

    is_shortened = any(
        hostname_lower == domain
        or hostname_lower.endswith("." + domain)
        for domain in URL_SHORTENERS
    )

    indicators["url_shortener"] = is_shortened

    if is_shortened:
        score += 15

        reasons.append(
            "URL uses a known URL shortening service"
        )

        recommendations.append(
            "Verify the final destination of the shortened link."
        )

    # 9. Suspicious File Detection
    path_lower = parsed.path.lower()

    suspicious_file = any(
        path_lower.endswith(extension)
        for extension in SUSPICIOUS_EXTENSIONS
    )

    indicators["suspicious_file"] = suspicious_file

    if suspicious_file:
        score += 20

        reasons.append(
            "URL points to a potentially risky file type"
        )

        recommendations.append(
            "Avoid downloading unexpected executable files."
        )

    # 10. Port Analysis
    try:
        port = parsed.port

    except ValueError:
        raise ValueError("Invalid port number in URL")

    nonstandard_port = (
        port is not None and port not in [80, 443]
    )

    indicators["nonstandard_port"] = nonstandard_port

    if nonstandard_port:
        score += 10

        reasons.append(
            "URL uses a non-standard port"
        )

    # 11. Encoded Character Detection
    decoded_url = unquote(url)

    encoded_characters = decoded_url != url

    indicators["encoded_characters"] = encoded_characters

    if encoded_characters:
        score += 5

        reasons.append(
            "URL contains encoded characters"
        )

    # 12. Multiple Hyphens
    hyphen_count = hostname.count("-")

    indicators["hostname_hyphens"] = hyphen_count

    if hyphen_count >= 3:
        score += 10

        reasons.append(
            "Domain contains multiple hyphens"
        )

    # Keep score between 0 and 100
    score = min(score, 100)

    # 13. Risk Classification
    if score >= 60:

        risk_level = "High"

        recommendation = (
            "Avoid this URL unless its authenticity "
            "is independently verified."
        )

    elif score >= 30:

        risk_level = "Medium"

        recommendation = (
            "Verify the website before sharing "
            "personal information."
        )

    else:

        risk_level = "Low"

        recommendation = (
            "No major indicators were detected "
            "by these basic checks."
        )

    # Default messages
    if not reasons:

        reasons.append(
            "No suspicious indicators found "
            "by these basic checks."
        )

    if not recommendations:

        recommendations.append(
            "Continue using normal browsing precautions."
        )

    # Final Result
    return {

        "url": url,

        "risk_score": score,

        "risk_level": risk_level,

        "reasons": reasons,

        "indicators": indicators,

        "recommendation": recommendation,

        "recommendations": recommendations,

        "disclaimer": (
            "This is a preliminary heuristic assessment. "
            "It does not guarantee website safety."
        )
    }