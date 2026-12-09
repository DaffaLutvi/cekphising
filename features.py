import ipaddress
import re
from urllib.parse import parse_qsl, urlsplit


FEATURES = [
    "NumDots",
    "SubdomainLevel",
    "PathLevel",
    "UrlLength",
    "NumDash",
    "NumDashInHostname",
    "AtSymbol",
    "TildeSymbol",
    "NumUnderscore",
    "NumPercent",
    "NumQueryComponents",
    "NumAmpersand",
    "NumHash",
    "NumNumericChars",
    "NoHttps",
    "IpAddress",
    "HttpsInHostname",
    "HostnameLength",
    "PathLength",
    "QueryLength",
    "DoubleSlashInPath",
    "NumSensitiveWords",
]

_SENSITIVE_WORDS = re.compile(
    r"\b(?:secure|account|webscr|login|ebayisapi|signin|banking|confirm)\b"
)


def extract(url: str) -> dict:
    """Hitung 22 fitur dari teks URL tanpa mengakses website."""
    parsed = urlsplit(url)
    hostname = parsed.hostname or ""

    try:
        ip_address = ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        ip_address = None
        is_ip = False

    labels = hostname.rstrip(".").split(".") if hostname else []
    subdomain_level = 0 if is_ip else max(len(labels) - 2, 0)
    sensitive_words = _SENSITIVE_WORDS.findall(url.lower())

    return {
        "NumDots": url.count("."),
        "SubdomainLevel": subdomain_level,
        "PathLevel": parsed.path.count("/"),
        "UrlLength": len(url),
        "NumDash": url.count("-"),
        "NumDashInHostname": hostname.count("-"),
        "AtSymbol": int("@" in url),
        "TildeSymbol": int("~" in url),
        "NumUnderscore": url.count("_"),
        "NumPercent": url.count("%"),
        "NumQueryComponents": len(parse_qsl(parsed.query, keep_blank_values=True)),
        "NumAmpersand": url.count("&"),
        "NumHash": url.count("#"),
        "NumNumericChars": sum("0" <= character <= "9" for character in url),
        "NoHttps": int(parsed.scheme.lower() != "https"),
        "IpAddress": int(isinstance(ip_address, ipaddress.IPv4Address)),
        "HttpsInHostname": int("https" in hostname.lower()),
        "HostnameLength": len(hostname),
        "PathLength": len(parsed.path),
        "QueryLength": len(parsed.query),
        "DoubleSlashInPath": int("//" in parsed.path),
        "NumSensitiveWords": len(sensitive_words),
    }
