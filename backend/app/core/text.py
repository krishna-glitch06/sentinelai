"""Text / network helpers: IP classification and IOC extraction."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b")
_SHA256_RE = re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])")
_SHA1_RE = re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{40}(?![a-fA-F0-9])")
_MD5_RE = re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# File extensions / internal suffixes that the domain regex would otherwise match.
_NON_DOMAIN_SUFFIXES = {
    "log", "php", "html", "htm", "json", "jsonl", "js", "ts", "tsx", "jsx", "css", "scss", "txt",
    "conf", "cfg", "service", "socket", "py", "sh", "bash", "bat", "ps1", "exe", "dll", "md", "csv",
    "xml", "yml", "yaml", "sql", "db", "sqlite", "tmp", "bak", "old", "pid", "lock", "local",
    "localdomain", "internal", "lan", "home", "arpa", "gz", "zip", "tar", "png", "jpg", "jpeg",
    "svg", "pdf", "so", "bin", "run", "state", "cache", "pl", "rb", "go", "rs", "java", "class",
}

# Internal-only ranges. Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
# are intentionally treated as external so synthetic scenarios behave like real internet sources.
_INTERNAL_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
]


def is_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def is_internal_ip(value: str | None) -> bool:
    if not value or not is_ip(value):
        return False
    addr = ipaddress.ip_address(value.strip())
    return any(addr in network for network in _INTERNAL_NETWORKS)


def is_external_ip(value: str | None) -> bool:
    if not value or not is_ip(value):
        return False
    addr = ipaddress.ip_address(value.strip())
    if addr.is_multicast or addr.is_unspecified:
        return False
    return not any(addr in network for network in _INTERNAL_NETWORKS)


def is_internal_ip_or_hostname(value: str | None) -> bool:
    """True when a host-like value refers to private infrastructure."""

    if not value:
        return False
    if is_ip(value):
        return is_internal_ip(value)
    return True


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        key = value.lower()
        if key not in seen:
            seen.add(key)
            result.append(value)
    return result


def extract_iocs(text: str | None) -> dict[str, list[str]]:
    """Extract observables from free text.

    Returns a dict keyed by ``ip``, ``domain``, ``url``, ``sha256``, ``sha1``,
    ``md5`` and ``cve``. IPv6 addresses are not extracted from free text.
    """

    result: dict[str, list[str]] = {
        "ip": [],
        "domain": [],
        "url": [],
        "sha256": [],
        "sha1": [],
        "md5": [],
        "cve": [],
    }
    if not text:
        return result

    ips: list[str] = []
    for match in _IPV4_RE.findall(text):
        try:
            ipaddress.IPv4Address(match)
        except ValueError:
            continue
        ips.append(match)
    result["ip"] = _dedupe(ips)

    urls = [match.rstrip(".,;:") for match in _URL_RE.findall(text)]
    result["url"] = _dedupe(urls)

    url_stripped = _URL_RE.sub(" ", text)
    ip_stripped = _IPV4_RE.sub(" ", url_stripped)
    domains: list[str] = []
    for match in _DOMAIN_RE.findall(ip_stripped):
        candidate = match.lower().rstrip(".")
        tld = candidate.rsplit(".", 1)[-1]
        if tld in _NON_DOMAIN_SUFFIXES:
            continue
        # Skip things that look like hostnames with a numeric-only label (e.g. file names).
        if candidate.replace(".", "").isdigit():
            continue
        domains.append(candidate)

    # Hostnames embedded in URLs (https://c2-sync.evil/api/...) are observables too.
    for url in result["url"]:
        try:
            host = (urlparse(url).hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        if not host or "." not in host:
            continue
        try:
            ipaddress.ip_address(host)
            continue  # IP-literal URL; already captured as an IP observable
        except ValueError:
            pass
        tld = host.rsplit(".", 1)[-1]
        if tld in _NON_DOMAIN_SUFFIXES:
            continue
        domains.append(host)
    result["domain"] = _dedupe(domains)

    for key, pattern in (("sha256", _SHA256_RE), ("sha1", _SHA1_RE), ("md5", _MD5_RE)):
        result[key] = _dedupe([match.lower() for match in pattern.findall(text)])

    result["cve"] = _dedupe([match.upper() for match in _CVE_RE.findall(text)])
    return result


def flatten_iocs(iocs: dict[str, list[str]]) -> list[dict[str, str]]:
    """Turn the grouped IOC dict into an ordered list of ``{"type", "value"}`` items."""

    order = ["ip", "domain", "url", "sha256", "sha1", "md5", "cve"]
    flattened: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for ioc_type in order:
        for value in iocs.get(ioc_type, []):
            key = (ioc_type, value.lower())
            if key in seen:
                continue
            seen.add(key)
            flattened.append({"type": ioc_type, "value": value})
    return flattened


def merge_iocs(*ioc_dicts: dict[str, list[str]] | None) -> dict[str, list[str]]:
    merged: dict[str, list[str]] = {
        "ip": [], "domain": [], "url": [], "sha256": [], "sha1": [], "md5": [], "cve": []
    }
    for iocs in ioc_dicts:
        if not iocs:
            continue
        for key in merged:
            merged[key].extend(iocs.get(key, []))
    for key in merged:
        merged[key] = _dedupe(merged[key])
    return merged


def safe_summary(data: Any, max_len: int = 240) -> str:
    text = str(data).replace("\n", " ").strip()
    return text if len(text) <= max_len else text[: max_len - 1] + "…"
