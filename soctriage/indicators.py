"""Extraction, normalisation and validation of indicators of compromise.

Indicators arrive from tickets, reports and mail bodies in whatever shape the sender used, which
in practice means defanged in one of a dozen conventions. Everything here normalises to a single
canonical form so that indicators from different sources can be compared and deduplicated.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit

# Defanging conventions seen in the wild, applied before parsing.
_REFANG = [
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[:\]|\(:\)|\[colon\]", re.IGNORECASE), ":"),
    (re.compile(r"\[@\]|\(@\)|\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\bhxxp(s?)\b", re.IGNORECASE), r"http\1"),
    (re.compile(r"\bmeow(s?)\b(?=://)", re.IGNORECASE), r"http\1"),
    (re.compile(r"\bfxp\b", re.IGNORECASE), "ftp"),
]

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(r"\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}\b")
_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'\]\[)]+", re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_DOMAIN = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\b")
_HASHES = {
    32: re.compile(r"\b[A-Fa-f0-9]{32}\b"),
    40: re.compile(r"\b[A-Fa-f0-9]{40}\b"),
    64: re.compile(r"\b[A-Fa-f0-9]{64}\b"),
}


def _load_tlds() -> frozenset[str]:
    path = Path(__file__).with_name("data") / "tlds.txt"
    return frozenset(
        line.strip().lower()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    )


# Without this, header syntax such as "header.from=" and "smtp.mailfrom=", and the local part of
# an address such as "j.kowalski", are all reported as domains and swamp a triage report.
VALID_TLDS = _load_tlds()

# Extensions that look like a TLD in a bare filename. Kept separate from the TLD check because a
# few of them, such as .zip and .jar, really are delegated TLDs.
_FILE_SUFFIXES = {
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "pdf",
    "zip",
    "rar",
    "7z",
    "exe",
    "dll",
    "js",
    "vbs",
    "ps1",
    "bat",
    "cmd",
    "jar",
    "iso",
    "img",
    "msi",
    "lnk",
    "html",
    "htm",
    "txt",
    "csv",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "svg",
    "json",
    "xml",
    "yml",
    "yaml",
    "log",
    "tmp",
    "dat",
    "bin",
}


class IndicatorType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"


@dataclass(frozen=True, order=True)
class Indicator:
    type: IndicatorType
    value: str

    def defanged(self) -> str:
        return defang(self.value)


def refang(text: str) -> str:
    for pattern, replacement in _REFANG:
        text = pattern.sub(replacement, text)
    return text


def defang(value: str) -> str:
    """Render an indicator so it cannot be clicked or resolved by accident."""
    return (
        value.replace("http://", "hxxp://")
        .replace("https://", "hxxps://")
        .replace(".", "[.]")
        .replace("@", "[@]")
    )


class IpScope(StrEnum):
    """Where an address can appear.

    Analysts need internal addresses in a report as much as external ones - the internal host is
    usually the victim - so extraction keeps everything and the scope is reported alongside.
    """

    PUBLIC = "public"
    PRIVATE = "private"
    LOOPBACK = "loopback"
    LINK_LOCAL = "link-local"
    MULTICAST = "multicast"
    DOCUMENTATION = "documentation"
    RESERVED = "reserved"


# RFC 5737 and RFC 3849 ranges. Python's ipaddress reports these as private, which is misleading
# in a report: an address from here is not an internal host, it is an example that should never
# appear in real telemetry at all.
_DOCUMENTATION_RANGES = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
]


def ip_scope(value: str) -> IpScope | None:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if any(
        address in network
        for network in _DOCUMENTATION_RANGES
        if network.version == address.version
    ):
        return IpScope.DOCUMENTATION
    if address.is_loopback:
        return IpScope.LOOPBACK
    if address.is_link_local:
        return IpScope.LINK_LOCAL
    if address.is_multicast:
        return IpScope.MULTICAST
    if address.is_private:
        return IpScope.PRIVATE
    if address.is_global:
        return IpScope.PUBLIC
    return IpScope.RESERVED


def _valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def _plausible_domain(value: str) -> bool:
    label = value.rsplit(".", 1)
    if len(label) != 2:
        return False
    tld = label[1].lower()
    if tld not in VALID_TLDS or tld in _FILE_SUFFIXES:
        return False
    return len(value) <= 253 and not _valid_ipv4(value)


def registrable_domain(host: str) -> str:
    """Best-effort eTLD+1 without a public suffix list.

    A two-label suffix such as co.uk is handled by a short table. This is approximate and is
    documented as such: it is used for grouping in a report, never for a blocking decision.
    """
    host = host.lower().strip(".")
    two_label_suffixes = {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "co.nz",
        "com.br",
        "com.pl",
        "net.pl",
        "org.pl",
        "com.tr",
        "gov.pl",
        "edu.pl",
        "co.za",
    }
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in two_label_suffixes:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def extract(text: str) -> list[Indicator]:
    """Pull every recognisable indicator out of free text.

    URLs are extracted first and their hosts recorded as domains, then the remaining text is
    searched. Hosts already covered by a URL are not re-reported as bare domains. Addresses of
    every scope are returned; use ip_scope to separate internal from external.
    """
    source = refang(text)
    found: set[Indicator] = set()
    url_hosts: set[str] = set()

    for match in _URL.finditer(source):
        url = match.group().rstrip(".,;:!?)")
        found.add(Indicator(IndicatorType.URL, url))
        host = urlsplit(url).hostname or ""
        if host:
            url_hosts.add(host.lower())
            if _valid_ipv4(host):
                found.add(Indicator(IndicatorType.IPV4, host))
            elif _plausible_domain(host):
                found.add(Indicator(IndicatorType.DOMAIN, host.lower()))

    email_domains = set()
    for match in _EMAIL.finditer(source):
        address = match.group().lower()
        found.add(Indicator(IndicatorType.EMAIL, address))
        email_domains.add(address.split("@", 1)[1])

    for match in _IPV4.finditer(source):
        value = match.group()
        if _valid_ipv4(value):
            found.add(Indicator(IndicatorType.IPV4, value))

    for match in _IPV6.finditer(source):
        try:
            address = ipaddress.IPv6Address(match.group())
        except ValueError:
            continue
        found.add(Indicator(IndicatorType.IPV6, str(address)))

    for length, pattern in _HASHES.items():
        kind = {32: IndicatorType.MD5, 40: IndicatorType.SHA1, 64: IndicatorType.SHA256}[length]
        for match in pattern.finditer(source):
            found.add(Indicator(kind, match.group().lower()))

    for match in _DOMAIN.finditer(source):
        value = match.group().lower().strip(".")
        if value in url_hosts or value in email_domains:
            continue
        if _plausible_domain(value):
            found.add(Indicator(IndicatorType.DOMAIN, value))

    return sorted(found)


def deduplicate(indicators: list[Indicator]) -> list[Indicator]:
    return sorted(set(indicators))


def group_by_type(indicators: list[Indicator]) -> dict[str, list[str]]:
    grouped: dict[str, list[str]] = {}
    for indicator in sorted(indicators):
        grouped.setdefault(indicator.type.value, []).append(indicator.value)
    return grouped
