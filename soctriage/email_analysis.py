"""Analysis of a reported phishing message.

The output is evidence rather than a verdict. A score would compress the interesting part - which
specific header disagrees with which other header - into a number that an analyst then has to
unpack again. Everything here is designed so the report answers "why" without further digging.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from email.message import EmailMessage
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit

from soctriage.indicators import Indicator, extract, ip_scope, registrable_domain

_RECEIVED_FROM = re.compile(r"from\s+(\S+)", re.IGNORECASE)
_RECEIVED_BY = re.compile(r"\bby\s+(\S+)", re.IGNORECASE)
_RECEIVED_IP = re.compile(r"[\[(]((?:\d{1,3}\.){3}\d{1,3})[\])]")
_AUTH_RESULT = re.compile(r"\b(spf|dkim|dmarc|compauth)=(\w+)", re.IGNORECASE)
_ANCHOR = re.compile(r"<a[^>]+href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.IGNORECASE | re.DOTALL)

EXECUTABLE_SUFFIXES = {
    ".exe",
    ".scr",
    ".com",
    ".pif",
    ".bat",
    ".cmd",
    ".js",
    ".jse",
    ".vbs",
    ".vbe",
    ".wsf",
    ".wsh",
    ".ps1",
    ".jar",
    ".msi",
    ".dll",
    ".hta",
    ".lnk",
    ".reg",
    ".cpl",
    ".iso",
    ".img",
}
MACRO_SUFFIXES = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".xlam", ".doc", ".xls", ".ppt"}

# Brands worth impersonating, with the domains that legitimately send as them. A display name
# naming one of these from an unrelated domain is the whole trick behind most credential phishing.
# An ordinary personal name in a display name says nothing, so only these are checked.
IMPERSONATED_BRANDS = {
    "microsoft": {"microsoft.com", "microsoftonline.com", "office.com", "outlook.com", "azure.com"},
    "office 365": {"microsoft.com", "microsoftonline.com", "office.com"},
    "microsoft 365": {"microsoft.com", "microsoftonline.com", "office.com"},
    "onedrive": {"microsoft.com", "onedrive.com"},
    "sharepoint": {"microsoft.com", "sharepoint.com"},
    "google": {"google.com", "gmail.com", "googlemail.com"},
    "apple": {"apple.com", "icloud.com"},
    "paypal": {"paypal.com", "paypal.co.uk"},
    "amazon": {"amazon.com", "amazon.pl", "amazon.co.uk", "amazonses.com"},
    "dhl": {"dhl.com", "dhl.de", "dhl.pl"},
    "dpd": {"dpd.com", "dpd.pl"},
    "inpost": {"inpost.pl"},
    "docusign": {"docusign.com", "docusign.net"},
    "adobe": {"adobe.com"},
    "linkedin": {"linkedin.com"},
    "netflix": {"netflix.com"},
    "ing": {"ing.pl", "ing.com"},
    "mbank": {"mbank.pl"},
    "pko": {"pkobp.pl", "pko.pl"},
    "santander": {"santander.pl", "santander.com"},
    "allegro": {"allegro.pl"},
}
ARCHIVE_SUFFIXES = {".zip", ".rar", ".7z", ".gz", ".tar", ".cab", ".ace"}


@dataclass
class Attachment:
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    md5: str
    concern: str | None = None


@dataclass
class ReceivedHop:
    index: int
    from_host: str | None
    by_host: str | None
    source_ip: str | None
    ip_scope: str | None
    timestamp: datetime | None
    raw: str


@dataclass
class Observation:
    """Something notable about the message, with the evidence that establishes it."""

    check: str
    detail: str
    severity: str


@dataclass
class EmailReport:
    source: str
    subject: str
    message_id: str | None
    date: datetime | None
    from_addresses: list[str] = field(default_factory=list)
    reply_to_addresses: list[str] = field(default_factory=list)
    return_path: str | None = None
    to_addresses: list[str] = field(default_factory=list)
    display_name: str | None = None
    authentication_results: dict[str, str] = field(default_factory=dict)
    received_chain: list[ReceivedHop] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    indicators: list[Indicator] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)


def _addresses(message: EmailMessage, header: str) -> list[str]:
    raw = message.get_all(header, [])
    return [address.lower() for _, address in getaddresses(raw) if address]


def _display_name(message: EmailMessage) -> str | None:
    for name, _ in getaddresses(message.get_all("From", [])):
        if name:
            return name
    return None


def _parse_received(message: EmailMessage) -> list[ReceivedHop]:
    hops = []
    # Received headers are prepended by each hop, so the last one is the origin. Reversing puts
    # the chain in the order the message actually travelled.
    raw_headers = list(reversed(message.get_all("Received", [])))
    for index, raw in enumerate(raw_headers):
        collapsed = " ".join(str(raw).split())
        from_match = _RECEIVED_FROM.search(collapsed)
        by_match = _RECEIVED_BY.search(collapsed)
        ip_match = _RECEIVED_IP.search(collapsed)
        timestamp = None
        if ";" in collapsed:
            try:
                timestamp = parsedate_to_datetime(collapsed.rsplit(";", 1)[1].strip())
            except (TypeError, ValueError):
                timestamp = None
        source_ip = ip_match.group(1) if ip_match else None
        scope = ip_scope(source_ip) if source_ip else None
        hops.append(
            ReceivedHop(
                index=index,
                from_host=from_match.group(1) if from_match else None,
                by_host=by_match.group(1) if by_match else None,
                source_ip=source_ip,
                ip_scope=scope.value if scope else None,
                timestamp=timestamp,
                raw=collapsed,
            )
        )
    return hops


def _parse_authentication(message: EmailMessage) -> dict[str, str]:
    results: dict[str, str] = {}
    for header in (
        "Authentication-Results",
        "ARC-Authentication-Results",
        "Received-SPF",
        "Authentication-Results-Original",
    ):
        for raw in message.get_all(header, []):
            for mechanism, verdict in _AUTH_RESULT.findall(str(raw)):
                results.setdefault(mechanism.lower(), verdict.lower())
    return results


def _body_text(message: EmailMessage) -> str:
    chunks = []
    for part in message.walk():
        if part.get_content_maintype() != "text":
            continue
        if part.get_filename():
            continue
        try:
            chunks.append(part.get_content())
        except (LookupError, ValueError):
            payload = part.get_payload(decode=True)
            if payload:
                chunks.append(payload.decode("utf-8", errors="replace"))
    return "\n".join(chunks)


def _classify_attachment(filename: str) -> str | None:
    lowered = filename.lower()
    suffix = Path(lowered).suffix
    if suffix in EXECUTABLE_SUFFIXES:
        return "executable or script content"
    if suffix in MACRO_SUFFIXES:
        return "office format capable of carrying macros"
    if suffix in ARCHIVE_SUFFIXES:
        return "archive, contents not inspected"
    if lowered.count(".") > 1:
        inner = Path(lowered).stem
        if Path(inner).suffix in EXECUTABLE_SUFFIXES | MACRO_SUFFIXES:
            return "double extension, likely disguised"
    return None


def _attachments(message: EmailMessage) -> list[Attachment]:
    attachments = []
    for part in message.walk():
        filename = part.get_filename()
        if not filename:
            continue
        payload = part.get_payload(decode=True) or b""
        attachments.append(
            Attachment(
                filename=filename,
                content_type=part.get_content_type(),
                size_bytes=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
                md5=hashlib.md5(payload).hexdigest(),
                concern=_classify_attachment(filename),
            )
        )
    return attachments


def _observe(report: EmailReport, body: str) -> list[Observation]:
    observations: list[Observation] = []

    def note(check: str, detail: str, severity: str = "notable") -> None:
        observations.append(Observation(check, detail, severity))

    from_domains = {
        registrable_domain(a.split("@", 1)[1]) for a in report.from_addresses if "@" in a
    }

    # Reply-To pointing somewhere other than the sender is how a reply reaches the attacker while
    # the From header still looks like the impersonated party.
    if report.reply_to_addresses:
        reply_domains = {
            registrable_domain(a.split("@", 1)[1]) for a in report.reply_to_addresses if "@" in a
        }
        if reply_domains - from_domains:
            note(
                "reply-to mismatch",
                f"From is {', '.join(sorted(report.from_addresses))} but replies go to "
                f"{', '.join(sorted(report.reply_to_addresses))}",
                "high",
            )

    # Return-Path is the envelope sender used for bounces and is what SPF is evaluated against.
    if report.return_path and "@" in report.return_path:
        envelope_domain = registrable_domain(report.return_path.split("@", 1)[1])
        if from_domains and envelope_domain not in from_domains:
            note(
                "envelope sender mismatch",
                f"Return-Path domain {envelope_domain} does not match the From domain "
                f"{', '.join(sorted(from_domains))}; SPF was evaluated against the envelope sender",
                "high",
            )

    for mechanism in ("spf", "dkim", "dmarc"):
        verdict = report.authentication_results.get(mechanism)
        if verdict is None:
            note(f"{mechanism} absent", f"no {mechanism.upper()} result in the headers", "low")
        elif verdict in ("fail", "softfail", "permerror", "temperror", "none"):
            severity = "high" if mechanism == "dmarc" and verdict == "fail" else "notable"
            note(f"{mechanism} {verdict}", f"{mechanism.upper()}={verdict}", severity)

    # A display name that contains an address different from the real one is straightforward
    # impersonation, and mail clients show the display name rather than the address.
    if report.display_name:
        embedded = re.findall(r"[\w.+-]+@[\w.-]+\.\w+", report.display_name)
        for address in embedded:
            if address.lower() not in report.from_addresses:
                note(
                    "display name impersonation",
                    f"display name shows {address!r} but the message is from "
                    f"{', '.join(sorted(report.from_addresses))}",
                    "high",
                )
        lowered_name = report.display_name.lower()
        for brand, legitimate in IMPERSONATED_BRANDS.items():
            if brand not in lowered_name:
                continue
            if from_domains & legitimate:
                continue
            note(
                "brand impersonation",
                f"display name claims {brand!r} but the message is from "
                f"{', '.join(sorted(from_domains)) or 'no sender domain'}",
                "high",
            )
            break

    for attachment in report.attachments:
        if attachment.concern:
            severity = (
                "high"
                if "executable" in attachment.concern or "disguised" in attachment.concern
                else "notable"
            )
            note("attachment", f"{attachment.filename}: {attachment.concern}", severity)

    # A link whose visible text names one domain while the href points at another is the oldest
    # trick in the set and still the most common.
    for href, inner_html in _ANCHOR.findall(body):
        visible = re.sub(r"<[^>]+>", "", inner_html).strip()
        if not visible.lower().startswith(("http://", "https://")):
            continue
        shown = registrable_domain(urlsplit(visible).hostname or "")
        actual = registrable_domain(urlsplit(href).hostname or "")
        if shown and actual and shown != actual:
            note(
                "link text disagrees with target",
                f"link reads {shown} but points at {actual}",
                "high",
            )

    external_hops = [h for h in report.received_chain if h.ip_scope in ("public", "documentation")]
    if external_hops:
        origin = external_hops[0]
        note("origin", f"first external hop {origin.source_ip} via {origin.from_host}", "info")

    urls = [i.value for i in report.indicators if i.type.value == "url"]
    if urls:
        note("links", f"{len(urls)} URL(s) extracted; all defanged in the report", "info")

    return observations


def analyse_message(message: EmailMessage, source: str) -> EmailReport:
    body = _body_text(message)
    report = EmailReport(
        source=source,
        subject=str(message.get("Subject", "")),
        message_id=message.get("Message-ID"),
        date=_safe_date(message),
        from_addresses=_addresses(message, "From"),
        reply_to_addresses=_addresses(message, "Reply-To"),
        return_path=(_addresses(message, "Return-Path") or [None])[0],
        to_addresses=_addresses(message, "To"),
        display_name=_display_name(message),
        authentication_results=_parse_authentication(message),
        received_chain=_parse_received(message),
        attachments=_attachments(message),
    )
    header_text = "\n".join(f"{k}: {v}" for k, v in message.items())
    report.indicators = extract(f"{header_text}\n{body}")
    report.observations = _observe(report, body)
    return report


def _safe_date(message: EmailMessage) -> datetime | None:
    raw = message.get("Date")
    if not raw:
        return None
    try:
        return parsedate_to_datetime(str(raw))
    except (TypeError, ValueError):
        return None


def analyse_file(path: Path) -> EmailReport:
    message = email.message_from_bytes(path.read_bytes(), policy=email.policy.default)
    return analyse_message(message, source=path.name)
