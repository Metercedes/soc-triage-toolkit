"""Rendering of an analysis into JSON for tooling and Markdown for a ticket."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime

from soctriage.email_analysis import EmailReport
from soctriage.indicators import defang, ip_scope

SEVERITY_ORDER = {"high": 0, "notable": 1, "low": 2, "info": 3}


def to_dict(report: EmailReport) -> dict:
    payload = asdict(report)
    payload["date"] = report.date.isoformat() if report.date else None
    for hop in payload["received_chain"]:
        hop["timestamp"] = hop["timestamp"].isoformat() if hop["timestamp"] else None
    payload["indicators"] = [
        {"type": i.type.value, "value": i.value, "defanged": defang(i.value)}
        for i in report.indicators
    ]
    payload["observations"] = sorted(
        payload["observations"], key=lambda o: SEVERITY_ORDER.get(o["severity"], 9)
    )
    return payload


def to_markdown(report: EmailReport) -> str:
    lines: list[str] = [
        f"# Phishing triage: {report.source}",
        "",
        "## Message",
        "",
        f"- Subject: {report.subject or '(none)'}",
        f"- Date: {report.date.isoformat() if report.date else 'not set'}",
        f"- Message-ID: {report.message_id or 'not set'}",
        f"- From: {', '.join(report.from_addresses) or '(none)'}",
    ]
    if report.display_name:
        lines.append(f"- Display name: {report.display_name}")
    if report.reply_to_addresses:
        lines.append(f"- Reply-To: {', '.join(report.reply_to_addresses)}")
    if report.return_path:
        lines.append(f"- Return-Path: {report.return_path}")
    lines.append(f"- To: {', '.join(report.to_addresses) or '(none)'}")

    lines += ["", "## Findings", ""]
    ordered = sorted(report.observations, key=lambda o: SEVERITY_ORDER.get(o.severity, 9))
    graded = [o for o in ordered if o.severity != "info"]
    if graded:
        lines += ["| Severity | Check | Evidence |", "| --- | --- | --- |"]
        lines += [f"| {o.severity} | {o.check} | {o.detail} |" for o in graded]
    else:
        lines.append("No header, attachment or link inconsistencies were found.")

    context = [o for o in ordered if o.severity == "info"]
    if context:
        lines += ["", "## Context", ""] + [f"- {o.detail}" for o in context]

    lines += ["", "## Authentication", ""]
    if report.authentication_results:
        lines += ["| Mechanism | Result |", "| --- | --- |"]
        lines += [
            f"| {k.upper()} | {v} |" for k, v in sorted(report.authentication_results.items())
        ]
    else:
        lines.append("No authentication results were present in the headers.")

    lines += ["", "## Delivery path", ""]
    if report.received_chain:
        lines += [
            "| # | From | By | Source IP | Scope | Time |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for hop in report.received_chain:
            when = hop.timestamp.isoformat() if hop.timestamp else ""
            address = defang(hop.source_ip) if hop.source_ip else ""
            lines.append(
                f"| {hop.index} | {hop.from_host or ''} | {hop.by_host or ''} | "
                f"{address} | {hop.ip_scope or ''} | {when} |"
            )
    else:
        lines.append("No Received headers were present.")

    lines += ["", "## Attachments", ""]
    if report.attachments:
        lines += ["| Filename | Type | Bytes | SHA-256 | Note |", "| --- | --- | --- | --- | --- |"]
        for attachment in report.attachments:
            lines.append(
                f"| {attachment.filename} | {attachment.content_type} | {attachment.size_bytes} | "
                f"`{attachment.sha256}` | {attachment.concern or ''} |"
            )
    else:
        lines.append("None.")

    lines += [
        "",
        "## Indicators",
        "",
        "Defanged so they cannot be resolved or clicked from this report.",
        "",
    ]
    grouped: dict[str, list[str]] = {}
    for indicator in report.indicators:
        grouped.setdefault(indicator.type.value, []).append(indicator.value)
    for kind in sorted(grouped):
        lines.append(f"**{kind}**")
        lines.append("")
        for value in sorted(grouped[kind]):
            scope = ip_scope(value) if kind.startswith("ipv") else None
            suffix = f"  ({scope.value})" if scope else ""
            is_hash = kind in ("md5", "sha1", "sha256")
            rendered = value if is_hash else defang(value)
            lines.append(f"- `{rendered}`{suffix}")
        lines.append("")

    lines += ["", "## Suggested next steps", ""]
    steps = _next_steps(report)
    lines += [f"{n}. {step}" for n, step in enumerate(steps, 1)]
    return "\n".join(lines) + "\n"


def _next_steps(report: EmailReport) -> list[str]:
    steps: list[str] = []
    severities = {o.severity for o in report.observations}
    urls = [i for i in report.indicators if i.type.value == "url"]
    external = [
        i
        for i in report.indicators
        if i.type.value == "ipv4"
        and (s := ip_scope(i.value))
        and s.value in ("public", "documentation")
    ]

    if urls:
        steps.append(
            "Detonate the URLs in a sandbox rather than opening them from a workstation, "
            "and check whether any recipient visited them in proxy or DNS logs."
        )
    if report.attachments:
        steps.append(
            "Submit the attachment hashes to your threat intelligence platform before "
            "detonating; a known sample saves the analysis."
        )
    if "high" in severities:
        steps.append(
            "Search the mail gateway for other recipients of the same Message-ID, "
            "subject or sender, and pull the message from those mailboxes."
        )
    if external:
        steps.append(
            "Check whether the sending address appears elsewhere in mail flow logs over "
            "the last 30 days."
        )
    steps.append(
        "If any recipient entered credentials, reset them and revoke active sessions; a "
        "password reset alone leaves existing refresh tokens valid."
    )
    steps.append(
        "Record the confirmed indicators in the case and, if malicious, add them to the "
        "blocklist with an expiry so the list stays maintainable."
    )
    return steps


def timeline(report: EmailReport) -> list[dict]:
    """Delivery hops ordered by time, for pasting into an incident timeline."""
    entries = []
    for hop in report.received_chain:
        if not hop.timestamp:
            continue
        entries.append(
            {
                "timestamp": hop.timestamp.isoformat(),
                "event": "mail hop",
                "detail": f"{hop.from_host or 'unknown'} -> {hop.by_host or 'unknown'}",
                "source_ip": hop.source_ip,
                "scope": hop.ip_scope,
            }
        )
    if report.date:
        entries.append(
            {
                "timestamp": report.date.isoformat(),
                "event": "message date header",
                "detail": report.subject,
                "source_ip": None,
                "scope": None,
            }
        )
    return sorted(entries, key=lambda e: e["timestamp"])


def _isoformat(value: datetime | None) -> str | None:
    return value.isoformat() if value else None
