from __future__ import annotations

import html
import math
import sqlite3
from datetime import datetime, timezone
from typing import Any

from backend.core.engagements.service import get_engagement, get_engagement_overview
from backend.core.findings.service import list_findings
from backend.core.intelligence_engine.service import compute_investigation_intelligence
from backend.core.scope.service import list_scope_entries
from backend.security.audit.service import record_audit_event

FINDING_TEMPLATES: list[dict[str, Any]] = [
    {
        "id": "tmpl-idor",
        "title": "Insecure Direct Object Reference (IDOR)",
        "severity": "high",
        "cwe": "CWE-639",
        "owasp": "A01:2021 Broken Access Control",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
        "description": "An API or web endpoint exposes object identifiers without verifying that the authenticated caller owns or is authorized to access the referenced resource.",
        "impact": "Authenticated users may read or modify records belonging to other tenants or users.",
        "remediation": "Enforce server-side object-level authorization checks on every resource identifier and prefer opaque indirect references where appropriate.",
    },
    {
        "id": "tmpl-sqli",
        "title": "SQL Injection",
        "severity": "critical",
        "cwe": "CWE-89",
        "owasp": "A03:2021 Injection",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "description": "Untrusted user-supplied input is concatenated into database queries without proper parameterization.",
        "impact": "An attacker can extract sensitive database contents, bypass authentication, or tamper with stored records.",
        "remediation": "Use parameterized prepared statements or ORM query bindings for all user-controlled parameters.",
    },
    {
        "id": "tmpl-xss",
        "title": "Cross-Site Scripting (Stored / Reflected)",
        "severity": "medium",
        "cwe": "CWE-79",
        "owasp": "A03:2021 Injection",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "description": "User-controlled data is rendered in a web response without context-aware output encoding or HTML sanitization.",
        "impact": "Attackers can execute arbitrary scripts in a victim's browser session and access non-HttpOnly tokens or perform actions on their behalf.",
        "remediation": "Apply context-aware output encoding, sanitize rich HTML with an allowlist sanitizer, and enforce a strict Content-Security-Policy.",
    },
    {
        "id": "tmpl-smb-signing",
        "title": "SMB Signing Not Required",
        "severity": "medium",
        "cwe": "CWE-300",
        "owasp": "A02:2021 Cryptographic Failures",
        "cvss_vector": "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "description": "Target Windows hosts expose SMB without enforcing message signing, allowing potential NTLM relay attacks on local network segments.",
        "impact": "Attackers on the local network may relay captured authentication exchanges to compromise hosts.",
        "remediation": "Enforce 'Microsoft network server: Digitally sign communications (always)' via Group Policy.",
    },
    {
        "id": "tmpl-weak-tls",
        "title": "Deprecated TLS Protocol / Weak Cipher Suites",
        "severity": "low",
        "cwe": "CWE-326",
        "owasp": "A02:2021 Cryptographic Failures",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "description": "The service negotiates deprecated TLS 1.0/1.1 protocols or weak cipher suites.",
        "impact": "Encrypted traffic may be susceptible to downgrade or cryptographic attacks.",
        "remediation": "Disable TLS 1.0/1.1 and weak ciphers; enforce TLS 1.2+ with AEAD cipher suites and forward secrecy.",
    },
    {
        "id": "tmpl-cookie-flags",
        "title": "Session Cookie Missing Security Attributes",
        "severity": "low",
        "cwe": "CWE-614",
        "owasp": "A05:2021 Security Misconfiguration",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "description": "Session cookies are issued without HttpOnly, Secure, or SameSite attributes.",
        "impact": "Increases exposure of session identifiers to client-side script access or cross-site request forgery.",
        "remediation": "Set HttpOnly, Secure, and SameSite=Lax/Strict attributes on all session cookies.",
    },
]


def _round_up_1_decimal(val: float) -> float:
    return math.ceil(val * 10.0 - 1e-9) / 10.0


def calculate_cvss31(
    *,
    av: str = "N",  # N, A, L, P
    ac: str = "L",  # L, H
    pr: str = "N",  # N, L, H
    ui: str = "N",  # N, R
    s: str = "U",   # U, C
    c: str = "H",   # N, L, H
    i: str = "L",   # N, L, H
    a: str = "N",   # N, L, H
) -> dict[str, Any]:
    """Deterministic CVSS v3.1 Base Score calculator."""
    av_w = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[av]
    ac_w = {"L": 0.77, "H": 0.44}[ac]
    pr_w = ({"N": 0.85, "L": 0.68, "H": 0.50} if s == "C" else {"N": 0.85, "L": 0.62, "H": 0.27})[pr]
    ui_w = {"N": 0.85, "R": 0.62}[ui]
    cia_w = {"N": 0.0, "L": 0.22, "H": 0.56}

    isc_base = 1.0 - ((1.0 - cia_w[c]) * (1.0 - cia_w[i]) * (1.0 - cia_w[a]))
    if s == "U":
        impact = 6.42 * isc_base
    else:
        impact = 7.52 * (isc_base - 0.029) - 3.25 * ((isc_base - 0.02) ** 15)

    exploitability = 8.22 * av_w * ac_w * pr_w * ui_w
    if impact <= 0:
        score = 0.0
    elif s == "U":
        score = _round_up_1_decimal(min(impact + exploitability, 10.0))
    else:
        score = _round_up_1_decimal(min(1.08 * (impact + exploitability), 10.0))

    if score == 0.0:
        severity = "info"
    elif score < 4.0:
        severity = "low"
    elif score < 7.0:
        severity = "medium"
    elif score < 9.0:
        severity = "high"
    else:
        severity = "critical"

    vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"
    return {"score": score, "severity": severity, "vector": vector}


def generate_engagement_report(
    conn: sqlite3.Connection,
    engagement_id: str,
    *,
    report_format: str = "markdown",
    report_type: str = "technical",  # executive | technical
    review_status: str = "draft",  # draft | reviewer_approved | final
    reviewer_name: str | None = None,
    include_unconfirmed: bool = False,
    actor: str = "user",
) -> tuple[str, str, str]:
    """Compile Executive or Technical engagement deliverables with traceable evidence IDs and review status."""
    eng = get_engagement(conn, engagement_id)
    if not eng:
        raise ValueError("Engagement not found.")

    rtype = report_type if report_type in ("executive", "technical") else "technical"
    rstatus = review_status if review_status in ("draft", "reviewer_approved", "final") else "draft"

    overview = get_engagement_overview(conn, engagement_id)
    scope = list_scope_entries(conn, engagement_id)
    intel = compute_investigation_intelligence(conn, engagement_id)
    all_findings = list_findings(conn, engagement_id)
    findings = all_findings if include_unconfirmed else [f for f in all_findings if f.validation_status.value == "confirmed"]

    assets = conn.execute(
        "SELECT id, asset_type, canonical_value, confidence FROM assets WHERE engagement_id = ? AND is_deleted = 0 ORDER BY asset_type, canonical_value",
        (engagement_id,),
    ).fetchall()
    asset_lookup = {a["id"]: f"{a['canonical_value']} ({a['asset_type']})" for a in assets}
    ev_by_finding: dict[str, list[dict[str, Any]]] = {}
    for er in conn.execute(
        "SELECT id, finding_id, filename, sha256, redaction_status FROM evidence WHERE engagement_id = ? AND finding_id IS NOT NULL AND is_deleted = 0",
        (engagement_id,),
    ).fetchall():
        ev_by_finding.setdefault(er["finding_id"], []).append(dict(er))

    sev_counts = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    unique_titles: set[str] = set()
    for f in findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
        unique_titles.add(f.title.strip().lower())

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    heading_kind = "Executive Summary Report" if rtype == "executive" else "Technical Security Assessment Report"
    lines = [
        f"# {heading_kind}: {eng.name}",
        "",
        f"- **Generated**: {now_str}",
        f"- **Report Type**: {rtype}",
        f"- **Publication Status**: {rstatus}" + (f" (Reviewer: {reviewer_name})" if reviewer_name else ""),
        f"- **Engagement Type**: {eng.engagement_type.value} | **Status**: {eng.status.value}",
        f"- **Client Reference**: {eng.client_reference or 'N/A'}",
        f"- **Authorization Notes**: {eng.authorization_notes or 'Not recorded'}",
        "",
        "## Executive & Investigation Summary",
        "",
        overview["last_known_summary"] if overview else "",
        "",
        f"- **Engagement Progress Score**: {intel.get('engagement_progress_score', intel['coverage_score'])}/100 ({intel['coverage_disclaimer']})",
        f"- **Findings Included**: {len(findings)} ({len(unique_titles)} unique titles · {'all validation states' if include_unconfirmed else 'confirmed only'})",
        f"- **Severity Breakdown**: Critical={sev_counts['critical']}, High={sev_counts['high']}, Medium={sev_counts['medium']}, Low={sev_counts['low']}, Info={sev_counts['info']}",
        "",
        "## Declared Scope & Exclusions",
        "",
    ]
    for s in scope:
        tag = "EXCLUDE" if s.exclusion_flag else "ALLOW"
        lines.append(f"- **[{tag}]** `{s.target}` ({s.target_type.value})")
    if not scope:
        lines.append("- No scope entries recorded.")

    if rtype == "executive":
        lines.extend(["", "## Key Discoveries & Strategic Recommendations", ""])
        if not findings:
            lines.append("_No confirmed findings recorded for executive summary._")
        else:
            for f in findings:
                affected = asset_lookup.get(f.asset_id or "", "Unspecified asset")
                lines.append(
                    f"- **[{f.severity.value.upper()}] {f.title}** (`{affected}`) — {f.impact or f.summary or 'Review technical details.'}"
                )
        if intel.get("recommendations"):
            lines.extend(["", "### Recommended Next Actions", ""])
            for rec in intel["recommendations"]:
                lines.append(f"- {rec}")
    else:
        lines.extend(["", "## Technical Findings", ""])
        if not findings:
            lines.append("_No findings matching the selected validation filter._")
        else:
            for idx, f in enumerate(findings, start=1):
                affected = asset_lookup.get(f.asset_id or "", "Unspecified asset")
                lines.extend(
                    [
                        f"### {idx}. [{f.severity.value.upper()}] {f.title}",
                        f"- **Finding ID**: `FND:{f.id[:8]}` | **Affected Asset**: `{affected}`",
                        f"- **Validation**: {f.validation_status.value} | **Lifecycle**: {f.status.value}",
                        f"- **Description**: {f.description or 'N/A'}",
                        f"- **Impact**: {f.impact or 'N/A'}",
                        f"- **Remediation**: {f.remediation or 'N/A'}",
                    ]
                )
                if f.references:
                    lines.append(f"- **References**: {', '.join(f.references)}")
                evs = ev_by_finding.get(f.id, [])
                if evs:
                    lines.append("- **Traceable Supporting Evidence**:")
                    for e in evs:
                        lines.append(
                            f"  - `[EVD:{e['id'][:8]}]` `{e['filename']}` (SHA-256: `{e['sha256'][:16]}...`, {e['redaction_status']})"
                        )
                lines.append("")

        lines.extend(["## Asset Inventory Summary", ""])
        for a in assets[:100]:
            lines.append(f"- **{a['asset_type']}**: `{a['canonical_value']}` (`AST:{a['id'][:8]}`)")

    md_text = "\n".join(lines)

    record_audit_event(
        conn,
        actor=actor,
        action="report.export",
        object_type="report",
        engagement_id=engagement_id,
        metadata={
            "format": report_format,
            "report_type": rtype,
            "review_status": rstatus,
            "findings_count": len(findings),
        },
    )

    safe_slug = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in eng.name.lower())[:50]
    suffix = f"{rtype}-{rstatus}"
    if report_format == "html":
        escaped = html.escape(md_text)
        body_html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(eng.name)} — {html.escape(heading_kind)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1.5rem; color: #1b2228; line-height: 1.6; }}
  pre {{ white-space: pre-wrap; font-family: inherit; }}
  .banner {{ border-left: 4px solid #E8913C; padding: 0.75rem 1rem; background: #f8f6f2; margin-bottom: 1.5rem; }}
</style>
</head>
<body>
  <div class="banner"><strong>Pentest Memory Export</strong> · {html.escape(rtype.title())} ({html.escape(rstatus)}) · Generated {now_str} · Print or Save as PDF via browser</div>
  <pre>{escaped}</pre>
</body>
</html>"""
        return body_html, "text/html; charset=utf-8", f"{safe_slug}-{suffix}-report.html"

    return md_text, "text/markdown; charset=utf-8", f"{safe_slug}-{suffix}-report.md"
