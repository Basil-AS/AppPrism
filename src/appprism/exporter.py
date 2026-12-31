"""Sanitized offline report exporters (JSON, SARIF 2.1.0, Markdown, HTML)."""

from __future__ import annotations

import html
import json
from collections import defaultdict
from typing import Any


def _sarif_level(finding: dict[str, Any]) -> str:
    cat = finding.get("category_id", "")
    conf = finding.get("confidence", "low")
    if cat in ("manifest_security", "anti_analysis", "dynamic_code") and conf == "high":
        return "warning"
    return "note"


def _export_json(run: dict[str, Any]) -> tuple[bytes, str, str]:
    payload = {
        "run_id": run["id"],
        "artifact_sha256": run["artifact_sha256"],
        "parent_run_id": run.get("parent_run_id"),
        "created_at": run.get("created_at"),
        "isolation": {
            "backend": run.get("isolation_backend"),
            "level": run.get("isolation_level"),
        },
        "summary": {
            "package_name": run.get("package_name"),
            "version_name": run.get("version_name"),
            "version_code": run.get("version_code"),
            "signature_state": run.get("signature_state"),
            "finding_count": run.get("finding_count", 0),
            "category_counts": run.get("category_counts", {}),
        },
        "document": run.get("document") or {},
    }
    encoded = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True).encode(
        "utf-8"
    )
    return encoded, "application/json; charset=utf-8", "json"


def _export_sarif(run: dict[str, Any]) -> tuple[bytes, str, str]:
    doc = run.get("document") or {}
    extractor = doc.get("extractor") or {}
    knowledge = doc.get("knowledge") or {}
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for member in doc.get("members") or []:
        member_name = str(member.get("member_name") or "base.apk")
        for finding in member.get("findings") or []:
            rid = str(finding.get("rule_id", "unknown"))
            if rid not in rules_map:
                rules_map[rid] = {
                    "id": rid,
                    "shortDescription": {"text": str(finding.get("claim", rid))},
                    "help": {"text": str(finding.get("limitations", ""))},
                    "properties": {
                        "category": finding.get("category_id"),
                        "evidence_tier": finding.get("evidence_tier"),
                        "data_categories": list(finding.get("data_categories") or []),
                        "source_ids": list(finding.get("source_ids") or []),
                    },
                }
            loc_str = str(finding.get("location", ""))
            artifact_uri = loc_str.split("!", 1)[1] if "!" in loc_str else member_name
            results.append(
                {
                    "ruleId": rid,
                    "level": _sarif_level(finding),
                    "message": {
                        "text": f"{finding.get('claim', rid)} ({finding.get('observed_value', '')})"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": artifact_uri}
                            }
                        }
                    ],
                    "properties": {
                        "member_sha256": member.get("sha256"),
                        "evidence_tier": finding.get("evidence_tier"),
                        "confidence": finding.get("confidence"),
                        "status": finding.get("status"),
                        "location_raw": loc_str,
                        "data_categories": list(finding.get("data_categories") or []),
                        "source_ids": list(finding.get("source_ids") or []),
                        "resolved_args": finding.get("resolved_args"),
                    },
                }
            )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": str(extractor.get("name", "appprism-static")),
                        "version": str(extractor.get("version", "2.0.0")),
                        "informationUri": "https://github.com/Basil-AS/AppPrism",
                        "rules": [rules_map[k] for k in sorted(rules_map)],
                    }
                },
                "automationDetails": {
                    "id": f"appprism/{run['id']}",
                    "description": {
                        "text": (
                            f"KB v{knowledge.get('version', 'unknown')} "
                            f"({str(knowledge.get('sha256', ''))[:12]})"
                        )
                    },
                },
                "results": results,
            }
        ],
    }
    encoded = json.dumps(sarif, ensure_ascii=False, indent=2).encode("utf-8")
    return encoded, "application/sarif+json; charset=utf-8", "sarif.json"


def _md_escape(text: Any) -> str:
    return str(text if text is not None else "—").replace("|", "\\|").replace("\n", " ")


def _export_markdown(run: dict[str, Any]) -> tuple[bytes, str, str]:
    doc = run.get("document") or {}
    knowledge = doc.get("knowledge") or {}
    extractor = doc.get("extractor") or {}
    lines: list[str] = [
        f"# AppPrism Analysis Report: {run.get('package_name') or run['artifact_sha256'][:16]}",
        "",
        "> Static evidence report (evidence ceiling: `E0`/`E1`). Findings are static candidates, not confirmed runtime execution.",
        "",
        "## Summary",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Run ID | `{run['id']}` |",
        f"| Artifact SHA-256 | `{run['artifact_sha256']}` |",
        f"| Package | `{_md_escape(run.get('package_name'))}` |",
        f"| Version | `{_md_escape(run.get('version_name'))}` (`{_md_escape(run.get('version_code'))}`) |",
        f"| Signature | `{_md_escape(run.get('signature_state'))}` |",
        f"| Status | `{_md_escape(run.get('status'))}` |",
        f"| Extractor | `{_md_escape(extractor.get('name'))}` `{_md_escape(extractor.get('version'))}` |",
        f"| Knowledge Base | `v{_md_escape(knowledge.get('version'))}` (`{str(knowledge.get('sha256', ''))[:12]}`) |",
        f"| Isolation | `{_md_escape(run.get('isolation_backend'))}` / `{_md_escape(run.get('isolation_level'))}` |",
        f"| Findings | `{run.get('finding_count', 0)}` |",
        "",
    ]

    for member in doc.get("members") or []:
        lines.append(
            f"## Member: {member.get('member_name', 'base.apk')} (`{member['sha256'][:12]}`)"
        )
        lines.append("")
        manifest = member.get("manifest") or {}
        if manifest:
            lines.extend(
                [
                    "### Manifest & Security Flags",
                    "",
                    f"- SDK: min `{manifest.get('min_sdk')}`, target `{manifest.get('target_sdk')}`",
                    f"- `debuggable`: `{manifest.get('debuggable')}`",
                    f"- `allowBackup`: `{manifest.get('allow_backup')}`",
                    f"- `usesCleartextTraffic`: `{manifest.get('uses_cleartext_traffic')}`",
                    "",
                ]
            )
        sdks = member.get("sdks") or []
        if sdks:
            lines.append("### Detected SDKs / Trackers")
            lines.append("")
            lines.extend(f"- `{s}`" for s in sdks)
            lines.append("")
        domains = member.get("domains") or []
        if domains:
            lines.append(f"### Observed Domains ({len(domains)})")
            lines.append("")
            lines.extend(f"- `{d}`" for d in domains[:100])
            if len(domains) > 100:
                lines.append(f"- ... ({len(domains) - 100} more)")
            lines.append("")
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for finding in member.get("findings") or []:
            grouped[str(finding.get("category_id", "other"))].append(finding)
        lines.append(f"### Findings ({len(member.get('findings') or [])})")
        lines.append("")
        if not grouped:
            lines.append("_No rule matches recorded._")
            lines.append("")
        for cat in sorted(grouped):
            lines.append(f"#### {cat}")
            lines.append("")
            lines.append("| Rule | Tier | Confidence | Claim | Location |")
            lines.append("| --- | --- | --- | --- | --- |")
            for item in grouped[cat]:
                lines.append(
                    f"| `{_md_escape(item.get('rule_id'))}` "
                    f"| `{_md_escape(item.get('evidence_tier'))}` "
                    f"| `{_md_escape(item.get('confidence'))}` "
                    f"| {_md_escape(item.get('claim'))} "
                    f"| `{_md_escape(item.get('location'))}` |"
                )
            lines.append("")
    return "\n".join(lines).encode("utf-8"), "text/markdown; charset=utf-8", "md"


def _export_html(run: dict[str, Any]) -> tuple[bytes, str, str]:
    esc = html.escape
    doc = run.get("document") or {}
    knowledge = doc.get("knowledge") or {}
    extractor = doc.get("extractor") or {}
    title = run.get("package_name") or run["artifact_sha256"][:16]

    member_sections: list[str] = []
    for member in doc.get("members") or []:
        manifest = member.get("manifest") or {}
        findings = member.get("findings") or []
        sdks = member.get("sdks") or []
        domains = member.get("domains") or []
        rows_html = []
        for f in findings:
            args_html = ""
            if f.get("resolved_args"):
                args_html = f" <span class='muted'>({esc(json.dumps(f['resolved_args'], ensure_ascii=False))})</span>"
            rows_html.append(
                "<tr>"
                f"<td><code>{esc(str(f.get('rule_id', '')))}</code></td>"
                f"<td><span class='badge badge-{esc(str(f.get('evidence_tier', 'E0')).lower())}'>{esc(str(f.get('evidence_tier', '')))}</span></td>"
                f"<td>{esc(str(f.get('confidence', '')))}</td>"
                f"<td><strong>{esc(str(f.get('category_id', '')))}</strong>: {esc(str(f.get('claim', '')))}{args_html}</td>"
                f"<td><code>{esc(str(f.get('location', '')))}</code></td>"
                "</tr>"
            )
        findings_table = (
            "<table><thead><tr><th>Rule</th><th>Tier</th><th>Confidence</th><th>Finding</th><th>Location</th></tr></thead>"
            f"<tbody>{''.join(rows_html)}</tbody></table>"
            if rows_html
            else "<p class='muted'>No rule matches recorded.</p>"
        )
        sdk_html = (
            f"<p>{', '.join(f'<code>{esc(s)}</code>' for s in sdks)}</p>"
            if sdks
            else "<p class='muted'>None detected.</p>"
        )
        domain_html = (
            f"<p>{', '.join(f'<code>{esc(d)}</code>' for d in domains[:120])}</p>"
            if domains
            else "<p class='muted'>None observed.</p>"
        )
        member_sections.append(
            "<section class='card'>"
            f"<h2>Member: {esc(str(member.get('member_name', 'base.apk')))} <code>{esc(str(member.get('sha256', ''))[:12])}</code></h2>"
            "<div class='meta-grid'>"
            f"<div><span>SDK</span><strong>min {esc(str(manifest.get('min_sdk')))} / target {esc(str(manifest.get('target_sdk')))}</strong></div>"
            f"<div><span>Debuggable</span><strong>{esc(str(manifest.get('debuggable')))}</strong></div>"
            f"<div><span>Allow Backup</span><strong>{esc(str(manifest.get('allow_backup')))}</strong></div>"
            f"<div><span>Cleartext</span><strong>{esc(str(manifest.get('uses_cleartext_traffic')))}</strong></div>"
            "</div>"
            "<h3>SDKs &amp; Trackers</h3>"
            f"{sdk_html}"
            f"<h3>Observed Domains ({len(domains)})</h3>"
            f"{domain_html}"
            f"<h3>Findings ({len(findings)})</h3>"
            f"{findings_table}"
            "</section>"
        )

    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
<title>AppPrism Report — {esc(str(title))}</title>
<style>
  :root {{ color-scheme: light; --bg: #f6f7f9; --surface: #ffffff; --border: #dfe3e8; --ink: #111827; --muted: #52606d; --accent: #0f766e; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--ink); line-height: 1.5; font-size: 14px; }}
  main {{ max-width: 1180px; margin: 0 auto; padding: 28px 20px 64px; }}
  header {{ margin-bottom: 20px; }}
  h1 {{ margin: 0 0 6px; font-size: 24px; letter-spacing: -0.02em; }}
  h2 {{ margin: 0 0 12px; font-size: 17px; }}
  h3 {{ margin: 18px 0 8px; font-size: 14px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }}
  .note {{ margin: 0 0 18px; padding: 10px 14px; background: #ecfdf5; border: 1px solid #99f6e4; border-radius: 8px; color: #115e59; font-size: 13px; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; margin-bottom: 16px; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; }}
  .meta-grid div {{ padding: 10px 12px; border: 1px solid var(--border); border-radius: 8px; background: #fafbfc; }}
  .meta-grid span {{ display: block; font-size: 11px; text-transform: uppercase; color: var(--muted); margin-bottom: 2px; }}
  .meta-grid strong {{ font-size: 13px; font-variant-numeric: tabular-nums; word-break: break-all; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ font-size: 11px; text-transform: uppercase; color: var(--muted); background: #f8fafc; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }}
  .badge {{ display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; }}
  .badge-e1 {{ background: #ccfbf1; color: #115e59; }}
  .badge-e0 {{ background: #fef3c7; color: #92400e; }}
  .muted {{ color: var(--muted); }}
  @media print {{ body {{ background: #fff; }} .card {{ break-inside: avoid; }} }}
</style>
</head>
<body>
<main>
  <header>
    <h1>AppPrism Report: {esc(str(title))}</h1>
    <p class="muted">Run <code>{esc(str(run["id"]))}</code> · Generated {esc(str(run.get("created_at", "")))}</p>
  </header>
  <p class="note">Static evidence report (evidence ceiling: E0/E1). All matches are static candidates and do not prove runtime execution.</p>
  <section class="card">
    <div class="meta-grid">
      <div><span>Package</span><strong>{esc(str(run.get("package_name") or "—"))}</strong></div>
      <div><span>Version</span><strong>{esc(str(run.get("version_name") or "—"))} ({esc(str(run.get("version_code") or "—"))})</strong></div>
      <div><span>Artifact SHA-256</span><strong><code>{esc(str(run["artifact_sha256"]))}</code></strong></div>
      <div><span>Signature</span><strong>{esc(str(run.get("signature_state") or "unavailable"))}</strong></div>
      <div><span>Extractor</span><strong>{esc(str(extractor.get("name", "")))} {esc(str(extractor.get("version", "")))}</strong></div>
      <div><span>Knowledge Base</span><strong>v{esc(str(knowledge.get("version", "")))}</strong></div>
      <div><span>Isolation</span><strong>{esc(str(run.get("isolation_backend", "")))} / {esc(str(run.get("isolation_level", "")))}</strong></div>
      <div><span>Total Findings</span><strong>{esc(str(run.get("finding_count", 0)))}</strong></div>
    </div>
  </section>
  {"".join(member_sections)}
</main>
</body>
</html>
"""
    return page.encode("utf-8"), "text/html; charset=utf-8", "html"


def export_run(run: dict[str, Any], fmt: str) -> tuple[bytes, str, str]:
    normalized = fmt.strip().lower()
    if normalized == "json":
        return _export_json(run)
    if normalized == "sarif":
        return _export_sarif(run)
    if normalized in ("markdown", "md"):
        return _export_markdown(run)
    if normalized == "html":
        return _export_html(run)
    raise ValueError(f"unsupported export format: {fmt}")
