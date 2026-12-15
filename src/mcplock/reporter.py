"""Report emitters (report.json, report.md, zero-script CSP-hardened report.html)."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from mcplock.safety import create_output_dir, redact_data, redact_text, write_create_only_file

CSP_POLICY = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src 'none'; "
    "script-src 'none'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none';"
)


def render_report_json(report: dict[str, Any]) -> str:
    """Render canonical redacted JSON report."""
    safe = redact_data(report, scrub_secret_tokens=True)
    return json.dumps(safe, indent=2, sort_keys=False, ensure_ascii=False) + "\n"


def render_report_markdown(report: dict[str, Any]) -> str:
    """Render concise, redacted GitHub-flavored Markdown report."""
    safe = redact_data(report, scrub_secret_tokens=True)
    summary = safe["summary"]
    status = str(safe["status"]).upper()
    lines: list[str] = [
        f"# mcplock Verification Report — {status}",
        "",
        f"- **Version**: `mcplock {safe['mcplock_version']}`",
        f"- **Status**: `{safe['status']}` (exit `{safe['exit_code']}`)",
        f"- **Strict mode**: `{safe['strict']}`",
        f"- **Elapsed**: `{safe['elapsed_ms']} ms`",
        f"- **Servers checked / locked**: `{summary['servers_checked']} / {summary['servers_locked']}`",
        f"- **Tools checked / locked**: `{summary['tools_checked']} / {summary['tools_locked']}`",
        f"- **Violations**: `{summary['violation_count']}`",
        "",
    ]

    if summary["counts_by_rule"]:
        lines.extend(
            [
                "## Violations by Rule",
                "",
                "| Rule | Count |",
                "| :--- | :---: |",
            ]
        )
        for rule_id, count in sorted(summary["counts_by_rule"].items()):
            lines.append(f"| `{rule_id}` | {count} |")
        lines.append("")

    findings = safe.get("findings", [])
    if not findings:
        lines.append("## Findings")
        lines.append("")
        lines.append("No drift or policy violations detected. All pinned servers and tools match the lockfile.")
        lines.append("")
    else:
        lines.append("## Findings")
        lines.append("")
        for idx, item in enumerate(findings, start=1):
            target = f"{item['server']}/{item['tool']}" if item.get("tool") else item["server"]
            lines.append(
                f"### {idx}. `{item['rule_id']}` ({item['rule_name']}) — `{item['severity']}` on `{target}`"
            )
            lines.append("")
            lines.append(item["message"])
            lines.append("")
            details = item.get("details") or {}
            if item["rule_id"] == "ML001":
                lines.append(
                    f"- **Old SHA-256**: `{details.get('old_description_sha256', '')}`"
                )
                lines.append(
                    f"- **New SHA-256**: `{details.get('new_description_sha256', '')}`"
                )
                hints = details.get("suspicious_hints") or []
                if hints:
                    lines.append(f"- **Suspicious hints**: `{', '.join(hints)}`")
                snippet = details.get("diff_snippet")
                if snippet:
                    lines.extend(["", "```diff", str(snippet), "```", ""])
            elif details:
                lines.extend(["```json", json.dumps(details, indent=2, ensure_ascii=False), "```", ""])

    return redact_text("\n".join(lines), scrub_secret_tokens=True)


def render_report_html(report: dict[str, Any]) -> str:
    """Render a zero-script, CSP-hardened standalone HTML verification report."""
    safe = redact_data(report, scrub_secret_tokens=True)
    summary = safe["summary"]
    status = str(safe["status"]).lower()
    is_pass = status == "pass"
    badge_bg = "#065f46" if is_pass else "#7f1d1d"
    badge_fg = "#6ee7b7" if is_pass else "#fca5a5"
    status_label = "PASS (EXIT 0)" if is_pass else "FAIL (EXIT 1)"

    def esc(val: Any) -> str:
        return html.escape(redact_text(str(val), scrub_secret_tokens=True), quote=True)

    finding_blocks: list[str] = []
    for item in safe.get("findings", []):
        sev = str(item.get("severity", "medium")).lower()
        sev_color = "#f87171" if sev == "critical" else ("#fbbf24" if sev == "high" else "#38bdf8")
        target = f"{item['server']}/{item['tool']}" if item.get("tool") else item["server"]
        details = item.get("details") or {}

        extra_html = ""
        if item["rule_id"] == "ML001":
            hints = details.get("suspicious_hints") or []
            hints_html = (
                f"<p class=\"hint\"><strong>Suspicious instruction hints:</strong> {esc(', '.join(hints))}</p>"
                if hints
                else ""
            )
            diff_html = (
                f"<pre class=\"diff\">{esc(details.get('diff_snippet', ''))}</pre>"
                if details.get("diff_snippet")
                else ""
            )
            extra_html = (
                f"<p class=\"mono\">old_sha256: {esc(details.get('old_description_sha256', ''))}<br>"
                f"new_sha256: {esc(details.get('new_description_sha256', ''))}</p>"
                f"{hints_html}{diff_html}"
            )
        elif details:
            extra_html = f"<pre class=\"diff\">{esc(json.dumps(details, indent=2, ensure_ascii=False))}</pre>"

        finding_blocks.append(
            "<section class=\"finding\">"
            f"<div class=\"finding-head\">"
            f"<span class=\"rule\">{esc(item['rule_id'])}</span>"
            f"<span class=\"rname\">{esc(item['rule_name'])}</span>"
            f"<span class=\"sev\" style=\"color:{sev_color}\">{esc(sev.upper())}</span>"
            f"<span class=\"target\">{esc(target)}</span>"
            f"</div>"
            f"<p class=\"msg\">{esc(item['message'])}</p>"
            f"{extra_html}"
            "</section>"
        )

    findings_section = (
        "\n".join(finding_blocks)
        if finding_blocks
        else '<section class="finding"><p class="msg">Zero drift or policy violations detected.</p></section>'
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="{html.escape(CSP_POLICY, quote=True)}">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>mcplock Report — {esc(status.upper())}</title>
  <style>
    body {{
      margin: 0;
      padding: 28px;
      background: #0b1020;
      color: #e2e8f0;
      font-family: system-ui, -apple-system, Segoe UI, sans-serif;
      line-height: 1.5;
    }}
    .wrap {{ max-width: 960px; margin: 0 auto; }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 20px 24px;
      background: #0f172a;
      border: 1px solid #1e293b;
      border-radius: 12px;
      margin-bottom: 20px;
    }}
    h1 {{ margin: 0; font-size: 22px; font-family: ui-monospace, Consolas, monospace; }}
    .badge {{
      padding: 6px 14px;
      border-radius: 999px;
      font-family: ui-monospace, Consolas, monospace;
      font-weight: 700;
      font-size: 13px;
      background: {badge_bg};
      color: {badge_fg};
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }}
    .card {{
      background: #0f172a;
      border: 1px solid #1e293b;
      border-radius: 10px;
      padding: 14px 16px;
    }}
    .label {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }}
    .value {{ font-size: 20px; font-weight: 700; font-family: ui-monospace, Consolas, monospace; margin-top: 4px; }}
    .finding {{
      background: #0f172a;
      border: 1px solid #334155;
      border-radius: 10px;
      padding: 16px 18px;
      margin-bottom: 14px;
    }}
    .finding-head {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      margin-bottom: 8px;
      font-family: ui-monospace, Consolas, monospace;
      font-size: 13px;
    }}
    .rule {{ background: #1e293b; color: #38bdf8; padding: 2px 8px; border-radius: 6px; font-weight: 700; }}
    .rname {{ color: #f8fafc; font-weight: 600; }}
    .target {{ color: #94a3b8; margin-left: auto; }}
    .msg {{ margin: 6px 0 10px; color: #cbd5e1; }}
    .mono {{ font-family: ui-monospace, Consolas, monospace; font-size: 12px; color: #94a3b8; }}
    .hint {{ color: #fca5a5; font-size: 13px; font-family: ui-monospace, Consolas, monospace; }}
    .diff {{
      background: #020617;
      border: 1px solid #1e293b;
      border-radius: 8px;
      padding: 12px;
      overflow-x: auto;
      font-family: ui-monospace, Consolas, monospace;
      font-size: 12px;
      color: #e2e8f0;
      margin: 8px 0 0;
    }}
    .footer {{ margin-top: 24px; font-size: 12px; color: #64748b; font-family: ui-monospace, Consolas, monospace; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1>mcplock Verification Report</h1>
        <div class="mono">mcplock {esc(safe['mcplock_version'])} &middot; strict={esc(safe['strict'])} &middot; {esc(safe['elapsed_ms'])} ms</div>
      </div>
      <div class="badge">{esc(status_label)}</div>
    </div>
    <div class="grid">
      <div class="card"><div class="label">Servers</div><div class="value">{esc(summary['servers_checked'])} / {esc(summary['servers_locked'])}</div></div>
      <div class="card"><div class="label">Tools</div><div class="value">{esc(summary['tools_checked'])} / {esc(summary['tools_locked'])}</div></div>
      <div class="card"><div class="label">Violations</div><div class="value">{esc(summary['violation_count'])}</div></div>
      <div class="card"><div class="label">Exit Code</div><div class="value">{esc(safe['exit_code'])}</div></div>
    </div>
    {findings_section}
    <div class="footer">Generated offline by mcplock (zero scripts, CSP-hardened, host paths redacted to &lt;USER_HOME&gt;).</div>
  </div>
</body>
</html>
"""
    return html_doc


def write_report_bundle(report: dict[str, Any], out_dir: Path) -> dict[str, str]:
    """Create a brand-new report directory and write report.json, report.md, and report.html."""
    create_output_dir(out_dir)
    json_path = write_create_only_file(out_dir / "report.json", render_report_json(report))
    md_path = write_create_only_file(out_dir / "report.md", render_report_markdown(report))
    html_path = write_create_only_file(out_dir / "report.html", render_report_html(report))
    return {
        "report_json": redact_text(json_path.as_posix(), scrub_secret_tokens=False),
        "report_md": redact_text(md_path.as_posix(), scrub_secret_tokens=False),
        "report_html": redact_text(html_path.as_posix(), scrub_secret_tokens=False),
    }
