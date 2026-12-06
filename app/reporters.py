"""Render findings as JSON, Markdown, or a simple HTML page."""
from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Template

from .models import Finding

HTML_TEMPLATE = Template("""<!doctype html>
<html><head><meta charset="utf-8"><title>SecAuto Report</title>
<style>
 body{font-family:system-ui;margin:2rem;color:#222}
 table{border-collapse:collapse;width:100%}
 th,td{border:1px solid #ddd;padding:.4rem .6rem;text-align:left;font-size:.9rem}
 .CRITICAL{background:#fdd} .HIGH{background:#fec} .MEDIUM{background:#ffd}
 .LOW{background:#eef} .INFO{background:#f6f6f6}
</style></head><body>
<h1>SecAuto Security Report</h1>
<p>{{ violations }} policy violation(s) out of {{ total }} finding(s).</p>
<table><tr><th>Severity</th><th>Rule</th><th>Title</th><th>File</th><th>Line</th></tr>
{% for f in findings %}
<tr class="{{ f.severity.name }}"><td>{{ f.severity.name }}</td>
<td>{{ f.rule_id }}</td><td>{{ f.title }}</td>
<td>{{ f.file or '' }}</td><td>{{ f.line or '' }}</td></tr>
{% endfor %}
</table></body></html>""")


def write_reports(findings: list[Finding], violations: list[Finding], outdir: Path) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "report.json").write_text(
        json.dumps([f.to_dict() for f in findings], indent=2), encoding="utf-8"
    )
    (outdir / "report.html").write_text(
        HTML_TEMPLATE.render(findings=findings, violations=len(violations),
                             total=len(findings)), encoding="utf-8"
    )
    lines = ["# SecAuto Report\n", f"**{len(violations)}** violation(s) / {len(findings)} finding(s)\n"]
    for f in findings:
        lines.append(f"- `{f.severity.name}` **{f.rule_id}** — {f.title} "
                     f"({f.file or 'n/a'}:{f.line or '-'})")
    (outdir / "report.md").write_text("\n".join(lines), encoding="utf-8")