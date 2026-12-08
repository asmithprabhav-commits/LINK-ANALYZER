"""Render a Report as Markdown or a self-contained HTML security report."""

from __future__ import annotations

import html

from .analyzer import Report


def to_markdown(r: Report) -> str:
    lines = [
        "# URL security report", "",
        f"- **URL:** `{r.url}`",
        f"- **Domain:** `{r.registrable_domain}` (host `{r.host}`)",
        f"- **Risk score:** {r.score}/100, **{r.level.upper()}**",
        f"- **Verdict:** {r.verdict}",
        f"- **Checks run:** {', '.join(r.checks)}",
        f"- **Analyzed:** {r.analyzed_at}", "",
        "## Findings", "",
    ]
    if r.findings:
        lines += ["| Points | Check | Why it matters | Evidence |", "|---:|---|---|---|"]
        for f in r.findings:
            ev = f.evidence.replace("|", "\\|")
            lines.append(f"| {f.points} | `{f.id}` | {f.message} | `{ev}` |")
    else:
        lines.append("No findings.")
    if r.ssl:
        lines += ["", "## Certificate", ""] + [f"- **{k}:** {v}" for k, v in r.ssl.items()]
    if r.domain:
        lines += ["", "## Domain registration", ""] + [f"- **{k}:** {v}" for k, v in r.domain.items()]
    if r.notes:
        lines += ["", "## Notes", ""] + [f"- {n}" for n in r.notes]
    return "\n".join(lines) + "\n"


def to_html(r: Report) -> str:
    e = html.escape
    colour = {"high": "#c62828", "medium": "#ef6c00", "low": "#2e7d32"}[r.level]
    rows = "".join(f"<tr><td>{f.points}</td><td><code>{e(f.id)}</code></td><td>{e(f.message)}</td>"
                   f"<td><code>{e(f.evidence)}</code></td></tr>" for f in r.findings) or \
        "<tr><td colspan=4>No findings.</td></tr>"
    extra = ""
    for title, data in (("Certificate", r.ssl), ("Domain registration", r.domain)):
        if data:
            extra += f"<h2>{title}</h2><ul>" + "".join(f"<li><b>{e(k)}:</b> {e(str(v))}</li>" for k, v in data.items()) \
                + "</ul>"
    notes = "".join(f"<li>{e(n)}</li>" for n in r.notes)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>URL security report</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:860px;margin:32px auto;padding:0 16px;color:#1f2328}}
.badge{{display:inline-block;padding:4px 10px;border-radius:4px;color:#fff;background:{colour};font-weight:700}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #d0d7de;padding:6px 8px;text-align:left;vertical-align:top}}
code{{word-break:break-all}}</style></head><body>
<h1>URL security report</h1>
<p><b>URL:</b> <code>{e(r.url)}</code><br><b>Domain:</b> <code>{e(r.registrable_domain)}</code><br>
<b>Risk:</b> <span class="badge">{r.score}/100 {r.level.upper()}</span><br><b>Verdict:</b> {e(r.verdict)}<br>
<b>Checks run:</b> {e(", ".join(r.checks))} &middot; <b>Analyzed:</b> {e(r.analyzed_at)}</p>
<h2>Findings</h2><table><tr><th>Points</th><th>Check</th><th>Why it matters</th><th>Evidence</th></tr>{rows}</table>
{extra}{f"<h2>Notes</h2><ul>{notes}</ul>" if notes else ""}
</body></html>"""
