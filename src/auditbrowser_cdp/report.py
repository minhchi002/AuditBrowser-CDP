"""Deterministic, self-contained report exporters (Markdown, HTML, CSV)."""

from __future__ import annotations

import csv
import html
import io
import json
from typing import Any


def _comparisons(report: dict[str, Any]) -> list[dict[str, Any]]:
    if report.get("type") == "multi_tab_comparison":
        return [c for c in (report.get("comparisons") or []) if isinstance(c, dict)]
    if report.get("type") == "comparison":
        return [report]
    return []


def _md_cell(value: Any) -> str:
    text = str(value if value is not None else "")
    return text.replace("|", "\\|").replace("\n", " ")


def _summary_rows(report: dict[str, Any]) -> list[tuple[str, str, str, str, str, str]]:
    rows: list[tuple[str, str, str, str, str, str]] = []
    for comparison in _comparisons(report):
        left = comparison.get("left") if isinstance(comparison.get("left"), dict) else {}
        right = comparison.get("right") if isinstance(comparison.get("right"), dict) else {}
        pair = f"{left.get('label', 'A')} vs {right.get('label', 'B')}"
        summary = comparison.get("summary") if isinstance(comparison.get("summary"), dict) else {}
        for key, value in summary.items():
            rows.append((pair, "summary", str(key), str(value), "", ""))
    if report.get("type") == "multi_tab_comparison":
        summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
        for key, value in summary.items():
            rows.append(("overall", "summary", str(key), str(value), "", ""))
    return rows


def _detail_rows(report: dict[str, Any]) -> list[tuple[str, str, str, str, str, str]]:
    rows: list[tuple[str, str, str, str, str, str]] = []
    for comparison in _comparisons(report):
        left = comparison.get("left") if isinstance(comparison.get("left"), dict) else {}
        right = comparison.get("right") if isinstance(comparison.get("right"), dict) else {}
        pair = f"{left.get('label', 'A')} vs {right.get('label', 'B')}"
        differences = comparison.get("differences") if isinstance(comparison.get("differences"), dict) else {}

        def add(dimension: str, change: str, key: str, old: Any = "", new: Any = "", _pair: str = pair) -> None:
            old_text = old if isinstance(old, str) else json.dumps(old, ensure_ascii=False, sort_keys=True)
            new_text = new if isinstance(new, str) else json.dumps(new, ensure_ascii=False, sort_keys=True)
            rows.append((_pair, dimension, change, str(key), old_text, new_text))

        tab = differences.get("tab") if isinstance(differences.get("tab"), dict) else {}
        for key, value in sorted(tab.items()):
            if isinstance(value, dict) and "old" in value:
                add("tab", "changed", key, value.get("old"), value.get("new"))

        dom = differences.get("dom") if isinstance(differences.get("dom"), dict) else {}
        for item in dom.get("added") or []:
            if isinstance(item, dict):
                add("dom", "added", str(item.get("path") or ""), "", item)
        for item in dom.get("removed") or []:
            if isinstance(item, dict):
                add("dom", "removed", str(item.get("path") or ""), item, "")
        for item in dom.get("changed") or []:
            if isinstance(item, dict):
                add("dom", "changed", str(item.get("path") or ""), "", item.get("changes"))

        storage = differences.get("storage") if isinstance(differences.get("storage"), dict) else {}
        for area in ("local_storage", "session_storage"):
            area_diff = storage.get(area) if isinstance(storage.get(area), dict) else {}
            for change in ("added", "removed", "changed"):
                for key, value in sorted((area_diff.get(change) or {}).items()):
                    if change == "added":
                        add("storage", f"{area} added", str(key), "", value)
                    elif change == "removed":
                        add("storage", f"{area} removed", str(key), value, "")
                    elif isinstance(value, dict):
                        add("storage", f"{area} changed", str(key), value.get("old"), value.get("new"))
                    else:
                        add("storage", f"{area} changed", str(key), value, "")

        cookies = differences.get("cookies") if isinstance(differences.get("cookies"), dict) else {}
        for change in ("added", "removed", "changed"):
            for item in cookies.get(change) or []:
                if not isinstance(item, dict):
                    continue
                if change == "changed" and isinstance(item.get("cookie"), dict):
                    cookie = item["cookie"]
                    key = f"{cookie.get('domain', '')}{cookie.get('path', '')}:{cookie.get('name', '')}"
                    add("cookies", "changed", key, "", item.get("changes"))
                elif change != "changed":
                    key = f"{item.get('domain', '')}{item.get('path', '')}:{item.get('name', '')}"
                    add("cookies", change, key, item if change == "removed" else "", item if change == "added" else "")

        network = differences.get("network") if isinstance(differences.get("network"), dict) else {}
        for change in ("added", "removed", "changed"):
            for item in network.get(change) or []:
                if not isinstance(item, dict):
                    continue
                key = f"{item.get('method', '')} {item.get('url', '')}"
                if change == "changed":
                    add("network", "changed", key, item.get("old"), item.get("new"))
                elif change == "added":
                    add("network", "added", key, "", {k: item.get(k) for k in ("count", "signatures", "resource_type")})
                else:
                    add("network", "removed", key, {k: item.get(k) for k in ("count", "signatures", "resource_type")}, "")

        console = differences.get("console") if isinstance(differences.get("console"), dict) else {}
        for change in ("added", "removed", "changed"):
            for item in console.get(change) or []:
                if not isinstance(item, dict):
                    continue
                key = f"{item.get('source', '')}:{item.get('level', '')}: {item.get('text', '')}"
                if change == "changed":
                    add("console", "changed", key, item.get("old_count"), item.get("new_count"))
                else:
                    add("console", change, key, item.get("count") if change == "removed" else "", item.get("count") if change == "added" else "")

        structured = differences.get("structured") if isinstance(differences.get("structured"), dict) else {}
        description = structured.get("description") if isinstance(structured.get("description"), dict) else {}
        if description.get("changed"):
            add("structured", "description changed", "description", description.get("old"), description.get("new"))
        headings = structured.get("headings") if isinstance(structured.get("headings"), dict) else {}
        for item in headings.get("added") or []:
            add("structured", "heading added", str(item), "", item)
        for item in headings.get("removed") or []:
            add("structured", "heading removed", str(item), item, "")
        if headings.get("changed") and not (headings.get("added") or headings.get("removed")):
            add("structured", "headings reordered", "headings", headings.get("old_order"), headings.get("new_order"))
        for section in ("meta", "key_values", "links"):
            section_diff = structured.get(section) if isinstance(structured.get(section), dict) else {}
            for change in ("added", "removed", "changed"):
                for key, value in sorted((section_diff.get(change) or {}).items()):
                    if change == "changed" and isinstance(value, dict):
                        add("structured", f"{section} changed", str(key), value.get("old"), value.get("new"))
                    elif change == "added":
                        add("structured", f"{section} added", str(key), "", value)
                    else:
                        add("structured", f"{section} removed", str(key), value, "")
        forms = structured.get("forms") if isinstance(structured.get("forms"), dict) else {}
        for change in ("added", "removed"):
            for item in forms.get(change) or []:
                add("structured", f"form {change}", str(item.get("action") or item.get("method") or ""), item if change == "removed" else "", item if change == "added" else "")
        tables = structured.get("tables") if isinstance(structured.get("tables"), dict) else {}
        for item in tables.get("added") or []:
            add("structured", "table added", str(item.get("caption") or ""), "", item)
        for item in tables.get("removed") or []:
            add("structured", "table removed", str(item.get("caption") or ""), item, "")
        for item in tables.get("changed") or []:
            add(
                "structured",
                "table changed",
                str(item.get("caption") or ""),
                f"rows={item.get('old_row_count')}",
                f"rows={item.get('new_row_count')}",
            )
        json_ld = structured.get("json_ld") if isinstance(structured.get("json_ld"), dict) else {}
        for item in json_ld.get("added") or []:
            add("structured", "json_ld added", "json_ld", "", item)
        for item in json_ld.get("removed") or []:
            add("structured", "json_ld removed", "json_ld", item, "")
        accessibility = structured.get("accessibility") if isinstance(structured.get("accessibility"), dict) else {}
        for key, value in sorted((accessibility.get("changed") or {}).items()):
            if isinstance(value, dict):
                add("structured", "accessibility changed", str(key), value.get("old"), value.get("new"))
    return rows


def render_report_csv(report: dict[str, Any]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["comparison", "dimension", "change", "path_key", "old", "new"])
    for row in _summary_rows(report) + _detail_rows(report):
        writer.writerow(row)
    return buffer.getvalue()


def _meta_lines(report: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    comparisons = _comparisons(report)
    for comparison in comparisons:
        left = comparison.get("left") if isinstance(comparison.get("left"), dict) else {}
        right = comparison.get("right") if isinstance(comparison.get("right"), dict) else {}
        lines.append(
            f"- **{left.get('label', 'A')}** — {left.get('title', '')} ({left.get('url', '')}) "
            f"`sha256:{left.get('content_sha256', '')}`"
        )
        lines.append(
            f"- **{right.get('label', 'B')}** — {right.get('title', '')} ({right.get('url', '')}) "
            f"`sha256:{right.get('content_sha256', '')}`"
        )
    return lines


def render_report_markdown(report: dict[str, Any]) -> str:
    report_type = str(report.get("type") or "comparison")
    identical = bool(report.get("identical"))
    lines = [
        "# AuditBrowser CDP Comparison Report",
        "",
        f"- Type: `{report_type}`",
        f"- Generated at: `{report.get('generated_at', '')}`",
        f"- Identical: **{'yes' if identical else 'no'}**",
        "",
    ]
    meta = _meta_lines(report)
    if meta:
        lines.extend(["## Compared snapshots", "", *meta, ""])

    lines.extend(["## Summary", "", "| Comparison | Metric | Value |", "| --- | --- | --- |"])
    for pair, _dimension, key, value, _old, _new in _summary_rows(report):
        lines.append(f"| {_md_cell(pair)} | {_md_cell(key)} | {_md_cell(value)} |")
    lines.append("")

    rows = _detail_rows(report)
    lines.extend(["## Differences", ""])
    if not rows:
        lines.append("No differences detected.")
    else:
        lines.extend(["| Comparison | Dimension | Change | Key | Old | New |", "| --- | --- | --- | --- | --- | --- |"])
        for pair, dimension, change, key, old, new in rows:
            old_short = old if len(old) <= 160 else old[:157] + "..."
            new_short = new if len(new) <= 160 else new[:157] + "..."
            lines.append(
                f"| {_md_cell(pair)} | {_md_cell(dimension)} | {_md_cell(change)} | {_md_cell(key)} | "
                f"{_md_cell(old_short)} | {_md_cell(new_short)} |"
            )
    lines.append("")
    return "\n".join(lines)


_HTML_STYLE = """
:root { color-scheme: light dark; }
body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; line-height: 1.45; }
h1, h2 { margin-top: 1.5rem; }
.badge { display: inline-block; padding: .15rem .55rem; border-radius: 999px; font-weight: 600; }
.same { background: #dcfce7; color: #166534; }
.diff { background: #fee2e2; color: #991b1b; }
table { border-collapse: collapse; width: 100%; margin: .75rem 0; }
th, td { border: 1px solid #cbd5e1; padding: .4rem .55rem; text-align: left; vertical-align: top; }
th { background: rgba(148, 163, 184, .25); }
code, pre { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
pre { white-space: pre-wrap; word-break: break-word; background: rgba(148, 163, 184, .14); padding: .75rem; border-radius: .4rem; }
details { margin: .5rem 0; }
small { opacity: .8; }
""".strip()


def render_report_html(report: dict[str, Any]) -> str:
    report_type = str(report.get("type") or "comparison")
    identical = bool(report.get("identical"))
    esc = html.escape
    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>AuditBrowser CDP Comparison Report</title>",
        f"<style>{_HTML_STYLE}</style>",
        "</head>",
        "<body>",
        "<h1>AuditBrowser CDP Comparison Report</h1>",
        "<p>",
        f"Type: <code>{esc(report_type)}</code> &middot; ",
        f"Generated at: <code>{esc(str(report.get('generated_at', '')))}</code> &middot; ",
        f"<span class=\"badge {'same' if identical else 'diff'}\">{'IDENTICAL' if identical else 'DIFFERENCES FOUND'}</span>",
        "</p>",
    ]
    meta = _meta_lines(report)
    if meta:
        parts.append("<h2>Compared snapshots</h2><ul>")
        for line in meta:
            clean_line = line[2:] if line.startswith("- ") else line
            parts.append(f"<li>{esc(clean_line).replace('**', '')}</li>")
        parts.append("</ul>")

    parts.append("<h2>Summary</h2>")
    parts.append("<table><thead><tr><th>Comparison</th><th>Metric</th><th>Value</th></tr></thead><tbody>")
    for pair, _dimension, key, value, _old, _new in _summary_rows(report):
        parts.append(f"<tr><td>{esc(pair)}</td><td>{esc(key)}</td><td>{esc(value)}</td></tr>")
    parts.append("</tbody></table>")

    rows = _detail_rows(report)
    parts.append("<h2>Differences</h2>")
    if not rows:
        parts.append("<p>No differences detected.</p>")
    else:
        parts.append("<table><thead><tr><th>Comparison</th><th>Dimension</th><th>Change</th><th>Key</th></tr></thead><tbody>")
        for pair, dimension, change, key, old, new in rows:
            parts.append(
                f"<tr><td>{esc(pair)}</td><td>{esc(dimension)}</td><td>{esc(change)}</td><td><code>{esc(key)}</code>"
                f"<details><summary>old/new</summary><pre>OLD: {esc(old)}\nNEW: {esc(new)}</pre></details></td></tr>"
            )
        parts.append("</tbody></table>")

    details_json = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2)
    parts.extend(
        [
            "<h2>Full report JSON</h2>",
            f"<details><summary>Expand report payload ({len(details_json)} chars)</summary><pre>{esc(details_json)}</pre></details>",
            "<p><small>Generated locally by AuditBrowser CDP. No external scripts or assets.</small></p>",
            "</body>",
            "</html>",
        ]
    )
    return "\n".join(parts) + "\n"


def render_synthesis_csv(matrix: dict[str, Any]) -> str:
    """Render a multi-tab specification synthesis matrix to deterministic UTF-8 CSV."""
    columns = [c for c in (matrix.get("columns") or []) if isinstance(c, dict)]
    rows = [r for r in (matrix.get("rows") or []) if isinstance(r, dict)]
    labels = [str(c.get("label") or "") for c in columns]
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["criterion", *labels, "difference", "best_tabs"])
    for row in rows:
        values = row.get("values") if isinstance(row.get("values"), dict) else {}
        row_cells = [str((values.get(lbl) or {}).get("normalized") or "N/A") for lbl in labels]
        best = ", ".join(str(b) for b in (row.get("best_tabs") or []))
        writer.writerow(
            [
                str(row.get("label") or ""),
                *row_cells,
                str(row.get("delta_summary") or ""),
                best,
            ]
        )
    return buffer.getvalue()


def render_synthesis_markdown(matrix: dict[str, Any]) -> str:
    """Render a multi-tab specification synthesis matrix to Markdown."""
    columns = [c for c in (matrix.get("columns") or []) if isinstance(c, dict)]
    rows = [r for r in (matrix.get("rows") or []) if isinstance(r, dict)]
    failed_tabs = [f for f in (matrix.get("failed_tabs") or []) if isinstance(f, dict)]
    scorecard = [s for s in (matrix.get("scorecard") or []) if isinstance(s, dict)]
    labels = [str(c.get("label") or "") for c in columns]

    lines = [
        "# AuditBrowser CDP Multi-Tab Specification Matrix",
        "",
        f"- Generated at: `{matrix.get('generated_at', '')}`",
        f"- Tabs compared: **{len(columns)}** (failed: **{len(failed_tabs)}**)",
        "",
    ]
    if failed_tabs:
        lines.append("## Failed tabs")
        lines.append("")
        for ft in failed_tabs:
            lines.append(
                f"- **{ft.get('label', '')}** (`{ft.get('tab_uid', '')}`): {_md_cell(ft.get('error', ''))}"
            )
        lines.append("")

    if columns:
        lines.append("## Tabs")
        lines.append("")
        for col in columns:
            flags = []
            if col.get("drift_detected"):
                flags.append("DRIFT")
            if col.get("dom_stable") is False:
                flags.append("UNSTABLE")
            flag_str = f" [{', '.join(flags)}]" if flags else ""
            lines.append(
                f"- **{col.get('label', '')}** (`{col.get('tab_uid', '')}`){flag_str} — "
                f"{_md_cell(col.get('title', ''))} ({col.get('url', '')})"
            )
        lines.append("")

    lines.append("## Comparison Matrix")
    lines.append("")
    if not rows:
        lines.append("No structured specifications extracted.")
    else:
        hdr = ["Criterion", *labels, "Difference", "Best"]
        lines.append("| " + " | ".join(_md_cell(h) for h in hdr) + " |")
        lines.append("| " + " | ".join("---" for _ in hdr) + " |")
        for row in rows:
            values = row.get("values") if isinstance(row.get("values"), dict) else {}
            best_set = set(str(b) for b in (row.get("best_tabs") or []))
            cells = []
            for lbl in labels:
                val = str((values.get(lbl) or {}).get("normalized") or "N/A")
                cells.append(f"**{_md_cell(val)}**" if lbl in best_set else _md_cell(val))
            line = [
                _md_cell(row.get("label") or ""),
                *cells,
                _md_cell(row.get("delta_summary") or ""),
                _md_cell(", ".join(sorted(best_set))),
            ]
            lines.append("| " + " | ".join(line) + " |")
    lines.append("")

    if scorecard:
        lines.extend(
            [
                "## Scorecard",
                "",
                "| Tab | Value Score | Coverage | Category Wins | Winning Criteria |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for item in scorecard:
            lines.append(
                f"| {_md_cell(item.get('label', ''))} | {item.get('value_score', 0)} | "
                f"{item.get('spec_coverage_count', 0)}/{item.get('spec_coverage_total', 0)} | "
                f"{item.get('category_wins', 0)} | {_md_cell(', '.join(item.get('winning_criteria') or []))} |"
            )
        lines.append("")
    return "\n".join(lines)


_SYNTHESIS_STYLE = """
:root { color-scheme: light dark; }
body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 1.5rem 2rem; line-height: 1.45; }
h1, h2 { margin-top: 1.4rem; }
.banner { padding: .65rem .9rem; border-radius: .45rem; background: #fef3c7; color: #92400e; border: 1px solid #f59e0b; margin: .75rem 0; }
.wrap { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; margin: .75rem 0; }
th, td { border: 1px solid #cbd5e1; padding: .45rem .6rem; text-align: left; vertical-align: top; }
thead th { position: sticky; top: 0; background: #f1f5f9; color: #0f172a; z-index: 2; }
.tab-badge { display: inline-block; padding: .1rem .5rem; border-radius: 999px; font-weight: 700; font-size: .82rem; }
.best-cell { background: rgba(16, 185, 129, .14); font-weight: 600; }
.best-tag { display: inline-block; margin-left: .35rem; padding: .05rem .38rem; border-radius: 999px; font-size: .72rem; background: #10b981; color: #ffffff; font-weight: 700; }
.missing { opacity: .55; }
.diff-row td:first-child { font-weight: 600; }
code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: .85em; }
small { opacity: .8; }
""".strip()


def render_synthesis_html(matrix: dict[str, Any]) -> str:
    """Render a self-contained, zero-JS HTML multi-tab comparison matrix."""
    esc = html.escape
    columns = [c for c in (matrix.get("columns") or []) if isinstance(c, dict)]
    rows = [r for r in (matrix.get("rows") or []) if isinstance(r, dict)]
    failed_tabs = [f for f in (matrix.get("failed_tabs") or []) if isinstance(f, dict)]
    scorecard = [s for s in (matrix.get("scorecard") or []) if isinstance(s, dict)]

    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>AuditBrowser CDP Specification Matrix</title>",
        f"<style>{_SYNTHESIS_STYLE}</style>",
        "</head>",
        "<body>",
        "<h1>AuditBrowser CDP Specification Matrix</h1>",
        f"<p>Generated at: <code>{esc(str(matrix.get('generated_at', '')))}</code> &middot; "
        f"Tabs: <strong>{len(columns)}</strong> &middot; Criteria: <strong>{len(rows)}</strong></p>",
    ]

    for ft in failed_tabs:
        parts.append(
            f'<div class="banner"><strong>Failed tab {esc(str(ft.get("label", "")))}</strong> '
            f'(<code>{esc(str(ft.get("tab_uid", "")))}</code>): {esc(str(ft.get("error", "")))}</div>'
        )
    drifted = [c for c in columns if c.get("drift_detected")]
    for dc in drifted:
        parts.append(
            f'<div class="banner"><strong>Content drift detected</strong> on {esc(str(dc.get("label", "")))} '
            f'(<code>{esc(str(dc.get("tab_uid", "")))}</code>)</div>'
        )

    parts.append('<div class="wrap"><table><thead><tr><th>Criterion</th>')
    for col in columns:
        color = col.get("color") if isinstance(col.get("color"), dict) else {}
        accent = esc(str(color.get("accent") or "#2563eb"))
        badge_bg = esc(str(color.get("badge_bg") or "#dbeafe"))
        badge_fg = esc(str(color.get("badge_fg") or "#1e40af"))
        parts.append(
            f'<th style="border-top:4px solid {accent};">'
            f'<span class="tab-badge" style="background:{badge_bg};color:{badge_fg};">'
            f"{esc(str(col.get('label', '')))}</span><br>"
            f"<span>{esc(str(col.get('title', '')))}</span><br>"
            f"<small><code>{esc(str(col.get('domain') or col.get('tab_uid') or ''))}</code></small></th>"
        )
    parts.append("<th>Difference</th></tr></thead><tbody>")

    if not rows:
        parts.append(f'<tr><td colspan="{len(columns) + 2}">No structured specifications extracted.</td></tr>')
    else:
        for row in rows:
            values = row.get("values") if isinstance(row.get("values"), dict) else {}
            best_set = set(str(b) for b in (row.get("best_tabs") or []))
            cls = ' class="diff-row"' if row.get("has_difference") else ""
            parts.append(f"<tr{cls}><td>{esc(str(row.get('label', '')))}</td>")
            for col in columns:
                lbl = str(col.get("label") or "")
                cell = values.get(lbl) if isinstance(values.get(lbl), dict) else {}
                norm_val = str(cell.get("normalized") or "N/A")
                if cell.get("missing"):
                    parts.append(f'<td class="missing">{esc(norm_val)}</td>')
                elif lbl in best_set:
                    parts.append(f'<td class="best-cell">{esc(norm_val)}<span class="best-tag">BEST</span></td>')
                else:
                    parts.append(f"<td>{esc(norm_val)}</td>")
            parts.append(f"<td>{esc(str(row.get('delta_summary') or ''))}</td></tr>")
    parts.append("</tbody></table></div>")

    if scorecard:
        parts.append("<h2>Scorecard</h2>")
        parts.append("<table><thead><tr><th>Tab</th><th>Value Score</th><th>Coverage</th><th>Category Wins</th><th>Winning Criteria</th></tr></thead><tbody>")
        for item in scorecard:
            parts.append(
                f"<tr><td>{esc(str(item.get('label', '')))}</td>"
                f"<td>{esc(str(item.get('value_score', 0)))}</td>"
                f"<td>{esc(str(item.get('spec_coverage_count', 0)))}/{esc(str(item.get('spec_coverage_total', 0)))}</td>"
                f"<td>{esc(str(item.get('category_wins', 0)))}</td>"
                f"<td>{esc(', '.join(str(w) for w in (item.get('winning_criteria') or [])))}</td></tr>"
            )
        parts.append("</tbody></table>")

    parts.append("<p><small>Generated locally by AuditBrowser CDP. No external scripts or assets.</small></p></body></html>\n")
    return "\n".join(parts)
