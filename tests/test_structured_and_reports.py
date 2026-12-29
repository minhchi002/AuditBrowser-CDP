from __future__ import annotations

import asyncio
import csv
import io
import json
import zipfile

import pytest
from conftest import FakeCDPSession, make_dom_payload, sample_tab

from auditbrowser_cdp.bundle import verify_bundle
from auditbrowser_cdp.cdp import (
    SAFE_PAGE_STRUCTURE_JS,
    SAFE_STORAGE_JS,
    CDPReadOnlyViolation,
    ReadOnlyCDPGuard,
    probe_endpoint,
    resolve_endpoint,
)
from auditbrowser_cdp.diff import compare_snapshots, diff_page_structure
from auditbrowser_cdp.redaction import Redactor
from auditbrowser_cdp.report import render_report_csv, render_report_html, render_report_markdown
from auditbrowser_cdp.snapshot import SnapshotExtractor, TabSnapshot
from auditbrowser_cdp.structured import detect_page_drift, normalize_page_structure


def _structured_payload(**overrides) -> dict:
    data = {
        "ready_state": "complete",
        "title": "Example Demo",
        "url": "https://Example.com:443/app/?b=2&a=1#fragment",
        "description": "Contact a@b.com for details token=desc-secret",
        "headings": ["Welcome a@b.com", "Pricing"],
        "meta": {
            "description": "Contact a@b.com",
            "og:title": "Example Demo",
            "csrf-token": "should-be-dropped",
        },
        "links": [
            {"text": "Home", "href": "https://example.com/home?token=link-secret"},
            {"text": "Pricing", "href": "https://example.com/pricing"},
        ],
        "forms": [
            {
                "action": "https://example.com/login?token=form-secret",
                "method": "post",
                "fields": [
                    {"tag": "input", "type": "email", "name": "email"},
                    {"tag": "input", "type": "password", "name": "password", "value_redacted": True},
                    {"tag": "input", "type": "hidden", "name": "csrf_token"},
                ],
            }
        ],
        "tables": [
            {
                "caption": "Plans",
                "headers": ["Plan", "Price"],
                "rows": [["Basic", "10"], ["Pro", "20"]],
                "row_count": 2,
                "col_count": 2,
            }
        ],
        "key_values": {"Plan": "Pro", "Email": "owner@example.com", "Token": "kv-secret"},
        "json_ld": [
            {
                "@type": "Product",
                "name": "Widget a@b.com",
                "offers": {"price": "10", "apiKey": "jsonld-secret"},
                "url": "https://example.com/widget?token=jsonld-url-secret",
            }
        ],
    }
    data.update(overrides)
    return data


def _make_structured_session(payload: dict | None = None, *, sequence: list[dict] | None = None) -> FakeCDPSession:
    structured_data = payload or _structured_payload()
    replies = list(sequence or [])

    def runtime_eval(params: dict) -> dict:
        expression = params.get("expression")
        if expression == SAFE_PAGE_STRUCTURE_JS:
            if replies:
                value = replies.pop(0)
            else:
                value = structured_data
            return {"result": {"type": "string", "value": json.dumps(value)}}
        if expression == SAFE_STORAGE_JS:
            return {"result": {"type": "string", "value": json.dumps({"local_storage": {}, "session_storage": {}})}}
        raise AssertionError(f"Unexpected Runtime.evaluate expression: {expression[:60]!r}")

    return FakeCDPSession(
        {
            "Page.getFrameTree": {"frame": {"id": "F1", "url": "https://example.com/app", "securityOrigin": "https://example.com"}},
            "DOMStorage.getDOMStorageItems": {"entries": []},
            "Network.getCookies": {"cookies": []},
            "DOMSnapshot.captureSnapshot": make_dom_payload(
                [{"tag": "html", "children": [{"tag": "body", "children": [{"tag": "h1", "text": "Hello"}]}]}]
            ),
            "Runtime.evaluate": runtime_eval,
            "Accessibility.getFullAXTree": {
                "nodes": [
                    {"role": {"value": "RootWebArea"}, "name": {"value": "Example Demo"}},
                    {"role": {"value": "heading"}, "name": {"value": "Welcome a@b.com"}},
                    {"role": {"value": "main"}, "name": {"value": "Main"}},
                    {"role": {"value": "button"}, "name": {"value": ""}},
                    {"role": {"value": "link"}, "name": {"value": "Home"}},
                    {"role": {"value": "none"}, "ignored": True, "name": {"value": ""}},
                ]
            },
        }
    )


def test_structured_guard_allowlist_and_tamper_rejection() -> None:
    guard = ReadOnlyCDPGuard()
    params = guard.validate("Runtime.evaluate", {"expression": SAFE_PAGE_STRUCTURE_JS})
    assert params["expression"] == SAFE_PAGE_STRUCTURE_JS
    assert guard.validate("Accessibility.getFullAXTree", {}) == {}
    with pytest.raises(CDPReadOnlyViolation):
        guard.validate("Runtime.evaluate", {"expression": SAFE_PAGE_STRUCTURE_JS + ";"})
    with pytest.raises(CDPReadOnlyViolation):
        guard.validate("Runtime.evaluate", {"expression": SAFE_PAGE_STRUCTURE_JS.replace("JSON.stringify(out)", "document.cookie")})


def test_structured_extraction_redacts_and_summarizes_accessibility() -> None:
    session = _make_structured_session()
    extractor = SnapshotExtractor(capture_logs=False, include_dom=False, include_cookies=False, log_duration_ms=0)
    snapshot = asyncio.run(extractor.extract(session, sample_tab(), snapshot_id="structured"))

    page = snapshot.page
    assert page["title"] == "Example Demo"
    assert page["ready_state"] == "complete"
    assert page["drift_detected"] is False
    assert page["headings"] == ["Welcome [REDACTED_EMAIL]", "Pricing"]
    assert page["meta"]["og:title"] == "Example Demo"
    assert "csrf-token" not in page["meta"]
    assert page["links"][0]["href"].startswith("https://example.com/home?token=")
    assert "link-secret" not in json.dumps(page)
    assert page["forms"][0]["fields"] == [
        {"tag": "input", "type": "email", "name": "email"},
        {"tag": "input", "type": "password", "name": "password", "value_redacted": True},
    ]
    assert page["tables"][0]["headers"] == ["Plan", "Price"]
    assert page["key_values"]["Plan"] == "Pro"
    assert "Token" not in page["key_values"]
    assert "owner@example.com" not in json.dumps(page)
    assert "jsonld-secret" not in json.dumps(page)
    assert "jsonld-url-secret" not in json.dumps(page)
    assert page["accessibility"]["node_count"] == 6
    assert page["accessibility"]["roles"]["button"] == 1
    assert page["accessibility"]["unnamed_interactive_count"] == 1
    assert page["accessibility"]["ignored_count"] == 1
    assert page["accessibility"]["landmarks"] == [{"role": "main", "name": "Main"}]
    assert "a@b.com" not in json.dumps(page)

    # All dispatched commands stayed within the read-only allowlist.
    assert all(method in session.guard.dispatched_methods for method, _ in session.calls)
    assert "Accessibility.getFullAXTree" in session.guard.dispatched_methods
    assert all(
        params["expression"] in (SAFE_PAGE_STRUCTURE_JS, SAFE_STORAGE_JS)
        for method, params in session.calls
        if method == "Runtime.evaluate"
    )


def test_structured_wait_for_spa_stability_and_drift_detection() -> None:
    sequence = [
        {"ready_state": "loading", "title": "Example Demo", "url": "https://example.com/app", "headings": []},
        {"ready_state": "complete", "title": "Example Demo", "url": "https://example.com/app", "headings": ["Loaded"]},
        {"ready_state": "complete", "title": "Example Demo", "url": "https://example.com/app", "headings": ["Loaded"]},
    ]
    session = _make_structured_session(sequence=sequence)
    extractor = SnapshotExtractor(
        capture_logs=False,
        include_dom=False,
        include_cookies=False,
        wait_stable_ms=500,
        include_ax=False,
    )
    snapshot = asyncio.run(extractor.extract(session, sample_tab(), snapshot_id="stable"))
    assert snapshot.page["headings"] == ["Loaded"]
    assert snapshot.capture["dom_stable"] is True
    assert snapshot.capture["stability_wait_ms"] > 0

    drifted, reason = detect_page_drift(
        "Example Demo",
        "https://example.com/app",
        "Completely Different",
        "https://other.example/login",
    )
    assert drifted is True
    assert "URL changed" in reason

    drifted_session = _make_structured_session(
        _structured_payload(title="Other Site", url="https://other.example/login")
    )
    extractor2 = SnapshotExtractor(capture_logs=False, include_dom=False, include_cookies=False, include_ax=False)
    drift_snapshot = asyncio.run(extractor2.extract(drifted_session, sample_tab(), snapshot_id="drift"))
    assert drift_snapshot.page["drift_detected"] is True
    assert drift_snapshot.page["drift_reason"]
    assert any("drift" in warning.lower() for warning in drift_snapshot.capture["warnings"])


def test_normalize_page_structure_handles_invalid_shapes() -> None:
    redactor = Redactor()
    assert normalize_page_structure(None, redactor)["ready_state"] == ""
    page = normalize_page_structure(
        {
            "headings": [None, "", "Hello"],
            "tables": [{"rows": []}, "bad", {"headers": ["A"], "rows": [["1"]], "caption": "T"}],
            "links": ["bad", {"href": "", "text": "x"}, {"href": "https://example.com/x", "text": "X"}],
            "forms": [{"fields": [{"name": "password"}, {"name": "user"}]}],
        },
        redactor,
    )
    assert page["headings"] == ["Hello"]
    assert len(page["tables"]) == 1
    assert len(page["links"]) == 1
    assert page["forms"][0]["fields"] == [{"tag": "", "type": "", "name": "user"}]


def test_structured_diff_detects_changes_across_sections() -> None:
    left_page = normalize_page_structure(_structured_payload(), Redactor())
    right_raw = _structured_payload(
        description="New description",
        headings=["Welcome a@b.com", "Pricing", "FAQ"],
        meta={"description": "New description", "og:title": "Changed"},
        links=[{"text": "Home", "href": "https://example.com/home?token=link-secret"}, {"text": "Blog", "href": "https://example.com/blog"}],
        key_values={"Plan": "Enterprise", "Email": "owner@example.com"},
        tables=[{"caption": "Plans", "headers": ["Plan", "Price"], "rows": [["Basic", "10"], ["Pro", "25"]], "row_count": 2, "col_count": 2}],
        json_ld=[],
    )
    right_page = normalize_page_structure(right_raw, Redactor())
    diff = diff_page_structure(left_page, right_page)
    assert diff["description"]["changed"] is True
    assert diff["headings"]["added"] == ["FAQ"]
    assert "og:title" in diff["meta"]["changed"]
    assert "Plan" in diff["key_values"]["changed"]
    assert diff["links"]["added"] and diff["links"]["removed"]
    assert diff["tables"]["changed"][0]["rows_changed"] is True
    assert diff["json_ld"]["removed"]
    assert diff["counts"]["total"] > 0

    left = TabSnapshot(snapshot_id="l", tab_id="a", title="T", url="https://example.com/", page=left_page)
    right = TabSnapshot(snapshot_id="r", tab_id="b", title="T", url="https://example.com/", page=right_page)
    report = compare_snapshots(left, right, generated_at=1.0)
    assert report["differences"]["structured"]["counts"]["total"] > 0
    assert report["summary"]["structured_changed"] == report["differences"]["structured"]["counts"]["total"]
    assert report["summary"]["total_changes"] == sum(
        value for key, value in report["summary"].items() if key != "total_changes"
    )


def test_redactor_strict_mode_and_extra_secret_patterns() -> None:
    basic = Redactor(enabled=True)
    text = (
        "Cookie: sid=abc123secret; theme=dark\n"
        "csrf=csrfvalue otp=654321 cvv=987 "
        "ip 203.0.113.5 local 127.0.0.1 mac 00:11:22:33:44:55 "
        r"path \\fileserver\share\alice\doc.txt token=MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI="
    )
    cleaned = basic.scrub_text(text)
    for raw in ("abc123secret", "theme=dark", "csrfvalue", "654321", "987", "203.0.113.5", "00:11:22:33:44:55", "MTIzNDU2Nzg5"):
        assert raw not in cleaned
    assert "Cookie: [REDACTED]" in cleaned
    assert "127.0.0.1" in cleaned
    assert "[REDACTED_IP]" in cleaned
    assert "[REDACTED_MAC]" in cleaned
    assert cleaned.count("[REDACTED_USERPATH]") >= 1
    assert basic.scrub_text("field pin=4321") == "field pin=[REDACTED]"
    assert "console-secret-123" not in basic.scrub_text("hello console-secret-123 a@b.com")
    hidden = basic.scrub_attributes("input", {"type": "hidden", "name": "csrf_token", "value": "csrf-secret-123"})
    assert hidden["value"] == "[REDACTED]"
    assert "csrf-secret-123" not in str(hidden)

    strict = Redactor(enabled=True, level="strict")
    assert strict.strict is True
    masked_a = strict.scrub_text("Hello private text")
    assert masked_a == strict.scrub_text("Hello private text")
    assert masked_a != strict.scrub_text("Different private text")
    assert "Hello private" not in masked_a
    assert masked_a.startswith("[REDACTED_TEXT:sha256:")
    url = strict.scrub_url("https://example.com/private/path?token=secret")
    assert url.startswith("https://example.com/")
    assert "private" not in url and "secret" not in url
    storage = strict.scrub_storage_items({"theme": "dark", "token": "abc"})
    assert set(storage) == {"theme", "token"}
    assert "dark" not in storage["theme"] and "abc" not in storage["token"]
    attrs = strict.scrub_attributes("div", {"class": "secret-class", "data-id": "123"})
    assert "secret-class" not in str(attrs)
    assert attrs["class"].startswith("[REDACTED_TEXT:sha256:")
    password = strict.scrub_attributes("input", {"type": "password", "value": "hunter2"})
    assert password["value"] == "[REDACTED_PASSWORD_FIELD]"
    cookie = strict.scrub_cookie({"name": "sid", "value": "raw", "domain": "example.com", "path": "/"})
    assert "raw" not in str(cookie) and cookie["value_redacted"] is True
    assert strict.info()["level"] == "strict"
    with pytest.raises(ValueError):
        Redactor(level="unknown")


def test_report_exporters_escape_content_and_flatten_differences() -> None:
    left = TabSnapshot(
        snapshot_id="left",
        tab_id="t1",
        title="<img src=x onerror=alert(1)>",
        url="https://example.com/app?token=secret",
        page={"headings": ["<script>alert(1)</script>"], "meta": {}, "links": [], "forms": [], "tables": [], "key_values": {}, "json_ld": []},
    )
    from auditbrowser_cdp.snapshot import DOMNode

    left.dom = [DOMNode(path="doc0/html[1]", tag="html", text="")]
    right = TabSnapshot(
        snapshot_id="right",
        tab_id="t2",
        title="Safe",
        url="https://example.com/app",
        dom=[DOMNode(path="doc0/html[1]", tag="html", text=""), DOMNode(path="doc0/html[1]/body[1]", tag="body", text="<b>x</b>")],
        page={"headings": ["FAQ"], "meta": {}, "links": [], "forms": [], "tables": [], "key_values": {}, "json_ld": []},
    )
    report = compare_snapshots(left, right, left_label="L", right_label="R", generated_at=1.0)

    html_out = render_report_html(report)
    assert "<img src=x" not in html_out
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;img src=x" in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "<script" not in html_out.lower()
    assert "DIFFERENCES FOUND" in html_out

    md_out = render_report_markdown(report)
    assert "# AuditBrowser CDP Comparison Report" in md_out
    assert "| L vs R |" in md_out
    assert "Differences" in md_out

    csv_out = render_report_csv(report)
    rows = list(csv.DictReader(io.StringIO(csv_out)))
    assert rows
    assert any(row["dimension"] == "dom" and row["change"] == "added" for row in rows)
    assert any(row["dimension"] == "structured" and row["change"] == "heading added" for row in rows)
    assert set(rows[0]) == {"comparison", "dimension", "change", "path_key", "old", "new"}


def test_cli_compare_files_exports_and_bundle_contains_exports(tmp_path, capsys, monkeypatch) -> None:
    from auditbrowser_cdp.cli import main

    left = TabSnapshot(
        snapshot_id="left",
        tab_id="t1",
        title="A",
        url="https://example.com/a",
        page={"headings": ["One"], "meta": {}, "links": [], "forms": [], "tables": [], "key_values": {}, "json_ld": []},
    )
    right = TabSnapshot(
        snapshot_id="right",
        tab_id="t2",
        title="B",
        url="https://example.com/b",
        page={"headings": ["Two"], "meta": {}, "links": [], "forms": [], "tables": [], "key_values": {}, "json_ld": []},
    )
    left_path = tmp_path / "left.json"
    right_path = tmp_path / "right.json"
    left_path.write_text(json.dumps(left.to_dict()), encoding="utf-8")
    right_path.write_text(json.dumps(right.to_dict()), encoding="utf-8")
    html_path = tmp_path / "report.html"
    md_path = tmp_path / "report.md"
    csv_path = tmp_path / "report.csv"
    bundle_path = tmp_path / "bundle.zip"

    code = main(
        [
            "compare-files",
            str(left_path),
            str(right_path),
            "--html-out",
            str(html_path),
            "--md-out",
            str(md_path),
            "--csv-out",
            str(csv_path),
            "--bundle",
            str(bundle_path),
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["exports"]["html_out"]["path"] == str(html_path)
    assert html_path.is_file() and "AuditBrowser CDP Comparison Report" in html_path.read_text(encoding="utf-8")
    assert md_path.is_file() and csv_path.is_file()
    with zipfile.ZipFile(bundle_path) as zf:
        names = set(zf.namelist())
        assert {"exports/report.html", "exports/report.md", "exports/report.csv"} <= names
    assert verify_bundle(bundle_path)["ok"] is True


def test_bundle_rejects_high_compression_ratio(tmp_path) -> None:
    bomb = tmp_path / "ratio.zip"
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", "{}")
        zf.writestr("zeros.txt", b"0" * (2 * 1024 * 1024))
    result = verify_bundle(bomb)
    assert result["ok"] is False
    assert any("compression ratio" in error for error in result["errors"])


def test_probe_and_resolve_endpoint_helpers(monkeypatch) -> None:
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    payload = json.dumps(
        {
            "Browser": "Chrome/Test",
            "Protocol-Version": "1.3",
            "User-Agent": "Test UA",
            "V8-Version": "13.0",
            "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/browser/x",
        }
    ).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path == "/json/version":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *_args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        endpoint = f"http://127.0.0.1:{server.server_port}"
        probed = probe_endpoint(endpoint)
        assert probed["reachable"] is True
        assert probed["browser"] == "Chrome/Test"
        assert probed["protocol_version"] == "1.3"
        assert resolve_endpoint(endpoint) == endpoint
        monkeypatch.setattr("auditbrowser_cdp.cdp.discover_local_endpoints", lambda: [endpoint])
        assert resolve_endpoint("auto") == endpoint
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_structured_strict_redaction_keeps_drift_false_and_hides_content() -> None:
    session = _make_structured_session()
    extractor = SnapshotExtractor(
        redactor=Redactor(level="strict"),
        capture_logs=False,
        include_dom=False,
        include_cookies=False,
        include_ax=False,
    )
    snapshot = asyncio.run(extractor.extract(session, sample_tab(), snapshot_id="strict"))
    page = snapshot.page
    assert page["drift_detected"] is False
    assert page["title"].startswith("[REDACTED_TEXT:sha256:")
    assert page["url"].startswith("https://example.com/")
    joined = json.dumps(page)
    for raw in ("Example Demo", "Welcome", "Pricing", "Basic", "Owner", "owner@example.com", "link-secret", "jsonld-secret"):
        assert raw not in joined
    assert snapshot.capture["redaction"]["level"] == "strict"
