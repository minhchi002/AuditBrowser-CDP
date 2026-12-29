from __future__ import annotations

import json
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from auditbrowser_cdp.bundle import build_bundle, inspect_bundle, verify_bundle
from auditbrowser_cdp.cli import main
from auditbrowser_cdp.diff import compare_snapshots
from auditbrowser_cdp.snapshot import DOMNode, TabSnapshot


def _make_snapshot(snapshot_id: str, *, text: str, theme: str, raw_events: list[dict] | None = None) -> TabSnapshot:
    return TabSnapshot(
        snapshot_id=snapshot_id,
        captured_at=100.0,
        endpoint="http://127.0.0.1:9222",
        tab_id=f"tab-{snapshot_id}",
        title=f"Tab {snapshot_id}",
        url="https://example.com/app",
        dom=[
            DOMNode(path="doc0/html[1]", tag="html", attributes={"lang": "en"}, text=""),
            DOMNode(path="doc0/html[1]/body[1]", tag="body", attributes={}, text=""),
            DOMNode(path="doc0/html[1]/body[1]/div[1]", tag="div", attributes={"class": "card"}, text=text),
        ],
        storage={
            "local_storage": {"theme": theme, "token": "[REDACTED:sha256:abcdef0123456789]"},
            "session_storage": {},
        },
        raw_events=raw_events or [{"method": "Runtime.consoleAPICalled", "params": {"type": "log", "text": "hello"}}],
        capture={"redaction": {"enabled": True}, "zero_mutation_guard": True},
        metadata={"target_type": "page"},
    )


def _report_and_snapshots() -> tuple[dict, list[TabSnapshot]]:
    left = _make_snapshot("left", text="Hello", theme="dark")
    right = _make_snapshot("right", text="Hello world", theme="light", raw_events=[{"method": "Log.entryAdded", "params": {"text": "warn"}}])
    report = compare_snapshots(left, right, left_label="left", right_label="right", generated_at=1234.0)
    return report, [left, right]


def test_build_verify_bundle_integrity_merkle_hmac(tmp_path) -> None:
    report, snapshots = _report_and_snapshots()
    bundle_path = tmp_path / "audit-bundle.zip"
    result = build_bundle(
        report,
        snapshots,
        output_path=bundle_path,
        audit_id="audit-fixed-1",
        created_at=1700000000.0,
        metadata={"operator": "unit-test"},
        hmac_key="unit-test-hmac-key",
    )
    assert result["ok"] is True
    assert Path(result["path"]) == bundle_path
    assert result["audit_id"] == "audit-fixed-1"
    assert len(result["archive_sha256"]) == 64
    assert len(result["merkle_root_sha256"]) == 64
    assert len(result["content_bundle_sha256"]) == 64
    assert result["hmac_sha256"]
    sidecar = Path(result["sidecar_path"])
    assert sidecar.is_file()
    assert sidecar.read_text(encoding="utf-8").startswith(result["archive_sha256"])

    with zipfile.ZipFile(bundle_path) as zf:
        names = set(zf.namelist())
        assert "manifest.json" in names
        assert "report.json" in names
        assert "README_AUDIT.txt" in names
        assert "snapshots/left.json" in names
        assert "logs/left.raw.jsonl" in names
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        assert manifest["audit_id"] == "audit-fixed-1"
        assert manifest["hash_algorithm"] == "SHA-256"
        assert manifest["manifest_sha256"] == result["manifest_sha256"]
        assert manifest["hmac_algorithm"] == "HMAC-SHA256"
        assert manifest["file_count"] == len(manifest["files"])

    verified = verify_bundle(bundle_path, expected_sha256=result["archive_sha256"], hmac_key="unit-test-hmac-key")
    assert verified["ok"] is True
    assert verified["errors"] == []
    assert verified["hmac_status"] == "verified"
    assert verified["sidecar_verified"] is True
    assert verified["files_checked"] == len(manifest["files"])
    assert verified["merkle_root_sha256"] == result["merkle_root_sha256"]
    assert verified["content_bundle_sha256"] == result["content_bundle_sha256"]
    assert verified["audit_id"] == "audit-fixed-1"
    assert verified["metadata"] == {"operator": "unit-test"}

    # Integrity can be checked without HMAC key, but authenticity remains unverified.
    no_key = verify_bundle(bundle_path)
    assert no_key["ok"] is True
    assert no_key["hmac_status"] == "key_missing"
    assert verify_bundle(bundle_path, require_hmac=True)["ok"] is False
    assert verify_bundle(bundle_path, hmac_key="wrong-key")["ok"] is False

    inspected = inspect_bundle(bundle_path)
    assert inspected["ok"] is True
    assert inspected["audit_id"] == "audit-fixed-1"
    assert inspected["hmac_present"] is True
    assert inspected["file_count"] == result["file_count"]


def test_deterministic_bundle_hash(tmp_path) -> None:
    report, snapshots = _report_and_snapshots()
    first = build_bundle(
        report,
        snapshots,
        output_path=tmp_path / "one" / "same-name.zip",
        audit_id="audit-det",
        created_at=1700000000.0,
    )
    second = build_bundle(
        report,
        snapshots,
        output_path=tmp_path / "two" / "different-name.zip",
        audit_id="audit-det",
        created_at=1700000000.0,
    )
    assert first["archive_sha256"] == second["archive_sha256"]
    assert first["manifest_sha256"] == second["manifest_sha256"]


def test_tampering_is_detected(tmp_path) -> None:
    report, snapshots = _report_and_snapshots()
    bundle_path = tmp_path / "tamper.zip"
    built = build_bundle(report, snapshots, output_path=bundle_path, audit_id="audit-tamper", created_at=1700000000.0)

    # 1. Wrong expected archive hash
    assert verify_bundle(bundle_path, expected_sha256="0" * 64)["ok"] is False

    # 2. Modify a payload file inside the zip while leaving manifest untouched
    tampered_payload = tmp_path / "tampered-payload.zip"
    with zipfile.ZipFile(bundle_path) as src, zipfile.ZipFile(tampered_payload, "w") as dst:
        for info in src.infolist():
            data = src.read(info.filename)
            if info.filename == "report.json":
                data = data.replace(b"Hello", b"Tampered")
            dst.writestr(info, data)
    verified_payload = verify_bundle(tampered_payload)
    assert verified_payload["ok"] is False
    assert any("report.json" in err for err in verified_payload["errors"])

    # 3. Modify manifest metadata while keeping payload files intact
    tampered_manifest = tmp_path / "tampered-manifest.zip"
    with zipfile.ZipFile(bundle_path) as src, zipfile.ZipFile(tampered_manifest, "w") as dst:
        for info in src.infolist():
            data = src.read(info.filename)
            if info.filename == "manifest.json":
                obj = json.loads(data.decode("utf-8"))
                obj["metadata"] = {"injected": True}
                data = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
            dst.writestr(info, data)
    verified_manifest = verify_bundle(tampered_manifest)
    assert verified_manifest["ok"] is False
    assert any("Manifest SHA-256 mismatch" in err for err in verified_manifest["errors"])

    # 4. Zip path traversal is rejected
    unsafe_zip = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(unsafe_zip, "w") as zf:
        zf.writestr("../evil.txt", "boom")
        zf.writestr("manifest.json", json.dumps({"schema_version": 1}))
    unsafe_result = verify_bundle(unsafe_zip)
    assert unsafe_result["ok"] is False
    assert any("traversal" in err for err in unsafe_result["errors"])
    assert built["archive_sha256"] != ""


def test_bundle_safety_limits_and_path_validation(tmp_path) -> None:
    report, snapshots = _report_and_snapshots()
    # Unsafe or conflicting extra_files are rejected before writing.
    for bad_path in ("../evil.txt", "/absolute.txt", "C:/drive.txt", "report.json", "manifest.json"):
        try:
            build_bundle(report, snapshots, output_path=tmp_path / "bad.zip", extra_files={bad_path: b"x"})
        except ValueError:
            pass
        else:  # pragma: no cover
            raise AssertionError(f"Expected ValueError for extra file {bad_path!r}")

    # Sanitized snapshot id collisions still produce unique files (a/b vs a_b).
    collision_a = _make_snapshot("a/b", text="A", theme="dark")
    collision_b = _make_snapshot("a_b", text="B", theme="light")
    collision_report = compare_snapshots(collision_a, collision_b, generated_at=1.0)
    built = build_bundle(collision_report, [collision_a, collision_b], output_path=tmp_path / "collision.zip")
    with zipfile.ZipFile(tmp_path / "collision.zip") as zf:
        snapshot_files = [n for n in zf.namelist() if n.startswith("snapshots/")]
        assert len(snapshot_files) == 2
    assert verify_bundle(tmp_path / "collision.zip")["ok"] is True
    assert built["file_count"] >= 5

    # Member-count guard rejects bundles above configured limit.
    limited = verify_bundle(tmp_path / "collision.zip", max_members=2)
    assert limited["ok"] is False
    assert any("too many ZIP members" in err for err in limited["errors"])


def test_cli_offline_compare_bundle_and_verify(tmp_path, capsys, monkeypatch) -> None:
    left = _make_snapshot("left", text="Hello", theme="dark")
    right = _make_snapshot("right", text="Hello world", theme="light")
    left_path = tmp_path / "left.json"
    right_path = tmp_path / "right.json"
    left_path.write_text(json.dumps(left.to_dict()), encoding="utf-8")
    right_path.write_text(json.dumps(right.to_dict()), encoding="utf-8")
    report_path = tmp_path / "report.json"
    bundle_path = tmp_path / "audit.zip"
    monkeypatch.setenv("TEST_AUDIT_HMAC_KEY", "cli-hmac-key")

    code = main(
        [
            "compare-files",
            str(left_path),
            str(right_path),
            "--output",
            str(report_path),
            "--bundle",
            str(bundle_path),
            "--hmac-key-env",
            "TEST_AUDIT_HMAC_KEY",
            "--fail-on-diff",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert code == 2
    assert payload["ok"] is True
    assert payload["identical"] is False
    assert report_path.is_file()
    assert bundle_path.is_file()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["identical"] is False
    assert report["summary"]["dom_changed"] == 1

    verify_code = main(
        [
            "verify-bundle",
            str(bundle_path),
            "--hmac-key-env",
            "TEST_AUDIT_HMAC_KEY",
            "--expected-sha256",
            payload["bundle"]["archive_sha256"],
            "--json",
        ]
    )
    verify_payload = json.loads(capsys.readouterr().out)
    assert verify_code == 0
    assert verify_payload["ok"] is True
    assert verify_payload["hmac_status"] == "verified"

    tampered = tmp_path / "tampered.zip"
    tampered.write_bytes(bundle_path.read_bytes()[:-4] + b"junk")
    bad_code = main(["verify-bundle", str(tampered), "--json"])
    bad_payload = json.loads(capsys.readouterr().out)
    assert bad_code == 1
    assert bad_payload["ok"] is False

    inspect_code = main(["inspect-bundle", str(bundle_path)])
    inspect_payload = json.loads(capsys.readouterr().out)
    assert inspect_code == 0
    assert inspect_payload["ok"] is True
    assert inspect_payload["audit_id"] == payload["bundle"]["audit_id"]

    # Identical snapshots -> exit 0 even with --fail-on-diff
    identical_code = main(["compare-files", str(left_path), str(left_path), "--fail-on-diff"])
    identical_payload = json.loads(capsys.readouterr().out)
    assert identical_code == 0
    assert identical_payload["report"]["identical"] is True


def test_cli_version_and_discover(tmp_path, capsys) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    else:  # pragma: no cover
        raise AssertionError("Expected SystemExit for --version")
    capsys.readouterr()  # discard version line before parsing discover JSON

    tabs_payload = json.dumps(
        [
            {
                "id": "TAB1",
                "type": "page",
                "title": "Demo Page",
                "url": "https://example.com/",
                "webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/page/TAB1",
            }
        ]
    ).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path in ("/json/list", "/json"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(tabs_payload)))
                self.end_headers()
                self.wfile.write(tabs_payload)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *_args):  # noqa: D401
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        endpoint = f"http://127.0.0.1:{server.server_port}"
        code = main(["discover", "--endpoint", endpoint, "--json"])
        out = json.loads(capsys.readouterr().out)
        assert code == 0
        assert out[0]["id"] == "TAB1"
        assert out[0]["title"] == "Demo Page"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_bundle_extra_path_and_size_budget_guards(tmp_path) -> None:
    report, snapshots = _report_and_snapshots()
    for bad_path in ("README_AUDIT.txt", "./evil.txt", "a//b.txt", "dir/", "."):
        try:
            build_bundle(report, snapshots, output_path=tmp_path / "bad-extra.zip", extra_files={bad_path: b"x"})
        except ValueError:
            pass
        else:  # pragma: no cover
            raise AssertionError(f"Expected ValueError for extra file {bad_path!r}")

    bundle_path = tmp_path / "bounded.zip"
    build_bundle(report, snapshots, output_path=bundle_path, created_at=1.0)
    too_small = verify_bundle(bundle_path, max_total_uncompressed_bytes=1024)
    assert too_small["ok"] is False
    assert any("uncompressed size" in err for err in too_small["errors"])

    # Duplicate snapshot ids with tricky suffixes still yield unique members.
    ids = ["a-6", "a", "a", "a", "a", "a"]
    tricky = [
        TabSnapshot(snapshot_id=sid, tab_id=f"tab-{idx}", title="T", url="https://example.com/", captured_at=1.0)
        for idx, sid in enumerate(ids)
    ]
    tricky_report = compare_snapshots(tricky[0], tricky[1], generated_at=1.0)
    collision_path = tmp_path / "tricky.zip"
    build_bundle(tricky_report, tricky, output_path=collision_path, created_at=1.0)
    with zipfile.ZipFile(collision_path) as zf:
        snapshot_files = [n for n in zf.namelist() if n.startswith("snapshots/")]
        assert len(snapshot_files) == len(ids)
    assert verify_bundle(collision_path)["ok"] is True
