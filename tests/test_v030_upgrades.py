from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import websockets

from auditbrowser_cdp import __version__
from auditbrowser_cdp.bundle import (
    MERKLE_CHUNK_SIZE,
    build_bundle,
    build_merkle_proof,
    compute_hmac_key_id,
    load_hmac_key,
    verify_bundle,
    verify_merkle_proof,
)
from auditbrowser_cdp.cdp import (
    SAFE_PAGE_STRUCTURE_JS,
    SAFE_STORAGE_JS,
    CDPError,
    TabInfo,
    select_tabs_detailed,
)
from auditbrowser_cdp.cli import main
from auditbrowser_cdp.diff import compare_snapshots, diff_page_structure
from auditbrowser_cdp.integrity import BundleIntegrityMonitor, IntegrityWatchDaemon
from auditbrowser_cdp.redaction import Redactor
from auditbrowser_cdp.report import (
    render_synthesis_csv,
    render_synthesis_html,
    render_synthesis_markdown,
)
from auditbrowser_cdp.schema_check import validate_snapshot_tables, validate_table_data
from auditbrowser_cdp.snapshot import SnapshotExtractor, TabSnapshot, capture_tab_batch
from auditbrowser_cdp.synthesis import (
    extract_snapshot_specs,
    parse_price_value,
    parse_unit_value,
    synthesize_tabs,
)


def _product_snapshot(
    snapshot_id: str,
    *,
    tab_id: str,
    title: str,
    url: str,
    key_values: dict[str, str],
    json_ld: list[dict] | None = None,
    tables: list[dict] | None = None,
    meta: dict[str, str] | None = None,
    drift_detected: bool = False,
) -> TabSnapshot:
    return TabSnapshot(
        snapshot_id=snapshot_id,
        captured_at=1760000000.0,
        tab_id=tab_id,
        title=title,
        url=url,
        page={
            "ready_state": "complete",
            "title": title,
            "url": url,
            "key_values": key_values,
            "json_ld": json_ld or [],
            "tables": tables or [],
            "meta": meta or {},
            "drift_detected": drift_detected,
            "drift_reason": "URL changed" if drift_detected else "",
        },
        metadata={"tab_uid": f"cdp:{tab_id}", "browser": "cdp"},
        capture={"zero_mutation_guard": True, "dom_stable": True, "redaction": {"enabled": True, "level": "basic"}},
    )


def test_version_is_040() -> None:
    assert __version__ == "0.4.0"


def test_live_mock_cdp_multitab_duplicate_titles_and_fault_isolation() -> None:
    tab_payloads = {
        "TAB-A1": {
            "ready_state": "complete",
            "title": "Laptop Pro — Store",
            "url": "https://shop-a.example/laptop",
            "headings": ["Laptop Pro A"],
            "meta": {"og:title": "Laptop Pro — Store"},
            "key_values": {
                "Giá bán": "24.990.000₫",
                "RAM": "16 GB",
                "SSD": "1 TB",
                "Trọng lượng": "1.240 g",
                "Bảo hành": "2 năm",
            },
            "tables": [
                {
                    "table_index": 1,
                    "caption": "Specs",
                    "headers": ["Feature", "Value"],
                    "rows": [["Refresh Rate", "120 Hz"]],
                    "row_count": 1,
                    "col_count": 2,
                }
            ],
            "json_ld": [
                {
                    "@type": "Product",
                    "brand": {"name": "Acme"},
                    "aggregateRating": {"ratingValue": "4.7", "bestRating": "5"},
                }
            ],
        },
        "TAB-B2": {
            "ready_state": "complete",
            "title": "Laptop Pro — Store",
            "url": "https://shop-b.example/laptop",
            "headings": ["Laptop Pro B"],
            "meta": {"og:title": "Laptop Pro — Store"},
            "key_values": {
                "Sale Price": "22,49 triệu",
                "Memory": "32 GB",
                "Storage": "512 GB",
                "Weight": "1.35 kg",
                "Warranty": "18 tháng",
            },
            "tables": [
                {
                    "table_index": 1,
                    "caption": "ARIA Spec Grid",
                    "headers": ["Feature", "Value"],
                    "rows": [["Refresh Rate", "144 Hz"]],
                    "row_count": 1,
                    "col_count": 2,
                }
            ],
            "json_ld": [
                {
                    "@type": "Product",
                    "brand": {"name": "Acme"},
                    "aggregateRating": {"ratingValue": "4.9", "bestRating": "5"},
                }
            ],
        },
    }

    async def scenario() -> dict:
        async def ws_handler(*args):
            websocket = args[0]
            # websockets 12 passes (ws, path); websockets 13+ stores path on ws.request.path
            raw_path = args[1] if len(args) > 1 else getattr(getattr(websocket, "request", None), "path", "")
            tab_id = str(raw_path).rstrip("/").rsplit("/", 1)[-1]
            if tab_id == "TAB-FAIL":
                await websocket.close(code=1011, reason="simulated crash")
                return
            async for raw in websocket:
                req = json.loads(raw)
                rid = req.get("id")
                method = req.get("method")
                params = req.get("params") or {}
                if method == "Runtime.evaluate":
                    expr = params.get("expression")
                    if expr == SAFE_PAGE_STRUCTURE_JS:
                        await asyncio.sleep(0.03)
                        result = {"result": {"type": "string", "value": json.dumps(tab_payloads[tab_id])}}
                    elif expr == SAFE_STORAGE_JS:
                        result = {"result": {"type": "string", "value": json.dumps({"local_storage": {}, "session_storage": {}})}}
                    else:
                        result = {"result": {"type": "string", "value": "{}"}}
                elif method == "DOMSnapshot.captureSnapshot":
                    result = {"strings": [], "documents": []}
                elif method == "Page.getFrameTree":
                    result = {"frame": {"id": "F1", "url": tab_payloads[tab_id]["url"], "securityOrigin": "https://shop.example"}}
                elif method == "DOMStorage.getDOMStorageItems":
                    result = {"entries": []}
                elif method == "Network.getCookies":
                    result = {"cookies": []}
                elif method == "Accessibility.getFullAXTree":
                    result = {"nodes": []}
                else:
                    result = {}
                await websocket.send(json.dumps({"id": rid, "result": result}))

        async with websockets.serve(ws_handler, "127.0.0.1", 0) as ws_server:
            ws_port = ws_server.sockets[0].getsockname()[1]
            tabs_json = json.dumps(
                [
                    {
                        "id": "TAB-A1",
                        "type": "page",
                        "title": "Laptop Pro — Store",
                        "url": "https://shop-a.example/laptop",
                        "webSocketDebuggerUrl": f"ws://127.0.0.1:{ws_port}/devtools/page/TAB-A1",
                    },
                    {
                        "id": "TAB-B2",
                        "type": "page",
                        "title": "Laptop Pro — Store",
                        "url": "https://shop-b.example/laptop",
                        "webSocketDebuggerUrl": f"ws://127.0.0.1:{ws_port}/devtools/page/TAB-B2",
                    },
                    {
                        "id": "TAB-FAIL",
                        "type": "page",
                        "title": "Broken Tab",
                        "url": "https://broken.example/",
                        "webSocketDebuggerUrl": "",
                    },
                ]
            ).encode("utf-8")

            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):  # noqa: N802
                    if self.path in ("/json/list", "/json"):
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(tabs_json)))
                        self.end_headers()
                        self.wfile.write(tabs_json)
                    else:
                        self.send_response(404)
                        self.end_headers()

                def log_message(self, *_args):
                    return

            httpd = HTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                endpoint = f"http://127.0.0.1:{httpd.server_port}"
                extractor = SnapshotExtractor(capture_logs=False, include_dom=False, include_cookies=False, include_ax=False, wait_stable_ms=0)
                batch = await capture_tab_batch(
                    endpoint,
                    selectors=["cdp:TAB-B2", "cdp:TAB-A1", "cdp:TAB-FAIL"],
                    extractor=extractor,
                    isolate_failures=True,
                    max_concurrent_tabs=3,
                    timeout=5.0,
                )
                return batch
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join(timeout=3)

    batch = asyncio.run(scenario())
    # Exact selector order locked to tab_uid despite concurrency.
    assert [it["tab_uid"] for it in batch["items"]] == ["cdp:TAB-B2", "cdp:TAB-A1", "cdp:TAB-FAIL"]
    assert [s.tab_id for s in batch["snapshots"]] == ["TAB-B2", "TAB-A1"]
    assert len(batch["failed_tabs"]) == 1
    assert batch["failed_tabs"][0]["tab_uid"] == "cdp:TAB-FAIL"
    assert batch["telemetry"]["succeeded_count"] == 2
    assert batch["telemetry"]["failed_count"] == 1
    assert batch["telemetry"]["speedup_ratio"] >= 1.0

    matrix = synthesize_tabs(batch["snapshots"], failed_tabs=batch["failed_tabs"], telemetry=batch["telemetry"], generated_at=1.0)
    assert matrix["columns"][0]["tab_uid"] == "cdp:TAB-B2"
    assert matrix["columns"][1]["tab_uid"] == "cdp:TAB-A1"
    rows_by_id = {r["criterion_id"]: r for r in matrix["rows"]}
    assert rows_by_id["price"]["best_tabs"] == ["Tab A"]  # TAB-B2 (22.49tr < 24.99tr)
    assert rows_by_id["ram"]["best_tabs"] == ["Tab A"]  # 32 GB > 16 GB
    assert rows_by_id["storage"]["best_tabs"] == ["Tab B"]  # 1 TB (1024 GB) > 512 GB
    assert rows_by_id["weight"]["best_tabs"] == ["Tab B"]  # 1.24 kg < 1.35 kg
    assert rows_by_id["warranty"]["best_tabs"] == ["Tab B"]  # 24 months > 18 months
    assert rows_by_id["refresh_rate"]["best_tabs"] == ["Tab A"]  # 144 Hz > 120 Hz

    html_doc = render_synthesis_html(matrix)
    assert "Failed tab" in html_doc
    assert "cdp:TAB-FAIL" in html_doc
    assert "BEST" in html_doc
    assert "<script" not in html_doc.lower()
    md_doc = render_synthesis_markdown(matrix)
    assert "Failed tabs" in md_doc
    csv_doc = render_synthesis_csv(matrix)
    assert "Price" in csv_doc and "Storage / SSD" in csv_doc


def test_select_tabs_ambiguity_guard_and_prefixed_selectors() -> None:
    tabs = [
        TabInfo(id="111", title="Checkout Page", url="https://shop-a.example/checkout", discovery_index=1),
        TabInfo(id="222", title="Checkout Page", url="https://shop-b.example/checkout", discovery_index=2),
    ]
    assert tabs[0].tab_uid == "cdp:111"
    assert tabs[0].domain == "shop-a.example"
    detailed = select_tabs_detailed(tabs, ["title:Checkout"])
    assert len(detailed["ambiguity_warnings"]) == 1
    assert detailed["ambiguity_warnings"][0]["matched_tab_uids"] == ["cdp:111", "cdp:222"]
    with pytest.raises(CDPError):
        select_tabs_detailed(tabs, ["title:Checkout"], strict_ambiguity=True)
    exact = select_tabs_detailed(tabs, ["cdp:222"], strict_ambiguity=True)
    assert [t.id for t in exact["selected"]] == ["222"]
    by_dom = select_tabs_detailed(tabs, ["domain:shop-b.example"], strict_ambiguity=True)
    assert [t.id for t in by_dom["selected"]] == ["222"]


def test_synthesis_unit_currency_parsing_cross_currency_and_xss_escape() -> None:
    assert parse_price_value("24.990.000₫")["amount"] == 24_990_000.0
    assert parse_price_value("22,49 triệu")["amount"] == 22_490_000.0
    assert parse_price_value("1,2 tỷ")["amount"] == 1_200_000_000.0
    assert parse_price_value("450k")["amount"] == 450_000.0
    assert parse_price_value("$999.50")["currency"] == "USD"
    assert parse_price_value("€1.199,00")["amount"] == 1199.0
    assert parse_unit_value("1 TB", "capacity_gb")["numeric"] == 1024.0
    assert parse_unit_value("1.240 g", "weight_kg")["numeric"] == 1.24
    assert parse_unit_value("2 năm", "months")["numeric"] == 24.0
    assert parse_unit_value("56 Wh", "battery")["unit"] == "Wh"
    assert parse_unit_value("5000 mAh", "battery")["unit"] == "mAh"

    # Cross-currency comparison must never pick a numeric winner.
    s_vnd = _product_snapshot("s1", tab_id="a", title="<script>x</script>", url="https://a.example", key_values={"Price": "20.000.000₫"})
    s_usd = _product_snapshot("s2", tab_id="b", title="B", url="https://b.example", key_values={"Price": "$800"}, drift_detected=True)
    assert extract_snapshot_specs(s_vnd)["canonical"]["price"]["unit"] == "VND"
    matrix = synthesize_tabs([s_vnd, s_usd], generated_at=1.0)
    price_row = next(r for r in matrix["rows"] if r["criterion_id"] == "price")
    assert price_row["best_tabs"] == []
    assert "mixed units" in price_row["delta_summary"]
    html_out = render_synthesis_html(matrix)
    assert "<script>x</script>" not in html_out
    assert "&lt;script&gt;x&lt;/script&gt;" in html_out
    assert "Content drift detected" in html_out


def test_diff_page_structure_cell_level_changes() -> None:
    left_p = {
        "tables": [
            {
                "caption": "Plans",
                "headers": ["Plan", "Price"],
                "rows": [["Basic", "10"], ["Pro", "20"]],
                "row_count": 2,
                "col_count": 2,
            }
        ]
    }
    right_p = {
        "tables": [
            {
                "caption": "Plans",
                "headers": ["Plan", "Price"],
                "rows": [["Basic", "10"], ["Pro", "25"], ["Team", "40"]],
                "row_count": 3,
                "col_count": 2,
            }
        ]
    }
    diff = diff_page_structure(left_p, right_p)
    changed = diff["tables"]["changed"][0]
    assert changed["rows_added"] == [["Pro", "25"], ["Team", "40"]]
    assert changed["rows_removed"] == [["Pro", "20"]]
    assert {"row_index": 1, "column": "Price", "old": "20", "new": "25"} in changed["cell_changes"]


def test_table_schema_validator_and_cli_bundle_check(tmp_path, capsys) -> None:
    contract = {
        "date_order": "DMY",
        "fields": [
            {"name": "SKU", "type": "string", "unique": True, "pattern": r"^SKU-\d+$"},
            {"name": "Amount", "type": "currency", "aliases": ["Số tiền"], "min_value": 0},
            {"name": "Date", "type": "date", "aliases": ["Ngày giao"]},
            {"name": "Active", "type": "boolean", "aliases": ["Hoạt động"]},
        ],
    }
    valid_res = validate_table_data(
        ["SKU", "Số tiền", "Ngày giao", "Hoạt động"],
        [
            ["SKU-101", "1.250.000₫", "15/08/2026", "có"],
            ["SKU-102", "$250.50", "ngày 5 tháng 9 năm 2026", "no"],
        ],
        contract,
    )
    assert valid_res["ok"] is True
    assert valid_res["normalized_rows"][0] == {
        "SKU": "SKU-101",
        "Amount": "1250000",
        "Date": "2026-08-15",
        "Active": "true",
    }
    assert valid_res["normalized_rows"][1]["Date"] == "2026-09-05"
    assert valid_res["normalized_rows"][1]["Active"] == "false"

    bad_res = validate_table_data(
        ["SKU", "Số tiền", "Ngày giao", "Hoạt động"],
        [
            ["SKU-101", "-5", "31/02/2026", "yes"],
            ["SKU-101", "100", "29/02/2025", "maybe"],
        ],
        contract,
    )
    assert bad_res["ok"] is False
    codes = {v["code"] for v in bad_res["violations"]}
    assert "type_or_range_violation" in codes
    assert "duplicate_value" in codes

    snap = _product_snapshot(
        "tbl-snap",
        tab_id="t1",
        title="Orders",
        url="https://orders.example",
        key_values={},
        tables=[
            {
                "table_index": 1,
                "caption": "Orders",
                "headers": ["SKU", "Số tiền", "Ngày giao", "Hoạt động"],
                "rows": [["SKU-101", "1.250.000₫", "15/08/2026", "yes"]],
                "row_count": 1,
                "col_count": 4,
            }
        ],
    )
    assert validate_snapshot_tables(snap, contract)["ok"] is True

    schema_path = tmp_path / "schema.json"
    schema_path.write_text(json.dumps(contract), encoding="utf-8")
    snap_path = tmp_path / "snap.json"
    snap_path.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
    bundle_path = tmp_path / "orders.abzip"
    build_bundle(compare_snapshots(snap, snap, generated_at=1.0), [snap], output_path=bundle_path, created_at=1.0)

    norm_out = tmp_path / "norm.json"
    code_ok = main(["validate-tables", str(bundle_path), "--schema", str(schema_path), "--normalized-out", str(norm_out), "--fail-on-violation"])
    payload = json.loads(capsys.readouterr().out)
    assert code_ok == 0 and payload["ok"] is True
    assert json.loads(norm_out.read_text(encoding="utf-8"))[0]["Amount"] == "1250000"

    bad_snap = _product_snapshot(
        "bad-snap",
        tab_id="t2",
        title="Bad",
        url="https://orders.example",
        key_values={},
        tables=[{"table_index": 1, "caption": "Orders", "headers": ["SKU", "Số tiền", "Ngày giao", "Hoạt động"], "rows": [["BAD", "10", "31/02/2026", "yes"]]}],
    )
    bad_path = tmp_path / "bad.json"
    bad_path.write_text(json.dumps(bad_snap.to_dict()), encoding="utf-8")
    code_fail = main(["validate-tables", str(bad_path), "--schema", str(schema_path), "--fail-on-violation"])
    assert code_fail == 2


def test_chunked_merkle_inclusion_proofs_hmac_key_id_and_docs_snippet(tmp_path, capsys) -> None:
    # Deterministic incompressible payload (>2 chunks) to avoid tripping the 200:1 zip-bomb guard.
    rng = __import__("random").Random(42)
    big_bytes = rng.randbytes(MERKLE_CHUNK_SIZE * 2 + 512)
    snap = _product_snapshot("big", tab_id="t1", title="Big", url="https://example.com", key_values={"k": "v"})
    report = compare_snapshots(snap, snap, generated_at=1.0)
    bundle_path = tmp_path / "big.abzip"
    key_file = tmp_path / "hmac.key"
    key_file.write_text("super-secret-audit-key", encoding="utf-8")
    key_bytes = load_hmac_key(key_file=key_file)
    assert key_bytes == b"super-secret-audit-key"
    built = build_bundle(
        report,
        [snap],
        output_path=bundle_path,
        audit_id="audit-chunk",
        created_at=1700000000.0,
        hmac_key=key_bytes,
        extra_files={"exports/large.bin": big_bytes},
    )
    assert built["hmac_key_id"] == compute_hmac_key_id(key_bytes)
    assert "super-secret-audit-key" not in built["hmac_key_id"]

    verified = verify_bundle(bundle_path, hmac_key=key_bytes, require_hmac=True)
    assert verified["ok"] is True
    assert verified["hmac_key_id"] == built["hmac_key_id"]
    assert verified["tampered_chunks"] == {}

    # Verify docs/BUNDLE_FORMAT.md independent stdlib snippet logic works identically on v0.3.0 HMAC bundles.
    leaf_pfx = b"AUDITBROWSER-CDP-LEAF-V1\x00"
    node_pfx = b"AUDITBROWSER-CDP-NODE-V1\x00"
    with zipfile.ZipFile(bundle_path) as zf:
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        core = {k: v for k, v in manifest.items() if k not in ("manifest_sha256", "hmac_sha256", "hmac_algorithm", "hmac_key_id")}
        core_bytes = json.dumps(core, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        assert hashlib.sha256(core_bytes).hexdigest() == manifest["manifest_sha256"]
        assert hmac.compare_digest(hmac.new(key_bytes, core_bytes, hashlib.sha256).hexdigest(), manifest["hmac_sha256"])
        files_sorted = sorted(manifest["files"], key=lambda x: x["path"])
        leaves = [hashlib.sha256(leaf_pfx + bytes.fromhex(f["sha256"])).digest() for f in files_sorted]
        while len(leaves) > 1:
            if len(leaves) % 2:
                leaves.append(leaves[-1])
            leaves = [hashlib.sha256(node_pfx + leaves[i] + leaves[i + 1]).digest() for i in range(0, len(leaves), 2)]
        assert leaves[0].hex() == manifest["merkle_root_sha256"]

    # Corrupt byte strictly inside chunk index 1 of exports/large.bin.
    corrupt_zip = tmp_path / "corrupt.abzip"
    with zipfile.ZipFile(bundle_path, "r") as src, zipfile.ZipFile(corrupt_zip, "w") as dst:
        for info in src.infolist():
            data = src.read(info.filename)
            if info.filename == "exports/large.bin":
                arr = bytearray(data)
                arr[MERKLE_CHUNK_SIZE + 20] ^= 0xFF
                data = bytes(arr)
            dst.writestr(info, data)
    bad = verify_bundle(corrupt_zip, hmac_key=key_bytes)
    assert bad["ok"] is False
    assert bad["tampered_chunks"]["exports/large.bin"] == [1]

    # Single-file Merkle inclusion proof & CLI verify-proof.
    proof = build_merkle_proof(bundle_path, "exports/large.bin")
    assert verify_merkle_proof(proof, file_bytes=big_bytes, expected_merkle_root=built["merkle_root_sha256"])["ok"] is True
    assert verify_merkle_proof(proof, file_bytes=b"tampered")["ok"] is False
    assert verify_merkle_proof(proof, expected_merkle_root="0" * 64)["ok"] is False

    proof_file = tmp_path / "proof.json"
    large_file = tmp_path / "large.bin"
    large_file.write_bytes(big_bytes)
    assert main(["merkle-proof", str(bundle_path), "exports/large.bin", "-o", str(proof_file)]) == 0
    capsys.readouterr()
    assert main(["verify-proof", str(proof_file), "--file", str(large_file), "--expected-root", built["merkle_root_sha256"]]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_integrity_monitor_and_background_daemon(tmp_path, capsys) -> None:
    watch_dir = tmp_path / "bundles"
    watch_dir.mkdir()
    snap_a = _product_snapshot("a", tab_id="ta", title="A", url="https://a.example", key_values={"k": "1"})
    snap_b = _product_snapshot("b", tab_id="tb", title="B", url="https://b.example", key_values={"k": "2"})
    bundle_a = watch_dir / "a.abzip"
    build_bundle(compare_snapshots(snap_a, snap_a, generated_at=1.0), [snap_a], output_path=bundle_a, audit_id="audit-a", created_at=1.0, hmac_key="secret-k")

    events_log = tmp_path / "events.jsonl"
    baseline_file = tmp_path / "baseline.json"
    monitor = BundleIntegrityMonitor(
        watch_dir,
        hmac_key="secret-k",
        require_hmac=True,
        deep_verify_interval_sec=60.0,
        baseline_path=baseline_file,
        events_jsonl_path=events_log,
    )
    assert monitor.establish_baseline()["ok"] is True

    # 1. Valid bundle replacement (different audit_id/archive_sha256)
    replacement = tmp_path / "rep.abzip"
    build_bundle(compare_snapshots(snap_b, snap_b, generated_at=2.0), [snap_b], output_path=replacement, audit_id="audit-b", created_at=2.0, hmac_key="secret-k")
    bundle_a.write_bytes(replacement.read_bytes())
    Path(str(bundle_a) + ".sha256").write_text(Path(str(replacement) + ".sha256").read_text(encoding="utf-8"), encoding="utf-8")
    res_rep = monitor.scan_once(force_deep=True)
    assert any(a["event_type"] == "bundle_replaced" for a in res_rep["alerts"])

    # 2. Sidecar tampering & deletion
    sidecar = Path(str(bundle_a) + ".sha256")
    sidecar.write_text("0" * 64 + "  a.abzip\n", encoding="utf-8")
    assert any(a["event_type"] == "sidecar_tampered" for a in monitor.scan_once(force_deep=True)["alerts"])
    sidecar.unlink()
    assert any(a["event_type"] == "sidecar_deleted" for a in monitor.scan_once(force_deep=True)["alerts"])

    # 3. Corrupted bundle + CLI watch-bundles --once --fail-on-alert
    bundle_a.write_bytes(bundle_a.read_bytes()[:-4] + b"XXXX")
    res_tamp = monitor.scan_once(force_deep=True)
    assert any(a["event_type"] == "bundle_tampered" for a in res_tamp["alerts"])
    code_watch = main(["watch-bundles", str(watch_dir), "--once", "--baseline", str(baseline_file), "--fail-on-alert"])
    assert code_watch == 2
    capsys.readouterr()

    # 4. Deletion + background daemon detection
    bundle_b = watch_dir / "b.abzip"
    build_bundle(compare_snapshots(snap_b, snap_b, generated_at=3.0), [snap_b], output_path=bundle_b, audit_id="audit-new", created_at=3.0, hmac_key="secret-k")
    assert any(e["event_type"] == "bundle_added" for e in monitor.scan_once(force_deep=True)["events"])
    daemon = IntegrityWatchDaemon(monitor, poll_interval_sec=0.05)
    daemon.start(establish_baseline=False)
    try:
        bundle_b.unlink()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if any(a["event_type"] == "bundle_deleted" for a in daemon.alerts):
                break
            time.sleep(0.05)
        assert any(a["event_type"] == "bundle_deleted" for a in daemon.alerts)
    finally:
        daemon.stop(timeout=2.0)
    assert not daemon.running
    log_text = events_log.read_text(encoding="utf-8")
    assert "secret-k" not in log_text


def test_redaction_vn_patterns_and_stats() -> None:
    r = Redactor(enabled=True)
    cleaned = r.scrub_text(r"Call +84 912 345 678, mã xác nhận 482913, path C:/Users/alice/docs/a.txt, a@b.com")
    for leak in ("912", "482913", "alice", "a@b.com"):
        assert leak not in cleaned
    stats = r.stats()
    assert stats["phones"] >= 1
    assert stats["secrets"] >= 1
    assert stats["user_paths"] >= 1
    assert stats["emails"] >= 1
    assert stats["total"] >= 4
    assert r.info()["counts"]["total"] == stats["total"]
    assert r.scrub_text("24.990.000₫") == "24.990.000₫"
    assert r.scrub_text("1.250.000 đ") == "1.250.000 đ"
    assert r.scrub_text("Call 0912 345 678") == "Call [REDACTED_PHONE]"
    r.reset_stats()
    assert r.stats()["total"] == 0


def test_cli_utf8_bom_and_example_fixtures(tmp_path, capsys) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    laptop_a = repo_root / "examples" / "snapshots" / "laptop_store_a.json"
    laptop_b = repo_root / "examples" / "snapshots" / "laptop_store_b.json"
    order_b = repo_root / "examples" / "snapshots" / "tab_b.json"
    order_schema = repo_root / "examples" / "schemas" / "order_summary_schema.json"
    assert laptop_a.is_file() and laptop_b.is_file() and order_schema.is_file()

    # Run synthesis on real laptop fixtures and confirm exact canonical outputs.
    assert main(["synthesize-files", str(laptop_a), str(laptop_b), "--json"]) == 0
    synth_out = json.loads(capsys.readouterr().out)
    assert synth_out["matrix"]["summary"]["criteria_count"] == 11
    assert synth_out["matrix"]["summary"]["differing_criteria_count"] == 8

    # Run validate-tables on shipped order schema fixture.
    assert main(["validate-tables", str(order_b), "--schema", str(order_schema), "--fail-on-violation"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    # Write UTF-8-BOM JSON files (PowerShell 5.1 default) and verify CLI accepts them cleanly.
    bom_a = tmp_path / "bom_a.json"
    bom_b = tmp_path / "bom_b.json"
    bom_schema = tmp_path / "bom_schema.json"
    bom_a.write_text(laptop_a.read_text(encoding="utf-8"), encoding="utf-8-sig")
    bom_b.write_text(order_b.read_text(encoding="utf-8"), encoding="utf-8-sig")
    bom_schema.write_text(order_schema.read_text(encoding="utf-8"), encoding="utf-8-sig")
    bundle = tmp_path / "bom.abzip"

    # Verify UTF-8 CLI output works even when the parent shell uses cp1252.
    import os
    import subprocess
    import sys

    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root / "src")
    env["PYTHONIOENCODING"] = "cp1252"
    proc = subprocess.run(
        [sys.executable, "-m", "auditbrowser_cdp", "validate-tables", str(order_b), "--schema", str(order_schema), "--fail-on-violation"],
        env=env,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0
    assert json.loads(proc.stdout.decode("utf-8"))["ok"] is True

    assert main(["compare-files", str(bom_a), str(bom_b), "--bundle", str(bundle)]) == 0
    capsys.readouterr()
    assert main(["validate-tables", str(bom_b), "--schema", str(bom_schema), "--fail-on-violation"]) == 0
    capsys.readouterr()

    proof_bom = tmp_path / "bom_proof.json"
    assert main(["merkle-proof", str(bundle), "report.json", "-o", str(proof_bom)]) == 0
    capsys.readouterr()
    proof_bom.write_text(proof_bom.read_text(encoding="utf-8"), encoding="utf-8-sig")
    assert main(["verify-proof", str(proof_bom)]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_v031_audit_fixes_telemetry_zip_bomb_labels_and_corrupt_baseline(tmp_path, capsys, monkeypatch) -> None:
    from auditbrowser_cdp.bundle import read_bundle_member_safe

    # 1. capture_tab_batch separates discovery_ms from fanout_ms so slow discovery never ruins speedup_ratio.
    slow_tabs = [
        TabInfo(id="T1", title="One", url="https://one.example", web_socket_debugger_url="ws://127.0.0.1:9/x"),
        TabInfo(id="T2", title="Two", url="https://two.example", web_socket_debugger_url="ws://127.0.0.1:9/y"),
    ]

    class FakeSlowSession:
        def __init__(self, _tab: TabInfo, _timeout: float) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return None

        async def call(self, _method: str, _params: dict | None = None, *, timeout: float | None = None) -> dict:
            await asyncio.sleep(0.03)
            return {}

        def add_event_listener(self, _cb) -> None:
            return None

    def slow_discover(_endpoint: str, *, timeout: float = 10.0) -> list[TabInfo]:
        time.sleep(0.08)
        return slow_tabs

    monkeypatch.setattr("auditbrowser_cdp.snapshot.discover_tabs", slow_discover)
    ext = SnapshotExtractor(capture_logs=False, include_dom=False, include_storage=False, include_cookies=False, include_page=False)
    batch = asyncio.run(
        capture_tab_batch(
            "http://127.0.0.1:9222",
            extractor=ext,
            session_factory=lambda t, to: FakeSlowSession(t, to),
            max_concurrent_tabs=2,
        )
    )
    assert batch["telemetry"]["discovery_ms"] >= 50.0
    assert batch["telemetry"]["fanout_ms"] > 0.0
    assert batch["telemetry"]["speedup_ratio"] >= 1.2

    # 2. read_bundle_member_safe & validate-tables reject zip bombs and unsafe paths.
    bomb_zip = tmp_path / "bomb.abzip"
    with zipfile.ZipFile(bomb_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("snapshots/huge.json", b"0" * (2 * 1024 * 1024))
    with zipfile.ZipFile(bomb_zip, "r") as zf:
        with pytest.raises(ValueError, match="compression ratio"):
            read_bundle_member_safe(zf, "snapshots/huge.json")
    assert main(["validate-tables", str(bomb_zip), "--schema", str(Path(__file__).resolve().parents[1] / "examples" / "schemas" / "order_summary_schema.json")]) == 1
    assert "compression ratio" in capsys.readouterr().err

    slip_zip = tmp_path / "slip.abzip"
    with zipfile.ZipFile(slip_zip, "w") as zf:
        zf.writestr("../evil.json", b"{}")
    with zipfile.ZipFile(slip_zip, "r") as zf:
        with pytest.raises(ValueError, match="traversal"):
            read_bundle_member_safe(zf, "../evil.json")

    # 3. synthesize --isolate-failures preserves non-colliding Tab A (failed) vs Tab B (succeeded) labels.
    snap_ok = _product_snapshot("ok-b", tab_id="TABB", title="Good Tab", url="https://good.example", key_values={"RAM": "16 GB"})
    fake_batch = {
        "ok": False,
        "items": [
            {"order_index": 0, "label": "Tab A", "tab_uid": "cdp:TABA", "tab_id": "TABA", "title": "Bad", "url": "https://bad.example", "domain": "bad.example", "ok": False, "snapshot": None, "error": "boom", "duration_ms": 1.0},
            {"order_index": 1, "label": "Tab B", "tab_uid": "cdp:TABB", "tab_id": "TABB", "title": "Good Tab", "url": "https://good.example", "domain": "good.example", "ok": True, "snapshot": snap_ok, "error": "", "duration_ms": 2.0},
        ],
        "snapshots": [snap_ok],
        "failed_tabs": [{"order_index": 0, "label": "Tab A", "tab_uid": "cdp:TABA", "error": "boom"}],
        "ambiguity_warnings": [],
        "telemetry": {"total_ms": 3.0, "discovery_ms": 1.0, "fanout_ms": 2.0, "sum_tab_ms": 3.0, "speedup_ratio": 1.5, "succeeded_count": 1, "failed_count": 1},
    }

    async def fake_capture_batch(*_args, **_kwargs):
        return fake_batch

    monkeypatch.setattr("auditbrowser_cdp.cli.resolve_endpoint", lambda *_a, **_kw: "http://127.0.0.1:9222")
    monkeypatch.setattr("auditbrowser_cdp.cli.capture_tab_batch", fake_capture_batch)
    assert main(["synthesize", "cdp:TABA", "cdp:TABB", "--isolate-failures", "--json"]) == 0
    synth_payload = json.loads(capsys.readouterr().out)
    assert synth_payload["matrix"]["failed_tabs"][0]["label"] == "Tab A"
    assert synth_payload["matrix"]["columns"][0]["label"] == "Tab B"

    # All-failed synthesize raises clear error exit code 1.
    all_fail_batch = dict(fake_batch, snapshots=[], items=[fake_batch["items"][0]], failed_tabs=fake_batch["failed_tabs"])

    async def fake_all_fail(*_args, **_kwargs):
        return all_fail_batch

    monkeypatch.setattr("auditbrowser_cdp.cli.capture_tab_batch", fake_all_fail)
    assert main(["synthesize", "cdp:TABA", "--isolate-failures"]) == 1
    assert "All selected tabs failed" in capsys.readouterr().err

    # 4. Corrupted persistent baseline JSON triggers critical baseline_corrupted alert.
    corrupt_base = tmp_path / "corrupt_baseline.json"
    corrupt_base.write_text("{truncated json", encoding="utf-8")
    watch_dir = tmp_path / "watch_empty"
    watch_dir.mkdir()
    mon = BundleIntegrityMonitor(watch_dir, baseline_path=corrupt_base)
    scan = mon.scan_once()
    assert any(a["event_type"] == "baseline_corrupted" and a["severity"] == "critical" for a in scan["alerts"])


def test_readme_anchors_and_relative_links_resolve() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    readme_text = (repo_root / "README.md").read_text(encoding="utf-8")

    # Strip fenced code blocks before scanning headings and markdown links.
    without_fences = re.sub(r"```.*?```", "", readme_text, flags=re.S)
    slugs: set[str] = set()
    for line in without_fences.splitlines():
        m = re.match(r"^#{1,6}\s+(.*)$", line)
        if not m:
            continue
        heading = m.group(1).strip().lower()
        heading = re.sub(r"[`*_]", "", heading)
        heading = re.sub(r"[^a-z0-9\s-]", "", heading)
        slug = re.sub(r"\s+", "-", heading.strip())
        slugs.add(slug)

    broken_anchors: list[str] = []
    broken_files: list[str] = []
    for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", without_fences):
        target = match.group(1).strip()
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        if target.startswith("#"):
            anchor = target[1:]
            if anchor not in slugs:
                broken_anchors.append(anchor)
        else:
            rel_path = target.split("#", 1)[0]
            if rel_path and not (repo_root / rel_path).exists():
                broken_files.append(rel_path)

    assert broken_anchors == []
    assert broken_files == []


def test_standalone_repo_hygiene_no_external_project_refs_or_keys() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    forbidden = re.compile(r"\b(?:WAY\s*AI|WAI\s*AI|way_ai|Skydive|skydive_agent)\b", re.IGNORECASE)
    key_re = re.compile(r"\b(?:sk-ant-|sk-proj-|AIza[0-9A-Za-z_-]{20,})")
    targets: list[Path] = [repo_root / "README.md", repo_root / "CHANGELOG.md", repo_root / "pyproject.toml"]
    for sub in ("src", "docs", "examples", "packaging", ".github"):
        sub_dir = repo_root / sub
        if sub_dir.is_dir():
            targets.extend(
                p for p in sub_dir.rglob("*") if p.is_file() and p.suffix in (".py", ".md", ".json", ".txt", ".toml", ".yml", ".yaml", ".svg")
            )
    hits: list[str] = []
    for path in targets:
        text = path.read_text(encoding="utf-8", errors="ignore")
        if forbidden.search(text):
            hits.append(f"forbidden-ref:{path}")
        if key_re.search(text):
            hits.append(f"key-pattern:{path}")
    assert hits == []
