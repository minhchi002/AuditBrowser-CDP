"""Self-contained runnable walkthrough demonstrating AuditBrowser CDP v0.4.0.

Spins up an ephemeral loopback Mock CDP server (zero external browser or network
access required) and exercises:
  1. Read-only environment & challenge-gate audit (`env-audit`)
  2. Passive fetch/XHR/WebSocket runtime & heap inspection (`runtime`)
  3. Concurrent multi-tab specification synthesis matrix (`synthesize`)
  4. Prompt-driven agent: read-only rehearsal -> opt-in controlled humanized run
  5. Chunked Merkle + HMAC audit bundle, inclusion proof & integrity monitor
"""

from __future__ import annotations

import asyncio
import json
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import websockets

from auditbrowser_cdp import (
    SAFE_ENV_AUDIT_JS,
    SAFE_INTERACTIVE_TARGETS_JS,
    SAFE_PAGE_STRUCTURE_JS,
    SAFE_WINDOW_GLOBALS_JS,
    BrowserAgentRunner,
    BundleIntegrityMonitor,
    build_merkle_proof,
    capture_environment_audits,
    capture_runtime_audit,
    capture_tab_batch,
    synthesize_tabs,
    verify_bundle,
    verify_merkle_proof,
)


async def run_demo() -> None:
    state = {"scroll_y": 0, "search_len": 0, "clicked_confirm": False}
    page_env = {
        "title": "Store Demo — Checkout",
        "url": "https://demo.example/checkout",
        "ready_state": "complete",
        "navigator": {
            "webdriver": False,
            "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36",
            "platform": "Win32",
            "language": "en-US",
            "languages": ["en-US", "vi-VN"],
            "cookie_enabled": True,
            "plugins_count": 3,
            "mime_types_count": 2,
            "hardware_concurrency": 8,
            "device_memory": 8,
            "ua_data": {"brands": [{"brand": "Chromium", "version": "131"}], "mobile": False, "platform": "Windows"},
        },
        "window": {
            "has_chrome_object": True,
            "has_chrome_runtime": False,
            "outer_width": 1280,
            "outer_height": 800,
            "inner_width": 1264,
            "inner_height": 720,
            "device_pixel_ratio": 1,
            "screen_width": 1920,
            "screen_height": 1080,
            "color_depth": 24,
            "timezone": "Asia/Ho_Chi_Minh",
            "notification_permission": "default",
            "visibility_state": "visible",
            "has_focus": True,
        },
        "webgl": {"available": True, "vendor": "Google Inc.", "renderer": "ANGLE Demo"},
        "security": {"is_secure_context": True, "protocol": "https:", "csp_meta_present": True, "iframe_count": 0, "password_field_count": 0},
        "challenge_signals": {"recaptcha_iframe": False, "hcaptcha_iframe": False, "turnstile_widget": False, "cf_challenge_dom": False, "challenge_title": False},
    }
    product_a = {
        "ready_state": "complete",
        "title": "Laptop Pro — Store A",
        "url": "https://store-a.example/laptop",
        "headings": ["Laptop Pro"],
        "key_values": {"Giá bán": "24.990.000₫", "RAM": "16 GB", "SSD": "1 TB", "Trọng lượng": "1.240 g"},
        "tables": [],
        "json_ld": [],
    }
    product_b = {
        "ready_state": "complete",
        "title": "Laptop Pro — Store B",
        "url": "https://store-b.example/laptop",
        "headings": ["Laptop Pro"],
        "key_values": {"Sale Price": "22,49 triệu", "Memory": "32 GB", "Storage": "512 GB", "Weight": "1.35 kg"},
        "tables": [],
        "json_ld": [],
    }

    def targets_snapshot() -> dict:
        return {
            "url": "https://demo.example/checkout",
            "title": "Store Demo — Checkout",
            "scroll_x": 0,
            "scroll_y": state["scroll_y"],
            "inner_width": 1264,
            "inner_height": 720,
            "targets": [
                {"target_id": "t-1", "tag": "input", "role": "searchbox", "name": "q", "label": "Search", "container": "Header", "bbox": {"x": 40, "y": 24, "width": 260, "height": 36}, "disabled": False, "sensitive": False, "focused": False, "value_length": state["search_len"]},
                {"target_id": "t-2", "tag": "button", "role": "button", "name": "", "label": "Save", "container": "Draft", "bbox": {"x": 40, "y": 140, "width": 120, "height": 36}, "disabled": False, "sensitive": False, "focused": False, "value_length": 0},
                {"target_id": "t-3", "tag": "button", "role": "button", "name": "", "label": "Save", "container": "Confirm", "bbox": {"x": 200, "y": 140, "width": 120, "height": 36}, "disabled": False, "sensitive": False, "focused": state["clicked_confirm"], "value_length": 0},
            ],
        }

    async def ws_handler(*args):
        ws = args[0]
        raw_path = args[1] if len(args) > 1 else getattr(getattr(ws, "request", None), "path", "")
        tab_id = str(raw_path).rstrip("/").rsplit("/", 1)[-1]
        async for raw in ws:
            msg = json.loads(raw)
            rid = msg.get("id")
            method = msg.get("method")
            params = msg.get("params") or {}
            if method == "Network.enable":
                await ws.send(json.dumps({"id": rid, "result": {}}))
                await ws.send(json.dumps({"method": "Network.requestWillBeSent", "params": {"requestId": "req-1", "type": "Fetch", "request": {"method": "GET", "url": "https://demo.example/api/cart?token=demo-secret-123"}, "initiator": {"type": "fetch"}, "timestamp": 10.0}}))
                await ws.send(json.dumps({"method": "Network.responseReceived", "params": {"requestId": "req-1", "type": "Fetch", "response": {"url": "https://demo.example/api/cart", "status": 200, "mimeType": "application/json"}, "timestamp": 10.08}}))
                await ws.send(json.dumps({"method": "Network.loadingFinished", "params": {"requestId": "req-1", "encodedDataLength": 512, "timestamp": 10.09}}))
                await ws.send(json.dumps({"method": "Network.webSocketCreated", "params": {"requestId": "ws-1", "url": "wss://demo.example/live"}}))
                await ws.send(json.dumps({"method": "Network.webSocketHandshakeResponseReceived", "params": {"requestId": "ws-1", "response": {"status": 101}}}))
                await ws.send(json.dumps({"method": "Network.webSocketFrameReceived", "params": {"requestId": "ws-1", "response": {"opcode": 1, "payloadData": "{\"event\":\"price_tick\",\"token\":\"hidden\"}"}, "timestamp": 10.1}}))
                continue
            if method == "Runtime.evaluate":
                expr = params.get("expression")
                if expr == SAFE_ENV_AUDIT_JS:
                    result = {"result": {"type": "string", "value": json.dumps(page_env)}}
                elif expr == SAFE_WINDOW_GLOBALS_JS:
                    result = {"result": {"type": "string", "value": json.dumps({"custom_globals": [{"name": "__DEMO_APP__", "kind": "object", "key_sample": ["cartCount"]}], "framework_roots": ["__NEXT_DATA__"], "custom_element_tags": ["price-badge"]})}}
                elif expr == SAFE_INTERACTIVE_TARGETS_JS:
                    result = {"result": {"type": "string", "value": json.dumps(targets_snapshot())}}
                elif expr == SAFE_PAGE_STRUCTURE_JS:
                    payload = product_b if tab_id == "TAB-B" else product_a
                    result = {"result": {"type": "string", "value": json.dumps(payload)}}
                elif params.get("returnByValue") is False:
                    result = {"result": {"type": "object", "objectId": "proto-1"}}
                else:
                    result = {"result": {"type": "string", "value": json.dumps({"local_storage": {}, "session_storage": {}})}}
            elif method == "Runtime.queryObjects":
                result = {"objects": {"type": "object", "objectId": "arr-1"}}
            elif method == "Runtime.getProperties":
                result = {"result": [{"name": "0", "value": {"type": "object", "description": "WebSocket"}}]}
            elif method == "Input.insertText":
                state["search_len"] += len(str(params.get("text") or ""))
                result = {}
            elif method == "Input.dispatchMouseEvent":
                if params.get("type") == "mouseWheel":
                    state["scroll_y"] += int(round(float(params.get("deltaY") or 0)))
                elif params.get("type") == "mouseReleased" and float(params.get("x") or 0) >= 200:
                    state["clicked_confirm"] = True
                result = {}
            elif method == "DOMSnapshot.captureSnapshot":
                result = {"strings": [], "documents": []}
            elif method == "Page.getFrameTree":
                result = {"frame": {"id": "F1", "url": "https://demo.example/checkout", "securityOrigin": "https://demo.example"}}
            elif method in ("DOMStorage.getDOMStorageItems", "Network.getCookies", "Accessibility.getFullAXTree"):
                result = {"entries": [], "cookies": [], "nodes": []}
            else:
                result = {}
            await ws.send(json.dumps({"id": rid, "result": result}))

    async with websockets.serve(ws_handler, "127.0.0.1", 0) as ws_server:
        ws_port = ws_server.sockets[0].getsockname()[1]
        tabs_json = json.dumps(
            [
                {"id": "TAB-A", "type": "page", "title": "Laptop Pro — Store A", "url": "https://store-a.example/laptop", "webSocketDebuggerUrl": f"ws://127.0.0.1:{ws_port}/devtools/page/TAB-A"},
                {"id": "TAB-B", "type": "page", "title": "Laptop Pro — Store B", "url": "https://store-b.example/laptop", "webSocketDebuggerUrl": f"ws://127.0.0.1:{ws_port}/devtools/page/TAB-B"},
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
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            endpoint = f"http://127.0.0.1:{httpd.server_port}"
            env_res = await capture_environment_audits(endpoint)
            rt_res = await capture_runtime_audit(endpoint, "cdp:TAB-A", duration_ms=100, search_query="DEMO")
            batch = await capture_tab_batch(endpoint, selectors=["cdp:TAB-A", "cdp:TAB-B"])
            matrix = synthesize_tabs(batch["snapshots"], telemetry=batch["telemetry"])

            rehearsal = await BrowserAgentRunner(allow_interaction=False, seed=7).run(
                endpoint,
                "type 'ultrabook' into 'Search' then scroll down 200 then click 'Save' in 'Confirm'",
                target_selector="cdp:TAB-A",
            )
            with tempfile.TemporaryDirectory(prefix="auditbrowser_demo_") as tmp_dir:
                bundle_file = Path(tmp_dir) / "demo.abzip"
                live = await BrowserAgentRunner(allow_interaction=True, allowed_domains=["demo.example"], seed=7).run(
                    endpoint,
                    "type 'ultrabook' into 'Search' then scroll down 200 then click 'Save' in 'Confirm'",
                    target_selector="cdp:TAB-A",
                    bundle_path=str(bundle_file),
                    hmac_key="demo-ephemeral-key",
                )
                ver = verify_bundle(bundle_file, hmac_key="demo-ephemeral-key", require_hmac=True)
                proof = build_merkle_proof(bundle_file, "agent_trace.json")
                proof_ver = verify_merkle_proof(proof, expected_merkle_root=live["bundle"]["merkle_root_sha256"])
                mon = BundleIntegrityMonitor(tmp_dir, hmac_key="demo-ephemeral-key", require_hmac=True)
                base = mon.establish_baseline()

            summary = {
                "env_posture": env_res["audits"][0]["posture"],
                "runtime_summary": rt_res["summary"],
                "matrix_criteria": matrix["summary"]["criteria_count"],
                "agent_rehearsal_ok": rehearsal["ok"],
                "agent_live_ok": live["ok"],
                "bundle_verified": ver["ok"],
                "hmac_status": ver["hmac_status"],
                "merkle_proof_ok": proof_ver["ok"],
                "integrity_baseline_ok": base["ok"],
            }
            print(json.dumps(summary, indent=2))
            assert all(summary[k] for k in ("agent_rehearsal_ok", "agent_live_ok", "bundle_verified", "merkle_proof_ok", "integrity_baseline_ok"))
        finally:
            httpd.shutdown()
            httpd.server_close()
            th.join(timeout=3)


if __name__ == "__main__":
    asyncio.run(run_demo())
