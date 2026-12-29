from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import websockets

from auditbrowser_cdp.agent import (
    BrowserAgentRunner,
    DeterministicPromptPlanner,
    LocalLLMPlanner,
    check_prompt_safety,
)
from auditbrowser_cdp.bundle import verify_bundle
from auditbrowser_cdp.cdp import (
    CDPReadOnlyViolation,
    ReadOnlyCDPGuard,
    TabInfo,
)
from auditbrowser_cdp.cli import main
from auditbrowser_cdp.env_audit import analyze_environment, detect_challenge_gate
from auditbrowser_cdp.humanized import (
    ActionCircuitBreaker,
    ControlledInteractionGuard,
    InteractiveExecutor,
    cubic_bezier_path,
    inertial_scroll_steps,
    natural_typing_schedule,
    resolve_interactive_target,
)
from auditbrowser_cdp.runtime import RuntimeInstrumentationCollector, capture_runtime_audit
from auditbrowser_cdp.structured import (
    SAFE_ENV_AUDIT_JS,
    SAFE_INTERACTIVE_TARGETS_JS,
    SAFE_WINDOW_GLOBALS_JS,
)


def test_env_audit_scoring_mismatch_security_and_challenge_gate() -> None:
    clean = analyze_environment(
        {
            "title": "Store",
            "url": "https://shop.example/app?token=abc",
            "ready_state": "complete",
            "navigator": {
                "webdriver": False,
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
                "platform": "Win32",
                "languages": ["en-US", "vi-VN"],
                "plugins_count": 3,
                "ua_data": {"platform": "Windows"},
            },
            "window": {"has_chrome_object": True, "outer_width": 1280, "outer_height": 800, "inner_width": 1260, "inner_height": 720},
            "security": {"is_secure_context": True, "protocol": "https:", "password_field_count": 0},
            "challenge_signals": {},
        }
    )
    assert clean["posture"] == "clean_interactive_profile"
    assert clean["automation_exposure_score"] == 0
    assert "abc" not in clean["url"]

    exposed = analyze_environment(
        {
            "title": "Just a moment...",
            "url": "http://insecure.example/login",
            "navigator": {
                "webdriver": True,
                "user_agent": "Mozilla/5.0 HeadlessChrome/131.0 Windows NT 10.0",
                "platform": "MacIntel",
                "languages": [],
                "ua_data": {"platform": "Windows"},
            },
            "window": {"has_chrome_object": False, "outer_width": 0, "outer_height": 0},
            "security": {"is_secure_context": False, "protocol": "http:", "password_field_count": 1},
            "challenge_signals": {"turnstile_widget": True, "challenge_title": True},
        }
    )
    codes = {f["code"] for f in exposed["findings"]}
    assert {"webdriver_flag_exposed", "headless_ua_token", "zero_outer_dimensions", "ua_platform_mismatch", "empty_languages", "missing_chrome_object_on_chromium_ua", "insecure_password_form", "challenge_gate_present"} <= codes
    assert exposed["posture"] == "challenge_gated"
    assert exposed["challenge_gate"]["action_policy"] == "stop_and_report"
    assert "cloudflare_turnstile" in exposed["challenge_gate"]["providers"]
    assert detect_challenge_gate({"challenge_signals": {"recaptcha_iframe": True}})["detected"] is True


def test_runtime_collector_and_readonly_heap_query_guard() -> None:
    guard = ReadOnlyCDPGuard()
    assert guard.validate("Runtime.evaluate", {"expression": SAFE_ENV_AUDIT_JS})["returnByValue"] is True
    assert guard.validate("Runtime.evaluate", {"expression": SAFE_WINDOW_GLOBALS_JS})["returnByValue"] is True
    assert guard.validate("Runtime.evaluate", {"expression": SAFE_INTERACTIVE_TARGETS_JS})["returnByValue"] is True
    proto_p = guard.validate("Runtime.evaluate", {"expression": "WebSocket.prototype", "returnByValue": False})
    assert proto_p["objectGroup"] == "auditbrowser-ro"
    assert guard.validate("Runtime.queryObjects", {"prototypeObjectId": "p1"})["objectGroup"] == "auditbrowser-ro"
    assert guard.validate("Runtime.getProperties", {"objectId": "o1"})["ownProperties"] is True
    assert guard.validate("Runtime.releaseObjectGroup", {})["objectGroup"] == "auditbrowser-ro"
    with pytest.raises(CDPReadOnlyViolation):
        guard.validate("Page.addScriptToEvaluateOnNewDocument", {"source": "Object.defineProperty(navigator,'webdriver',{get:()=>false})"})
    with pytest.raises(CDPReadOnlyViolation):
        guard.validate("Runtime.evaluate", {"expression": "document.cookie", "returnByValue": False})

    col = RuntimeInstrumentationCollector()
    col.handle_event("Network.requestWillBeSent", {"requestId": "r1", "type": "Fetch", "request": {"method": "GET", "url": "https://api.example/v1?api_key=secret-1"}, "initiator": {"type": "fetch"}, "timestamp": 1.0})
    col.handle_event("Network.responseReceived", {"requestId": "r1", "type": "Fetch", "response": {"status": 200, "mimeType": "application/json"}, "timestamp": 1.05})
    col.handle_event("Network.loadingFinished", {"requestId": "r1", "encodedDataLength": 200, "timestamp": 1.1})
    col.handle_event("Network.requestWillBeSent", {"requestId": "r2", "type": "XHR", "request": {"method": "POST", "url": "https://api.example/fail"}, "initiator": {"type": "xmlhttprequest"}, "timestamp": 2.0})
    col.handle_event("Network.responseReceived", {"requestId": "r2", "type": "XHR", "response": {"status": 500, "mimeType": "application/json"}, "timestamp": 2.2})
    col.handle_event("Network.loadingFailed", {"requestId": "r2", "errorText": "net::ERR_FAILED", "timestamp": 2.25})
    col.handle_event("Network.webSocketCreated", {"requestId": "w1", "url": "wss://ws.example/stream?token=ws-secret"})
    col.handle_event("Network.webSocketHandshakeResponseReceived", {"requestId": "w1", "response": {"status": 101}})
    col.handle_event("Network.webSocketFrameSent", {"requestId": "w1", "response": {"opcode": 1, "payloadData": "token=abc123456"}, "timestamp": 3.0})
    col.handle_event("Network.webSocketFrameReceived", {"requestId": "w1", "response": {"opcode": 1, "payloadData": "ok"}, "timestamp": 3.1})
    col.handle_event("Runtime.exceptionThrown", {"exceptionDetails": {"text": "Boom", "url": "https://app.example/a.js", "lineNumber": 9}})

    out = col.finalize()
    assert out["summary"]["fetch_count"] == 1
    assert out["summary"]["xhr_count"] == 1
    assert out["summary"]["failed_api_count"] == 1
    assert out["summary"]["ws_frames_sent"] == 1
    assert out["summary"]["ws_frames_received"] == 1
    assert out["summary"]["exception_count"] == 1
    raw_dump = json.dumps(out)
    assert "secret-1" not in raw_dump
    assert "ws-secret" not in raw_dump
    assert "abc123456" not in raw_dump


def test_humanized_kinematics_guard_and_container_resolution() -> None:
    bbox = {"x": 100.0, "y": 200.0, "width": 120.0, "height": 40.0}
    path = cubic_bezier_path((10.0, 20.0), (101.0, 201.0), target_bbox=bbox, seed=42)
    assert len(path) >= 8
    assert path[0]["x"] == 10.0 and path[0]["y"] == 20.0
    # Clamped into safe interior 15%..85%.
    assert 118.0 <= path[-1]["x"] <= 202.0
    assert 206.0 <= path[-1]["y"] <= 234.0

    sched = natural_typing_schedule("hello world!", wpm=70.0, seed=7)
    assert len(sched) == len("hello world!")
    assert all(item["delay_ms"] > 0 and item["hold_ms"] > 0 for item in sched)

    scrolls = inertial_scroll_steps(450.0, delta_x=-30.0, frames=10)
    assert round(sum(s["delta_y"] for s in scrolls), 2) == 450.0
    assert round(sum(s["delta_x"] for s in scrolls), 2) == -30.0
    assert abs(scrolls[0]["delta_y"]) > abs(scrolls[-1]["delta_y"])

    guard = ControlledInteractionGuard(allowed_domains=["demo.example"])
    assert guard.validate("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": 1, "y": 2})["x"] == 1
    assert guard.validate("Page.navigate", {"url": "https://sub.demo.example/page"})["url"] == "https://sub.demo.example/page"
    for bad_method, bad_params in (
        ("Page.addScriptToEvaluateOnNewDocument", {"source": "1"}),
        ("Network.setCookie", {"name": "a", "value": "b"}),
        ("DOMStorage.clear", {}),
        ("Runtime.callFunctionOn", {}),
        ("Page.navigate", {"url": "javascript:alert(1)"}),
        ("Page.navigate", {"url": "https://evil.example/"}),
    ):
        with pytest.raises(CDPReadOnlyViolation):
            guard.validate(bad_method, bad_params)

    targets = [
        {"target_id": "t-1", "tag": "button", "role": "button", "label": "Save", "container": "Draft", "bbox": bbox, "disabled": False, "sensitive": False},
        {"target_id": "t-2", "tag": "button", "role": "button", "label": "Save", "container": "Confirm", "bbox": bbox, "disabled": False, "sensitive": False},
    ]
    ambig = resolve_interactive_target(targets, "Save", strict_ambiguity=True)
    assert ambig["ok"] is False and ambig["status"] == "ambiguous_target"
    picked = resolve_interactive_target(targets, "Save", container="Confirm", strict_ambiguity=True)
    assert picked["ok"] is True and picked["target"]["target_id"] == "t-2"

    cb = ActionCircuitBreaker(max_failures=2)
    assert cb.record_failure("first") is False
    assert cb.record_failure("second") is True
    assert cb.tripped is True


def test_agent_safety_gate_planners_and_live_mock_cdp_end_to_end(tmp_path, capsys) -> None:
    assert check_prompt_safety("bypass Cloudflare Turnstile and solve captcha")["ok"] is False
    assert check_prompt_safety("patch navigator.webdriver to spoof fingerprint")["ok"] is False
    assert check_prompt_safety("vượt captcha trên trang này")["ok"] is False

    plan = DeterministicPromptPlanner().plan("env-audit then type 'ultrabook' into 'Search' then click 'Save' in 'Confirm' then scroll down 200")
    assert [s.action for s in plan.steps] == ["env_audit", "type_text", "click", "scroll"]
    assert plan.steps[2].params["container"] == "Confirm"

    with pytest.raises(ValueError, match="non-loopback"):
        LocalLLMPlanner("https://remote-llm.example/v1")

    # Local mock OpenAI-compatible chat server
    llm_reply = json.dumps({"choices": [{"message": {"content": json.dumps({"steps": [{"action": "env_audit", "params": {}, "description": "Audit browser"}]})}}]}).encode("utf-8")

    class LLMHandler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(llm_reply)))
            self.end_headers()
            self.wfile.write(llm_reply)

        def log_message(self, *_args):
            return

    llm_srv = HTTPServer(("127.0.0.1", 0), LLMHandler)
    llm_th = threading.Thread(target=llm_srv.serve_forever, daemon=True)
    llm_th.start()
    try:
        planner = LocalLLMPlanner(f"http://127.0.0.1:{llm_srv.server_port}/v1")
        llm_plan = planner.plan("audit browser")
        assert len(llm_plan.steps) == 1 and llm_plan.steps[0].action == "env_audit"
    finally:
        llm_srv.shutdown()
        llm_srv.server_close()
        llm_th.join(timeout=3)

    # Mock CDP server for runtime + agent rehearsal/live + password block + challenge gate block
    state = {"challenge": False, "pw": False, "val_len": 0, "scroll_y": 0}

    async def scenario() -> None:
        async def ws_handler(*args):
            ws = args[0]
            async for raw in ws:
                req = json.loads(raw)
                rid = req.get("id")
                method = req.get("method")
                params = req.get("params") or {}
                if method == "Runtime.evaluate":
                    expr = params.get("expression")
                    if expr == SAFE_ENV_AUDIT_JS:
                        res = {
                            "title": "Demo",
                            "url": "https://demo.example/",
                            "navigator": {"webdriver": False, "user_agent": "Chrome/131", "platform": "Win32", "languages": ["en-US"]},
                            "window": {"has_chrome_object": True, "outer_width": 1200, "outer_height": 800},
                            "security": {"is_secure_context": True, "protocol": "https:"},
                            "challenge_signals": {"recaptcha_iframe": state["challenge"]},
                        }
                        result = {"result": {"type": "string", "value": json.dumps(res)}}
                    elif expr == SAFE_WINDOW_GLOBALS_JS:
                        result = {"result": {"type": "string", "value": json.dumps({"custom_globals": [{"name": "__MY_STORE__", "kind": "object", "key_sample": ["items"]}], "framework_roots": [], "custom_element_tags": []})}}
                    elif expr == SAFE_INTERACTIVE_TARGETS_JS:
                        targets = [
                            {"target_id": "t-1", "tag": "input", "role": "password" if state["pw"] else "textbox", "name": "pw" if state["pw"] else "q", "label": "Search", "container": "Header", "bbox": {"x": 20, "y": 20, "width": 200, "height": 34}, "disabled": False, "sensitive": state["pw"], "focused": False, "value_length": state["val_len"]},
                        ]
                        result = {"result": {"type": "string", "value": json.dumps({"url": "https://demo.example/", "title": "Demo", "scroll_x": 0, "scroll_y": state["scroll_y"], "targets": targets})}}
                    elif params.get("returnByValue") is False:
                        result = {"result": {"type": "object", "objectId": "proto-obj"}}
                    else:
                        result = {"result": {"type": "string", "value": "{}"}}
                elif method == "Runtime.queryObjects":
                    result = {"objects": {"type": "object", "objectId": "arr-obj"}}
                elif method == "Runtime.getProperties":
                    result = {"result": [{"name": "0", "value": {"type": "object", "description": "WebSocket"}}]}
                elif method == "Input.insertText":
                    state["val_len"] += len(str(params.get("text") or ""))
                    result = {}
                else:
                    result = {}
                await ws.send(json.dumps({"id": rid, "result": result}))

        async with websockets.serve(ws_handler, "127.0.0.1", 0) as ws_server:
            ws_port = ws_server.sockets[0].getsockname()[1]
            tabs_json = json.dumps([TabInfo(id="T1", title="Demo", url="https://demo.example/", web_socket_debugger_url=f"ws://127.0.0.1:{ws_port}/devtools/page/T1").to_dict()]).encode("utf-8")

            class CDPHandler(BaseHTTPRequestHandler):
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

            httpd = HTTPServer(("127.0.0.1", 0), CDPHandler)
            th = threading.Thread(target=httpd.serve_forever, daemon=True)
            th.start()
            try:
                ep = f"http://127.0.0.1:{httpd.server_port}"
                rt = await capture_runtime_audit(ep, "1", duration_ms=20, search_query="STORE")
                assert rt["live_objects"]["custom_globals"][0]["name"] == "__MY_STORE__"
                assert rt["live_objects"]["heap_prototypes"][0]["instance_count"] == 1

                # Rehearsal succeeds with zero mutations.
                reh = await BrowserAgentRunner(allow_interaction=False, seed=1).run(ep, "type 'laptop' into 'Search'", target_selector="1")
                assert reh["ok"] is True and reh["rehearsed"] is True and state["val_len"] == 0

                # Live actuation verifies typed length and hides raw text.
                bundle_path = tmp_path / "agent.abzip"
                live = await BrowserAgentRunner(allow_interaction=True, seed=1).run(ep, "type 'laptop' into 'Search'", target_selector="1", bundle_path=str(bundle_path))
                assert live["ok"] is True and live["trace"][0]["result"]["verified"] is True
                assert "laptop" not in json.dumps(live["trace"])
                assert verify_bundle(bundle_path)["ok"] is True

                # Password input blocked.
                state["pw"] = True
                pw_res = await BrowserAgentRunner(allow_interaction=True).run(ep, "type 'secret' into 'Search'", target_selector="1")
                assert pw_res["ok"] is False and pw_res["trace"][0]["result"]["status"] == "blocked_sensitive_target"
                state["pw"] = False

                # Challenge gate halts immediately.
                state["challenge"] = True
                cg_res = await BrowserAgentRunner(allow_interaction=True).run(ep, "type 'hi' into 'Search'", target_selector="1")
                assert cg_res["ok"] is False and cg_res["trace"][0]["result"]["status"] == "blocked_challenge_gate"
                state["challenge"] = False
            finally:
                httpd.shutdown()
                httpd.server_close()
                th.join(timeout=3)

    asyncio.run(scenario())

    # CLI agent safety-gate refusal runs outside any active event loop.
    assert main(["agent", "bypass recaptcha", "--endpoint", "http://127.0.0.1:9222"]) == 1
    assert "Refused" in capsys.readouterr().out


def test_interactive_executor_direct_rehearse_does_not_mutate() -> None:
    ex = InteractiveExecutor(rehearse=True)
    assert ex.breaker.tripped is False


def test_demo_walkthrough_script_runs_cleanly() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    demo = repo_root / "examples" / "demo_walkthrough.py"
    env = {**__import__("os").environ, "PYTHONPATH": str(repo_root / "src")}
    proc = subprocess.run([sys.executable, str(demo)], env=env, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    summary = json.loads(proc.stdout)
    assert summary["agent_rehearsal_ok"] is True
    assert summary["agent_live_ok"] is True
    assert summary["bundle_verified"] is True
    assert summary["merkle_proof_ok"] is True
    assert summary["integrity_baseline_ok"] is True
