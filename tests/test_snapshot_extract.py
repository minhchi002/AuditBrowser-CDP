from __future__ import annotations

import asyncio
import json

from conftest import FakeCDPSession, make_dom_payload, sample_tab

from auditbrowser_cdp.cdp import SAFE_STORAGE_JS, CDPError, ReadOnlyCDPGuard
from auditbrowser_cdp.snapshot import SnapshotExtractor, TabSnapshot


def _dom_payload() -> dict:
    return make_dom_payload(
        [
            {
                "tag": "html",
                "attrs": {"lang": "vi"},
                "children": [
                    {
                        "tag": "body",
                        "children": [
                            {"tag": "input", "attrs": {"type": "password", "value": "raw-password"}},
                            {"tag": "div", "attrs": {"id": "box", "class": "card"}, "text": "Hello   world  a@b.com"},
                        ],
                    }
                ],
            }
        ]
    )


def _make_session() -> FakeCDPSession:
    def dom_storage(params: dict) -> dict:
        storage_id = params.get("storageId") or {}
        if storage_id.get("isLocalStorage"):
            return {"entries": [["token", "raw-local-token"], ["theme", "dark"]]}
        return {"entries": [["cart", "3"]]}

    events = [
        (
            "Network.requestWillBeSent",
            {
                "requestId": "r1",
                "type": "XHR",
                "request": {"method": "GET", "url": "https://example.com/api?token=query-secret-123&q=1"},
                "timestamp": 1.0,
            },
        ),
        (
            "Network.responseReceived",
            {
                "requestId": "r1",
                "type": "XHR",
                "response": {
                    "url": "https://example.com/api?token=query-secret-123&q=1",
                    "status": 200,
                    "mimeType": "application/json",
                },
                "timestamp": 1.2,
            },
        ),
        (
            "Network.requestWillBeSent",
            {
                "requestId": "r2",
                "type": "Fetch",
                "request": {"method": "POST", "url": "https://example.com/fail"},
                "timestamp": 1.5,
            },
        ),
        (
            "Network.loadingFailed",
            {
                "requestId": "r2",
                "type": "Fetch",
                "errorText": "net::ERR_TIMED_OUT token=error-secret-456",
                "timestamp": 1.7,
            },
        ),
        (
            "Runtime.consoleAPICalled",
            {
                "type": "log",
                "args": [{"type": "string", "value": "hello a@b.com token=console-secret-789"}],
                "timestamp": 2.0,
            },
        ),
        (
            "Runtime.exceptionThrown",
            {
                "exceptionDetails": {
                    "text": "Uncaught",
                    "url": "https://example.com/app.js",
                    "lineNumber": 12,
                    "exception": {"description": "Error: boom at C:\\Users\\alice\\app.js"},
                },
                "timestamp": 2.5,
            },
        ),
        (
            "Log.entryAdded",
            {
                "entry": {
                    "source": "security",
                    "level": "warning",
                    "text": "CSP warning for a@b.com",
                    "url": "https://example.com/page",
                    "lineNumber": 3,
                    "timestamp": 2.8,
                }
            },
        ),
    ]
    return FakeCDPSession(
        {
            "Page.getFrameTree": {"frame": {"id": "F1", "url": "https://example.com/app", "securityOrigin": "https://example.com"}},
            "DOMStorage.getDOMStorageItems": dom_storage,
            "Network.getCookies": {
                "cookies": [
                    {
                        "name": "sessionid",
                        "value": "raw-cookie-secret",
                        "domain": "example.com",
                        "path": "/",
                        "secure": True,
                        "httpOnly": True,
                        "session": True,
                        "sameSite": "Lax",
                    },
                    {"name": "theme", "value": "dark", "domain": "example.com", "path": "/"},
                ]
            },
            "DOMSnapshot.captureSnapshot": _dom_payload(),
        },
        events_on_call={"Network.enable": events},
    )


class _SessionWithEvents(FakeCDPSession):
    def __init__(self, responses, events):
        super().__init__(responses)
        self._events = events

    async def call(self, method, params=None, *, timeout=None):
        result = await super().call(method, params, timeout=timeout)
        if method == "Network.enable":
            for event_method, event_params in self._events:
                for listener in list(self.listeners):
                    listener(event_method, event_params)
        return result


def test_snapshot_extractor_collects_readonly_redacted_snapshot() -> None:
    def dom_storage(params):
        storage_id = params.get("storageId") or {}
        if storage_id.get("isLocalStorage"):
            return {"entries": [["token", "raw-local-token"], ["theme", "dark"]]}
        return {"entries": [["cart", "3"]]}

    events = [
        (
            "Network.requestWillBeSent",
            {
                "requestId": "r1",
                "type": "XHR",
                "request": {"method": "GET", "url": "https://example.com/api?token=query-secret-123&q=1"},
                "timestamp": 1.0,
            },
        ),
        (
            "Network.responseReceived",
            {
                "requestId": "r1",
                "type": "XHR",
                "response": {"url": "https://example.com/api?token=query-secret-123&q=1", "status": 200, "mimeType": "application/json"},
                "timestamp": 1.2,
            },
        ),
        (
            "Network.requestWillBeSent",
            {
                "requestId": "r2",
                "type": "Fetch",
                "request": {"method": "POST", "url": "https://example.com/fail"},
                "timestamp": 1.5,
            },
        ),
        (
            "Network.loadingFailed",
            {"requestId": "r2", "type": "Fetch", "errorText": "net::ERR_TIMED_OUT token=error-secret-456", "timestamp": 1.7},
        ),
        (
            "Runtime.consoleAPICalled",
            {"type": "log", "args": [{"type": "string", "value": "hello a@b.com token=console-secret-789"}], "timestamp": 2.0},
        ),
        (
            "Runtime.exceptionThrown",
            {
                "exceptionDetails": {
                    "text": "Uncaught",
                    "url": "https://example.com/app.js",
                    "lineNumber": 12,
                    "exception": {"description": "Error: boom at C:\\Users\\alice\\app.js"},
                },
                "timestamp": 2.5,
            },
        ),
        (
            "Log.entryAdded",
            {
                "entry": {
                    "source": "security",
                    "level": "warning",
                    "text": "CSP warning for a@b.com",
                    "url": "https://example.com/page",
                    "lineNumber": 3,
                    "timestamp": 2.8,
                }
            },
        ),
    ]
    session = _SessionWithEvents(
        {
            "Page.getFrameTree": {"frame": {"id": "F1", "url": "https://example.com/app", "securityOrigin": "https://example.com"}},
            "DOMStorage.getDOMStorageItems": dom_storage,
            "Network.getCookies": {
                "cookies": [
                    {
                        "name": "sessionid",
                        "value": "raw-cookie-secret",
                        "domain": "example.com",
                        "path": "/",
                        "secure": True,
                        "httpOnly": True,
                        "session": True,
                        "sameSite": "Lax",
                    },
                    {"name": "theme", "value": "dark", "domain": "example.com", "path": "/"},
                ]
            },
            "DOMSnapshot.captureSnapshot": _dom_payload(),
        },
        events,
    )
    extractor = SnapshotExtractor(max_dom_nodes=100, log_duration_ms=0)
    snapshot = asyncio.run(extractor.extract(session, sample_tab(), snapshot_id="snap-1"))

    assert snapshot.snapshot_id == "snap-1"
    assert snapshot.title == "Example Demo"
    assert snapshot.url == "https://example.com/app?a=1&b=2"
    assert snapshot.capture["zero_mutation_guard"] is True
    assert snapshot.capture["redaction"]["enabled"] is True

    # DOM paths and redaction
    paths = [node.path for node in snapshot.dom]
    assert any(path.endswith("/html[1]") for path in paths)
    assert any(path.endswith("/body[1]/input[1]") for path in paths)
    assert all(node.text == "" for node in snapshot.dom if node.tag not in ("#text", "#comment"))
    password_node = next(n for n in snapshot.dom if n.tag == "input")
    assert password_node.attributes["value"] == "[REDACTED_PASSWORD_FIELD]"
    text_node = next(n for n in snapshot.dom if n.tag == "#text" and "Hello" in n.text)
    assert "a@b.com" not in text_node.text
    assert "[REDACTED_EMAIL]" in text_node.text
    assert "Hello world" in text_node.text

    # Storage and cookies
    assert snapshot.storage["local_storage"]["theme"] == "dark"
    assert snapshot.storage["local_storage"]["token"].startswith("[REDACTED:sha256:")
    assert snapshot.storage["session_storage"]["cart"] == "3"
    cookies = {c.name: c for c in snapshot.cookies}
    assert "raw-cookie-secret" not in cookies["sessionid"].value
    assert cookies["sessionid"].value_redacted is True
    assert cookies["sessionid"].secure is True
    assert "raw-cookie-secret" not in json.dumps(snapshot.to_dict())

    # Network / console logs
    assert len(snapshot.network) == 2
    first = next(r for r in snapshot.network if r.request_id == "r1")
    assert first.status == 200
    assert "query-secret-123" not in first.url
    assert "token=" in first.url
    failed = next(r for r in snapshot.network if r.request_id == "r2")
    assert failed.failed is True
    assert "error-secret-456" not in failed.error_text
    assert len(snapshot.console) == 3
    joined_console = json.dumps([c.to_dict() for c in snapshot.console])
    for secret in ("console-secret-789", "a@b.com", "alice"):
        assert secret not in joined_console
    raw_json = json.dumps(snapshot.raw_events)
    assert "query-secret-123" not in raw_json
    assert "console-secret-789" not in raw_json
    assert "raw-cookie-secret" not in raw_json

    # All dispatched commands must belong to the read-only allowlist
    guard = session.guard
    assert all(method in guard.dispatched_methods for method, _ in session.calls)
    assert not any(method in ("Page.navigate", "Input.dispatchMouseEvent", "Runtime.callFunctionOn") for method, _ in session.calls)
    assert snapshot.content_digest() == snapshot.content_digest()


def test_snapshot_extractor_falls_back_to_readonly_storage_script() -> None:
    payload = json.dumps({"local_storage": {"theme": "light"}, "session_storage": {"draft": "1"}})
    session = FakeCDPSession(
        {
            "Page.getFrameTree": {},
            "DOMStorage.getDOMStorageItems": CDPError("origin unavailable"),
            "Runtime.evaluate": {"result": {"type": "string", "value": payload}},
        }
    )
    extractor = SnapshotExtractor(
        capture_logs=False,
        include_dom=False,
        include_cookies=False,
    )
    snapshot = asyncio.run(extractor.extract(session, sample_tab(), snapshot_id="fallback"))
    assert snapshot.storage["local_storage"]["theme"] == "light"
    assert snapshot.storage["session_storage"]["draft"] == "1"
    eval_calls = [params for method, params in session.calls if method == "Runtime.evaluate"]
    storage_calls = [params for params in eval_calls if params["expression"] == SAFE_STORAGE_JS]
    assert len(storage_calls) == 1


def test_dom_parser_skips_inline_script_style_text_and_non_http_cookies() -> None:
    from auditbrowser_cdp.cdp import TabInfo

    payload = make_dom_payload(
        [
            {
                "tag": "html",
                "children": [
                    {
                        "tag": "head",
                        "children": [
                            {"tag": "style", "text": "body { color: red; } secret-in-style"},
                            {"tag": "script", "text": "localStorage.setItem('token','script-secret')"},
                        ],
                    },
                    {"tag": "body", "children": [{"tag": "p", "text": "Visible text"}]},
                ],
            }
        ]
    )
    session = FakeCDPSession({"DOMSnapshot.captureSnapshot": payload})
    extractor = SnapshotExtractor(capture_logs=False, include_storage=False, include_cookies=False)
    tab = TabInfo(id="newtab", title="New Tab", url="about:blank", web_socket_debugger_url="ws://127.0.0.1:9222/x")
    snapshot = asyncio.run(extractor.extract(session, tab))
    tags = [node.tag for node in snapshot.dom]
    assert "script" in tags and "style" in tags
    joined = json.dumps(snapshot.to_dict())
    assert "script-secret" not in joined
    assert "secret-in-style" not in joined
    assert "Visible text" in joined

    # Non-http(s) tab must not call Network.getCookies without URLs (which returns the whole jar).
    cookie_session = FakeCDPSession({})
    extractor2 = SnapshotExtractor(capture_logs=False, include_dom=False, include_storage=False, include_cookies=True)
    snapshot2 = asyncio.run(extractor2.extract(cookie_session, tab))
    assert snapshot2.cookies == []
    assert not any(method == "Network.getCookies" for method, _ in cookie_session.calls)


def test_snapshot_from_dict_roundtrip_and_tampered_script_guard() -> None:
    guard = ReadOnlyCDPGuard()
    session = FakeCDPSession({}, guard=guard)
    try:
        asyncio.run(session.call("Runtime.evaluate", {"expression": "localStorage.setItem('x','1')"}))
    except Exception as exc:
        assert "read-only" in str(exc).lower() or "allowed" in str(exc).lower()
    else:  # pragma: no cover
        raise AssertionError("Expected read-only violation")

    snapshot = TabSnapshot.from_dict(
        {
            "snapshot_id": "roundtrip",
            "title": "T",
            "url": "https://example.com/",
            "storage": {"local_storage": {"a": "1"}, "session_storage": {}},
        }
    )
    assert snapshot.storage["local_storage"] == {"a": "1"}


def test_storage_fallback_fills_only_failed_area() -> None:
    def dom_storage(params):
        storage_id = params.get("storageId") or {}
        if storage_id.get("isLocalStorage"):
            return {"entries": [["a", "1"]]}
        raise CDPError("session storage unavailable")

    fallback_payload = json.dumps({"local_storage": {"a": "from-script"}, "session_storage": {"s": "2"}})
    session = FakeCDPSession(
        {
            "Page.getFrameTree": {"frame": {"id": "F1", "url": "https://example.com/app", "securityOrigin": "https://example.com"}},
            "DOMStorage.getDOMStorageItems": dom_storage,
            "Runtime.evaluate": {"result": {"type": "string", "value": fallback_payload}},
        }
    )
    extractor = SnapshotExtractor(
        capture_logs=False,
        include_dom=False,
        include_cookies=False,
        include_page=False,
    )
    snapshot = asyncio.run(extractor.extract(session, sample_tab()))
    assert snapshot.storage["local_storage"] == {"a": "1"}
    assert snapshot.storage["session_storage"] == {"s": "2"}
    eval_calls = [params for method, params in session.calls if method == "Runtime.evaluate"]
    assert [params["expression"] for params in eval_calls] == [SAFE_STORAGE_JS]
