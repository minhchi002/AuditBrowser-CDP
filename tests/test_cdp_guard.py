from __future__ import annotations

import pytest

from auditbrowser_cdp.cdp import (
    ALLOWED_READONLY_METHODS,
    SAFE_STORAGE_JS,
    CDPReadOnlyViolation,
    ReadOnlyCDPGuard,
    TabInfo,
    normalize_endpoint,
    select_tabs,
    validate_ws_url,
)
from auditbrowser_cdp.redaction import Redactor


def test_readonly_guard_allows_safe_commands() -> None:
    guard = ReadOnlyCDPGuard()
    assert guard.validate("DOMSnapshot.captureSnapshot", {"computedStyles": []}) == {"computedStyles": []}
    params = guard.validate("Runtime.evaluate", {"expression": SAFE_STORAGE_JS})
    assert params == {"expression": SAFE_STORAGE_JS, "returnByValue": True, "awaitPromise": False}
    assert "DOMSnapshot.captureSnapshot" in ALLOWED_READONLY_METHODS
    assert any(item[0] == "Runtime.evaluate" for item in guard.summary()["dispatched_methods"])


@pytest.mark.parametrize(
    "method",
    [
        "Page.navigate",
        "Input.dispatchMouseEvent",
        "DOM.setAttributeValue",
        "DOMStorage.setDOMStorageItem",
        "Network.setCookie",
        "Runtime.callFunctionOn",
        "Target.closeTarget",
        "Browser.close",
        "Fetch.enable",
        "MadeUp.method",
    ],
)
def test_readonly_guard_rejects_mutating_or_unknown_commands(method: str) -> None:
    guard = ReadOnlyCDPGuard()
    with pytest.raises(CDPReadOnlyViolation):
        guard.validate(method, {})


def test_readonly_evaluate_rejects_arbitrary_scripts() -> None:
    guard = ReadOnlyCDPGuard()
    for expression in (
        "localStorage.setItem('a','b')",
        "document.body.innerHTML = ''",
        f"{SAFE_STORAGE_JS} + 'x'",
        "function(){fetch('https://evil')}()",
    ):
        with pytest.raises(CDPReadOnlyViolation):
            guard.validate("Runtime.evaluate", {"expression": expression})


def test_websocket_session_framing_and_guard() -> None:
    import asyncio
    import json

    class FakeWS:
        def __init__(self) -> None:
            self.queue: asyncio.Queue[str | None] = asyncio.Queue()
            self.sent: list[dict] = []
            self.closed = False

        async def send(self, message: str) -> None:
            payload = json.loads(message)
            self.sent.append(payload)
            if payload.get("method") == "Browser.getVersion":
                await self.queue.put(json.dumps({"id": payload["id"], "result": {"product": "Chrome/Test"}}))
            elif payload.get("method") == "Runtime.enable":
                await self.queue.put(json.dumps({"method": "Runtime.consoleAPICalled", "params": {"type": "log", "args": []}}))
                await self.queue.put(json.dumps({"id": payload["id"], "result": {}}))

        def __aiter__(self):
            return self

        async def __anext__(self):
            item = await self.queue.get()
            if item is None:
                raise StopAsyncIteration
            return item

        async def close(self) -> None:
            self.closed = True
            await self.queue.put(None)

    from auditbrowser_cdp.cdp import WebSocketCDPSession

    async def scenario() -> None:
        ws = FakeWS()
        session = WebSocketCDPSession("ws://127.0.0.1:9222/devtools/page/x", connection=ws, timeout=5)
        events: list[str] = []
        session.add_event_listener(lambda method, _params: events.append(method))
        await session.connect()
        version = await session.call("Browser.getVersion")
        assert version["product"] == "Chrome/Test"
        await session.call("Runtime.enable")
        await asyncio.sleep(0.05)
        assert events == ["Runtime.consoleAPICalled"]
        assert len(ws.sent) == 2
        try:
            await session.call("Page.navigate", {"url": "https://example.com"})
        except CDPReadOnlyViolation:
            pass
        else:  # pragma: no cover
            raise AssertionError("Expected CDPReadOnlyViolation")
        assert len(ws.sent) == 2  # blocked before send
        await session.aclose()
        assert ws.closed is True

    asyncio.run(scenario())


def test_endpoint_and_ws_validation() -> None:
    assert normalize_endpoint("http://127.0.0.1:9222/") == "http://127.0.0.1:9222"
    assert normalize_endpoint("https://localhost:9222") == "https://localhost:9222"
    with pytest.raises(ValueError):
        normalize_endpoint("file:///etc/passwd")
    with pytest.raises(ValueError):
        normalize_endpoint("http://user:pass@127.0.0.1:9222")
    assert validate_ws_url("ws://127.0.0.1:9222/devtools/page/x").startswith("ws://")
    with pytest.raises(ValueError):
        validate_ws_url("http://127.0.0.1:9222")


def test_select_tabs_by_index_id_and_title() -> None:
    tabs = [
        TabInfo(id="a", title="Login", url="https://a.test/login", type="page"),
        TabInfo(id="b", title="Cart", url="https://b.test/cart", type="page"),
        TabInfo(id="s", title="Worker", url="https://s.test/sw.js", type="service_worker"),
    ]
    assert [t.id for t in select_tabs(tabs, ["1"])] == ["a"]
    assert [t.id for t in select_tabs(tabs, ["b"])] == ["b"]
    assert [t.id for t in select_tabs(tabs, ["cart"])] == ["b"]
    assert [t.id for t in select_tabs(tabs, None)] == ["a", "b"]
    from auditbrowser_cdp.cdp import CDPError

    with pytest.raises(CDPError):
        select_tabs(tabs, ["does-not-exist"])


def test_redactor_scrubs_secrets_pii_and_preserves_digest_consistency() -> None:
    redactor = Redactor(enabled=True)
    fake_key = "sk-" + "proj-" + "1234567890abcdefghijkl"
    text = (
        f"Bearer abcdefghijklmnop Basic dXNlcjpwYXNz token=supersecret password=hunter2 "
        f"email a@b.com key {fake_key} card 4111 1111 1111 1111"
    )
    cleaned = redactor.scrub_text(text)
    for raw in ("abcdefghijklmnop", "dXNlcjpwYXNz", "supersecret", "hunter2", "a@b.com", fake_key, "4111 1111 1111 1111"):
        assert raw not in cleaned
    assert "[REDACTED_EMAIL]" in cleaned
    assert "[REDACTED]" in cleaned
    assert "[REDACTED_CARD]" in cleaned
    assert "Basic [REDACTED]" in cleaned

    url = "https://user:pass@example.com/path?token=abc123&q=hello%20world&api_key=zzz"
    scrubbed_url = redactor.scrub_url(url)
    assert "user:pass" not in scrubbed_url
    assert "abc123" not in scrubbed_url
    assert "zzz" not in scrubbed_url
    assert "token=%5BREDACTED" in scrubbed_url
    assert "q=hello+world" in scrubbed_url

    digest_a = redactor.mask_value("same-secret")
    digest_b = redactor.mask_value("same-secret")
    digest_c = redactor.mask_value("different-secret")
    assert digest_a == digest_b
    assert digest_a != digest_c
    assert "same-secret" not in digest_a

    cookie = redactor.scrub_cookie({"name": "sessionid", "value": "raw-cookie-secret", "domain": "example.com", "path": "/"})
    assert cookie["value"].startswith("[REDACTED:sha256:")
    assert cookie["value_redacted"] is True
    assert "raw-cookie-secret" not in str(cookie)

    storage = redactor.scrub_storage_items({"token": "abc-secret", "theme": "dark", "email": "x@y.com"})
    assert storage["token"].startswith("[REDACTED:sha256:")
    assert storage["theme"] == "dark"
    assert storage["email"] == "[REDACTED_EMAIL]"

    attrs = redactor.scrub_attributes("input", {"type": "password", "value": "my-password", "placeholder": "Password"})
    assert attrs["value"] == "[REDACTED_PASSWORD_FIELD]"
    assert "my-password" not in str(attrs)
    raw = Redactor(enabled=False)
    assert raw.scrub_text("password=hunter2") == "password=hunter2"


def test_websocket_close_rejects_pending_call_without_hanging() -> None:
    import asyncio
    import json

    class ClosingWS:
        def __init__(self) -> None:
            self.queue: asyncio.Queue[str | None] = asyncio.Queue()
            self.closed = False

        async def send(self, message: str) -> None:
            payload = json.loads(message)
            if payload.get("method") == "Browser.getVersion":
                # Simulate the socket ending without ever answering the command.
                await self.queue.put(None)

        def __aiter__(self):
            return self

        async def __anext__(self):
            item = await self.queue.get()
            if item is None:
                raise StopAsyncIteration
            return item

        async def close(self) -> None:
            self.closed = True

    from auditbrowser_cdp.cdp import CDPError, WebSocketCDPSession

    async def scenario() -> None:
        session = WebSocketCDPSession("ws://127.0.0.1:9222/devtools/page/x", connection=ClosingWS(), timeout=5)
        await session.connect()
        try:
            await session.call("Browser.getVersion")
        except CDPError as exc:
            assert "closed" in str(exc).lower()
        else:  # pragma: no cover
            raise AssertionError("Expected CDPError when socket closes mid-command")
        await session.aclose()

    asyncio.run(asyncio.wait_for(scenario(), timeout=2.0))
