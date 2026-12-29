"""Zero-mutation Chrome DevTools Protocol (CDP) client and tab discovery."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from auditbrowser_cdp.structured import (
    SAFE_ENV_AUDIT_JS,
    SAFE_INTERACTIVE_TARGETS_JS,
    SAFE_PAGE_STRUCTURE_JS,
    SAFE_PROTOTYPE_EXPRESSIONS,
    SAFE_WINDOW_GLOBALS_JS,
)

logger = logging.getLogger(__name__)

DEFAULT_ENDPOINT = "http://127.0.0.1:9222"


class CDPError(RuntimeError):
    """CDP transport or protocol error."""


class CDPReadOnlyViolation(PermissionError):
    """Raised when a non read-only CDP command or unsafe script is attempted."""


class CDPConnectionError(CDPError):
    """Browser endpoint is unreachable or returned invalid discovery data."""


def make_tab_uid(raw_id: str) -> str:
    """Return a canonical immutable tab identifier anchored to the CDP target id."""
    clean = str(raw_id or "").strip()
    if clean.startswith("cdp:"):
        return clean if len(clean) > 4 else "cdp:unknown"
    return f"cdp:{clean or 'unknown'}"


def strip_tab_uid(value: str) -> str:
    """Strip the `cdp:` prefix from a `tab_uid` when present."""
    clean = str(value or "").strip()
    if clean.startswith("cdp:"):
        return clean[4:]
    return clean


@dataclass(frozen=True)
class TabInfo:
    id: str
    type: str = "page"
    title: str = ""
    url: str = ""
    description: str = ""
    web_socket_debugger_url: str = ""
    endpoint: str = ""
    discovery_index: int = 0

    @property
    def tab_uid(self) -> str:
        return make_tab_uid(self.id)

    @property
    def domain(self) -> str:
        try:
            host = (urlsplit(self.url).hostname or "").strip().lower()
        except Exception:
            return ""
        return host[4:] if host.startswith("www.") else host

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tab_uid": self.tab_uid,
            "type": self.type,
            "title": self.title,
            "url": self.url,
            "domain": self.domain,
            "description": self.description,
            "webSocketDebuggerUrl": self.web_socket_debugger_url,
            "endpoint": self.endpoint,
            "discovery_index": self.discovery_index,
        }

    @classmethod
    def from_target(
        cls,
        target: dict[str, Any],
        *,
        endpoint: str = "",
        discovery_index: int = 0,
    ) -> TabInfo:
        return cls(
            id=str(target.get("id") or ""),
            type=str(target.get("type") or "page"),
            title=str(target.get("title") or ""),
            url=str(target.get("url") or ""),
            description=str(target.get("description") or ""),
            web_socket_debugger_url=str(target.get("webSocketDebuggerUrl") or ""),
            endpoint=endpoint,
            discovery_index=max(0, int(discovery_index or 0)),
        )


# ---------------------------------------------------------------------- endpoint validation
def normalize_endpoint(raw: str = "") -> str:
    """Validate and normalize an HTTP(S) CDP discovery endpoint (no credentials in URL)."""
    endpoint = (raw or DEFAULT_ENDPOINT).strip().rstrip("/")
    parts = urlsplit(endpoint)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(f"Invalid CDP endpoint (expected http(s)://host:port): {raw!r}")
    if parts.username or parts.password:
        raise ValueError("CDP endpoint must not contain embedded credentials.")
    return endpoint


def validate_ws_url(raw: str) -> str:
    url = (raw or "").strip()
    parts = urlsplit(url)
    if parts.scheme not in ("ws", "wss") or not parts.netloc:
        raise ValueError(f"Invalid CDP WebSocket URL: {raw!r}")
    if parts.username or parts.password:
        raise ValueError("CDP WebSocket URL must not contain embedded credentials.")
    return url


def _http_get_json(url: str, *, timeout: float = 8.0) -> Any:
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "AuditBrowser-CDP/0.1"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(8 * 1024 * 1024 + 1)
        if len(raw) > 8 * 1024 * 1024:
            raise CDPConnectionError(f"CDP discovery response too large at {url}")
        return json.loads(raw.decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        raise CDPConnectionError(f"CDP discovery HTTP {exc.code} at {url}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise CDPConnectionError(f"Cannot reach CDP endpoint {url}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise CDPConnectionError(f"Invalid JSON from CDP endpoint {url}: {exc}") from exc


def discover_tabs(endpoint: str = DEFAULT_ENDPOINT, *, timeout: float = 8.0) -> list[TabInfo]:
    """GET /json/list and return discovered browser targets (read-only HTTP call)."""
    base = normalize_endpoint(endpoint)
    payload = _http_get_json(f"{base}/json/list", timeout=timeout)
    if not isinstance(payload, list):
        raise CDPConnectionError("Unexpected /json/list payload (expected a JSON array).")
    tabs: list[TabInfo] = []
    for idx, item in enumerate(payload, start=1):
        if isinstance(item, dict) and item.get("id"):
            tabs.append(TabInfo.from_target(item, endpoint=base, discovery_index=idx))
    return tabs


def discover_version(endpoint: str = DEFAULT_ENDPOINT, *, timeout: float = 8.0) -> dict[str, Any]:
    base = normalize_endpoint(endpoint)
    payload = _http_get_json(f"{base}/json/version", timeout=timeout)
    return payload if isinstance(payload, dict) else {}


def candidate_devtools_port_files() -> list[Path]:
    """Return candidate Chromium `DevToolsActivePort` files for local profile discovery."""
    candidates: list[Path] = []
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        base = Path(local_app)
        candidates.extend(
            [
                base / "Google" / "Chrome" / "User Data" / "DevToolsActivePort",
                base / "Microsoft" / "Edge" / "User Data" / "DevToolsActivePort",
                base / "BraveSoftware" / "Brave-Browser" / "User Data" / "DevToolsActivePort",
                base / "CocCoc" / "Browser" / "User Data" / "DevToolsActivePort",
            ]
        )
    home = Path.home()
    candidates.extend(
        [
            home / ".config" / "google-chrome" / "DevToolsActivePort",
            home / ".config" / "microsoft-edge" / "DevToolsActivePort",
            home / ".config" / "BraveSoftware" / "Brave-Browser" / "DevToolsActivePort",
            home / "Library" / "Application Support" / "Google" / "Chrome" / "DevToolsActivePort",
            home / "Library" / "Application Support" / "Microsoft Edge" / "DevToolsActivePort",
            home / "Library" / "Application Support" / "BraveSoftware" / "Brave-Browser" / "DevToolsActivePort",
        ]
    )
    return candidates


def discover_local_endpoints() -> list[str]:
    """List loopback CDP endpoint candidates from env, standard port 9222, and local DevToolsActivePort files."""
    endpoints: list[str] = []
    env_endpoint = os.environ.get("AUDITBROWSER_CDP_ENDPOINT", "").strip()
    if env_endpoint:
        try:
            endpoints.append(normalize_endpoint(env_endpoint))
        except ValueError:
            pass
    ports: list[int] = []
    env_port = os.environ.get("AUDITBROWSER_CDP_PORT", "").strip()
    if env_port.isdigit() and 1024 <= int(env_port) <= 65535:
        ports.append(int(env_port))
    ports.append(9222)
    for port_file in candidate_devtools_port_files():
        try:
            if not port_file.is_file():
                continue
            lines = port_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            first_line = lines[0].strip() if lines else ""
            if first_line.isdigit():
                port_num = int(first_line)
                if 1024 <= port_num <= 65535:
                    ports.append(port_num)
        except Exception:
            continue
    for port in ports:
        endpoint = f"http://127.0.0.1:{port}"
        if endpoint not in endpoints:
            endpoints.append(endpoint)
    return endpoints


def probe_endpoint(endpoint: str, *, timeout: float = 1.5) -> dict[str, Any]:
    """Probe a CDP HTTP endpoint (`/json/version`) and return a compact reachability record."""
    result: dict[str, Any] = {"endpoint": str(endpoint or ""), "reachable": False}
    try:
        base = normalize_endpoint(endpoint)
    except ValueError as exc:
        result["error"] = str(exc)
        return result
    result["endpoint"] = base
    try:
        version = discover_version(base, timeout=timeout)
    except CDPConnectionError as exc:
        result["error"] = str(exc)
        return result
    result["reachable"] = True
    result["browser"] = str(version.get("Browser") or "")
    result["protocol_version"] = str(version.get("Protocol-Version") or "")
    result["user_agent"] = str(version.get("User-Agent") or "")
    result["v8_version"] = str(version.get("V8-Version") or "")
    result["web_socket_debugger_url"] = str(version.get("webSocketDebuggerUrl") or "")
    return result


def resolve_endpoint(endpoint: str = "", *, timeout: float = 1.5) -> str:
    """Resolve an explicit endpoint or `auto` to the first reachable local CDP endpoint."""
    raw = str(endpoint or "").strip()
    if raw and raw.casefold() != "auto":
        return normalize_endpoint(raw)
    candidates = discover_local_endpoints()
    for candidate in candidates:
        try:
            discover_version(candidate, timeout=timeout)
        except CDPConnectionError:
            continue
        return candidate
    tried = ", ".join(candidates) or "(none)"
    raise CDPConnectionError(
        f"No local Chromium CDP endpoint is reachable. Tried: {tried}. "
        "Start Chrome/Edge with --remote-debugging-port=9222 or pass --endpoint."
    )


def select_tabs_detailed(
    tabs: list[TabInfo],
    selectors: list[str] | None = None,
    *,
    strict_ambiguity: bool = False,
) -> dict[str, Any]:
    """Resolve tab selectors with stable `tab_uid` locking and ambiguity reporting."""
    pages = [tab for tab in tabs if tab.type == "page"] or list(tabs)
    if not selectors:
        return {"selected": pages, "ambiguity_warnings": [], "resolved_by": [t.tab_uid for t in pages]}

    selected: list[TabInfo] = []
    used: set[str] = set()
    ambiguity_warnings: list[dict[str, Any]] = []
    resolved_by: list[str] = []

    for raw_selector in selectors:
        selector = str(raw_selector or "").strip()
        if not selector:
            continue
        match: TabInfo | None = None
        matches: list[TabInfo] = []
        matched_how = ""

        if selector.startswith("cdp:"):
            target_uid = selector
            target_id = strip_tab_uid(selector)
            matches = [t for t in pages if t.tab_uid == target_uid or t.id == target_id]
            matched_how = "tab_uid"
        elif selector.isdigit():
            idx = int(selector) - 1
            if 0 <= idx < len(pages):
                matches = [pages[idx]]
                matched_how = "index"
        else:
            id_matches = [t for t in pages if t.id == selector]
            if id_matches:
                matches = id_matches
                matched_how = "id"
            elif selector.lower().startswith("id:"):
                raw_id = selector[3:].strip()
                matches = [t for t in pages if t.id == raw_id]
                matched_how = "id"
            elif selector.lower().startswith("domain:"):
                needle = selector[7:].strip().casefold()
                matches = [t for t in pages if needle and needle in t.domain.casefold()]
                matched_how = "domain"
            elif selector.lower().startswith("title:"):
                needle = selector[6:].strip().casefold()
                matches = [t for t in pages if needle and needle in t.title.casefold()]
                matched_how = "title"
            elif selector.lower().startswith("url:"):
                needle = selector[4:].strip().casefold()
                matches = [t for t in pages if needle and needle in t.url.casefold()]
                matched_how = "url"
            else:
                needle = selector.casefold()
                matches = [t for t in pages if needle in t.title.casefold() or needle in t.url.casefold()]
                matched_how = "substring"

        if not matches:
            raise CDPError(f"Tab selector did not match any target: {selector!r}")

        # Deduplicate matches while preserving discovery order.
        unique_matches: list[TabInfo] = []
        seen_ids: set[str] = set()
        for cand in matches:
            if cand.id not in seen_ids:
                seen_ids.add(cand.id)
                unique_matches.append(cand)

        if matched_how in ("domain", "title", "url", "substring") and len(unique_matches) > 1:
            uid_list = [t.tab_uid for t in unique_matches]
            warning = {
                "selector": selector,
                "matched_tab_uids": uid_list,
                "matched_titles": [t.title for t in unique_matches],
                "chosen_tab_uid": unique_matches[0].tab_uid,
            }
            if strict_ambiguity:
                raise CDPError(
                    f"Ambiguous tab selector {selector!r} matched {len(unique_matches)} tabs ({', '.join(uid_list)}). "
                    "Pass an exact cdp:<id> selector."
                )
            ambiguity_warnings.append(warning)

        match = unique_matches[0]
        if match.id in used:
            continue
        used.add(match.id)
        selected.append(match)
        resolved_by.append(matched_how)

    if len(selected) < 1:
        raise CDPError("No tabs selected.")
    return {"selected": selected, "ambiguity_warnings": ambiguity_warnings, "resolved_by": resolved_by}


def select_tabs(
    tabs: list[TabInfo],
    selectors: list[str] | None = None,
    *,
    strict_ambiguity: bool = False,
) -> list[TabInfo]:
    """Select tabs by `tab_uid`, 1-based index, exact id, prefixed filter, or title/url substring."""
    return select_tabs_detailed(tabs, selectors, strict_ambiguity=strict_ambiguity)["selected"]


# ---------------------------------------------------------------------- read-only guard
SAFE_STORAGE_JS = (
    "(() => { const d=(s)=>{const o={};for(let i=0;i<s.length;i++){const k=s.key(i);"
    "if(k!==null)o[k]=s.getItem(k);}return o;};"
    "return JSON.stringify({local_storage:d(window.localStorage),session_storage:d(window.sessionStorage)}); })()"
)

ALLOWED_READONLY_METHODS = frozenset(
    {
        "Accessibility.enable",
        "Accessibility.getFullAXTree",
        "Browser.getVersion",
        "Page.enable",
        "Page.getFrameTree",
        "Page.getLayoutMetrics",
        "Runtime.enable",
        "Runtime.evaluate",  # exact allowlisted read-only expressions or prototype lookups only
        "Runtime.queryObjects",
        "Runtime.getProperties",
        "Runtime.releaseObjectGroup",
        "Log.enable",
        "Network.enable",
        "Network.getCookies",
        "Storage.getCookies",
        "DOMStorage.enable",
        "DOMStorage.getDOMStorageItems",
        "DOMSnapshot.captureSnapshot",
        "DOM.getDocument",
        "DOM.describeNode",
        "Target.getTargets",
        "SystemInfo.getProcessInfo",
    }
)

SAFE_READONLY_EXPRESSIONS = frozenset(
    {
        SAFE_STORAGE_JS,
        SAFE_PAGE_STRUCTURE_JS,
        SAFE_ENV_AUDIT_JS,
        SAFE_WINDOW_GLOBALS_JS,
        SAFE_INTERACTIVE_TARGETS_JS,
    }
)
SAFE_READONLY_OBJECT_GROUP = "auditbrowser-ro"

# Explicitly enumerated mutation / input / lifecycle methods so error messages are useful.
FORBIDDEN_METHODS = frozenset(
    {
        "Page.addScriptToEvaluateOnNewDocument",
        "Page.navigate",
        "Page.reload",
        "Page.captureScreenshot",
        "Page.handleJavaScriptDialog",
        "Runtime.callFunctionOn",
        "Runtime.compileScript",
        "Runtime.runScript",
        "Runtime.terminateExecution",
        "Input.dispatchMouseEvent",
        "Input.dispatchKeyEvent",
        "Input.insertText",
        "DOM.setAttributeValue",
        "DOM.setNodeValue",
        "DOM.removeNode",
        "DOM.focus",
        "DOM.highlightNode",
        "DOMStorage.setDOMStorageItem",
        "DOMStorage.removeDOMStorageItem",
        "DOMStorage.clear",
        "Network.setCookie",
        "Network.deleteCookies",
        "Network.clearBrowserCookies",
        "Network.clearBrowserCache",
        "Storage.setCookies",
        "Storage.clearCookies",
        "Storage.clearDataForOrigin",
        "Target.createTarget",
        "Target.closeTarget",
        "Target.activateTarget",
        "Browser.close",
        "Emulation.setDeviceMetricsOverride",
        "Fetch.enable",
    }
)


class ReadOnlyCDPGuard:
    """Central allowlist enforcing zero-mutation CDP observation."""

    def __init__(self) -> None:
        self.dispatched_methods: list[str] = []

    def validate(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        clean_method = str(method or "").strip()
        clean_params = dict(params or {})
        if clean_method in FORBIDDEN_METHODS:
            raise CDPReadOnlyViolation(f"CDP method is mutating and forbidden in read-only mode: {clean_method}")
        if clean_method not in ALLOWED_READONLY_METHODS:
            raise CDPReadOnlyViolation(f"CDP method is not allowlisted for read-only auditing: {clean_method}")
        if clean_method == "Runtime.evaluate":
            expression = str(clean_params.get("expression") or "").strip()
            if clean_params.get("userGesture") or clean_params.get("awaitPromise"):
                raise CDPReadOnlyViolation("Runtime.evaluate must not request userGesture or awaitPromise.")
            if expression in SAFE_READONLY_EXPRESSIONS:
                clean_params = {"expression": expression, "returnByValue": True, "awaitPromise": False}
            elif expression in SAFE_PROTOTYPE_EXPRESSIONS and clean_params.get("returnByValue") is False:
                clean_params = {
                    "expression": expression,
                    "returnByValue": False,
                    "awaitPromise": False,
                    "objectGroup": SAFE_READONLY_OBJECT_GROUP,
                    "silent": True,
                }
            else:
                raise CDPReadOnlyViolation("Runtime.evaluate is only allowed for exact built-in read-only expressions.")
        elif clean_method == "Runtime.queryObjects":
            proto_id = str(clean_params.get("prototypeObjectId") or "").strip()
            if not proto_id:
                raise CDPReadOnlyViolation("Runtime.queryObjects requires a non-empty prototypeObjectId.")
            clean_params = {"prototypeObjectId": proto_id, "objectGroup": SAFE_READONLY_OBJECT_GROUP}
        elif clean_method == "Runtime.getProperties":
            object_id = str(clean_params.get("objectId") or "").strip()
            if not object_id:
                raise CDPReadOnlyViolation("Runtime.getProperties requires a non-empty objectId.")
            clean_params = {
                "objectId": object_id,
                "ownProperties": True,
                "accessorPropertiesOnly": False,
                "generatePreview": True,
            }
        elif clean_method == "Runtime.releaseObjectGroup":
            clean_params = {"objectGroup": SAFE_READONLY_OBJECT_GROUP}
        self.dispatched_methods.append(clean_method)
        return clean_params

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for method in self.dispatched_methods:
            counts[method] = counts.get(method, 0) + 1
        return {
            "zero_mutation_guard": True,
            "allowed_method_count": len(ALLOWED_READONLY_METHODS),
            "dispatched_methods": sorted(counts.items()),
        }


# ---------------------------------------------------------------------- transport protocol / WebSocket client
class CDPSession(Protocol):
    async def call(self, method: str, params: dict[str, Any] | None = None, *, timeout: float | None = None) -> dict[str, Any]: ...

    def add_event_listener(self, callback: Callable[[str, dict[str, Any]], None]) -> None: ...

    async def aclose(self) -> None: ...


@dataclass
class RawEvent:
    method: str
    params: dict[str, Any]
    received_at: float = field(default_factory=time.time)


class WebSocketCDPSession:
    """Async CDP session over one WebSocket, protected by ReadOnlyCDPGuard."""

    def __init__(
        self,
        ws_url: str,
        *,
        timeout: float = 20.0,
        max_events: int = 20000,
        guard: ReadOnlyCDPGuard | None = None,
        connection: Any | None = None,
    ) -> None:
        self.ws_url = validate_ws_url(ws_url)
        self.timeout = max(1.0, float(timeout))
        self.max_events = max(100, int(max_events))
        self.guard = guard or ReadOnlyCDPGuard()
        self._connection = connection
        self._recv_task: asyncio.Task[None] | None = None
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._next_id = 0
        self._events: list[RawEvent] = []
        self._listeners: list[Callable[[str, dict[str, Any]], None]] = []
        self._send_lock = asyncio.Lock()
        self._closed = False
        self._ready = False
        self.ws_connections_opened = 0

    async def connect(self) -> WebSocketCDPSession:
        if self._ready:
            return self
        if self._connection is None:
            try:
                import websockets  # type: ignore
            except Exception as exc:  # pragma: no cover - dependency installed in package
                raise CDPError(f"websockets package is required for live CDP: {exc}") from exc
            self._connection = await websockets.connect(
                self.ws_url,
                max_size=32 * 1024 * 1024,
                open_timeout=self.timeout,
                ping_interval=None,
            )
            self.ws_connections_opened += 1
        self._closed = False
        self._ready = True
        self._recv_task = asyncio.create_task(self._recv_loop())
        return self

    def _fail_pending(self, message: str) -> None:
        for future in list(self._pending.values()):
            if not future.done():
                future.set_exception(CDPError(message))
        self._pending.clear()

    async def _recv_loop(self) -> None:
        try:
            async for message in self._connection:
                if isinstance(message, bytes):
                    message = message.decode("utf-8", errors="replace")
                try:
                    payload = json.loads(message)
                except json.JSONDecodeError:
                    continue
                if not isinstance(payload, dict):
                    continue
                if "id" in payload:
                    try:
                        response_id = int(payload["id"])
                    except (TypeError, ValueError):
                        continue
                    future = self._pending.pop(response_id, None)
                    if future is not None and not future.done():
                        if "error" in payload:
                            future.set_exception(CDPError(str(payload.get("error"))))
                        else:
                            result = payload.get("result")
                            future.set_result(result if isinstance(result, dict) else {"value": result})
                elif "method" in payload:
                    method = str(payload.get("method") or "")
                    params = payload.get("params") if isinstance(payload.get("params"), dict) else {}
                    if len(self._events) < self.max_events:
                        self._events.append(RawEvent(method=method, params=params))
                    for listener in list(self._listeners):
                        try:
                            listener(method, params)
                        except Exception:
                            logger.debug("CDP event listener failed", exc_info=True)
        except Exception as exc:
            if not self._closed:
                logger.debug("CDP receive loop ended: %s", exc)
                self._fail_pending(f"CDP connection closed: {exc}")
        else:
            if not self._closed:
                self._fail_pending("CDP connection closed unexpectedly.")

    async def call(self, method: str, params: dict[str, Any] | None = None, *, timeout: float | None = None) -> dict[str, Any]:
        clean_params = self.guard.validate(method, params)
        if not self._ready:
            await self.connect()
        loop = asyncio.get_running_loop()
        request_id = self._next_id + 1
        self._next_id = request_id
        future: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[request_id] = future
        message = json.dumps({"id": request_id, "method": method, "params": clean_params})
        try:
            async with self._send_lock:
                await self._connection.send(message)
        except Exception as exc:
            self._pending.pop(request_id, None)
            raise CDPError(f"Failed to send CDP command {method}: {exc}") from exc
        try:
            return await asyncio.wait_for(future, timeout=timeout or self.timeout)
        except (asyncio.TimeoutError, TimeoutError) as exc:
            self._pending.pop(request_id, None)
            raise CDPError(f"CDP command timed out: {method}") from exc
        except asyncio.CancelledError:
            self._pending.pop(request_id, None)
            raise

    def add_event_listener(self, callback: Callable[[str, dict[str, Any]], None]) -> None:
        self._listeners.append(callback)

    def events_since(self, index: int) -> list[RawEvent]:
        return list(self._events[max(0, index) :])

    @property
    def event_count(self) -> int:
        return len(self._events)

    async def aclose(self) -> None:
        self._closed = True
        if self._recv_task is not None:
            self._recv_task.cancel()
            try:
                await self._recv_task
            except (asyncio.CancelledError, Exception):
                pass
            self._recv_task = None
        if self._connection is not None:
            try:
                close = getattr(self._connection, "close", None)
                if close is not None:
                    result = close()
                    if asyncio.iscoroutine(result):
                        await result
            except Exception:
                pass
        self._connection = None
        self._ready = False
        for future in list(self._pending.values()):
            if not future.done():
                future.set_exception(CDPError("CDP session closed"))
        self._pending.clear()

    async def __aenter__(self) -> WebSocketCDPSession:
        await self.connect()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()
