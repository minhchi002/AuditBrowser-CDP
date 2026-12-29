"""CDP tab snapshot extraction, normalization, and log collection (read-only)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from auditbrowser_cdp.cdp import (
    CDPError,
    CDPSession,
    TabInfo,
    WebSocketCDPSession,
    discover_tabs,
    select_tabs_detailed,
)
from auditbrowser_cdp.redaction import Redactor
from auditbrowser_cdp.structured import (
    SAFE_PAGE_STRUCTURE_JS,
    detect_page_drift,
    normalize_page_structure,
    page_fingerprint,
    summarize_accessibility,
)

SCHEMA_VERSION = 1
_WS_RE = re.compile(r"\s+")

# Accessible WCAG AA color tokens differentiating concurrent tabs in reports and matrices.
TAB_PALETTE: tuple[dict[str, str], ...] = (
    {"accent": "#2563eb", "badge_bg": "#dbeafe", "badge_fg": "#1e40af"},
    {"accent": "#7c3aed", "badge_bg": "#ede9fe", "badge_fg": "#5b21b6"},
    {"accent": "#d97706", "badge_bg": "#fef3c7", "badge_fg": "#92400e"},
    {"accent": "#059669", "badge_bg": "#d1fae5", "badge_fg": "#065f46"},
    {"accent": "#e11d48", "badge_bg": "#ffe4e6", "badge_fg": "#9f1239"},
    {"accent": "#0284c7", "badge_bg": "#e0f2fe", "badge_fg": "#075985"},
)


def get_tab_palette(index: int) -> dict[str, str]:
    """Return WCAG AA color tokens for a 0-based tab column index."""
    return dict(TAB_PALETTE[int(index) % len(TAB_PALETTE)])


def get_tab_short_label(index: int) -> str:
    """Return a short column label (`Tab A` .. `Tab Z`, `Tab 27`, ...)."""
    idx = max(0, int(index))
    if idx < 26:
        return f"Tab {chr(ord('A') + idx)}"
    return f"Tab {idx + 1}"


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


@dataclass
class DOMNode:
    path: str = ""
    tag: str = ""
    attributes: dict[str, str] = field(default_factory=dict)
    text: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "tag": self.tag, "attributes": dict(sorted(self.attributes.items())), "text": self.text}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DOMNode:
        attrs = data.get("attributes") if isinstance(data.get("attributes"), dict) else {}
        return cls(
            path=str(data.get("path") or ""),
            tag=str(data.get("tag") or ""),
            attributes={str(k): str(v) for k, v in attrs.items()},
            text=str(data.get("text") or ""),
        )


@dataclass
class CookieRecord:
    name: str = ""
    domain: str = ""
    path: str = ""
    value: str = ""
    secure: bool = False
    http_only: bool = False
    session: bool = False
    same_site: str = ""
    expires: float = 0.0
    value_redacted: bool = False

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.domain, self.path, self.name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "domain": self.domain,
            "path": self.path,
            "value": self.value,
            "secure": self.secure,
            "httpOnly": self.http_only,
            "session": self.session,
            "sameSite": self.same_site,
            "expires": self.expires,
            "value_redacted": self.value_redacted,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CookieRecord:
        return cls(
            name=str(data.get("name") or ""),
            domain=str(data.get("domain") or ""),
            path=str(data.get("path") or ""),
            value=str(data.get("value") or ""),
            secure=bool(data.get("secure", False)),
            http_only=bool(data.get("httpOnly", False)),
            session=bool(data.get("session", False)),
            same_site=str(data.get("sameSite") or ""),
            expires=float(data.get("expires") or 0.0),
            value_redacted=bool(data.get("value_redacted", False)),
        )


@dataclass
class NetworkRecord:
    request_id: str = ""
    method: str = ""
    url: str = ""
    status: int | None = None
    mime_type: str = ""
    resource_type: str = ""
    failed: bool = False
    error_text: str = ""
    timestamp: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "mime_type": self.mime_type,
            "resource_type": self.resource_type,
            "failed": self.failed,
            "error_text": self.error_text,
            "timestamp": self.timestamp,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> NetworkRecord:
        status = data.get("status")
        return cls(
            request_id=str(data.get("request_id") or ""),
            method=str(data.get("method") or ""),
            url=str(data.get("url") or ""),
            status=int(status) if status is not None else None,
            mime_type=str(data.get("mime_type") or ""),
            resource_type=str(data.get("resource_type") or ""),
            failed=bool(data.get("failed", False)),
            error_text=str(data.get("error_text") or ""),
            timestamp=float(data.get("timestamp") or 0.0),
        )


@dataclass
class ConsoleRecord:
    source: str = "console"
    level: str = ""
    text: str = ""
    url: str = ""
    line: int = 0
    timestamp: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "level": self.level,
            "text": self.text,
            "url": self.url,
            "line": self.line,
            "timestamp": self.timestamp,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ConsoleRecord:
        return cls(
            source=str(data.get("source") or "console"),
            level=str(data.get("level") or ""),
            text=str(data.get("text") or ""),
            url=str(data.get("url") or ""),
            line=int(data.get("line") or 0),
            timestamp=float(data.get("timestamp") or 0.0),
        )


@dataclass
class TabSnapshot:
    schema_version: int = SCHEMA_VERSION
    snapshot_id: str = ""
    captured_at: float = field(default_factory=time.time)
    endpoint: str = ""
    tab_id: str = ""
    title: str = ""
    url: str = ""
    dom: list[DOMNode] = field(default_factory=list)
    storage: dict[str, dict[str, str]] = field(
        default_factory=lambda: {"local_storage": {}, "session_storage": {}}
    )
    cookies: list[CookieRecord] = field(default_factory=list)
    network: list[NetworkRecord] = field(default_factory=list)
    console: list[ConsoleRecord] = field(default_factory=list)
    page: dict[str, Any] = field(default_factory=dict)
    raw_events: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    capture: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "snapshot_id": self.snapshot_id,
            "captured_at": self.captured_at,
            "endpoint": self.endpoint,
            "tab_id": self.tab_id,
            "title": self.title,
            "url": self.url,
            "dom": [node.to_dict() for node in self.dom],
            "storage": {
                "local_storage": dict(sorted(self.storage.get("local_storage", {}).items())),
                "session_storage": dict(sorted(self.storage.get("session_storage", {}).items())),
            },
            "cookies": [cookie.to_dict() for cookie in self.cookies],
            "network": [record.to_dict() for record in self.network],
            "console": [record.to_dict() for record in self.console],
            "page": dict(self.page),
            "raw_events": list(self.raw_events),
            "metadata": dict(self.metadata),
            "capture": dict(self.capture),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TabSnapshot:
        storage_raw = data.get("storage") if isinstance(data.get("storage"), dict) else {}
        storage = {
            "local_storage": {str(k): str(v) for k, v in (storage_raw.get("local_storage") or {}).items()},
            "session_storage": {str(k): str(v) for k, v in (storage_raw.get("session_storage") or {}).items()},
        }
        return cls(
            schema_version=int(data.get("schema_version") or SCHEMA_VERSION),
            snapshot_id=str(data.get("snapshot_id") or ""),
            captured_at=float(data.get("captured_at") or 0.0),
            endpoint=str(data.get("endpoint") or ""),
            tab_id=str(data.get("tab_id") or ""),
            title=str(data.get("title") or ""),
            url=str(data.get("url") or ""),
            dom=[DOMNode.from_dict(n) for n in (data.get("dom") or []) if isinstance(n, dict)],
            storage=storage,
            cookies=[CookieRecord.from_dict(c) for c in (data.get("cookies") or []) if isinstance(c, dict)],
            network=[NetworkRecord.from_dict(n) for n in (data.get("network") or []) if isinstance(n, dict)],
            console=[ConsoleRecord.from_dict(c) for c in (data.get("console") or []) if isinstance(c, dict)],
            page=dict(data.get("page") or {}) if isinstance(data.get("page"), dict) else {},
            raw_events=[e for e in (data.get("raw_events") or []) if isinstance(e, dict)],
            metadata=dict(data.get("metadata") or {}),
            capture=dict(data.get("capture") or {}),
        )

    def content_digest(self) -> str:
        """Stable SHA-256 of observable content excluding capture identifiers/timing."""
        content = self.to_dict()
        for key in ("snapshot_id", "captured_at", "capture", "raw_events"):
            content.pop(key, None)
        return sha256_hex(canonical_json(content))


# ---------------------------------------------------------------------- normalization
class SnapshotNormalizer:
    def __init__(
        self,
        *,
        redactor: Redactor | None = None,
        max_dom_nodes: int = 5000,
        max_text_length: int = 600,
        ignored_attributes: tuple[str, ...] | list[str] = (),
    ) -> None:
        self.redactor = redactor or Redactor()
        self.max_dom_nodes = max(1, int(max_dom_nodes))
        self.max_text_length = max(40, int(max_text_length))
        self.ignored_attributes = frozenset(str(a).casefold() for a in ignored_attributes)

    def normalize_url(self, raw_url: str) -> str:
        url = str(raw_url or "").strip()
        if not url:
            return ""
        try:
            parts = urlsplit(url)
            scheme = parts.scheme.lower()
            host = (parts.hostname or "").lower()
            if not scheme or not host:
                return self.redactor.scrub_url(url)
            port = parts.port
            default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
            netloc = host if (not port or default_port) else f"{host}:{port}"
            path = parts.path or "/"
            if path != "/" and path.endswith("/"):
                path = path.rstrip("/") or "/"
            query_pairs = sorted(parse_qsl(parts.query, keep_blank_values=True), key=lambda kv: (kv[0], kv[1]))
            query = urlencode(query_pairs, doseq=True)
            normalized = urlunsplit((scheme, netloc, path, query, ""))
            return self.redactor.scrub_url(normalized)
        except Exception:
            return self.redactor.scrub_url(url)

    def normalize_text(self, text: Any) -> str:
        raw = str(text or "")
        raw = raw.replace("\u200b", "").replace("\ufeff", "").replace("\xa0", " ")
        raw = _WS_RE.sub(" ", raw).strip()
        return self.redactor.scrub_text(raw, max_len=self.max_text_length)

    def normalize_attributes(self, tag: str, attrs: dict[str, str]) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for key, value in attrs.items():
            key_text = str(key)
            if key_text.casefold() in self.ignored_attributes:
                continue
            cleaned[key_text] = _WS_RE.sub(" ", str(value or "")).strip()
        return self.redactor.scrub_attributes(tag, cleaned)

    def normalize_dom_flat(self, nodes: list[DOMNode]) -> list[DOMNode]:
        out: list[DOMNode] = []
        for node in sorted(nodes, key=lambda n: n.path):
            tag = str(node.tag or "").casefold()
            attributes = self.normalize_attributes(tag, node.attributes)
            text = self.normalize_text(node.text) if node.text else ""
            out.append(DOMNode(path=node.path, tag=tag, attributes=attributes, text=text))
            if len(out) >= self.max_dom_nodes:
                break
        return out

    def parse_dom_snapshot(self, payload: dict[str, Any]) -> list[DOMNode]:
        """Convert DOMSnapshot.captureSnapshot result into deterministic flat DOMNodes."""
        strings_raw = payload.get("strings") if isinstance(payload.get("strings"), list) else []
        strings = [str(s) for s in strings_raw]

        def text_at(index: Any) -> str:
            try:
                idx = int(index)
            except (TypeError, ValueError):
                return ""
            return strings[idx] if 0 <= idx < len(strings) else ""

        documents = payload.get("documents") if isinstance(payload.get("documents"), list) else []
        nodes_out: list[DOMNode] = []
        for doc_idx, document in enumerate(documents):
            if isinstance(document, dict):
                nodes_out.extend(self._parse_dom_document(doc_idx, document, text_at))
        return sorted(nodes_out, key=lambda n: n.path)[: self.max_dom_nodes]

    def _parse_dom_document(self, doc_idx: int, document: dict[str, Any], text_at: Any) -> list[DOMNode]:
        nodes = document.get("nodes") if isinstance(document.get("nodes"), dict) else {}
        parent_index = nodes.get("parentIndex") if isinstance(nodes.get("parentIndex"), list) else []
        node_type = nodes.get("nodeType") if isinstance(nodes.get("nodeType"), list) else []
        node_name = nodes.get("nodeName") if isinstance(nodes.get("nodeName"), list) else []
        node_value = nodes.get("nodeValue") if isinstance(nodes.get("nodeValue"), list) else []
        attributes = nodes.get("attributes") if isinstance(nodes.get("attributes"), list) else []
        count = min(len(parent_index), len(node_type), len(node_name), len(node_value))
        children: dict[int, list[int]] = {}
        roots: list[int] = []
        for idx in range(count):
            try:
                parent = int(parent_index[idx])
            except (TypeError, ValueError):
                parent = -1
            if 0 <= parent < count and parent != idx:
                children.setdefault(parent, []).append(idx)
            else:
                roots.append(idx)
        sibling_counts: dict[tuple[str, str], int] = {}
        nodes_out: list[DOMNode] = []
        visited: set[int] = set()

        def walk(idx: int, parent_path: str, depth: int = 0) -> None:
            if idx in visited or depth > 400 or len(nodes_out) >= self.max_dom_nodes:
                return
            visited.add(idx)
            try:
                ntype = int(node_type[idx])
            except (TypeError, ValueError):
                ntype = 0
            if ntype in (9, 10, 11):  # document / doctype / fragment: transparent container
                for child in children.get(idx, []):
                    walk(child, parent_path, depth + 1)
                return
            if ntype == 1:  # element
                tag = text_at(node_name[idx]).strip().casefold() or "#element"
                key = (parent_path, tag)
                ordinal = sibling_counts.get(key, 0) + 1
                sibling_counts[key] = ordinal
                path = f"{parent_path}/{tag}[{ordinal}]"
                attrs: dict[str, str] = {}
                raw_attrs = attributes[idx] if idx < len(attributes) and isinstance(attributes[idx], list) else []
                for pair_idx in range(0, len(raw_attrs) - 1, 2):
                    attr_name = text_at(raw_attrs[pair_idx]).strip()
                    attr_value = text_at(raw_attrs[pair_idx + 1])
                    if attr_name:
                        attrs[attr_name] = attr_value
                # Element nodeValue is not meaningful text in DOMSnapshot; text lives in child text nodes.
                nodes_out.append(
                    DOMNode(
                        path=path,
                        tag=tag,
                        attributes=self.normalize_attributes(tag, attrs),
                        text="",
                    )
                )
                if tag not in ("script", "style", "noscript", "template"):
                    # Inline code/style blocks are noisy and may contain secrets; keep the element shell only.
                    for child in children.get(idx, []):
                        walk(child, path, depth + 1)
                return
            if ntype == 3:  # text
                cleaned = self.normalize_text(text_at(node_value[idx]))
                if not cleaned:
                    return
                key = (parent_path, "#text")
                ordinal = sibling_counts.get(key, 0) + 1
                sibling_counts[key] = ordinal
                nodes_out.append(
                    DOMNode(path=f"{parent_path}/#text[{ordinal}]", tag="#text", attributes={}, text=cleaned)
                )
                return
            if ntype == 8:  # comment
                cleaned = self.normalize_text(text_at(node_value[idx]))
                if not cleaned:
                    return
                key = (parent_path, "#comment")
                ordinal = sibling_counts.get(key, 0) + 1
                sibling_counts[key] = ordinal
                nodes_out.append(
                    DOMNode(path=f"{parent_path}/#comment[{ordinal}]", tag="#comment", attributes={}, text=cleaned)
                )

        path_root = f"doc{doc_idx}"
        for root in roots:
            walk(root, path_root)
        return nodes_out

    def normalize_storage(self, raw_storage: dict[str, Any] | None) -> dict[str, dict[str, str]]:
        raw = raw_storage if isinstance(raw_storage, dict) else {}
        return {
            "local_storage": self.redactor.scrub_storage_items(
                {str(k): str(v) for k, v in (raw.get("local_storage") or {}).items()}
            ),
            "session_storage": self.redactor.scrub_storage_items(
                {str(k): str(v) for k, v in (raw.get("session_storage") or {}).items()}
            ),
        }

    def normalize_cookies(self, raw_cookies: list[dict[str, Any]]) -> list[CookieRecord]:
        records: list[CookieRecord] = []
        for raw in raw_cookies or []:
            if not isinstance(raw, dict):
                continue
            scrubbed = self.redactor.scrub_cookie(raw)
            records.append(
                CookieRecord(
                    name=str(scrubbed.get("name") or ""),
                    domain=str(scrubbed.get("domain") or ""),
                    path=str(scrubbed.get("path") or "/"),
                    value=str(scrubbed.get("value") or ""),
                    secure=bool(scrubbed.get("secure", False)),
                    http_only=bool(scrubbed.get("httpOnly", False)),
                    session=bool(scrubbed.get("session", False)),
                    same_site=str(scrubbed.get("sameSite") or ""),
                    expires=float(scrubbed.get("expires") or 0.0),
                    value_redacted=bool(scrubbed.get("value_redacted", False)),
                )
            )
        records.sort(key=lambda c: c.key)
        return records


# ---------------------------------------------------------------------- log collection
class LogCollector:
    """Collects sanitized Network / Runtime.console / Log events from CDP event callbacks."""

    def __init__(self, redactor: Redactor, *, max_raw_events: int = 5000) -> None:
        self.redactor = redactor
        self.max_raw_events = max(10, int(max_raw_events))
        self.pending: dict[str, NetworkRecord] = {}
        self.completed_network: list[NetworkRecord] = []
        self.console: list[ConsoleRecord] = []
        self.raw_events: list[dict[str, Any]] = []
        self.ignored_event_count = 0

    def _append_raw(self, method: str, params: dict[str, Any]) -> None:
        if len(self.raw_events) >= self.max_raw_events:
            self.ignored_event_count += 1
            return
        self.raw_events.append({"method": method, "params": params, "time": round(time.time(), 6)})

    def _remote_arg_text(self, arg: Any) -> str:
        if not isinstance(arg, dict):
            return self.redactor.scrub_text(arg, max_len=300)
        value = arg.get("value")
        if value is not None:
            return self.redactor.scrub_text(value, max_len=300)
        description = arg.get("description")
        if description is not None:
            return self.redactor.scrub_text(description, max_len=300)
        return str(arg.get("type") or "")

    def handle_event(self, method: str, params: dict[str, Any]) -> None:
        if method == "Network.requestWillBeSent":
            request = params.get("request") if isinstance(params.get("request"), dict) else {}
            request_id = str(params.get("requestId") or "")
            record = NetworkRecord(
                request_id=request_id,
                method=str(request.get("method") or ""),
                url=self.redactor.scrub_url(str(request.get("url") or "")),
                resource_type=str(params.get("type") or ""),
                timestamp=float(params.get("timestamp") or 0.0),
            )
            if request_id in self.pending:
                self.completed_network.append(self.pending[request_id])
            self.pending[request_id] = record
            self._append_raw(
                method,
                {
                    "requestId": request_id,
                    "type": record.resource_type,
                    "request": {"method": record.method, "url": record.url},
                    "timestamp": record.timestamp,
                },
            )
            return
        if method == "Network.responseReceived":
            request_id = str(params.get("requestId") or "")
            response = params.get("response") if isinstance(params.get("response"), dict) else {}
            record = self.pending.get(request_id)
            if record is None:
                record = NetworkRecord(
                    request_id=request_id,
                    url=self.redactor.scrub_url(str(response.get("url") or "")),
                    timestamp=float(params.get("timestamp") or 0.0),
                )
                self.pending[request_id] = record
            try:
                record.status = int(response.get("status")) if response.get("status") is not None else None
            except (TypeError, ValueError):
                record.status = None
            record.mime_type = str(response.get("mimeType") or "")
            record.resource_type = str(params.get("type") or record.resource_type)
            self._append_raw(
                method,
                {
                    "requestId": request_id,
                    "type": record.resource_type,
                    "response": {
                        "url": self.redactor.scrub_url(str(response.get("url") or "")),
                        "status": record.status,
                        "mimeType": record.mime_type,
                    },
                    "timestamp": float(params.get("timestamp") or 0.0),
                },
            )
            return
        if method == "Network.loadingFailed":
            request_id = str(params.get("requestId") or "")
            record = self.pending.get(request_id)
            if record is not None:
                record.failed = True
                record.error_text = self.redactor.scrub_text(params.get("errorText"), max_len=200)
            self._append_raw(
                method,
                {
                    "requestId": request_id,
                    "type": str(params.get("type") or ""),
                    "errorText": self.redactor.scrub_text(params.get("errorText"), max_len=200),
                    "canceled": bool(params.get("canceled", False)),
                    "timestamp": float(params.get("timestamp") or 0.0),
                },
            )
            return
        if method == "Runtime.consoleAPICalled":
            args = params.get("args") if isinstance(params.get("args"), list) else []
            text = " ".join(self._remote_arg_text(arg) for arg in args).strip()
            self.console.append(
                ConsoleRecord(
                    source="console",
                    level=str(params.get("type") or "log"),
                    text=self.redactor.scrub_text(text, max_len=500),
                    timestamp=float(params.get("timestamp") or 0.0),
                )
            )
            self._append_raw(
                method,
                {
                    "type": str(params.get("type") or "log"),
                    "text": self.redactor.scrub_text(text, max_len=500),
                    "timestamp": float(params.get("timestamp") or 0.0),
                },
            )
            return
        if method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails") if isinstance(params.get("exceptionDetails"), dict) else {}
            exc = details.get("exception") if isinstance(details.get("exception"), dict) else {}
            text = str(exc.get("description") or details.get("text") or "Uncaught exception")
            self.console.append(
                ConsoleRecord(
                    source="exception",
                    level="error",
                    text=self.redactor.scrub_text(text, max_len=500),
                    url=self.redactor.scrub_url(str(details.get("url") or "")),
                    line=int(details.get("lineNumber") or 0),
                    timestamp=float(params.get("timestamp") or 0.0),
                )
            )
            self._append_raw(
                method,
                {
                    "text": self.redactor.scrub_text(text, max_len=500),
                    "url": self.redactor.scrub_url(str(details.get("url") or "")),
                    "lineNumber": int(details.get("lineNumber") or 0),
                    "timestamp": float(params.get("timestamp") or 0.0),
                },
            )
            return
        if method == "Log.entryAdded":
            entry = params.get("entry") if isinstance(params.get("entry"), dict) else {}
            text = self.redactor.scrub_text(entry.get("text"), max_len=500)
            self.console.append(
                ConsoleRecord(
                    source=str(entry.get("source") or "log"),
                    level=str(entry.get("level") or ""),
                    text=text,
                    url=self.redactor.scrub_url(str(entry.get("url") or "")),
                    line=int(entry.get("lineNumber") or 0),
                    timestamp=float(entry.get("timestamp") or 0.0),
                )
            )
            self._append_raw(
                method,
                {
                    "source": str(entry.get("source") or "log"),
                    "level": str(entry.get("level") or ""),
                    "text": text,
                    "url": self.redactor.scrub_url(str(entry.get("url") or "")),
                    "lineNumber": int(entry.get("lineNumber") or 0),
                    "timestamp": float(entry.get("timestamp") or 0.0),
                },
            )

    def finalize(self) -> tuple[list[NetworkRecord], list[ConsoleRecord], list[dict[str, Any]]]:
        network = list(self.completed_network) + list(self.pending.values())
        network.sort(key=lambda r: (r.timestamp, r.method, r.url, r.request_id))
        console = sorted(self.console, key=lambda c: (c.timestamp, c.source, c.level, c.text, c.url, c.line))
        return network, console, list(self.raw_events)


# ---------------------------------------------------------------------- snapshot extractor
class SnapshotExtractor:
    """Captures one tab through a read-only CDPSession."""

    def __init__(
        self,
        *,
        redactor: Redactor | None = None,
        max_dom_nodes: int = 5000,
        max_text_length: int = 600,
        ignored_attributes: tuple[str, ...] | list[str] = (),
        capture_logs: bool = True,
        log_duration_ms: int = 1000,
        include_dom: bool = True,
        include_storage: bool = True,
        include_cookies: bool = True,
        include_page: bool = True,
        include_ax: bool = True,
        wait_stable_ms: int = 0,
    ) -> None:
        self.redactor = redactor or Redactor()
        self.max_dom_nodes = max(1, int(max_dom_nodes))
        self.max_text_length = max(40, int(max_text_length))
        self.ignored_attributes = tuple(ignored_attributes or ())
        self.capture_logs = bool(capture_logs)
        self.log_duration_ms = max(0, int(log_duration_ms))
        self.include_dom = bool(include_dom)
        self.include_storage = bool(include_storage)
        self.include_cookies = bool(include_cookies)
        self.include_page = bool(include_page)
        self.include_ax = bool(include_ax)
        self.wait_stable_ms = max(0, min(5000, int(wait_stable_ms)))
        self.normalizer = SnapshotNormalizer(
            redactor=self.redactor,
            max_dom_nodes=self.max_dom_nodes,
            max_text_length=self.max_text_length,
            ignored_attributes=self.ignored_attributes,
        )

    async def _safe_call(
        self,
        session: CDPSession,
        method: str,
        params: dict[str, Any] | None,
        warnings: list[str],
    ) -> dict[str, Any] | None:
        try:
            return await session.call(method, params or {})
        except Exception as exc:
            warnings.append(f"{method}: {exc}")
            return None

    async def _read_storage(self, session: CDPSession, *, warnings: list[str]) -> dict[str, dict[str, str]]:
        origin = ""
        frame_tree = await self._safe_call(session, "Page.getFrameTree", {}, warnings)
        if isinstance(frame_tree, dict):
            frame = frame_tree.get("frame") if isinstance(frame_tree.get("frame"), dict) else {}
            origin = str(frame.get("securityOrigin") or "").strip()
            if not origin:
                frame_url = str(frame.get("url") or "")
                try:
                    parts = urlsplit(frame_url)
                    if parts.scheme and parts.netloc:
                        origin = f"{parts.scheme}://{parts.netloc}"
                except Exception:
                    origin = ""
        storage = {"local_storage": {}, "session_storage": {}}
        dom_storage_ok = {"local_storage": False, "session_storage": False}
        if origin:
            for key, is_local in (("local_storage", True), ("session_storage", False)):
                reply = await self._safe_call(
                    session,
                    "DOMStorage.getDOMStorageItems",
                    {"storageId": {"securityOrigin": origin, "isLocalStorage": is_local}},
                    warnings,
                )
                if isinstance(reply, dict) and isinstance(reply.get("entries"), list):
                    dom_storage_ok[key] = True
                    storage[key] = {
                        str(pair[0]): str(pair[1])
                        for pair in reply["entries"]
                        if isinstance(pair, list) and len(pair) >= 2
                    }
        if not all(dom_storage_ok.values()):
            from auditbrowser_cdp.cdp import SAFE_STORAGE_JS

            reply = await self._safe_call(
                session,
                "Runtime.evaluate",
                {"expression": SAFE_STORAGE_JS, "returnByValue": True, "awaitPromise": False},
                warnings,
            )
            if isinstance(reply, dict):
                result_obj = reply.get("result") if isinstance(reply.get("result"), dict) else {}
                raw_value = result_obj.get("value")
                if isinstance(raw_value, str):
                    try:
                        parsed = json.loads(raw_value)
                        if isinstance(parsed, dict):
                            for key in ("local_storage", "session_storage"):
                                if not dom_storage_ok[key]:
                                    storage[key] = dict(parsed.get(key) or {})
                    except json.JSONDecodeError:
                        warnings.append("Runtime.evaluate storage JSON could not be parsed.")
        return storage

    async def _read_cookies(self, session: CDPSession, tab: TabInfo, *, warnings: list[str]) -> list[dict[str, Any]]:
        url = tab.url
        if not url.startswith(("http://", "https://")):
            # Network.getCookies with no URLs returns every cookie in the browser profile; never do that implicitly.
            return []
        reply = await self._safe_call(session, "Network.getCookies", {"urls": [url]}, warnings)
        if isinstance(reply, dict) and isinstance(reply.get("cookies"), list):
            return [c for c in reply["cookies"] if isinstance(c, dict)]
        return []

    async def _eval_raw_page_structure(self, session: CDPSession, warnings: list[str]) -> dict[str, Any]:
        reply = await self._safe_call(
            session,
            "Runtime.evaluate",
            {"expression": SAFE_PAGE_STRUCTURE_JS, "returnByValue": True, "awaitPromise": False},
            warnings,
        )
        if not isinstance(reply, dict):
            return {}
        result_obj = reply.get("result") if isinstance(reply.get("result"), dict) else {}
        value = result_obj.get("value")
        raw: Any = None
        if isinstance(value, str):
            try:
                raw = json.loads(value)
            except json.JSONDecodeError:
                return {}
        elif isinstance(value, dict):
            raw = value
        return raw if isinstance(raw, dict) else {}

    async def _read_structured_page(
        self,
        session: CDPSession,
        tab: TabInfo,
        *,
        warnings: list[str],
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        stability: dict[str, Any] = {"dom_stable": True, "wait_ms": 0.0, "note": ""}
        raw_page = await self._eval_raw_page_structure(session, warnings)
        if self.wait_stable_ms > 0 and raw_page:
            ready_state = str(raw_page.get("ready_state") or "")
            fingerprint = page_fingerprint(raw_page)
            if ready_state == "loading" or fingerprint == (0, 0, 0, 0):
                stability["dom_stable"] = False
                started = time.perf_counter()
                deadline = started + (self.wait_stable_ms / 1000.0)
                while time.perf_counter() < deadline:
                    await asyncio.sleep(min(0.1, max(0.01, deadline - time.perf_counter())))
                    next_page = await self._eval_raw_page_structure(session, warnings)
                    if not next_page:
                        break
                    next_fp = page_fingerprint(next_page)
                    raw_page = next_page
                    if (
                        str(raw_page.get("ready_state") or "") in ("interactive", "complete")
                        and next_fp != (0, 0, 0, 0)
                        and next_fp == fingerprint
                    ):
                        stability["dom_stable"] = True
                        break
                    fingerprint = next_fp
                stability["wait_ms"] = round((time.perf_counter() - started) * 1000.0, 1)
                if not stability["dom_stable"]:
                    if page_fingerprint(raw_page) == (0, 0, 0, 0):
                        stability["note"] = (
                            f"Page did not render structured content within {self.wait_stable_ms}ms "
                            f"(ready_state={raw_page.get('ready_state') or 'unknown'})."
                        )
                    else:
                        stability["note"] = (
                            f"Page content was still changing after {self.wait_stable_ms}ms; "
                            "using the latest read-only observation."
                        )
                    warnings.append(stability["note"])
        page = normalize_page_structure(raw_page, self.redactor, max_text_length=max(40, self.max_text_length))
        if self.include_ax:
            await self._safe_call(session, "Accessibility.enable", {}, warnings)
            ax_reply = await self._safe_call(session, "Accessibility.getFullAXTree", {}, warnings)
            if isinstance(ax_reply, dict):
                ax_summary = summarize_accessibility(ax_reply, self.redactor)
                if ax_summary:
                    page["accessibility"] = ax_summary
        # Drift detection uses raw live title/url so strict redaction cannot cause false positives.
        actual_title = str(raw_page.get("title") or "")
        actual_url = str(raw_page.get("url") or "")
        if actual_title or actual_url:
            drifted, reason = detect_page_drift(tab.title, tab.url, actual_title, actual_url)
            if drifted:
                page["drift_detected"] = True
                page["drift_reason"] = reason
                warnings.append(f"Page drift detected: {reason}")
        return page, stability

    async def extract(self, session: CDPSession, tab: TabInfo, *, snapshot_id: str = "") -> TabSnapshot:
        started = time.time()
        warnings: list[str] = []
        collector = LogCollector(self.redactor)
        if self.capture_logs:
            session.add_event_listener(collector.handle_event)

        await self._safe_call(session, "Page.enable", {}, warnings)
        if self.capture_logs:
            await self._safe_call(session, "Runtime.enable", {}, warnings)
            await self._safe_call(session, "Network.enable", {}, warnings)
            await self._safe_call(session, "Log.enable", {}, warnings)
        if self.include_storage:
            await self._safe_call(session, "DOMStorage.enable", {}, warnings)

        raw_dom: list[DOMNode] = []
        dom_truncated = False
        if self.include_dom:
            dom_reply = await self._safe_call(
                session,
                "DOMSnapshot.captureSnapshot",
                {
                    "computedStyles": [],
                    "includePaintOrder": False,
                    "includeDOMRects": False,
                },
                warnings,
            )
            if isinstance(dom_reply, dict):
                raw_dom = self.normalizer.parse_dom_snapshot(dom_reply)
                if len(raw_dom) >= self.max_dom_nodes:
                    dom_truncated = True
            else:
                warnings.append("DOMSnapshot.captureSnapshot unavailable; DOM left empty.")

        raw_storage: dict[str, dict[str, str]] = {"local_storage": {}, "session_storage": {}}
        if self.include_storage:
            raw_storage = await self._read_storage(session, warnings=warnings)

        raw_cookies: list[dict[str, Any]] = []
        if self.include_cookies:
            raw_cookies = await self._read_cookies(session, tab, warnings=warnings)

        page_data: dict[str, Any] = {}
        stability: dict[str, Any] = {"dom_stable": True, "wait_ms": 0.0, "note": ""}
        if self.include_page:
            page_data, stability = await self._read_structured_page(session, tab, warnings=warnings)

        if self.capture_logs and self.log_duration_ms > 0:
            await asyncio.sleep(self.log_duration_ms / 1000.0)

        network, console, raw_events = collector.finalize()
        guard_summary = session.guard.summary() if hasattr(session, "guard") else {"zero_mutation_guard": True}
        snapshot = TabSnapshot(
            snapshot_id=snapshot_id or f"snap-{uuid.uuid4().hex[:10]}",
            captured_at=started,
            endpoint=tab.endpoint,
            tab_id=tab.id,
            title=self.redactor.scrub_text(tab.title, max_len=300),
            url=self.normalizer.normalize_url(tab.url),
            dom=self.normalizer.normalize_dom_flat(raw_dom),
            storage=self.normalizer.normalize_storage(raw_storage),
            cookies=self.normalizer.normalize_cookies(raw_cookies),
            network=network,
            console=console,
            page=page_data,
            raw_events=raw_events,
            metadata={
                "target_type": tab.type,
                "tab_uid": tab.tab_uid,
                "domain": tab.domain,
                "discovery_index": tab.discovery_index,
                "description": self.redactor.scrub_text(tab.description, max_len=200),
                "browser": "cdp",
            },
            capture={
                **guard_summary,
                "captured_at_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
                "duration_ms": round((time.time() - started) * 1000.0, 1),
                "capture_logs": self.capture_logs,
                "log_duration_ms": self.log_duration_ms if self.capture_logs else 0,
                "include_dom": self.include_dom,
                "include_storage": self.include_storage,
                "include_cookies": self.include_cookies,
                "include_page": self.include_page,
                "include_ax": self.include_ax and self.include_page,
                "wait_stable_ms": self.wait_stable_ms,
                "dom_stable": stability["dom_stable"],
                "stability_wait_ms": stability["wait_ms"],
                "stability_note": stability["note"],
                "dom_truncated": dom_truncated,
                "dom_node_count": len(raw_dom),
                "redaction": self.redactor.info(),
                "raw_event_count": len(raw_events),
                "ignored_raw_event_count": collector.ignored_event_count,
                "warnings": warnings,
            },
        )
        return snapshot


async def capture_tab_batch(
    endpoint: str,
    *,
    selectors: list[str] | None = None,
    extractor: SnapshotExtractor | None = None,
    timeout: float = 20.0,
    total_timeout: float | None = None,
    max_concurrent_tabs: int = 4,
    strict_ambiguity: bool = False,
    isolate_failures: bool = True,
    tabs: list[TabInfo] | None = None,
    session_factory: Callable[[TabInfo, float], Any] | None = None,
) -> dict[str, Any]:
    """Capture selected tabs concurrently with stable `tab_uid` ordering and fault isolation."""
    batch_started = time.perf_counter()
    discovery_started = time.perf_counter()
    discovered = list(tabs) if tabs is not None else await asyncio.to_thread(discover_tabs, endpoint, timeout=min(timeout, 10.0))
    selection = select_tabs_detailed(discovered, selectors, strict_ambiguity=strict_ambiguity)
    chosen: list[TabInfo] = selection["selected"]
    ambiguity_warnings: list[dict[str, Any]] = selection["ambiguity_warnings"]
    discovery_ms = round((time.perf_counter() - discovery_started) * 1000.0, 2)
    extract = extractor or SnapshotExtractor()
    concurrency_limit = max(1, int(max_concurrent_tabs))
    semaphore = asyncio.Semaphore(concurrency_limit)

    def _build_session(tab: TabInfo) -> Any:
        if session_factory is not None:
            return session_factory(tab, float(timeout))
        if not tab.web_socket_debugger_url:
            raise CDPError(f"Tab {tab.id!r} has no webSocketDebuggerUrl (is remote debugging enabled?)")
        return WebSocketCDPSession(tab.web_socket_debugger_url, timeout=timeout)

    items: list[dict[str, Any]] = [
        {
            "order_index": idx,
            "label": get_tab_short_label(idx),
            "tab_uid": tab.tab_uid,
            "tab_id": tab.id,
            "title": tab.title,
            "url": tab.url,
            "domain": tab.domain,
            "ok": False,
            "snapshot": None,
            "error": "",
            "duration_ms": 0.0,
        }
        for idx, tab in enumerate(chosen)
    ]

    async def capture_slot(idx: int, tab: TabInfo) -> None:
        slot_started = time.perf_counter()
        try:
            async with semaphore:
                session = _build_session(tab)
                async with session:
                    snap = await extract.extract(session, tab)
            items[idx]["ok"] = True
            items[idx]["snapshot"] = snap
            items[idx]["duration_ms"] = round((time.perf_counter() - slot_started) * 1000.0, 2)
        except asyncio.CancelledError:
            items[idx]["duration_ms"] = round((time.perf_counter() - slot_started) * 1000.0, 2)
            items[idx]["error"] = "Batch total_timeout exceeded"
            raise
        except Exception as exc:
            items[idx]["duration_ms"] = round((time.perf_counter() - slot_started) * 1000.0, 2)
            items[idx]["error"] = f"{type(exc).__name__}: {exc}"
            if not isolate_failures:
                raise

    fanout_started = time.perf_counter()
    tasks = [asyncio.create_task(capture_slot(idx, tab)) for idx, tab in enumerate(chosen)]
    try:
        if total_timeout is not None and float(total_timeout) > 0:
            done, pending = await asyncio.wait(tasks, timeout=float(total_timeout))
            if pending:
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                if not isolate_failures:
                    raise CDPError(f"Batch total_timeout exceeded ({total_timeout}s).")
            for task in done:
                exc = task.exception()
                if exc is not None and not isolate_failures:
                    raise exc
        else:
            results = await asyncio.gather(*tasks, return_exceptions=isolate_failures)
            if isolate_failures:
                for res in results:
                    if isinstance(res, BaseException) and not isinstance(res, asyncio.CancelledError):
                        pass
    except BaseException:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise

    fanout_ms = round((time.perf_counter() - fanout_started) * 1000.0, 2)
    total_ms = round((time.perf_counter() - batch_started) * 1000.0, 2)
    per_tab_ms = {it["tab_uid"]: it["duration_ms"] for it in items}
    sum_tab_ms = round(sum(it["duration_ms"] for it in items), 2)
    speedup_ratio = round(sum_tab_ms / fanout_ms, 2) if fanout_ms > 0 and sum_tab_ms > 0 else 1.0
    snapshots = [it["snapshot"] for it in items if it["snapshot"] is not None]
    failed_tabs = [
        {
            "order_index": it["order_index"],
            "label": it["label"],
            "tab_uid": it["tab_uid"],
            "tab_id": it["tab_id"],
            "title": it["title"],
            "url": it["url"],
            "domain": it["domain"],
            "error": it["error"],
            "duration_ms": it["duration_ms"],
        }
        for it in items
        if not it["ok"]
    ]
    succeeded_count = len(snapshots)
    failed_count = len(failed_tabs)
    return {
        "ok": failed_count == 0 and succeeded_count > 0,
        "endpoint": endpoint,
        "items": items,
        "snapshots": snapshots,
        "failed_tabs": failed_tabs,
        "ambiguity_warnings": ambiguity_warnings,
        "telemetry": {
            "total_ms": total_ms,
            "discovery_ms": discovery_ms,
            "fanout_ms": fanout_ms,
            "sum_tab_ms": sum_tab_ms,
            "speedup_ratio": speedup_ratio,
            "per_tab_ms": per_tab_ms,
            "requested_count": len(chosen),
            "succeeded_count": succeeded_count,
            "failed_count": failed_count,
            "concurrency_limit": concurrency_limit,
        },
    }


async def capture_tab_snapshots(
    endpoint: str,
    *,
    selectors: list[str] | None = None,
    extractor: SnapshotExtractor | None = None,
    timeout: float = 20.0,
    max_concurrent_tabs: int = 4,
) -> list[TabSnapshot]:
    """Discover and snapshot the selected tabs concurrently (each over one read-only WS)."""
    batch = await capture_tab_batch(
        endpoint,
        selectors=selectors,
        extractor=extractor,
        timeout=timeout,
        max_concurrent_tabs=max_concurrent_tabs,
        isolate_failures=False,
    )
    return batch["snapshots"]


async def capture_single_tab(
    endpoint: str,
    selector: str,
    *,
    extractor: SnapshotExtractor | None = None,
    timeout: float = 20.0,
) -> TabSnapshot:
    snapshots = await capture_tab_snapshots(endpoint, selectors=[selector], extractor=extractor, timeout=timeout)
    return snapshots[0]
