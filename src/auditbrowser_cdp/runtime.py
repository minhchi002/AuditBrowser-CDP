"""Passive fetch/XHR/WebSocket runtime instrumentation and read-only heap inspection."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from auditbrowser_cdp.cdp import (
    SAFE_READONLY_OBJECT_GROUP,
    CDPSession,
    TabInfo,
    WebSocketCDPSession,
    discover_tabs,
    select_tabs_detailed,
)
from auditbrowser_cdp.redaction import Redactor
from auditbrowser_cdp.structured import SAFE_PROTOTYPE_EXPRESSIONS, SAFE_WINDOW_GLOBALS_JS

__all__ = [
    "SAFE_PROTOTYPE_EXPRESSIONS",
    "SAFE_WINDOW_GLOBALS_JS",
    "RuntimeInstrumentationCollector",
    "capture_runtime_audit",
    "inspect_live_objects",
]


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 2)


class RuntimeInstrumentationCollector:
    """Passively observes CDP Network (fetch/XHR/WebSocket) and Runtime exception events.

    All URLs, WebSocket frame previews, and exception messages are scrubbed by `Redactor`.
    Requires zero page script injection or hooking.
    """

    def __init__(
        self,
        redactor: Redactor | None = None,
        *,
        max_requests: int = 500,
        max_sample_frames: int = 60,
        max_frame_preview: int = 240,
    ) -> None:
        self.redactor = redactor or Redactor()
        self.max_requests = max(10, int(max_requests))
        self.max_sample_frames = max(0, int(max_sample_frames))
        self.max_frame_preview = max(20, int(max_frame_preview))
        self._requests: dict[str, dict[str, Any]] = {}
        self._completed_requests: list[dict[str, Any]] = []
        self._websockets: dict[str, dict[str, Any]] = {}
        self._exceptions: list[dict[str, Any]] = []

    def _classify_kind(self, resource_type: str, initiator_type: str) -> str:
        rt = resource_type.casefold()
        init = initiator_type.casefold()
        if rt == "fetch" or init == "fetch":
            return "fetch"
        if rt == "xhr" or init == "xmlhttprequest":
            return "xhr"
        if rt == "document":
            return "document"
        return rt or "other"

    def handle_event(self, method: str, params: dict[str, Any]) -> None:
        if method == "Network.requestWillBeSent":
            req_id = str(params.get("requestId") or "")
            if not req_id:
                return
            req = params.get("request") if isinstance(params.get("request"), dict) else {}
            initiator = params.get("initiator") if isinstance(params.get("initiator"), dict) else {}
            init_type = str(initiator.get("type") or "")
            kind = self._classify_kind(str(params.get("type") or ""), init_type)
            entry: dict[str, Any] = {
                "request_id": req_id,
                "kind": kind,
                "method": str(req.get("method") or ""),
                "url": self.redactor.scrub_url(str(req.get("url") or "")),
                "initiator_type": init_type,
                "initiator_url": self.redactor.scrub_url(str(initiator.get("url") or "")),
                "status": None,
                "mime_type": "",
                "encoded_data_length": 0,
                "start_ts": float(params.get("timestamp") or 0.0),
                "end_ts": None,
                "latency_ms": None,
                "failed": False,
                "error_text": "",
            }
            if req_id in self._requests and len(self._completed_requests) < self.max_requests:
                self._completed_requests.append(self._requests[req_id])
            self._requests[req_id] = entry
            return

        if method == "Network.responseReceived":
            req_id = str(params.get("requestId") or "")
            resp = params.get("response") if isinstance(params.get("response"), dict) else {}
            entry = self._requests.get(req_id)
            if entry is None:
                entry = {
                    "request_id": req_id,
                    "kind": self._classify_kind(str(params.get("type") or ""), ""),
                    "method": "",
                    "url": self.redactor.scrub_url(str(resp.get("url") or "")),
                    "initiator_type": "",
                    "initiator_url": "",
                    "status": None,
                    "mime_type": "",
                    "encoded_data_length": 0,
                    "start_ts": float(params.get("timestamp") or 0.0),
                    "end_ts": None,
                    "latency_ms": None,
                    "failed": False,
                    "error_text": "",
                }
                self._requests[req_id] = entry
            try:
                entry["status"] = int(resp["status"]) if resp.get("status") is not None else None
            except (TypeError, ValueError):
                entry["status"] = None
            entry["mime_type"] = str(resp.get("mimeType") or "")
            if entry["kind"] == "other":
                entry["kind"] = self._classify_kind(str(params.get("type") or ""), entry["initiator_type"])
            return

        if method == "Network.loadingFinished":
            req_id = str(params.get("requestId") or "")
            entry = self._requests.get(req_id)
            if entry is not None:
                end_ts = float(params.get("timestamp") or 0.0)
                entry["end_ts"] = end_ts
                entry["encoded_data_length"] = max(0, int(params.get("encodedDataLength") or 0))
                if entry["start_ts"] and end_ts >= entry["start_ts"]:
                    entry["latency_ms"] = round((end_ts - entry["start_ts"]) * 1000.0, 2)
            return

        if method == "Network.loadingFailed":
            req_id = str(params.get("requestId") or "")
            entry = self._requests.get(req_id)
            if entry is not None:
                entry["failed"] = True
                entry["error_text"] = self.redactor.scrub_text(params.get("errorText"), max_len=200)
                end_ts = float(params.get("timestamp") or 0.0)
                if entry["start_ts"] and end_ts >= entry["start_ts"]:
                    entry["latency_ms"] = round((end_ts - entry["start_ts"]) * 1000.0, 2)
            return

        if method == "Network.webSocketCreated":
            req_id = str(params.get("requestId") or "")
            if not req_id:
                return
            self._websockets[req_id] = {
                "request_id": req_id,
                "url": self.redactor.scrub_url(str(params.get("url") or "")),
                "status": None,
                "frames_sent": 0,
                "frames_received": 0,
                "bytes_sent": 0,
                "bytes_received": 0,
                "closed": False,
                "errors": [],
                "sample_frames": [],
            }
            return

        if method == "Network.webSocketHandshakeResponseReceived":
            req_id = str(params.get("requestId") or "")
            ws = self._websockets.get(req_id)
            if ws is not None:
                resp = params.get("response") if isinstance(params.get("response"), dict) else {}
                try:
                    ws["status"] = int(resp["status"]) if resp.get("status") is not None else None
                except (TypeError, ValueError):
                    ws["status"] = None
            return

        if method in ("Network.webSocketFrameSent", "Network.webSocketFrameReceived"):
            req_id = str(params.get("requestId") or "")
            ws = self._websockets.get(req_id)
            if ws is None:
                ws = {
                    "request_id": req_id,
                    "url": "",
                    "status": None,
                    "frames_sent": 0,
                    "frames_received": 0,
                    "bytes_sent": 0,
                    "bytes_received": 0,
                    "closed": False,
                    "errors": [],
                    "sample_frames": [],
                }
                self._websockets[req_id] = ws
            resp = params.get("response") if isinstance(params.get("response"), dict) else {}
            payload = str(resp.get("payloadData") or "")
            opcode = int(resp.get("opcode") or 1)
            byte_len = len(payload.encode("utf-8", errors="ignore"))
            direction = "sent" if method.endswith("Sent") else "received"
            if direction == "sent":
                ws["frames_sent"] += 1
                ws["bytes_sent"] += byte_len
            else:
                ws["frames_received"] += 1
                ws["bytes_received"] += byte_len
            if len(ws["sample_frames"]) < self.max_sample_frames:
                preview = "[binary frame]" if opcode == 2 else self.redactor.scrub_text(payload, max_len=self.max_frame_preview)
                ws["sample_frames"].append(
                    {
                        "direction": direction,
                        "opcode": opcode,
                        "payload_length": byte_len,
                        "payload_preview": preview,
                        "timestamp": float(params.get("timestamp") or 0.0),
                    }
                )
            return

        if method == "Network.webSocketFrameError":
            req_id = str(params.get("requestId") or "")
            ws = self._websockets.get(req_id)
            if ws is not None and len(ws["errors"]) < 20:
                ws["errors"].append(self.redactor.scrub_text(params.get("errorMessage"), max_len=200))
            return

        if method == "Network.webSocketClosed":
            req_id = str(params.get("requestId") or "")
            ws = self._websockets.get(req_id)
            if ws is not None:
                ws["closed"] = True
            return

        if method == "Runtime.exceptionThrown" and len(self._exceptions) < 100:
            details = params.get("exceptionDetails") if isinstance(params.get("exceptionDetails"), dict) else {}
            exc = details.get("exception") if isinstance(details.get("exception"), dict) else {}
            text = str(exc.get("description") or details.get("text") or "Uncaught exception")
            self._exceptions.append(
                {
                    "text": self.redactor.scrub_text(text, max_len=400),
                    "url": self.redactor.scrub_url(str(details.get("url") or "")),
                    "line": int(details.get("lineNumber") or 0),
                    "timestamp": float(params.get("timestamp") or 0.0),
                }
            )

    def finalize(self) -> dict[str, Any]:
        all_reqs = (self._completed_requests + list(self._requests.values()))[: self.max_requests]
        api_reqs = [r for r in all_reqs if r["kind"] in ("fetch", "xhr")]
        latencies = [float(r["latency_ms"]) for r in api_reqs if isinstance(r.get("latency_ms"), (int, float))]
        failed_api = [
            r
            for r in api_reqs
            if r.get("failed") or (isinstance(r.get("status"), int) and r["status"] >= 400)
        ]
        ws_list = list(self._websockets.values())
        return {
            "requests": all_reqs,
            "websockets": ws_list,
            "exceptions": list(self._exceptions),
            "summary": {
                "total_requests": len(all_reqs),
                "fetch_count": sum(1 for r in all_reqs if r["kind"] == "fetch"),
                "xhr_count": sum(1 for r in all_reqs if r["kind"] == "xhr"),
                "failed_api_count": len(failed_api),
                "p50_latency_ms": _percentile(latencies, 50.0),
                "p95_latency_ms": _percentile(latencies, 95.0),
                "websocket_count": len(ws_list),
                "ws_frames_sent": sum(int(w["frames_sent"]) for w in ws_list),
                "ws_frames_received": sum(int(w["frames_received"]) for w in ws_list),
                "exception_count": len(self._exceptions),
            },
        }


async def inspect_live_objects(
    session: CDPSession,
    *,
    prototypes: list[str] | None = None,
    search_query: str = "",
    max_samples: int = 10,
    redactor: Redactor | None = None,
) -> dict[str, Any]:
    """Read-only window globals inspection and allowlisted `Runtime.queryObjects` heap summary."""
    scrub = redactor or Redactor()
    needle = str(search_query or "").strip().casefold()
    cap_samples = max(1, min(30, int(max_samples)))

    # 1. Inspect custom window globals & framework state roots via built-in safe JS.
    globals_data: dict[str, Any] = {"custom_globals": [], "framework_roots": [], "custom_element_tags": []}
    try:
        reply = await session.call(
            "Runtime.evaluate",
            {"expression": SAFE_WINDOW_GLOBALS_JS, "returnByValue": True, "awaitPromise": False},
        )
        res_obj = reply.get("result") if isinstance(reply, dict) and isinstance(reply.get("result"), dict) else {}
        val = res_obj.get("value")
        parsed = json.loads(val) if isinstance(val, str) else (val if isinstance(val, dict) else {})
        if isinstance(parsed, dict):
            raw_globals = parsed.get("custom_globals") or []
            filtered_globals: list[dict[str, Any]] = []
            for item in raw_globals:
                if not isinstance(item, dict):
                    continue
                name = scrub.scrub_text(item.get("name"), max_len=80)
                keys = [scrub.scrub_text(k, max_len=64) for k in (item.get("key_sample") or [])]
                if needle and needle not in name.casefold() and not any(needle in k.casefold() for k in keys):
                    continue
                filtered_globals.append({"name": name, "kind": str(item.get("kind") or ""), "key_sample": keys})
            globals_data = {
                "custom_globals": filtered_globals,
                "framework_roots": [str(x) for x in (parsed.get("framework_roots") or [])],
                "custom_element_tags": [str(x) for x in (parsed.get("custom_element_tags") or [])],
            }
    except Exception:
        pass

    # 2. Query allowlisted prototypes via Runtime.queryObjects & always release the object group.
    chosen_protos = [p.strip() for p in (prototypes or ["WebSocket.prototype", "XMLHttpRequest.prototype", "AbortController.prototype"]) if p.strip()]
    proto_reports: list[dict[str, Any]] = []
    warnings: list[str] = []
    try:
        for proto_expr in chosen_protos:
            if proto_expr not in SAFE_PROTOTYPE_EXPRESSIONS:
                warnings.append(f"Skipped non-allowlisted prototype expression: {proto_expr}")
                continue
            try:
                eval_reply = await session.call(
                    "Runtime.evaluate",
                    {
                        "expression": proto_expr,
                        "returnByValue": False,
                        "awaitPromise": False,
                        "objectGroup": SAFE_READONLY_OBJECT_GROUP,
                        "silent": True,
                    },
                )
                proto_obj = eval_reply.get("result") if isinstance(eval_reply, dict) and isinstance(eval_reply.get("result"), dict) else {}
                proto_id = str(proto_obj.get("objectId") or "")
                if not proto_id:
                    continue
                q_reply = await session.call(
                    "Runtime.queryObjects",
                    {"prototypeObjectId": proto_id, "objectGroup": SAFE_READONLY_OBJECT_GROUP},
                )
                arr_obj = q_reply.get("objects") if isinstance(q_reply, dict) and isinstance(q_reply.get("objects"), dict) else {}
                arr_id = str(arr_obj.get("objectId") or "")
                if not arr_id:
                    continue
                props_reply = await session.call(
                    "Runtime.getProperties",
                    {"objectId": arr_id, "ownProperties": True, "accessorPropertiesOnly": False, "generatePreview": True},
                )
                raw_props = props_reply.get("result") if isinstance(props_reply, dict) and isinstance(props_reply.get("result"), list) else []
                samples: list[dict[str, Any]] = []
                total_count = 0
                for prop in raw_props:
                    if not isinstance(prop, dict):
                        continue
                    pname = str(prop.get("name") or "")
                    if not pname.isdigit():
                        continue
                    total_count += 1
                    if len(samples) >= cap_samples:
                        continue
                    val_obj = prop.get("value") if isinstance(prop.get("value"), dict) else {}
                    desc = scrub.scrub_text(val_obj.get("description") or val_obj.get("className") or val_obj.get("type") or "", max_len=160)
                    preview = val_obj.get("preview") if isinstance(val_obj.get("preview"), dict) else {}
                    preview_props: dict[str, str] = {}
                    for pp in (preview.get("properties") or [])[:8]:
                        if isinstance(pp, dict) and pp.get("name"):
                            k = str(pp["name"])
                            v = scrub.scrub_text(pp.get("value"), max_len=120)
                            preview_props[k] = v
                    if needle and needle not in desc.casefold() and not any(needle in k.casefold() or needle in v.casefold() for k, v in preview_props.items()):
                        continue
                    samples.append({"index": int(pname), "description": desc, "properties": preview_props})
                proto_reports.append({"prototype": proto_expr, "instance_count": total_count, "samples": samples})
            except Exception as exc:
                warnings.append(f"{proto_expr}: {exc}")
    finally:
        try:
            await session.call("Runtime.releaseObjectGroup", {"objectGroup": SAFE_READONLY_OBJECT_GROUP})
        except Exception:
            pass

    return {
        **globals_data,
        "heap_prototypes": proto_reports,
        "search_query": search_query,
        "warnings": warnings,
    }


async def capture_runtime_audit(
    endpoint: str,
    selector: str = "1",
    *,
    duration_ms: int = 1500,
    include_heap: bool = True,
    prototypes: list[str] | None = None,
    search_query: str = "",
    timeout: float = 20.0,
    redactor: Redactor | None = None,
) -> dict[str, Any]:
    """Attach passively to one tab, observe fetch/XHR/WS events, and inspect live heap objects."""
    started = time.perf_counter()
    discovered = await asyncio.to_thread(discover_tabs, endpoint, timeout=min(timeout, 10.0))
    selection = select_tabs_detailed(discovered, [selector])
    tab: TabInfo = selection["selected"][0]
    scrub = redactor or Redactor()
    collector = RuntimeInstrumentationCollector(scrub)
    session = WebSocketCDPSession(tab.web_socket_debugger_url, timeout=timeout)
    async with session:
        session.add_event_listener(collector.handle_event)
        await session.call("Network.enable", {})
        await session.call("Runtime.enable", {})
        try:
            await session.call("Log.enable", {})
        except Exception:
            pass
        if duration_ms > 0:
            await asyncio.sleep(max(0, int(duration_ms)) / 1000.0)
        objects: dict[str, Any] = {}
        if include_heap:
            objects = await inspect_live_objects(
                session,
                prototypes=prototypes,
                search_query=search_query,
                redactor=scrub,
            )
    stream = collector.finalize()
    return {
        "schema_version": 1,
        "type": "runtime_audit",
        "read_only": True,
        "endpoint": endpoint,
        "tab_id": tab.id,
        "tab_uid": tab.tab_uid,
        "title": scrub.scrub_text(tab.title, max_len=200),
        "url": scrub.scrub_url(tab.url),
        "duration_ms": round((time.perf_counter() - started) * 1000.0, 2),
        "listen_ms": max(0, int(duration_ms)),
        "ambiguity_warnings": selection["ambiguity_warnings"],
        **stream,
        "live_objects": objects,
    }
