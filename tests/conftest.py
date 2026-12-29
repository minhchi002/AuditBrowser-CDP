from __future__ import annotations

from collections.abc import Callable
from typing import Any

from auditbrowser_cdp.cdp import ReadOnlyCDPGuard, TabInfo


class FakeCDPSession:
    """In-memory read-only CDP session used by unit tests."""

    def __init__(
        self,
        responses: dict[str, Any] | None = None,
        *,
        events_on_call: dict[str, list[tuple[str, dict[str, Any]]]] | None = None,
        guard: ReadOnlyCDPGuard | None = None,
    ) -> None:
        self.responses = dict(responses or {})
        self.events_on_call = dict(events_on_call or {})
        self.guard = guard or ReadOnlyCDPGuard()
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.listeners: list[Callable[[str, dict[str, Any]], None]] = []
        self.closed = False

    async def call(self, method: str, params: dict[str, Any] | None = None, *, timeout: float | None = None) -> dict[str, Any]:
        clean = self.guard.validate(method, params or {})
        self.calls.append((method, clean))
        for event_method, event_params in self.events_on_call.get(method, []):
            for listener in list(self.listeners):
                listener(event_method, event_params)
        value = self.responses.get(method, {})
        if isinstance(value, Exception):
            raise value
        if callable(value):
            result = value(clean)
            return result if isinstance(result, dict) else {"value": result}
        return value if isinstance(value, dict) else {}

    def add_event_listener(self, callback: Callable[[str, dict[str, Any]], None]) -> None:
        self.listeners.append(callback)

    async def aclose(self) -> None:
        self.closed = True


def make_dom_payload(tree: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a minimal CDP DOMSnapshot.captureSnapshot payload from a nested tree definition."""
    strings: list[str] = []
    indexes: dict[str, int] = {}

    def intern(value: str) -> int:
        if value not in indexes:
            indexes[value] = len(strings)
            strings.append(value)
        return indexes[value]

    parent_index: list[int] = []
    node_type: list[int] = []
    node_name: list[int] = []
    node_value: list[int] = []
    attributes: list[list[int]] = []

    def add_node(ntype: int, name: str = "", value: str = "", parent: int = -1, attrs: dict[str, str] | None = None) -> int:
        idx = len(parent_index)
        parent_index.append(parent)
        node_type.append(ntype)
        node_name.append(intern(name) if name else -1)
        node_value.append(intern(value) if value else -1)
        flat: list[int] = []
        for attr_key, attr_value in (attrs or {}).items():
            flat.extend([intern(str(attr_key)), intern(str(attr_value))])
        attributes.append(flat)
        return idx

    doc_idx = add_node(9, "#document")

    def walk(item: dict[str, Any], parent: int) -> None:
        if "text" in item and "tag" not in item:
            add_node(3, "#text", str(item["text"]), parent)
            return
        tag = str(item.get("tag") or "div")
        idx = add_node(1, tag, "", parent, item.get("attrs") or {})
        if item.get("text"):
            add_node(3, "#text", str(item["text"]), idx)
        for child in item.get("children") or []:
            walk(child, idx)

    for root in tree:
        walk(root, doc_idx)
    return {
        "strings": strings,
        "documents": [
            {
                "nodes": {
                    "parentIndex": parent_index,
                    "nodeType": node_type,
                    "nodeName": node_name,
                    "nodeValue": node_value,
                    "attributes": attributes,
                }
            }
        ],
    }


def sample_tab() -> TabInfo:
    return TabInfo(
        id="tab-a",
        type="page",
        title="Example Demo",
        url="https://Example.com:443/app/?b=2&a=1#fragment",
        web_socket_debugger_url="ws://127.0.0.1:9222/devtools/page/tab-a",
        endpoint="http://127.0.0.1:9222",
    )
