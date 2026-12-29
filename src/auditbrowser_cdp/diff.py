"""Deterministic diff engine for tab snapshots (DOM, storage, cookies, network, console)."""

from __future__ import annotations

import json
import time
from collections import Counter
from typing import Any

from auditbrowser_cdp.snapshot import (
    ConsoleRecord,
    CookieRecord,
    DOMNode,
    NetworkRecord,
    TabSnapshot,
    canonical_json,
)

REPORT_SCHEMA_VERSION = 1


def _filter_dom(
    nodes: list[DOMNode],
    *,
    ignore_attributes: tuple[str, ...] | list[str] = (),
    ignore_paths: tuple[str, ...] | list[str] = (),
) -> dict[str, DOMNode]:
    ignored_attrs = {str(attr).casefold() for attr in ignore_attributes}
    ignored_paths = tuple(str(p).rstrip("/") for p in ignore_paths if str(p).rstrip("/"))

    def is_ignored(path: str) -> bool:
        # Prefix must match at a path-segment boundary so "div[1]" does not also ignore "div[10]".
        return any(
            path == prefix or path.startswith(prefix + "/") or path.startswith(prefix + "[")
            for prefix in ignored_paths
        )

    filtered: dict[str, DOMNode] = {}
    for node in nodes:
        if is_ignored(node.path):
            continue
        attrs = {k: v for k, v in node.attributes.items() if k.casefold() not in ignored_attrs}
        filtered[node.path] = DOMNode(path=node.path, tag=node.tag, attributes=attrs, text=node.text)
    return filtered


def _node_changes(left: DOMNode, right: DOMNode) -> dict[str, Any]:
    changes: dict[str, Any] = {}
    if left.tag != right.tag:
        changes["tag"] = {"old": left.tag, "new": right.tag}
    left_attrs, right_attrs = left.attributes, right.attributes
    added_attrs = {k: right_attrs[k] for k in sorted(set(right_attrs) - set(left_attrs))}
    removed_attrs = {k: left_attrs[k] for k in sorted(set(left_attrs) - set(right_attrs))}
    changed_attrs = {
        k: {"old": left_attrs[k], "new": right_attrs[k]}
        for k in sorted(set(left_attrs) & set(right_attrs))
        if left_attrs[k] != right_attrs[k]
    }
    if added_attrs:
        changes["attributes_added"] = added_attrs
    if removed_attrs:
        changes["attributes_removed"] = removed_attrs
    if changed_attrs:
        changes["attributes_changed"] = changed_attrs
    if left.text != right.text:
        changes["text"] = {"old": left.text, "new": right.text}
    return changes


def diff_dom(
    left_nodes: list[DOMNode],
    right_nodes: list[DOMNode],
    *,
    ignore_attributes: tuple[str, ...] | list[str] = (),
    ignore_paths: tuple[str, ...] | list[str] = (),
) -> dict[str, Any]:
    left = _filter_dom(left_nodes, ignore_attributes=ignore_attributes, ignore_paths=ignore_paths)
    right = _filter_dom(right_nodes, ignore_attributes=ignore_attributes, ignore_paths=ignore_paths)
    added = [right[path].to_dict() for path in sorted(set(right) - set(left))]
    removed = [left[path].to_dict() for path in sorted(set(left) - set(right))]
    changed: list[dict[str, Any]] = []
    for path in sorted(set(left) & set(right)):
        changes = _node_changes(left[path], right[path])
        if changes:
            changed.append({"path": path, "tag": right[path].tag, "changes": changes})
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "counts": {"added": len(added), "removed": len(removed), "changed": len(changed)},
    }


def diff_storage(
    left_storage: dict[str, dict[str, str]],
    right_storage: dict[str, dict[str, str]],
    *,
    ignore_keys: tuple[str, ...] | list[str] = (),
) -> dict[str, Any]:
    ignored = {str(key).casefold() for key in ignore_keys}
    result: dict[str, Any] = {}
    total = 0
    for area in ("local_storage", "session_storage"):
        left = {k: v for k, v in (left_storage.get(area) or {}).items() if k.casefold() not in ignored}
        right = {k: v for k, v in (right_storage.get(area) or {}).items() if k.casefold() not in ignored}
        added = {k: right[k] for k in sorted(set(right) - set(left))}
        removed = {k: left[k] for k in sorted(set(left) - set(right))}
        changed = {
            k: {"old": left[k], "new": right[k]}
            for k in sorted(set(left) & set(right))
            if left[k] != right[k]
        }
        counts = {"added": len(added), "removed": len(removed), "changed": len(changed)}
        total += sum(counts.values())
        result[area] = {
            "added": added,
            "removed": removed,
            "changed": changed,
            "counts": counts,
        }
    result["counts"] = {"total": total}
    return result


def _cookie_public_dict(cookie: CookieRecord) -> dict[str, Any]:
    return {
        "name": cookie.name,
        "domain": cookie.domain,
        "path": cookie.path,
        "value": cookie.value,
        "secure": cookie.secure,
        "httpOnly": cookie.http_only,
        "session": cookie.session,
        "sameSite": cookie.same_site,
        "expires": cookie.expires,
        "value_redacted": cookie.value_redacted,
    }


def diff_cookies(left_cookies: list[CookieRecord], right_cookies: list[CookieRecord]) -> dict[str, Any]:
    left = {cookie.key: cookie for cookie in left_cookies}
    right = {cookie.key: cookie for cookie in right_cookies}
    added = [_cookie_public_dict(right[key]) for key in sorted(set(right) - set(left))]
    removed = [_cookie_public_dict(left[key]) for key in sorted(set(left) - set(right))]
    changed: list[dict[str, Any]] = []
    for key in sorted(set(left) & set(right)):
        ldict, rdict = _cookie_public_dict(left[key]), _cookie_public_dict(right[key])
        fields: dict[str, Any] = {}
        for field in ("value", "secure", "httpOnly", "session", "sameSite", "expires", "value_redacted"):
            if ldict[field] != rdict[field]:
                fields[field] = {"old": ldict[field], "new": rdict[field]}
        if fields:
            changed.append({"cookie": {"name": key[2], "domain": key[0], "path": key[1]}, "changes": fields})
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "counts": {"added": len(added), "removed": len(removed), "changed": len(changed)},
    }


def _network_signature(record: NetworkRecord) -> dict[str, Any]:
    return {
        "status": record.status,
        "mime_type": record.mime_type,
        "failed": record.failed,
        "error_text": record.error_text,
    }


def _signature_key(signature: dict[str, Any]) -> str:
    status = signature.get("status")
    return (
        f"{status if status is not None else '-'}|{signature.get('mime_type', '')}|"
        f"{'fail' if signature.get('failed') else 'ok'}|{signature.get('error_text', '')}"
    )


def _network_groups(records: list[NetworkRecord]) -> dict[tuple[str, str, str], dict[str, Any]]:
    grouped: dict[tuple[str, str, str], list[NetworkRecord]] = {}
    for record in records:
        grouped.setdefault((record.method, record.url, record.resource_type), []).append(record)
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    for key, items in grouped.items():
        sig_counts = Counter(_signature_key(_network_signature(item)) for item in items)
        out[key] = {
            "count": len(items),
            "signatures": dict(sorted(sig_counts.items())),
        }
    return out


def diff_network(left_records: list[NetworkRecord], right_records: list[NetworkRecord]) -> dict[str, Any]:
    left = _network_groups(left_records)
    right = _network_groups(right_records)
    added = [
        {"method": key[0], "url": key[1], "resource_type": key[2], **right[key]}
        for key in sorted(set(right) - set(left))
    ]
    removed = [
        {"method": key[0], "url": key[1], "resource_type": key[2], **left[key]}
        for key in sorted(set(left) - set(right))
    ]
    changed: list[dict[str, Any]] = []
    for key in sorted(set(left) & set(right)):
        if left[key] != right[key]:
            changed.append(
                {
                    "method": key[0],
                    "url": key[1],
                    "resource_type": key[2],
                    "old": left[key],
                    "new": right[key],
                }
            )
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "counts": {"added": len(added), "removed": len(removed), "changed": len(changed)},
    }


def _console_key(record: ConsoleRecord) -> tuple[str, str, str, str, int]:
    return (record.source, record.level, record.text, record.url, record.line)


def diff_console(left_records: list[ConsoleRecord], right_records: list[ConsoleRecord]) -> dict[str, Any]:
    left = Counter(_console_key(r) for r in left_records)
    right = Counter(_console_key(r) for r in right_records)
    added = [
        {
            "source": key[0],
            "level": key[1],
            "text": key[2],
            "url": key[3],
            "line": key[4],
            "count": right[key],
        }
        for key in sorted(set(right) - set(left))
    ]
    removed = [
        {
            "source": key[0],
            "level": key[1],
            "text": key[2],
            "url": key[3],
            "line": key[4],
            "count": left[key],
        }
        for key in sorted(set(left) - set(right))
    ]
    changed = [
        {
            "source": key[0],
            "level": key[1],
            "text": key[2],
            "url": key[3],
            "line": key[4],
            "old_count": left[key],
            "new_count": right[key],
        }
        for key in sorted(set(left) & set(right))
        if left[key] != right[key]
    ]
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "counts": {"added": len(added), "removed": len(removed), "changed": len(changed)},
    }


def _dict_change(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    added = {key: right[key] for key in sorted(set(right) - set(left))}
    removed = {key: left[key] for key in sorted(set(left) - set(right))}
    changed = {
        key: {"old": left[key], "new": right[key]}
        for key in sorted(set(left) & set(right))
        if left[key] != right[key]
    }
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "counts": {"added": len(added), "removed": len(removed), "changed": len(changed)},
    }


def _sequence_diff(left_items: list[Any], right_items: list[Any]) -> dict[str, Any]:
    left_counter = Counter(canonical_json(item) for item in left_items)
    right_counter = Counter(canonical_json(item) for item in right_items)
    added = [item for item in right_items if right_counter[canonical_json(item)] > left_counter.get(canonical_json(item), 0)]
    removed = [item for item in left_items if left_counter[canonical_json(item)] > right_counter.get(canonical_json(item), 0)]
    # De-duplicate added/removed by canonical form while preserving deterministic order.
    added_unique = list(dict.fromkeys(canonical_json(item) for item in added))
    removed_unique = list(dict.fromkeys(canonical_json(item) for item in removed))
    changed = bool(added_unique or removed_unique) or [canonical_json(i) for i in left_items] != [canonical_json(i) for i in right_items]
    result: dict[str, Any] = {
        "added": [json.loads(item) for item in added_unique],
        "removed": [json.loads(item) for item in removed_unique],
        "changed": bool(changed),
        "counts": {"added": len(added_unique), "removed": len(removed_unique), "changed": int(bool(changed))},
    }
    if result["counts"]["added"] == 0 and result["counts"]["removed"] == 0 and result["changed"]:
        # Same multiset but different ordering counts as a change.
        result["old_order"] = [json.loads(item) for item in (canonical_json(i) for i in left_items)]
        result["new_order"] = [json.loads(item) for item in (canonical_json(i) for i in right_items)]
    return result


def diff_page_structure(left_page: dict[str, Any], right_page: dict[str, Any]) -> dict[str, Any]:
    """Diff structured page data (headings, meta, links, forms, tables, JSON-LD, key/values, AX summary)."""
    left_page = left_page if isinstance(left_page, dict) else {}
    right_page = right_page if isinstance(right_page, dict) else {}

    description_changed = str(left_page.get("description") or "") != str(right_page.get("description") or "")
    description = {
        "changed": description_changed,
        "old": str(left_page.get("description") or ""),
        "new": str(right_page.get("description") or ""),
        "counts": {"changed": int(description_changed)},
    }

    headings = _sequence_diff(list(left_page.get("headings") or []), list(right_page.get("headings") or []))

    left_meta = left_page.get("meta") if isinstance(left_page.get("meta"), dict) else {}
    right_meta = right_page.get("meta") if isinstance(right_page.get("meta"), dict) else {}
    meta = _dict_change(left_meta, right_meta)

    left_kv = left_page.get("key_values") if isinstance(left_page.get("key_values"), dict) else {}
    right_kv = right_page.get("key_values") if isinstance(right_page.get("key_values"), dict) else {}
    key_values = _dict_change(left_kv, right_kv)

    def _links_map(page: dict[str, Any]) -> dict[str, str]:
        mapping: dict[str, str] = {}
        for item in page.get("links") or []:
            if not isinstance(item, dict):
                continue
            href = str(item.get("href") or "")
            if not href:
                continue
            text = str(item.get("text") or "")
            mapping[href] = text if href not in mapping else f"{mapping[href]} | {text}"
        return mapping

    links = _dict_change(_links_map(left_page), _links_map(right_page))

    def _frozen_forms(page: dict[str, Any]) -> list[dict[str, Any]]:
        return [form for form in (page.get("forms") or []) if isinstance(form, dict)]

    forms = _sequence_diff(_frozen_forms(left_page), _frozen_forms(right_page))

    def _tables_map(page: dict[str, Any]) -> dict[str, dict[str, Any]]:
        mapping: dict[str, dict[str, Any]] = {}
        for table in page.get("tables") or []:
            if not isinstance(table, dict):
                continue
            caption = str(table.get("caption") or "")
            headers = "|".join(str(h) for h in (table.get("headers") or []))
            base = f"{caption}|{headers}"
            key = base
            suffix = 1
            while key in mapping:
                suffix += 1
                key = f"{base}#{suffix}"
            mapping[key] = table
        return mapping

    left_tables = _tables_map(left_page)
    right_tables = _tables_map(right_page)
    tables_added = [
        {
            "caption": str(right_tables[key].get("caption") or ""),
            "headers": list(right_tables[key].get("headers") or []),
            "rows": list(right_tables[key].get("rows") or []),
            "row_count": int(right_tables[key].get("row_count") or 0),
        }
        for key in sorted(set(right_tables) - set(left_tables))
    ]
    tables_removed = [
        {
            "caption": str(left_tables[key].get("caption") or ""),
            "headers": list(left_tables[key].get("headers") or []),
            "rows": list(left_tables[key].get("rows") or []),
            "row_count": int(left_tables[key].get("row_count") or 0),
        }
        for key in sorted(set(left_tables) - set(right_tables))
    ]
    tables_changed: list[dict[str, Any]] = []
    for key in sorted(set(left_tables) & set(right_tables)):
        left_table, right_table = left_tables[key], right_tables[key]
        if canonical_json(left_table) == canonical_json(right_table):
            continue
        left_raw_rows = [list(r) for r in (left_table.get("rows") or []) if isinstance(r, list)]
        right_raw_rows = [list(r) for r in (right_table.get("rows") or []) if isinstance(r, list)]
        left_rows = [canonical_json(row) for row in left_raw_rows]
        right_rows = [canonical_json(row) for row in right_raw_rows]
        left_counter = Counter(left_rows)
        right_counter = Counter(right_rows)
        rows_added: list[list[Any]] = []
        seen_added: Counter[str] = Counter()
        for row_obj, row_key in zip(right_raw_rows, right_rows, strict=False):
            diff_n = right_counter[row_key] - left_counter.get(row_key, 0)
            if seen_added[row_key] < diff_n and len(rows_added) < 20:
                rows_added.append(row_obj)
                seen_added[row_key] += 1
        rows_removed: list[list[Any]] = []
        seen_removed: Counter[str] = Counter()
        for row_obj, row_key in zip(left_raw_rows, left_rows, strict=False):
            diff_n = left_counter[row_key] - right_counter.get(row_key, 0)
            if seen_removed[row_key] < diff_n and len(rows_removed) < 20:
                rows_removed.append(row_obj)
                seen_removed[row_key] += 1
        headers = [str(h) for h in (right_table.get("headers") or left_table.get("headers") or [])]
        cell_changes: list[dict[str, Any]] = []
        for r_idx in range(min(len(left_raw_rows), len(right_raw_rows))):
            l_row = left_raw_rows[r_idx]
            r_row = right_raw_rows[r_idx]
            for c_idx in range(max(len(l_row), len(r_row))):
                old_val = "" if c_idx >= len(l_row) else str(l_row[c_idx])
                new_val = "" if c_idx >= len(r_row) else str(r_row[c_idx])
                if old_val != new_val:
                    col_label = headers[c_idx] if c_idx < len(headers) and headers[c_idx] else f"col_{c_idx + 1}"
                    cell_changes.append(
                        {
                            "row_index": r_idx,
                            "column": col_label,
                            "old": old_val,
                            "new": new_val,
                        }
                    )
                    if len(cell_changes) >= 40:
                        break
            if len(cell_changes) >= 40:
                break
        tables_changed.append(
            {
                "caption": str(right_table.get("caption") or ""),
                "headers": headers,
                "old_row_count": int(left_table.get("row_count") or len(left_rows)),
                "new_row_count": int(right_table.get("row_count") or len(right_rows)),
                "rows_changed": left_rows != right_rows,
                "rows_added": rows_added,
                "rows_removed": rows_removed,
                "cell_changes": cell_changes,
            }
        )
    tables = {
        "added": tables_added,
        "removed": tables_removed,
        "changed": tables_changed,
        "counts": {"added": len(tables_added), "removed": len(tables_removed), "changed": len(tables_changed)},
    }

    json_ld = _sequence_diff(list(left_page.get("json_ld") or []), list(right_page.get("json_ld") or []))

    left_ax = left_page.get("accessibility") if isinstance(left_page.get("accessibility"), dict) else {}
    right_ax = right_page.get("accessibility") if isinstance(right_page.get("accessibility"), dict) else {}
    ax_changes: dict[str, Any] = {}
    for key in ("node_count", "roles", "landmarks", "unnamed_interactive_count", "ignored_count"):
        left_val = left_ax.get(key)
        right_val = right_ax.get(key)
        if left_val != right_val and (left_val is not None or right_val is not None):
            ax_changes[key] = {"old": left_val, "new": right_val}
    accessibility = {"changed": ax_changes, "counts": {"changed": len(ax_changes)}}

    counts = {
        "description_changed": description["counts"]["changed"],
        "headings_added": headings["counts"]["added"],
        "headings_removed": headings["counts"]["removed"],
        "headings_changed": headings["counts"]["changed"],
        "meta_added": meta["counts"]["added"],
        "meta_removed": meta["counts"]["removed"],
        "meta_changed": meta["counts"]["changed"],
        "key_values_added": key_values["counts"]["added"],
        "key_values_removed": key_values["counts"]["removed"],
        "key_values_changed": key_values["counts"]["changed"],
        "links_added": links["counts"]["added"],
        "links_removed": links["counts"]["removed"],
        "links_changed": links["counts"]["changed"],
        "forms_added": forms["counts"]["added"],
        "forms_removed": forms["counts"]["removed"],
        "forms_changed": forms["counts"]["changed"],
        "tables_added": tables["counts"]["added"],
        "tables_removed": tables["counts"]["removed"],
        "tables_changed": tables["counts"]["changed"],
        "json_ld_added": json_ld["counts"]["added"],
        "json_ld_removed": json_ld["counts"]["removed"],
        "json_ld_changed": json_ld["counts"]["changed"],
        "accessibility_changed": accessibility["counts"]["changed"],
    }
    total = int(sum(counts.values()))
    return {
        "description": description,
        "headings": headings,
        "meta": meta,
        "key_values": key_values,
        "links": links,
        "forms": forms,
        "tables": tables,
        "json_ld": json_ld,
        "accessibility": accessibility,
        "counts": {"total": total},
    }


def _snapshot_header(snapshot: TabSnapshot) -> dict[str, Any]:
    return {
        "snapshot_id": snapshot.snapshot_id,
        "captured_at": snapshot.captured_at,
        "tab_id": snapshot.tab_id,
        "title": snapshot.title,
        "url": snapshot.url,
        "content_sha256": snapshot.content_digest(),
    }


def compare_snapshots(
    left: TabSnapshot,
    right: TabSnapshot,
    *,
    left_label: str = "A",
    right_label: str = "B",
    ignore_attributes: tuple[str, ...] | list[str] = (),
    ignore_paths: tuple[str, ...] | list[str] = (),
    ignore_storage_keys: tuple[str, ...] | list[str] = (),
    generated_at: float | None = None,
) -> dict[str, Any]:
    dom_diff = diff_dom(
        left.dom,
        right.dom,
        ignore_attributes=ignore_attributes,
        ignore_paths=ignore_paths,
    )
    storage_diff = diff_storage(left.storage, right.storage, ignore_keys=ignore_storage_keys)
    cookies_diff = diff_cookies(left.cookies, right.cookies)
    network_diff = diff_network(left.network, right.network)
    console_diff = diff_console(left.console, right.console)
    structured_diff = diff_page_structure(left.page, right.page)
    tab_changes: dict[str, Any] = {}
    if left.title != right.title:
        tab_changes["title"] = {"old": left.title, "new": right.title}
    if left.url != right.url:
        tab_changes["url"] = {"old": left.url, "new": right.url}

    counts = {
        "dom_added": dom_diff["counts"]["added"],
        "dom_removed": dom_diff["counts"]["removed"],
        "dom_changed": dom_diff["counts"]["changed"],
        "storage_changed": storage_diff["counts"]["total"],
        "cookies_added": cookies_diff["counts"]["added"],
        "cookies_removed": cookies_diff["counts"]["removed"],
        "cookies_changed": cookies_diff["counts"]["changed"],
        "network_added": network_diff["counts"]["added"],
        "network_removed": network_diff["counts"]["removed"],
        "network_changed": network_diff["counts"]["changed"],
        "console_added": console_diff["counts"]["added"],
        "console_removed": console_diff["counts"]["removed"],
        "console_changed": console_diff["counts"]["changed"],
        "structured_changed": structured_diff["counts"]["total"],
        "tab_metadata_changed": len(tab_changes),
    }
    total_changes = int(sum(counts.values()))
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "type": "comparison",
        "generated_at": float(generated_at if generated_at is not None else time.time()),
        "left": {"label": left_label, **_snapshot_header(left)},
        "right": {"label": right_label, **_snapshot_header(right)},
        "identical": total_changes == 0,
        "summary": {"total_changes": total_changes, **counts},
        "differences": {
            "dom": dom_diff,
            "storage": storage_diff,
            "cookies": cookies_diff,
            "network": network_diff,
            "console": console_diff,
            "structured": structured_diff,
            "tab": tab_changes,
        },
        "options": {
            "ignore_attributes": sorted(str(a) for a in ignore_attributes),
            "ignore_paths": sorted(str(p) for p in ignore_paths),
            "ignore_storage_keys": sorted(str(k) for k in ignore_storage_keys),
        },
    }


def compare_many(
    snapshots: list[TabSnapshot],
    *,
    labels: list[str] | None = None,
    baseline_index: int = 0,
    ignore_attributes: tuple[str, ...] | list[str] = (),
    ignore_paths: tuple[str, ...] | list[str] = (),
    ignore_storage_keys: tuple[str, ...] | list[str] = (),
    generated_at: float | None = None,
) -> dict[str, Any]:
    if not snapshots:
        raise ValueError("compare_many requires at least one snapshot")
    if baseline_index < 0 or baseline_index >= len(snapshots):
        raise ValueError("baseline_index out of range")
    names = labels or [f"tab-{idx + 1}" for idx in range(len(snapshots))]
    if len(names) != len(snapshots):
        raise ValueError("labels length must match snapshots length")
    if len(snapshots) == 1:
        base = snapshots[0]
        return compare_snapshots(
            base,
            base,
            left_label=names[0],
            right_label=names[0],
            ignore_attributes=ignore_attributes,
            ignore_paths=ignore_paths,
            ignore_storage_keys=ignore_storage_keys,
            generated_at=generated_at,
        )
    now = float(generated_at if generated_at is not None else time.time())
    base_idx = baseline_index
    comparisons: list[dict[str, Any]] = []
    for idx, snapshot in enumerate(snapshots):
        if idx == base_idx:
            continue
        comparison = compare_snapshots(
            snapshots[base_idx],
            snapshot,
            left_label=names[base_idx],
            right_label=names[idx],
            ignore_attributes=ignore_attributes,
            ignore_paths=ignore_paths,
            ignore_storage_keys=ignore_storage_keys,
            generated_at=now,
        )
        comparisons.append(comparison)
    total_changes = sum(int(c["summary"]["total_changes"]) for c in comparisons)
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "type": "multi_tab_comparison",
        "generated_at": now,
        "baseline": {"index": base_idx, "label": names[base_idx], "snapshot_id": snapshots[base_idx].snapshot_id},
        "snapshots": [
            {
                "label": names[idx],
                "snapshot_id": snapshots[idx].snapshot_id,
                "captured_at": snapshots[idx].captured_at,
                "tab_id": snapshots[idx].tab_id,
                "title": snapshots[idx].title,
                "url": snapshots[idx].url,
                "content_sha256": snapshots[idx].content_digest(),
            }
            for idx in range(len(snapshots))
        ],
        "comparisons": comparisons,
        "identical": total_changes == 0,
        "summary": {
            "snapshot_count": len(snapshots),
            "comparison_count": len(comparisons),
            "total_changes": total_changes,
        },
        "options": {
            "ignore_attributes": sorted(str(a) for a in ignore_attributes),
            "ignore_paths": sorted(str(p) for p in ignore_paths),
            "ignore_storage_keys": sorted(str(k) for k in ignore_storage_keys),
        },
    }
