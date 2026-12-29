from __future__ import annotations

from auditbrowser_cdp.diff import (
    compare_many,
    compare_snapshots,
    diff_console,
    diff_cookies,
    diff_dom,
    diff_network,
    diff_storage,
)
from auditbrowser_cdp.snapshot import ConsoleRecord, CookieRecord, DOMNode, NetworkRecord, TabSnapshot


def _snapshot(a: bool = True) -> TabSnapshot:
    return TabSnapshot(
        snapshot_id="snap-a" if a else "snap-b",
        captured_at=100.0 if a else 200.0,
        tab_id="tab-a" if a else "tab-b",
        title="Demo" if a else "Demo Updated",
        url="https://example.com/app" if a else "https://example.com/app?v=2",
        dom=[
            DOMNode(path="doc0/html[1]", tag="html", attributes={"lang": "en"}, text=""),
            DOMNode(path="doc0/html[1]/body[1]", tag="body", attributes={}, text=""),
            DOMNode(
                path="doc0/html[1]/body[1]/div[1]",
                tag="div",
                attributes={"class": "card" if a else "card active", "data-keep": "1"},
                text="Hello" if a else "Hello world",
            ),
            DOMNode(path="doc0/html[1]/body[1]/span[1]", tag="span", attributes={}, text="old" if a else "old"),
        ]
        if a
        else [
            DOMNode(path="doc0/html[1]", tag="html", attributes={"lang": "vi"}, text=""),
            DOMNode(path="doc0/html[1]/body[1]", tag="body", attributes={}, text=""),
            DOMNode(
                path="doc0/html[1]/body[1]/div[1]",
                tag="div",
                attributes={"class": "card active", "data-keep": "1"},
                text="Hello world",
            ),
            DOMNode(path="doc0/html[1]/body[1]/section[1]", tag="section", attributes={}, text="new"),
        ],
        storage={
            "local_storage": {"theme": "dark" if a else "light", "keep": "same"},
            "session_storage": {"cart": "3"} if a else {"cart": "3", "coupon": "SAVE10"},
        },
        cookies=[
            CookieRecord(name="sid", domain="example.com", path="/", value="hash-a" if a else "hash-b", secure=True, value_redacted=True),
            CookieRecord(name="theme", domain="example.com", path="/", value="dark" if a else "light", value_redacted=True),
        ]
        if a
        else [
            CookieRecord(name="sid", domain="example.com", path="/", value="hash-b", secure=True, value_redacted=True),
            CookieRecord(name="theme", domain="example.com", path="/", value="light", value_redacted=True),
            CookieRecord(name="new", domain="example.com", path="/", value="1", value_redacted=True),
        ],
        network=[
            NetworkRecord(request_id="1", method="GET", url="https://example.com/api?a=1", status=200, mime_type="application/json", resource_type="XHR"),
            NetworkRecord(request_id="2", method="POST", url="https://example.com/submit", status=500 if not a else 200, resource_type="Fetch"),
        ]
        if a
        else [
            NetworkRecord(request_id="1", method="GET", url="https://example.com/api?a=1", status=200, mime_type="application/json", resource_type="XHR"),
            NetworkRecord(request_id="2", method="POST", url="https://example.com/submit", status=500, resource_type="Fetch"),
            NetworkRecord(request_id="3", method="GET", url="https://example.com/extra", status=404, resource_type="Image"),
        ],
        console=[
            ConsoleRecord(source="console", level="log", text="ready" if a else "ready"),
            ConsoleRecord(source="console", level="error", text="boom" if a else "boom fixed"),
        ],
    )


def test_compare_snapshots_detects_all_diff_kinds() -> None:
    left, right = _snapshot(True), _snapshot(False)
    report = compare_snapshots(left, right, left_label="A", right_label="B", generated_at=1234.0)
    assert report["identical"] is False
    differences = report["differences"]
    dom = differences["dom"]
    assert dom["counts"]["added"] == 1
    assert dom["counts"]["removed"] == 1
    assert dom["counts"]["changed"] == 2
    changed_paths = {entry["path"]: entry for entry in dom["changed"]}
    html_changes = changed_paths["doc0/html[1]"]["changes"]
    assert html_changes["attributes_changed"]["lang"] == {"old": "en", "new": "vi"}
    div_changes = changed_paths["doc0/html[1]/body[1]/div[1]"]["changes"]
    assert "class" in div_changes["attributes_changed"]
    assert div_changes["text"] == {"old": "Hello", "new": "Hello world"}

    storage = differences["storage"]
    assert storage["local_storage"]["changed"]["theme"] == {"old": "dark", "new": "light"}
    assert storage["session_storage"]["added"]["coupon"] == "SAVE10"
    cookies = differences["cookies"]
    assert cookies["counts"]["added"] == 1
    assert cookies["counts"]["changed"] == 2
    network = differences["network"]
    assert network["counts"]["added"] == 1
    assert network["counts"]["changed"] == 1
    console = differences["console"]
    assert console["counts"]["added"] == 1
    assert console["counts"]["removed"] == 1
    assert differences["tab"]["title"] == {"old": "Demo", "new": "Demo Updated"}
    assert differences["tab"]["url"]["old"] == "https://example.com/app"
    assert report["summary"]["total_changes"] == sum(
        v for k, v in report["summary"].items() if k != "total_changes"
    )
    assert report["summary"]["dom_added"] == 1
    assert report["generated_at"] == 1234.0


def test_compare_snapshots_identical_and_filters() -> None:
    left = _snapshot(True)
    same = compare_snapshots(left, _snapshot_from_same(left), generated_at=1.0)
    assert same["identical"] is True
    assert same["summary"]["total_changes"] == 0

    right = _snapshot(False)
    filtered = compare_snapshots(
        left,
        right,
        ignore_attributes=["lang", "class"],
        ignore_paths=["doc0/html[1]/body[1]/section", "doc0/html[1]/body[1]/span"],
        ignore_storage_keys=["keep"],
        generated_at=1.0,
    )
    dom = filtered["differences"]["dom"]
    assert dom["counts"]["added"] == 0  # section ignored
    assert all("lang" not in str(entry) and "class" not in str(entry) for entry in dom["changed"])
    assert filtered["differences"]["dom"]["removed"] == []


def _snapshot_from_same(snapshot: TabSnapshot) -> TabSnapshot:
    data = snapshot.to_dict()
    data["snapshot_id"] = "snap-copy"
    data["captured_at"] = 999.0
    return TabSnapshot.from_dict(data)


def test_diff_functions_handle_empty_and_bounds() -> None:
    assert diff_dom([], [])["counts"] == {"added": 0, "removed": 0, "changed": 0}
    assert diff_storage({}, {})["counts"]["total"] == 0
    assert diff_cookies([], [])["counts"] == {"added": 0, "removed": 0, "changed": 0}
    assert diff_network([], [])["counts"] == {"added": 0, "removed": 0, "changed": 0}
    assert diff_console([], [])["counts"] == {"added": 0, "removed": 0, "changed": 0}


def test_compare_many_uses_baseline_and_summary() -> None:
    snapshots = [_snapshot(True), _snapshot(False), _snapshot_from_same(_snapshot(True))]
    report = compare_many(snapshots, labels=["A", "B", "C"], generated_at=50.0)
    assert report["type"] == "multi_tab_comparison"
    assert report["baseline"] == {"index": 0, "label": "A", "snapshot_id": "snap-a"}
    assert len(report["comparisons"]) == 2
    assert report["comparisons"][0]["right"]["label"] == "B"
    assert report["comparisons"][1]["identical"] is True
    assert report["summary"]["snapshot_count"] == 3
    assert report["identical"] is False
    single = compare_many([snapshots[0]], generated_at=1.0)
    assert single["type"] == "comparison"
    assert single["identical"] is True


def test_ignore_path_respects_index_boundaries() -> None:
    left = [DOMNode(path="doc0/html[1]/body[1]/div[1]", tag="div", text="a")]
    right = [DOMNode(path="doc0/html[1]/body[1]/div[10]", tag="div", text="b")]
    result = diff_dom(left, right, ignore_paths=["doc0/html[1]/body[1]/div[1]"])
    # div[1] is ignored on both sides, but div[10] must still be reported as added.
    assert result["counts"] == {"added": 1, "removed": 0, "changed": 0}
